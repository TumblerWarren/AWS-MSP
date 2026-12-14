"""Terragrunt execution helpers: pinned container runner, rendered-config validation, snapshot and digest.

Terragrunt is only ever run inside the hardened container from ``docker_exec.run_container``:

* ``terragrunt render --format json`` evaluates ``include``/``locals``/``inputs`` into one document
  (https://docs.terragrunt.com/reference/cli/commands/render). It runs with ``--network=none`` and no AWS credentials.
* ``terragrunt run --download-dir ... -- init -backend=false`` makes Terragrunt download ``terraform.source`` and write
  ``generate`` blocks into its cache directory (https://docs.terragrunt.com/reference/cli/commands/run). The cache is then
  copied out and re-validated by the Terraform/OpenTofu rules in ``hcl_base`` before any credential exists.
* With credentials (scoped to S3 GetObject on the allow-listed upstream state keys) only ``render`` is repeated, with
  ``--dependency-fetch-output-from-state`` so Terragrunt reads upstream outputs straight from the state object instead of
  running tofu/terraform in upstream units (https://docs.terragrunt.com/reference/cli/commands/run, flag description).

Terragrunt itself never plans or applies: the credentialed phases run the underlying binary through HclPlanAdapter.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import _tg_static as st
from . import _pulumi_sandbox as sandbox
from .docker_exec import run_container, tf_timeout_seconds
from .runner_credentials import module_fetch_env

IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9./_-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}")
CACHE_DIR = ".ballast-tg-cache"
INPUTS_FILE = "ballast_terragrunt_inputs.auto.tfvars.json"
META_FILE = ".ballast-terragrunt.json"
SOURCE_MOUNT = "/source"
_SKIP_DIRS = frozenset({".git", ".terraform", ".terragrunt-cache", CACHE_DIR, ".terragrunt-stack"})
_MAX_FILES = 50_000
_MAX_BYTES = 256 * 1024 * 1024
_AWS_SESSION_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


def check_egress_readiness(env=None, inspect=None) -> tuple[str, str]:
    """Return the verified network and proxy for a credentialed Terragrunt render.

    The Docker network must be internal and the proxy URL must be set. Any inspection error fails closed.
    ``BALLAST_SANDBOX_OFFLINE_ONLY=true`` with no egress network configured selects ``--network=none``. An egress
    network that is configured is verified even in offline mode.
    """
    env = os.environ if env is None else env
    network = env.get("BALLAST_TERRAGRUNT_EGRESS_NETWORK", "")
    proxy = env.get("BALLAST_TERRAGRUNT_EGRESS_PROXY", "").rstrip("/")
    if sandbox.offline_only(env) and not (network or proxy):
        return "none", ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", network):
        raise ValueError("Configure BALLAST_TERRAGRUNT_EGRESS_NETWORK")
    if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", proxy):
        raise ValueError("Configure BALLAST_TERRAGRUNT_EGRESS_PROXY")
    try:
        internal = (inspect or sandbox.network_is_internal)(network)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("The Terragrunt egress network could not be inspected, so the readiness check failed") from exc
    if not internal:
        raise ValueError("Credentialed Terragrunt render requires an internal Docker network")
    return network, proxy


def terragrunt_image() -> str:
    """Digest-pinned Terragrunt image from BALLAST_TERRAGRUNT_IMAGE (must also contain the bound tofu/terraform binary)."""
    image = os.environ.get("BALLAST_TERRAGRUNT_IMAGE", "").strip()
    if not IMAGE_RE.fullmatch(image):
        raise ValueError("Configure BALLAST_TERRAGRUNT_IMAGE as <repository>[:tag]@sha256:<64 hex digest>")
    return image


def run_terragrunt_docker(
    root: Path,
    target: dict[str, Any],
    *args: str,
    pass_aws_creds: bool = True,
    network: bool = True,
    runtime_env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Run ``terragrunt <args>`` in the pinned image with ``root`` mounted at /source."""
    if pass_aws_creds:
        if not args or args[0] != "render" or "--dependency-fetch-output-from-state" not in args:
            raise ValueError("Only Terragrunt dependency render may use AWS credentials")
        docker_network, proxy = check_egress_readiness()
        if not runtime_env or not all(runtime_env.get(key) for key in _AWS_SESSION_KEYS):
            raise ValueError("Terragrunt render requires a scoped temporary AWS session")
        command = sandbox._base(f"ballast-tg-render-{uuid4().hex}", docker_network, tmpfs_size="512m", memory="2g")
        command.extend(["--entrypoint", "terragrunt", "--workdir", SOURCE_MOUNT,
                        *sandbox._bind(root, SOURCE_MOUNT, readonly=True)])
        for key in _AWS_SESSION_KEYS:
            command.extend(["-e", key])
        for setting in (
            "HOME=/tmp", "TG_DOWNLOAD_DIR=/tmp/tg-download",
            "AWS_EC2_METADATA_DISABLED=true", f"AWS_REGION={target['region']}",
            f"HTTPS_PROXY={proxy}", f"HTTP_PROXY={proxy}", "NO_PROXY=",
            "TG_NON_INTERACTIVE=true", f"TG_TF_PATH={target['tf_binary']}",
        ):
            command.extend(["-e", setting])
        command.extend([terragrunt_image(), *args])
        result = sandbox.run(command, timeout=tf_timeout_seconds(),
                             env={**sandbox.docker_env(), **{key: runtime_env[key] for key in _AWS_SESSION_KEYS}})
        stderr_text = (result.stderr or b"").decode("utf-8", errors="replace")
        has_render_err = any(
            marker in stderr_text
            for marker in ("has no outputs", "returning those in dependency output", " ERROR  ", "\nERROR ")
        )
        if result.returncode or has_render_err:
            result.stderr = b"Terragrunt credentialed render diagnostics omitted."
            if check:
                raise RuntimeError("Terragrunt credentialed dependency render failed")
        return result
    phase_env = module_fetch_env() if network else {}
    return run_container(
        terragrunt_image(),
        SOURCE_MOUNT,
        root,
        *args,
        env_vars={"TG_NON_INTERACTIVE": "true", "TG_TF_PATH": target["tf_binary"]},
        secret_env_vars=phase_env,
        pass_aws_creds=pass_aws_creds,
        aws_region=target.get("region"),
        check=check,
        network_none=not network,
        error_prefix="Terragrunt",
        entrypoint="terragrunt",
    )


def render_args(unit_dir: str, *, from_state: bool = False) -> list[str]:
    work = SOURCE_MOUNT if unit_dir == "." else f"{SOURCE_MOUNT}/{unit_dir}"
    args = ["render", "--format", "json", "--working-dir", work]
    if from_state:
        args.append("--dependency-fetch-output-from-state")
    return args


def init_args(unit_dir: str) -> list[str]:
    work = SOURCE_MOUNT if unit_dir == "." else f"{SOURCE_MOUNT}/{unit_dir}"
    return ["run", "--no-dependency-outputs", "--experiment", "optional-dependency-outputs",
            "--working-dir", work, "--download-dir", f"{SOURCE_MOUNT}/{CACHE_DIR}", "--",
            "init", "-backend=false", "-input=false", "-no-color"]


def parse_render(stdout: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("terragrunt render did not produce JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("terragrunt render JSON must be an object")
    return doc


# ---------------------------------------------------------------------------------------------------------------------
# Rendered-document validation (defence in depth: the AST scan ran first)
# ---------------------------------------------------------------------------------------------------------------------

def _one(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                return item
    return {}


def _named(value: Any) -> list[tuple[str, dict[str, Any]]]:
    """``{"name": {...}}`` or ``[{"name": {...}}]`` or ``[{"path": ...}]`` into (name, body) pairs."""
    pairs: list[tuple[str, dict[str, Any]]] = []
    items = value if isinstance(value, list) else [value] if isinstance(value, dict) else []
    for item in items:
        if not isinstance(item, dict) or not item:
            continue
        if item and all(isinstance(v, dict) for v in item.values()) and not ({"path", "config_path"} & set(item)):
            pairs.extend((str(k), v) for k, v in item.items())
        else:
            pairs.append((str(item.get("name", "")), item))
    return pairs


def repo_relative(path: Any, *, base_dir: str = ".") -> str | None:
    """Convert a path printed by the container (/source/...) or relative to ``base_dir`` into a repo-relative path."""
    if not isinstance(path, str) or not path:
        return None
    if path == SOURCE_MOUNT:
        return "."
    if path.startswith(SOURCE_MOUNT + "/"):
        path = path[len(SOURCE_MOUNT) + 1:]
    elif path.startswith("/"):
        return None
    else:
        path = st.join(base_dir, path)
    norm = st.join(path)
    return None if norm == ".." or norm.startswith("../") else norm


def check_rendered(
    render: dict[str, Any],
    unit_dir: str,
    policy: st.Policy,
    *,
    expected_state: dict[str, str] | None = None,
) -> tuple[list[st.Finding], list[st.Dependency]]:
    """Re-check the rendered document against the same hard-block rules as the AST scan."""
    an = st.UnitAnalysis(unit=unit_dir)
    where = f"{unit_dir}/terragrunt.hcl (rendered)"
    terraform = _one(render.get("terraform"))
    for key in st._HOOK_KEYS:
        if terraform.get(key):
            an.add(st.HOOK, where, f"Rendered configuration contains terraform.{key}", "Remove hooks.")
    if terraform.get("extra_arguments"):
        an.add(st.EXTRA_ARGUMENTS, where, "Rendered configuration contains terraform.extra_arguments", "Remove extra_arguments.")
    source = terraform.get("source")
    if isinstance(source, str) and source:
        kind, _module, _version = st.classify_source(source)
        if kind == "local":
            if repo_relative(source.split("//", 1)[0], base_dir=unit_dir) is None:
                an.add(st.SOURCE_OUTSIDE, where, f"Rendered terraform.source escapes the repository: {source!r}", "Use an in-repo module.")
        else:
            st._check_remote_source(an, where, source, policy)
    for name, body in _named(render.get("generate")):
        gpath = body.get("path")
        if not policy.generate_allowed(gpath if isinstance(gpath, str) else ""):
            an.add(st.GENERATE_PATH, where, f"Rendered generate block {name!r} writes {gpath!r}", "Use an allow-listed filename.")
    state = _one(render.get("remote_state"))
    if state:
        if state.get("backend") != "s3":
            an.add(st.BACKEND, where, f"Rendered remote_state backend is {state.get('backend')!r}", "Use S3.")
        gen = state.get("generate")
        if isinstance(gen, dict) and not policy.generate_allowed(gen.get("path") if isinstance(gen.get("path"), str) else ""):
            an.add(st.GENERATE_PATH, where, f"Rendered remote_state generate writes {gen.get('path')!r}", "Use backend.tf.")
        config = _one(state.get("config"))
        for key, wanted in (expected_state or {}).items():
            if key in config and config[key] != wanted:
                an.add(st.BACKEND, where, f"Rendered remote_state {key} {config[key]!r} differs from the binding", "Align the binding or the configuration.")
    role = render.get("iam_role")
    if role:
        if policy.approved_roles is not None and role not in policy.approved_roles:
            an.add(st.IAM_ROLE, where, "Rendered iam_role is not an approved role", "Use the unit's plan/apply role.")
    binary = render.get("terraform_binary")
    if binary and binary != ("tofu" if policy.underlying_engine == "opentofu" else "terraform"):
        an.add(st.BINARY, where, f"Rendered terraform_binary {binary!r} differs from the bound engine", "Remove terraform_binary.")
    if render.get("download_dir"):
        an.add(st.DOWNLOAD_DIR, where, "Rendered download_dir is set", "Remove download_dir.")

    dependencies: list[st.Dependency] = []
    for name, body in _named(render.get("dependency")):
        rel = repo_relative(body.get("config_path"), base_dir=unit_dir)
        if rel is None:
            an.add(st.DEPENDENCY_UNRESOLVED, where, f"Rendered dependency {name!r} points outside the repository", "Use an in-repo config_path.")
            continue
        if rel.endswith(".hcl"):
            rel = st.dir_of(rel)
        has_mock = bool(body.get("mock_outputs"))
        if has_mock and policy.mode == "restore":
            an.add(st.MOCK_OUTPUTS, where, f"Rendered dependency {name!r} has mock_outputs", "Remove mock_outputs before restore.")
        dependencies.append(st.Dependency(name, rel, where, has_mock))
    return an.findings, dependencies


def state_pair(render: dict[str, Any], default_bucket: str = "") -> tuple[str, str] | None:
    config = _one(_one(render.get("remote_state")).get("config"))
    key = config.get("key")
    bucket = config.get("bucket") or default_bucket
    return (str(bucket), str(key)) if key and bucket else None


def structure_of(render: dict[str, Any]) -> dict[str, Any]:
    """Rendered document minus values that legitimately differ between the credential-free and resolved renders."""
    doc = json.loads(json.dumps(render))
    doc.pop("inputs", None)
    for key in ("dependency", "dependencies"):
        for _name, body in _named(doc.get(key)):
            body.pop("outputs", None)
    return doc


def dependencies_missing_outputs(render: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    for name, body in _named(render.get("dependency")):
        if body.get("skip") or body.get("skip_outputs"):
            continue
        if body.get("outputs"):
            continue
        # Real `terragrunt render --format json` serializes `outputs: null` on every dependency block even after
        # `--dependency-fetch-output-from-state` resolves `inputs`; `run_terragrunt_docker` fails closed on stderr errors.
        if "outputs" in body and body.get("outputs") is None and "mock_outputs_merge_strategy_with_state" in body:
            continue
        missing.append(name)
    return missing


def inputs_of(render: dict[str, Any]) -> dict[str, Any]:
    value = render.get("inputs", {})
    if not isinstance(value, dict):
        raise ValueError("Rendered inputs must be an object")
    json.dumps(value)  # must be JSON serialisable; raises otherwise
    return value


# ---------------------------------------------------------------------------------------------------------------------
# Copying: sanitized source in, rendered cache out
# ---------------------------------------------------------------------------------------------------------------------

def copy_source(repo_dir: Path, dest: Path) -> None:
    """Copy regular files of the checkout (no .git, no symlinks, size capped) into the container mount."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    base = repo_dir.resolve()
    count = total = 0
    for current, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in names:
            if name in _SKIP_DIRS:
                continue
            src = Path(current, name)
            if src.is_symlink():
                continue
            count += 1
            total += src.stat().st_size
            if count > _MAX_FILES or total > _MAX_BYTES:
                raise ValueError("Repository checkout is too large for credential-free Terragrunt rendering")
            target = dest / src.relative_to(base)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)


def snapshot_rendered(src: Path, dest: Path) -> None:
    """Copy Terragrunt's materialised working directory, rejecting links and dropping engine/vcs state."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    base = src.resolve()
    count = total = 0
    for current, dirs, names in os.walk(base, followlinks=False):
        for d in list(dirs):
            if Path(current, d).is_symlink():
                raise ValueError("Symlink in Terragrunt-rendered directory")
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in names:
            path = Path(current, name)
            if path.is_symlink():
                raise ValueError("Symlink in Terragrunt-rendered directory")
            if name.startswith(".") and name != ".terraform.lock.hcl":
                continue
            if name.endswith((".tfstate", ".tfplan")) or ".tfstate." in name:
                continue
            count += 1
            total += path.stat().st_size
            if count > _MAX_FILES or total > _MAX_BYTES:
                raise ValueError("Terragrunt-rendered directory is too large")
            target = dest / path.relative_to(base)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)


def locate_working_dir(tg_src: Path, unit_dir: str, source: str | None) -> tuple[Path, str]:
    """(base, root) Terragrunt ran Terraform in: the single cache entry plus any ``//`` sub-directory, else the unit dir.

    ``base`` is what the Terraform projection treats as the checkout; ``root`` is the module directory inside it.
    """
    cache = tg_src / CACHE_DIR
    candidates = [grandchild for child in sorted(cache.iterdir()) if child.is_dir() and not child.is_symlink()
                  for grandchild in sorted(child.iterdir()) if grandchild.is_dir() and not grandchild.is_symlink()] \
        if cache.is_dir() else []
    if not candidates:
        return tg_src, unit_dir
    if len(candidates) != 1:
        raise ValueError("Expected exactly one Terragrunt cache directory for the unit")
    base, root = candidates[0], "."
    sub = st.source_subdir(source) if source else None
    if sub:
        root = st.join(sub)
    if not (base / root).is_dir() or root == ".." or root.startswith("../"):
        raise ValueError("Terragrunt did not materialise the module directory")
    return base, root


# ---------------------------------------------------------------------------------------------------------------------
# Digests
# ---------------------------------------------------------------------------------------------------------------------

def projection_files(projection: Path) -> dict[str, str]:
    """Hashes of the reviewed configuration files in a projection (engine state and Ballast bookkeeping excluded)."""
    files: dict[str, str] = {}
    base = projection.resolve()
    for current, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".terraform"]
        for name in names:
            if name.startswith(".ballast-") or name == INPUTS_FILE or name.endswith((".tfplan", ".tfstate")):
                continue
            path = Path(current, name)
            if path.is_symlink():
                raise ValueError("Symlink in projection")
            files[path.relative_to(base).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return dict(sorted(files.items()))


def rendered_digest(structure_sha256: str, inputs: dict[str, Any], files: dict[str, str]) -> str:
    payload = {"structure_sha256": structure_sha256, "inputs": inputs, "files": files}
    return hashlib.sha256(st.dumps(payload).encode("utf-8")).hexdigest()
