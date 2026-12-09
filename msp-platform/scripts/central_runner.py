"""Trusted central runner for arbitrary onboarded AWS Terraform repositories.

Never executed from a target checkout. Runs inside the central MSP repository
with hardened HCL projection, pinned registry module verification, least-privilege
IAM session policies, and read-only-rootfs Docker Terraform execution.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import hcl2

_SCRIPTS_DIR = Path(__file__).resolve().parent
_CANDIDATE_POLICY_DIRS = (
    _SCRIPTS_DIR.parent / "packages" / "msp_policy",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_POLICY_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from msp_policy import drift_entries, evaluate, redact_plan, resolve_approved_adoptions, to_markdown
from msp_policy.coverage import adoption_coverage, is_pinned_registry_module
from msp_policy.operation import validate_current_operation
from msp_policy.static_check import run_git_static_check
from msp_policy.workspace import (
    _check_workspace as _ws_check_unused,  # noqa: F401
    _compare,
    _compare_revisions,
    _review,
    _target_args,
    _verify,
)

_SAFE_PROVIDERS = frozenset(
    {
        "aws",
        "awscc",
        "random",
        "time",
        "null",
        "tls",
        "template",
    }
)
_SAFE_RESOURCE_PREFIXES = ("aws_", "awscc_", "random_", "time_")
_SAFE_EXACT_RESOURCES = frozenset({"null_resource", "terraform_data"})
_SAFE_TOP_BLOCKS = frozenset(
    {"terraform", "provider", "module", "resource", "data", "output", "variable", "locals", "moved", "check", "import"}
)
_SAFE_BACKEND_KEYS = frozenset(
    {"bucket", "key", "region", "encrypt", "use_lockfile", "dynamodb_table", "kms_key_id", "workspace_key_prefix"}
)
_ARN_RE = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$")
_DEFAULT_TF_TIMEOUT_SECONDS = 1800


def _tf_timeout_seconds() -> float:
    raw = os.environ.get("MSP_TF_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return _DEFAULT_TF_TIMEOUT_SECONDS
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid MSP_TF_TIMEOUT_SECONDS: {raw!r}") from exc
    if val <= 0:
        raise ValueError(f"MSP_TF_TIMEOUT_SECONDS must be positive: {raw!r}")
    return val


def _is_git_ancestor(repo_dir: Path, ancestor: str, descendant: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "merge-base", "--is-ancestor", ancestor, descendant],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def _verify_checkout_revision(
    repo_dir: Path,
    target: dict[str, Any],
    *,
    head_sha: str | None = None,
    expected_commit: str | None = None,
) -> str:
    actual_head = head_sha or subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
    target_rev = str(target.get("revision") or "").strip()
    if target_rev:
        require(
            _is_git_ancestor(repo_dir, target_rev, actual_head),
            f"Checked-out HEAD {actual_head[:8]} does not descend from target revision {target_rev[:8]}.",
        )
        if expected_commit:
            require(
                _is_git_ancestor(repo_dir, target_rev, expected_commit),
                f"Expected commit {expected_commit[:8]} does not descend from target revision {target_rev[:8]}.",
            )
    return actual_head


def require(ok: Any, message: str) -> None:
    if not ok:
        raise ValueError(message)


def relative(value: str, *, root: bool = False) -> str:
    if root and value in (".", "./"):
        return "."
    require(
        isinstance(value, str)
        and len(value) <= 512
        and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", part) for part in value.split("/")),
        "Expected a repository-relative path",
    )
    return value


def _workspace_key_prefix(target: dict[str, Any]) -> str:
    return str(target.get("workspace_key_prefix") or "env:").strip() or "env:"


def _approved_module_namespaces() -> set[str] | None:
    raw = os.environ.get("MSP_APPROVED_MODULE_NAMESPACES", "").strip()
    if not raw:
        return None
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_target(
    raw: str | dict[str, Any],
    *,
    require_revision: bool = False,
    require_apply_role: bool = False,
) -> dict[str, Any]:
    target = json.loads(raw) if isinstance(raw, str) else dict(raw)
    patterns = {
        "repo": r"[\w.-]+/[\w.-]+",
        "workspace": r"[A-Za-z0-9_-]+",
        "account_id": r"[0-9]{12}",
        "region": r"[a-z]{2}(?:-[a-z]+)+-[0-9]+",
        "state_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
    }
    target.setdefault("workspace", "default")
    target.setdefault("var_files", [])
    target.setdefault("terraform_version", "1.10.5")
    for key, pattern in patterns.items():
        require(isinstance(target.get(key), str) and re.fullmatch(pattern, target[key], re.ASCII), f"Invalid target {key}")
    if require_revision or target.get("revision"):
        require(
            isinstance(target.get("revision"), str) and re.fullmatch(r"[a-f0-9]{40}", target["revision"], re.ASCII),
            "Invalid target revision",
        )
    if target.get("branch"):
        branch = str(target["branch"])
        require(
            len(branch) <= 255
            and ".." not in branch
            and not branch.startswith(("/", "-"))
            and all(ord(c) >= 32 and c not in "\\?*[]~^: \t\r\n" for c in branch),
            "Invalid target branch",
        )
    require(
        isinstance(target["terraform_version"], str)
        and re.fullmatch(r"\d+\.\d+\.\d+", target["terraform_version"], re.ASCII),
        "Invalid target terraform_version",
    )
    ver_parts = tuple(int(part) for part in target["terraform_version"].split("."))
    require(ver_parts >= (1, 5, 0), "Terraform version must be >= 1.5.0")
    ws_prefix = _workspace_key_prefix(target)
    require(
        isinstance(ws_prefix, str)
        and ".." not in ws_prefix
        and not ws_prefix.startswith("/")
        and re.fullmatch(r"[A-Za-z0-9_./:-]+", ws_prefix, re.ASCII),
        "Invalid target workspace_key_prefix",
    )
    require(
        isinstance(target.get("plan_role_arn"), str)
        and _ARN_RE.fullmatch(target["plan_role_arn"])
        and target["plan_role_arn"].split(":")[4] == target["account_id"],
        "Plan role and expected account disagree",
    )
    apply_role = str(target.get("apply_role_arn") or "").strip()
    if require_apply_role or apply_role:
        require(
            _ARN_RE.fullmatch(apply_role) and apply_role.split(":")[4] == target["account_id"],
            "Apply role and expected account disagree",
        )
    target["root"] = relative(str(target.get("root") or target.get("root_dir") or ""), root=True)
    target["state_key"] = relative(str(target.get("state_key") or ""))
    var_files = target.get("var_files")
    require(isinstance(var_files, list) and len(var_files) <= 32, "Invalid variable files")
    for name in var_files:
        require(relative(name).endswith((".tfvars", ".tfvars.json")), "Expected Terraform variable file")
    if target.get("target_id"):
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(target["target_id"])), "Invalid target_id")
    return target


def check_approved_role(role_arn: str, *, kind: str = "plan") -> None:
    specific_roles_var = "MSP_APPROVED_APPLY_ROLES" if kind == "apply" else "MSP_APPROVED_PLAN_ROLES"
    multi = os.environ.get(specific_roles_var, "").strip() or os.environ.get("MSP_APPROVED_ROLES", "").strip()
    multi_label = specific_roles_var if os.environ.get(specific_roles_var, "").strip() else "MSP_APPROVED_ROLES"
    if multi == "*":
        return
    if multi:
        if multi.startswith("["):
            allowed = {str(item).strip() for item in json.loads(multi) if str(item).strip()}
        else:
            allowed = {item.strip() for item in multi.split(",") if item.strip()}
        require(role_arn in allowed, f"Target role is not in {multi_label}.")
        return
    if kind == "apply":
        single = os.environ.get("MSP_APPROVED_APPLY_ROLE", "").strip() or os.environ.get("MSP_APPROVED_ROLE", "").strip()
    else:
        single = os.environ.get("MSP_APPROVED_ROLE", "").strip()
    if single:
        require(role_arn == single, f"Target must use the approved {kind} role.")
        return
    raise ValueError("Configure MSP_APPROVED_ROLES or the approved IAM role secret before running central runner.")


def effective_state_key(target: dict[str, Any]) -> str:
    key = target["state_key"]
    if target["workspace"] != "default":
        prefix = _workspace_key_prefix(target).rstrip("/")
        key = f"{prefix}/{target['workspace']}/{key}"
    return key


def plan_session_policy(target: dict[str, Any]) -> dict[str, Any]:
    """Build a least-privilege inline session policy that locks S3 object reads to the target state key."""
    bucket_arn = f"arn:aws:s3:::{target['state_bucket']}"
    state_arn = f"{bucket_arn}/{effective_state_key(target)}"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": state_arn,
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:Describe*",
                    "ec2:Get*",
                    "rds:Describe*",
                    "rds:ListTagsForResource",
                    "elasticloadbalancing:Describe*",
                    "ecs:Describe*",
                    "ecs:List*",
                    "autoscaling:Describe*",
                    "cloudwatch:Describe*",
                    "cloudwatch:List*",
                    "logs:Describe*",
                    "logs:ListTags*",
                    "dynamodb:Describe*",
                    "dynamodb:List*",
                    "events:Describe*",
                    "events:List*",
                    "cloudcontrol:GetResource",
                    "cloudcontrol:ListResources",
                    "sns:Get*",
                    "sns:List*",
                    "sqs:Get*",
                    "sqs:List*",
                    "kms:Decrypt",
                    "kms:Describe*",
                    "kms:GetKeyPolicy",
                    "kms:GetKeyRotationStatus",
                    "kms:List*",
                    "lambda:Get*",
                    "lambda:List*",
                ],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": target["region"]}},
            },
            {
                "Effect": "Allow",
                "Action": [
                    "iam:Get*",
                    "iam:List*",
                    "route53:Get*",
                    "route53:List*",
                    "s3:GetBucket*",
                    "s3:GetEncryptionConfiguration",
                    "s3:GetLifecycleConfiguration",
                    "s3:GetAccelerateConfiguration",
                    "s3:GetReplicationConfiguration",
                    "s3:ListBucket",
                    "s3:ListAllMyBuckets",
                    "sts:GetCallerIdentity",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Deny",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "NotResource": state_arn,
            },
        ],
    }


def checked_path(base: Path, path: Path) -> Path:
    resolved_base = base.resolve()
    resolved_path = path.resolve()
    require(resolved_path.is_relative_to(resolved_base) and not path.is_symlink(), "Target path escapes checkout or traverses a link")
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(base))
    if rel != "." and not rel.startswith(".."):
        cur = Path(os.path.abspath(base))
        for part in Path(rel).parts:
            if part in ("", "."):
                continue
            cur = cur / part
            require(not cur.is_symlink(), "Target path escapes checkout or traverses a link")
    return resolved_path


def _is_allowed_provider_source(name: str, entry: Any) -> bool:
    if name not in _SAFE_PROVIDERS:
        return False
    if not isinstance(entry, dict) or "source" not in entry:
        return True
    src = str(entry.get("source") or "").strip()
    return src in {f"hashicorp/{name}", f"registry.terraform.io/hashicorp/{name}"}


def _is_allowed_tf_type(name: str) -> bool:
    return name in _SAFE_EXACT_RESOURCES or name.startswith(_SAFE_RESOURCE_PREFIXES)


def _module_namespace(source: str) -> str:
    clean = source.strip().lower().removeprefix("registry.terraform.io/")
    return clean.split("/", 1)[0]


def _inspect_tf_doc(
    doc: dict[str, Any],
    *,
    is_root: bool,
    is_remote_module: bool,
    target: dict[str, Any],
    allow_import_blocks: bool,
    region_vars: set[str] | None = None,
    backends: list[dict[str, Any]] | None = None,
    local_module_sources: list[str] | None = None,
) -> bool:
    """Validate one parsed HCL document; returns True if it references any remote registry module."""
    has_remote = False
    allowed_top = set(_SAFE_TOP_BLOCKS) if allow_import_blocks else set(_SAFE_TOP_BLOCKS) - {"import"}
    require(not (set(doc) - allowed_top), "Unsupported Terraform top-level block")
    allowed_tf_keys = {"required_providers", "required_version"} if is_remote_module else {"backend", "required_providers", "required_version"}
    for block in doc.get("terraform", []):
        require(set(block) <= allowed_tf_keys, "Unsupported Terraform settings")
        for providers in block.get("required_providers", []):
            require(
                isinstance(providers, dict)
                and all(_is_allowed_provider_source(name, cfg) for name, cfg in providers.items()),
                "Requires official supported Terraform providers",
            )
        if not is_remote_module:
            for backend in block.get("backend", []):
                require(is_root and set(backend) == {"s3"}, "Expected root S3 backend")
                config = backend["s3"]
                require(set(config) <= _SAFE_BACKEND_KEYS, "Custom backend routing requires review")
                for k, field in [("bucket", "state_bucket"), ("key", "state_key"), ("region", "region")]:
                    require(k not in config or config[k] == target[field], f"Registered backend {k} mismatch")
                if "workspace_key_prefix" in config:
                    require(
                        str(config["workspace_key_prefix"]).rstrip("/") == _workspace_key_prefix(target).rstrip("/"),
                        "Registered backend workspace_key_prefix mismatch",
                    )
                if backends is not None:
                    backends.append(config)

    if is_remote_module:
        require(not doc.get("provider"), "Remote modules may not declare provider blocks")
    for provider in doc.get("provider", []):
        require(isinstance(provider, dict) and provider, "Invalid provider configuration")
        for prov_name, raw_cfg in provider.items():
            require(prov_name in _SAFE_PROVIDERS, f"Unsupported provider {prov_name!r}")
            for p_cfg in (raw_cfg if isinstance(raw_cfg, list) else [raw_cfg]):
                require(isinstance(p_cfg, dict), "Invalid provider block structure")
                if prov_name in ("aws", "awscc"):
                    require(
                        set(p_cfg) <= {"region", "default_tags", "alias"},
                        f"Custom {prov_name} provider identity or endpoints require review",
                    )
                    region = p_cfg.get("region", target["region"])
                    if not is_remote_module and region != target["region"]:
                        ref = re.fullmatch(r"\$\{var\.([a-zA-Z_][\w]*)\}", str(region))
                        require(is_root and ref, f"{prov_name} provider region must match target")
                        if region_vars is not None:
                            region_vars.add(ref.group(1))
                else:
                    require(set(p_cfg) <= {"alias"}, f"Unsupported configuration in {prov_name} provider block")

    approved_ns = _approved_module_namespaces()
    for block in doc.get("module", []):
        for conf in block.values():
            source = conf.get("source", "")
            if isinstance(source, str) and source.startswith(("./", "../")):
                require(re.fullmatch(r"[\w./-]+", source), "Invalid local module path")
                if local_module_sources is not None:
                    local_module_sources.append(source)
            else:
                require(
                    is_pinned_registry_module(source, conf.get("version")),
                    f"Remote module requires pinned Terraform Registry source and exact version ({source!r})",
                )
                if approved_ns is not None:
                    require(
                        _module_namespace(str(source)) in approved_ns,
                        f"Remote module namespace is not in MSP_APPROVED_MODULE_NAMESPACES ({source!r})",
                    )
                has_remote = True

    for kind in ("data", "resource"):
        for block in doc.get(kind, []):
            require(all(_is_allowed_tf_type(name) for name in block), "Only AWS-safe resources supported")
            for instances in block.values():
                require(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")

    for check_block in doc.get("check", []):
        for body_raw in (check_block.values() if isinstance(check_block, dict) else ()):
            for body in (body_raw if isinstance(body_raw, list) else [body_raw]):
                if not isinstance(body, dict):
                    continue
                for dblock in body.get("data", []):
                    require(all(_is_allowed_tf_type(name) for name in dblock), "Only AWS-safe resources supported in check blocks")
                    for instances in dblock.values():
                        require(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")
                require("provisioner" not in body, "Provisioner requires review")

    return has_remote


def copy_config(base: Path, projection: Path, target: dict[str, Any], *, allow_import_blocks: bool = False) -> list[str]:
    """Project reviewed HCL, local modules, and pinned registry modules into a clean isolated directory."""
    if projection.exists():
        shutil.rmtree(projection)
    projection.mkdir(parents=True, exist_ok=True)

    root = checked_path(base, base if target["root"] == "." else base / target["root"])
    todo = [root]
    seen: set[Path] = set()
    backends: list[dict[str, Any]] = []
    region_vars: set[str] = set()

    def copy(path: Path) -> None:
        checked_path(base, path)
        require(path.is_file(), f"Missing referenced file {path.name}")
        dest = projection / path.resolve().relative_to(base.resolve())
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)

    while todo:
        module = todo.pop()
        if module in seen:
            continue
        seen.add(module)
        checked_path(base, module)
        files = sorted(module.glob("*.tf"))
        require(files and not list(module.glob("*.tf.json")), "Expected a plain HCL Terraform module")
        for path in files:
            checked_path(base, path)
            require(path.name != "override.tf" and not path.name.endswith("_override.tf"), "Terraform overrides need review")
            with path.open(encoding="utf-8") as stream:
                doc = hcl2.load(stream)
            local_sources: list[str] = []
            _inspect_tf_doc(
                doc,
                is_root=(module == root),
                is_remote_module=False,
                target=target,
                allow_import_blocks=allow_import_blocks,
                region_vars=region_vars,
                backends=backends,
                local_module_sources=local_sources,
            )
            for source in local_sources:
                child = Path(os.path.abspath(module / source))
                todo.append(checked_path(base, child))
            copy(path)
        for asset in module.glob("*.tftpl"):
            copy(asset)

    require(len(backends) == 1, "Expected one S3 backend")
    lockfile = root / ".terraform.lock.hcl"
    if lockfile.is_file():
        _validate_lockfile(lockfile)
        copy(lockfile)
    for auto in [*root.glob("terraform.tfvars*"), *root.glob("*.auto.tfvars"), *root.glob("*.auto.tfvars.json")]:
        if auto.name in ("terraform.tfvars", "terraform.tfvars.json") or ".auto.tfvars" in auto.name:
            copy(auto)
    for name in target["var_files"]:
        copy(root / name)
    return sorted(region_vars)


def _validate_lockfile(lockfile: Path) -> None:
    require(not lockfile.is_symlink(), "Provider lockfile may not be a symlink")
    with lockfile.open(encoding="utf-8") as stream:
        lock_doc = hcl2.load(stream)
    for prov_block in lock_doc.get("provider", []):
        for fqdn in prov_block:
            prefix = "registry.terraform.io/hashicorp/"
            require(
                isinstance(fqdn, str) and fqdn.startswith(prefix) and fqdn[len(prefix):] in _SAFE_PROVIDERS,
                f"Unsupported provider binary in lockfile: {fqdn!r}",
            )


def _scan_module_file(fpath: Path, modules_resolved: Path, target: dict[str, Any], local_sources: list[str] | None = None) -> None:
    require(not fpath.is_symlink(), f"Symlink detected in downloaded module: {fpath.name}")
    fname = fpath.name
    if fname.endswith(".tf.json") or fname == "override.tf" or fname.endswith("_override.tf"):
        raise ValueError(f"Unsupported file in downloaded module: {fname}")
    if not fname.endswith(".tf"):
        return
    require(fpath.resolve().is_relative_to(modules_resolved), "Downloaded module file escapes module directory")
    with fpath.open(encoding="utf-8") as stream:
        doc = hcl2.load(stream)
    _inspect_tf_doc(
        doc,
        is_root=False,
        is_remote_module=True,
        target=target,
        allow_import_blocks=False,
        local_module_sources=local_sources,
    )


def _scan_downloaded_modules(tf_root: Path, target: dict[str, Any]) -> None:
    """AST-validate active downloaded .terraform/modules and .terraform.lock.hcl before passing AWS credentials."""
    lockfile = tf_root / ".terraform.lock.hcl"
    if lockfile.is_file():
        _validate_lockfile(lockfile)

    modules_dir = tf_root / ".terraform" / "modules"
    if not modules_dir.exists():
        return
    require(not modules_dir.is_symlink(), "Downloaded modules directory may not be a symlink")
    modules_resolved = modules_dir.resolve()
    modules_json = modules_dir / "modules.json"
    if modules_json.is_file():
        require(not modules_json.is_symlink(), "Downloaded modules manifest may not be a symlink")
        manifest = json.loads(modules_json.read_text(encoding="utf-8"))
        require(isinstance(manifest, dict) and isinstance(manifest.get("Modules"), list), "Invalid modules.json manifest")
        todo: list[Path] = []
        for entry in manifest["Modules"]:
            require(isinstance(entry, dict), "Invalid module manifest entry")
            dir_str = str(entry.get("Dir") or "")
            src_str = str(entry.get("Source") or "")
            mod_dir = tf_root / dir_str
            if mod_dir.resolve().is_relative_to(modules_resolved):
                todo.append(checked_path(modules_dir, mod_dir))
            else:
                require(not src_str or src_str.startswith(("./", "../")), f"Unexpected remote module Dir outside .terraform/modules: {dir_str!r}")
        seen: set[Path] = set()
        while todo:
            cur_dir = todo.pop()
            checked_path(modules_dir, cur_dir)
            resolved_cur = cur_dir.resolve()
            if resolved_cur in seen:
                continue
            seen.add(resolved_cur)
            require(cur_dir.is_dir(), f"Missing downloaded module directory: {cur_dir.name}")
            for entry_path in sorted(cur_dir.iterdir()):
                if entry_path.is_dir() and not entry_path.is_symlink():
                    continue
                local_sources: list[str] = []
                _scan_module_file(entry_path, modules_resolved, target, local_sources)
                for src in local_sources:
                    child = Path(os.path.abspath(cur_dir / src))
                    todo.append(checked_path(modules_dir, child))
        return

    for dirpath, dirnames, filenames in os.walk(modules_dir, followlinks=False):
        cur_dir = Path(dirpath)
        for dname in dirnames:
            dpath = cur_dir / dname
            require(not dpath.is_symlink(), f"Symlink detected in downloaded module: {dpath.name}")
        for fname in filenames:
            _scan_module_file(cur_dir / fname, modules_resolved, target)


def _has_remote_modules(projection: Path, target: dict[str, Any]) -> bool:
    tf_root = _tf_root_in(projection, target)
    for path in projection.rglob("*.tf"):
        if ".terraform" in path.parts or not path.is_file():
            continue
        with path.open(encoding="utf-8") as stream:
            doc = hcl2.load(stream)
        for block in doc.get("module", []):
            for conf in block.values():
                source = conf.get("source", "")
                if not (isinstance(source, str) and source.startswith(("./", "../"))):
                    return True
    return (tf_root / ".terraform").exists()


def run_tf_docker(
    projection: Path,
    target: dict[str, Any],
    *args: str,
    check: bool = True,
    pass_aws_creds: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    workdir = "/source" if target["root"] == "." else f"/source/{target['root']}"
    cmd = [
        "docker",
        "run",
        "--rm",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp",
    ]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"])
    cmd.extend([
        "-v",
        f"{projection.resolve()}:/source",
        "-w",
        workdir,
    ])
    if pass_aws_creds:
        cmd.extend([
            "-e", "AWS_ACCESS_KEY_ID",
            "-e", "AWS_SECRET_ACCESS_KEY",
            "-e", "AWS_SESSION_TOKEN",
            "-e", f"AWS_REGION={target['region']}",
        ])
    cmd.extend([
        "-e", "AWS_EC2_METADATA_DISABLED=true",
        "-e", f"TF_WORKSPACE={target['workspace']}",
        "-e", "TF_IN_AUTOMATION=true",
        f"hashicorp/terraform:{target['terraform_version']}",
        *args,
    ])
    timeout_s = _tf_timeout_seconds()
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Terraform {args[0]} timed out after {timeout_s}s") from exc
    if check and res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Terraform {args[0]} failed: {err[:1500]}")
    return res


def _check_state(projection: Path, target: dict[str, Any]) -> tuple[str, Any]:
    state = json.loads(run_tf_docker(projection, target, "state", "pull").stdout)
    lineage = state.get("lineage")
    serial = state.get("serial")
    require(
        isinstance(lineage, str) and re.fullmatch(r"[A-Za-z0-9-]+", lineage) and type(serial) is int and serial >= 0,
        "Terraform state metadata is missing or invalid.",
    )
    return lineage, serial


def _init_and_check_state(projection: Path, target: dict[str, Any]) -> tuple[str, Any]:
    tf_root = _tf_root_in(projection, target)
    has_remote = _has_remote_modules(projection, target)
    if has_remote:
        run_tf_docker(
            projection,
            target,
            "init",
            "-backend=false",
            "-input=false",
            "-no-color",
            pass_aws_creds=False,
        )
        _scan_downloaded_modules(tf_root, target)
    init_args = [
        "init",
        "-input=false",
        "-no-color",
        *(["-get=false"] if has_remote else []),
        f"-backend-config=bucket={target['state_bucket']}",
        f"-backend-config=key={target['state_key']}",
        f"-backend-config=region={target['region']}",
    ]
    ws_prefix = _workspace_key_prefix(target)
    if ws_prefix != "env:":
        init_args.append(f"-backend-config=workspace_key_prefix={ws_prefix}")
    run_tf_docker(projection, target, *init_args)
    ws = run_tf_docker(projection, target, "workspace", "show").stdout.decode("utf-8").strip()
    require(ws == target["workspace"], f"Wrong Terraform workspace ({ws!r} != {target['workspace']!r})")
    return _check_state(projection, target)


def _var_args(target: dict[str, Any], region_vars: list[str]) -> list[str]:
    args = [f"-var-file={name}" for name in target["var_files"]]
    args.extend(f"-var={v}={target['region']}" for v in region_vars)
    return args


def _tf_root_in(base: Path, target: dict[str, Any]) -> Path:
    return base if target["root"] == "." else base / target["root"]


def _write_github_outputs(pairs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as stream:
        for k, v in pairs.items():
            stream.write(f"{k}={v}\n")


def cmd_drift_inputs(target: dict[str, Any]) -> None:
    check_approved_role(target["plan_role_arn"], kind="plan")
    _write_github_outputs(
        {
            "repo": target["repo"],
            "branch": target.get("branch") or "main",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "terraform_version": target["terraform_version"],
            "policy": json.dumps(plan_session_policy(target), separators=(",", ":")),
        }
    )


def cmd_drift_prepare(target: dict[str, Any]) -> None:
    source = Path("candidate").resolve()
    commit_sha = _verify_checkout_revision(source, target)
    projection = Path(os.environ["RUNNER_TEMP"]) / "msp-projection"
    region_vars = copy_config(source, projection, target)
    (Path(os.environ["RUNNER_TEMP"]) / "region-vars.json").write_text(json.dumps(region_vars), encoding="utf-8")
    _write_github_outputs({"commit_sha": commit_sha})


def cmd_drift_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    temp = Path(os.environ["RUNNER_TEMP"])
    projection = temp / "msp-projection"
    region_vars = json.loads((temp / "region-vars.json").read_text(encoding="utf-8"))

    lineage_before, serial_before = _init_and_check_state(projection, target)
    plan_res = run_tf_docker(
        projection,
        target,
        "plan",
        "-detailed-exitcode",
        "-input=false",
        "-lock=false",
        "-no-color",
        *_var_args(target, region_vars),
        "-out=.msp-drift.tfplan",
        check=False,
    )
    if plan_res.returncode not in (0, 2):
        raise RuntimeError(plan_res.stderr.decode("utf-8", errors="replace")[:1500])

    state_after = json.loads(run_tf_docker(projection, target, "state", "pull").stdout)
    require(
        state_after.get("lineage") == lineage_before and state_after.get("serial") == serial_before,
        "Terraform state changed during drift scan.",
    )
    raw_plan = json.loads(run_tf_docker(projection, target, "show", "-json", ".msp-drift.tfplan").stdout)
    redacted = redact_plan(raw_plan)
    entries = drift_entries(redacted)

    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "workflow": "central-drift-check",
        "repo": target["repo"].lower(),
        "correlation_id": os.environ.get("MSP_CORRELATION_ID", ""),
        "commit_sha": os.environ["MSP_COMMIT_SHA"],
        "ref": f"refs/heads/{target.get('branch') or 'main'}",
        "run_id": os.environ["GITHUB_RUN_ID"],
        "root_dir": target["root"],
        "workspace": target["workspace"],
        "target_id": target.get("target_id"),
        "account_id": account,
        "region": target["region"],
        "state_serial": serial_before,
        "state_lineage": lineage_before,
        "terraform_version": redacted.get("terraform_version"),
        "drift_count": len(entries),
        "generated_at": redacted.get("timestamp"),
    }
    drift_list = [e.to_dict() for e in entries]
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, separators=(",", ":")), encoding="utf-8")
    (out_dir / "meta.json").write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")
    (out_dir / "drift.json").write_text(json.dumps(drift_list, separators=(",", ":")), encoding="utf-8")
    report = {"plan.redacted.json": redacted, "meta.json": meta, "drift.json": drift_list}
    (out_dir / "report.json").write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")


def cmd_pr_prepare(target: dict[str, Any]) -> None:
    check_approved_role(target["plan_role_arn"], kind="plan")
    repo_dir = Path("candidate").resolve()
    base_sha = os.environ["BASE_SHA"]
    head_sha = os.environ["HEAD_SHA"]
    branch = os.environ["PR_BRANCH"]
    _verify_checkout_revision(repo_dir, target, head_sha=base_sha)
    temp = Path(os.environ["RUNNER_TEMP"])
    merge_wt = temp / "msp-merge-wt"
    base_wt = temp / "msp-base-wt"
    for wt in (merge_wt, base_wt):
        if wt.exists():
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt)], check=False)

    subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(base_wt), base_sha], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(merge_wt), base_sha], check=True)
    subprocess.run(
        ["git", "-C", str(merge_wt), "-c", "user.name=ci", "-c", "user.email=ci@local", "merge", "--no-commit", "--no-ff", head_sha],
        check=True,
    )
    merged_tree = subprocess.check_output(["git", "-C", str(merge_wt), "write-tree"], text=True).strip()
    diff = subprocess.check_output(
        ["git", "-C", str(repo_dir), "diff", "--name-only", "--no-renames", "-z", base_sha, merged_tree],
        text=True,
        encoding="utf-8",
    ).split("\0")

    require(branch.startswith("msp/drift-fix-"), "Central PR gate expects an msp/drift-fix- branch.")
    hit, allowed = adoption_coverage(
        repo_dir,
        base_sha,
        merged_tree,
        (target["root"],),
        diff,
        fallback_keys={target["root"]: target["state_key"]},
    )
    require(bool(hit), "Drift-fix PR has no affected registered Terraform root.")
    static_res = run_git_static_check(base_sha, merged_tree, allowed_roots=allowed, repo_dir=repo_dir, protect_adoption=False)
    require(not static_res["errors"], "Pre-credential security check failed:\n" + "\n".join(static_res["errors"]))

    base_proj = temp / "msp-base-projection"
    head_proj = temp / "msp-head-projection"
    base_rvars = copy_config(base_wt, base_proj, target, allow_import_blocks=True)
    head_rvars = copy_config(merge_wt, head_proj, target, allow_import_blocks=True)
    (temp / "pr-meta.json").write_text(
        json.dumps(
            {
                "merged_tree": merged_tree,
                "allowed_roots": sorted(allowed),
                "private_edits": bool(hit[0]["private_edits"]),
                "base_region_vars": base_rvars,
                "head_region_vars": head_rvars,
            }
        ),
        encoding="utf-8",
    )
    _write_github_outputs(
        {
            "merged_tree": merged_tree,
            "private_edits": "true" if hit[0]["private_edits"] else "false",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "policy": json.dumps(plan_session_policy(target), separators=(",", ":")),
        }
    )


def cmd_pr_op_check(target: dict[str, Any]) -> None:
    temp = Path(os.environ["RUNNER_TEMP"])
    intent_path = temp / "msp-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    validate_current_operation(intent, os.environ.get("MSP_OPERATION_REGION") or target["region"])
    pr_meta_path = temp / "pr-meta.json"
    if "approved_adoptions" in intent and pr_meta_path.is_file():
        pr_meta = json.loads(pr_meta_path.read_text(encoding="utf-8"))
        base_sha = os.environ.get("BASE_SHA") or intent.get("base_sha") or ""
        merged_tree = pr_meta.get("merged_tree") or ""
        allowed_roots = pr_meta.get("allowed_roots") or [target["root"]]
        if base_sha and merged_tree:
            adopt_res = run_git_static_check(
                base_sha,
                merged_tree,
                allowed_roots=allowed_roots,
                repo_dir=Path("candidate").resolve(),
                protect_adoption=True,
            )
            require(
                not adopt_res["errors"],
                "Adoption suppression check failed:\n" + "\n".join(adopt_res["errors"]),
            )
    (temp / "msp-op-checked.json").write_text(
        json.dumps(intent, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def cmd_pr_gate(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    temp = Path(os.environ["RUNNER_TEMP"])
    pr_meta = json.loads((temp / "pr-meta.json").read_text(encoding="utf-8"))
    intent_path = temp / "msp-intent.json"
    intent = json.loads(intent_path.read_text(encoding="utf-8"))
    checked_path_file = temp / "msp-op-checked.json"
    require(checked_path_file.is_file(), "Operation approval check output missing.")
    checked = json.loads(checked_path_file.read_text(encoding="utf-8"))
    require(checked == intent, "Operation approval verification mismatch.")

    for key, val in {
        "repo": target["repo"].lower(),
        "branch": os.environ["PR_BRANCH"],
        "head_sha": os.environ["HEAD_SHA"],
        "base_sha": os.environ["BASE_SHA"],
        "account_id": account,
        "region": target["region"],
        "root_dir": target["root"],
    }.items():
        require(bool(val) and intent.get(key) == val, f"Approval record {key} does not match CI identity.")
    if "approved_adoptions" in intent:
        require(pr_meta["private_edits"], "Use a caller-level change inside the reviewed root.")
        require(
            intent.get("workspace") == target["workspace"]
            and isinstance(intent.get("state_lineage"), str)
            and type(intent.get("state_serial")) is int,
            "Adoption approval is missing the reviewed workspace state identity.",
        )

    head_proj = temp / "msp-head-projection"
    base_proj = temp / "msp-base-projection"
    head_lin, head_ser = _init_and_check_state(head_proj, target)
    if "approved_adoptions" in intent:
        require(
            f"{head_lin}:{head_ser}" == f"{intent['state_lineage']}:{intent['state_serial']}",
            "Reviewed Terraform state changed. Sync a fresh scan and review again.",
        )
    run_tf_docker(head_proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, pr_meta["head_region_vars"]), "-out=.msp-pr.tfplan")
    head_lin_after, head_ser_after = _check_state(head_proj, target)
    require((head_lin, head_ser) == (head_lin_after, head_ser_after), "Terraform state changed during PR plan.")
    head_plan = json.loads(run_tf_docker(head_proj, target, "show", "-json", ".msp-pr.tfplan").stdout)

    base_lin, base_ser = _init_and_check_state(base_proj, target)
    require((base_lin, base_ser) == (head_lin, head_ser), "Terraform state mismatch between PR plan and baseline plan.")
    run_tf_docker(base_proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, pr_meta["base_region_vars"]), "-out=.msp-base.tfplan")
    base_lin_after, base_ser_after = _check_state(base_proj, target)
    require((base_lin_after, base_ser_after) == (head_lin, head_ser), "Terraform state changed during baseline plan.")
    base_plan = json.loads(run_tf_docker(base_proj, target, "show", "-json", ".msp-base.tfplan").stdout)

    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    redacted = redact_plan(head_plan)
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, indent=2, default=str), encoding="utf-8")

    approved_adoptions = resolve_approved_adoptions(intent, mode="update")
    result = evaluate(
        head_plan,
        "update",
        intent.get("approved_addresses") or [],
        expected_drift_hash=intent.get("expected_drift_hash") or None,
        allow_create=intent.get("allow_create") is True,
        baseline_plan=base_plan,
        allow_scoped_changes=intent.get("allow_scoped_changes") is True,
        scoped_custom_addresses=intent.get("scoped_custom_addresses") or [],
        allowed_imports=intent.get("allowed_imports") or [],
        approved_creates=intent.get("approved_creates") or [],
        approved_replaces=intent.get("approved_replaces") or [],
        expected_values=intent.get("expected_values") or [],
        approved_adoptions=approved_adoptions,
        approved_companions=intent.get("approved_companions") or [],
        acknowledged_high_risk=intent.get("acknowledged_high_risk") or [],
    )
    (out_dir / "policy.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    summary = f"## Stack: `{target['root']}` (`{os.environ['HEAD_SHA'][:8]}` ← `{os.environ['BASE_SHA'][:8]}`)\n" + to_markdown(result)
    (out_dir / "summary.md").write_text(summary, encoding="utf-8")
    if result["decision"] != "allow":
        raise SystemExit(2)


def cmd_restore_inputs(target: dict[str, Any]) -> None:
    check_approved_role(target["plan_role_arn"], kind="plan")
    check_approved_role(target["apply_role_arn"], kind="apply")
    _write_github_outputs(
        {
            "repo": target["repo"],
            "branch": target.get("branch") or "main",
            "region": target["region"],
            "account_id": target["account_id"],
            "plan_role_arn": target["plan_role_arn"],
            "apply_role_arn": target["apply_role_arn"],
            "policy": json.dumps(plan_session_policy(target), separators=(",", ":")),
        }
    )


def _restore_target_flags() -> list[str]:
    if os.environ.get("TARGETED_RESTORE", "").lower() != "true":
        return []
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        _target_args()
    return [line for line in buf.getvalue().splitlines() if line.strip()]


def cmd_restore_plan(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    repo_dir = Path("candidate").resolve()
    expected_commit = os.environ["EXPECTED_COMMIT"]
    require(bool(re.fullmatch(r"[0-9a-f]{40}", expected_commit)), "Invalid expected_commit")
    head_sha = _verify_checkout_revision(repo_dir, target, expected_commit=expected_commit)
    temp = Path(os.environ["RUNNER_TEMP"])
    proj = temp / "msp-restore-projection"
    rvars = copy_config(repo_dir, proj, target)

    lineage, serial = _init_and_check_state(proj, target)
    require(lineage == os.environ["EXPECTED_LINEAGE"] and str(serial) == os.environ["EXPECTED_SERIAL"], "Terraform state changed. Sync a fresh scan and review again.")
    t_args = _restore_target_flags()
    run_tf_docker(proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, rvars), *t_args, "-out=restore.tfplan")
    lineage2, serial2 = _check_state(proj, target)
    require((lineage, serial) == (lineage2, serial2), "Terraform state changed during restore plan.")
    plan_raw = json.loads(run_tf_docker(proj, target, "show", "-json", "restore.tfplan").stdout)
    plan_file = temp / "plan.raw.json"
    plan_file.write_text(json.dumps(plan_raw), encoding="utf-8")

    validated_commit = expected_commit
    commit_revalidated = False
    if expected_commit != head_sha:
        require(
            _is_git_ancestor(repo_dir, expected_commit, head_sha),
            f"Checked-out HEAD {head_sha[:8]} does not descend from expected commit {expected_commit[:8]}.",
        )
        approved_wt = temp / "approved-wt"
        if approved_wt.exists():
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(approved_wt)], check=False)
        subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(approved_wt), expected_commit], check=True)
        app_proj = temp / "msp-approved-projection"
        app_rvars = copy_config(approved_wt, app_proj, target)
        _init_and_check_state(app_proj, target)
        run_tf_docker(app_proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, app_rvars), *t_args, "-out=approved.tfplan")
        app_json = temp / "approved.json"
        app_json.write_bytes(run_tf_docker(app_proj, target, "show", "-json", "approved.tfplan").stdout)
        _compare_revisions(str(app_json), str(plan_file))
        validated_commit = head_sha
        commit_revalidated = True

    out_dir = Path("out")
    out_dir.mkdir(parents=True, exist_ok=True)
    redacted = redact_plan(plan_raw)
    (out_dir / "plan.redacted.json").write_text(json.dumps(redacted, indent=2), encoding="utf-8")
    gate_res = evaluate(
        plan_raw,
        mode="restore",
        allowed=json.loads(os.environ["ALLOWED_ADDRESSES"]),
        expected_drift_hash=os.environ["EXPECTED_DRIFT_HASH"],
        expected_commit=expected_commit,
        actual_commit=head_sha,
        commit_revalidated=commit_revalidated,
    )
    (out_dir / "policy.json").write_text(json.dumps(gate_res, indent=2, default=str), encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        import io
        from contextlib import redirect_stdout

        review_buf = io.StringIO()
        with redirect_stdout(review_buf):
            _review(str(out_dir / "plan.redacted.json"))
        with Path(summary_path).open("a", encoding="utf-8") as stream:
            stream.write(f"## Central Restore Review (`{target['repo']}` · `{target['root']}` · `{target['workspace']}`)\n")
            stream.write(to_markdown(gate_res) + "\n\n")
            stream.write(review_buf.getvalue() + "\n")
    else:
        _review(str(out_dir / "plan.redacted.json"))
    require(gate_res["decision"] == "allow", "Restore policy gate blocked.")

    saved_plan = _tf_root_in(proj, target) / "restore.tfplan"
    sha = hashlib.sha256(saved_plan.read_bytes()).hexdigest()
    _write_github_outputs(
        {
            "validated_commit": validated_commit,
            "plan_path": str(saved_plan),
            "sha": sha,
        }
    )


def cmd_restore_apply(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS apply identity does not match target account.")
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    proj = temp / "msp-restore-apply-projection"
    rvars = copy_config(repo_dir, proj, target)
    plan_dst = _tf_root_in(proj, target) / "restore.tfplan"
    shutil.copyfile(Path(os.environ["REVIEWED_PLAN_PATH"]), plan_dst)
    require(hashlib.sha256(plan_dst.read_bytes()).hexdigest() == os.environ["REVIEWED_SHA"], "Reviewed plan SHA mismatch.")

    lineage, serial = _init_and_check_state(proj, target)
    require(lineage == os.environ["EXPECTED_LINEAGE"] and str(serial) == os.environ["EXPECTED_SERIAL"], "Terraform state changed before apply.")
    t_args = _restore_target_flags()
    run_tf_docker(proj, target, "plan", "-input=false", "-lock-timeout=60s", "-no-color", *_var_args(target, rvars), *t_args, "-out=fresh.tfplan")
    rev_json = temp / "reviewed.json"
    fresh_json = temp / "fresh.json"
    rev_json.write_bytes(run_tf_docker(proj, target, "show", "-json", "restore.tfplan").stdout)
    fresh_json.write_bytes(run_tf_docker(proj, target, "show", "-json", "fresh.tfplan").stdout)
    _compare(str(rev_json), str(fresh_json))
    run_tf_docker(proj, target, "apply", "-input=false", "-lock-timeout=300s", "-no-color", "restore.tfplan")


def cmd_restore_verify(target: dict[str, Any]) -> None:
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match target account.")
    temp = Path(os.environ["RUNNER_TEMP"])
    repo_dir = Path("candidate").resolve()
    _verify_checkout_revision(repo_dir, target, expected_commit=os.environ.get("EXPECTED_COMMIT"))
    proj = temp / "msp-restore-verify-projection"
    rvars = copy_config(repo_dir, proj, target)
    lineage, _ = _init_and_check_state(proj, target)
    require(lineage == os.environ["EXPECTED_LINEAGE"], "Terraform state lineage changed during restore verification.")
    run_tf_docker(proj, target, "plan", "-input=false", "-lock=false", "-no-color", *_var_args(target, rvars), "-out=verification.tfplan")
    ver_json = temp / "verification.json"
    ver_json.write_bytes(run_tf_docker(proj, target, "show", "-json", "verification.tfplan").stdout)

    plan = redact_plan(json.loads(ver_json.read_text(encoding="utf-8")))
    targets = set(json.loads(os.environ["ALLOWED_ADDRESSES"]))
    from msp_policy.plan import resource_changes

    unresolved = targets & (
        {entry.address for entry in drift_entries(plan)}
        | {entry.address for entry in resource_changes(plan) if not entry.is_noop}
    )
    require(not plan.get("errored") and plan.get("complete") is not False and not unresolved, f"Verification still sees drift or changes on: {sorted(unresolved)}")
    print("Verified restored resources: " + ", ".join(sorted(targets)))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "phase",
        choices=[
            "drift-inputs",
            "drift-prepare",
            "drift-plan",
            "pr-prepare",
            "pr-op-check",
            "pr-gate",
            "restore-inputs",
            "restore-plan",
            "restore-apply",
            "restore-verify",
        ],
    )
    args = parser.parse_args()
    require_rev = args.phase in ("restore-plan", "restore-apply", "restore-verify")
    require_apply = args.phase in ("restore-inputs", "restore-apply")
    target = parse_target(os.environ["MSP_TARGET"], require_revision=require_rev, require_apply_role=require_apply)
    {
        "drift-inputs": cmd_drift_inputs,
        "drift-prepare": cmd_drift_prepare,
        "drift-plan": cmd_drift_plan,
        "pr-prepare": cmd_pr_prepare,
        "pr-op-check": cmd_pr_op_check,
        "pr-gate": cmd_pr_gate,
        "restore-inputs": cmd_restore_inputs,
        "restore-plan": cmd_restore_plan,
        "restore-apply": cmd_restore_apply,
        "restore-verify": cmd_restore_verify,
    }[args.phase](target)


if __name__ == "__main__":
    main()
