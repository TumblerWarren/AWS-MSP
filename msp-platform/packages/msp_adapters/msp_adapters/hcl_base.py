"""Shared HCL/Terraform/OpenTofu adapter base, projection, session policy, and execution helpers."""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Literal

from msp_policy.changeset import (
    ChangeSet,
    Completeness,
    EngineKind,
    StateSnapshot,
    UnitIdentity,
    terraform_plan_to_changeset,
)
from msp_policy.compatibility import (
    CompatibilityReport,
    CompatibilityRule,
    RuleLocation,
    build_compatibility_report,
)
from msp_policy.coverage import adoption_coverage, is_pinned_registry_module
from msp_policy.static_check import run_git_static_check, scan_pr_security_full

from .base import (
    AdapterCapabilities,
    ApplyResult,
    BoundUnit,
    ConsumerResolution,
    DetectedUnit,
    ExecutionContext,
    OpaqueDependency,
    PreviewResult,
    RepoTree,
    ReviewedArtifact,
    RevisionSpec,
    StaticCheckResult,
    UnregisteredConsumer,
)
from .docker_exec import run_container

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
_IGNORED_DISCOVERY_DIRS = frozenset(
    {
        ".git",
        ".terraform",
        ".terragrunt-cache",
        ".terragrunt-stack",
        "cdk.out",
        ".aws-sam",
        "node_modules",
        ".venv",
        "vendor",
        "dist",
        "build",
    }
)
_ALLOWED_BINDING_KEYS = frozenset(
    {
        "engine",
        "repo",
        "branch",
        "revision",
        "root",
        "root_dir",
        "path",
        "workspace",
        "environment",
        "account_id",
        "region",
        "state_bucket",
        "state_key",
        "state_locator",
        "var_files",
        "variable_files",
        "plan_role_arn",
        "apply_role_arn",
        "terraform_version",
        "engine_version",
        "workspace_key_prefix",
        "target_id",
        "runner",
        "engine_config",
    }
)
_ALLOWED_ENGINE_CONFIG_KEYS = frozenset(
    {
        "workspace",
        "state_bucket",
        "state_key",
        "engine_version",
        "terraform_version",
        "workspace_key_prefix",
        "var_files",
        "variable_files",
        "allowed_assume_roles",
        "remote_state_keys",
        "secret_var_refs",
    }
)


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


def workspace_key_prefix(target: dict[str, Any]) -> str:
    return str(target.get("workspace_key_prefix") or "env:").strip() or "env:"


def approved_module_namespaces() -> set[str] | None:
    raw = os.environ.get("MSP_APPROVED_MODULE_NAMESPACES", "").strip()
    if not raw:
        return None
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_target(
    raw: str | dict[str, Any],
    *,
    require_revision: bool = False,
    require_apply_role: bool = False,
    min_version: tuple[int, ...] = (1, 5, 0),
    version_label: str = "Terraform",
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
    min_str = ".".join(str(x) for x in min_version)
    require(ver_parts >= min_version, f"{version_label} version must be >= {min_str}")
    ws_prefix = workspace_key_prefix(target)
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
        prefix = workspace_key_prefix(target).rstrip("/")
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


def is_allowed_provider_source(name: str, entry: Any, *, allowed_registries: tuple[str, ...] = ("registry.terraform.io",)) -> bool:
    if name not in _SAFE_PROVIDERS:
        return False
    if not isinstance(entry, dict) or "source" not in entry:
        return True
    src = str(entry.get("source") or "").strip()
    allowed = {f"hashicorp/{name}"} | {f"{reg}/hashicorp/{name}" for reg in allowed_registries}
    return src in allowed


def is_allowed_tf_type(name: str) -> bool:
    return name in _SAFE_EXACT_RESOURCES or name.startswith(_SAFE_RESOURCE_PREFIXES)


def module_namespace(source: str) -> str:
    clean = source.strip().lower().removeprefix("registry.terraform.io/").removeprefix("registry.opentofu.org/")
    return clean.split("/", 1)[0]


def inspect_tf_doc(
    doc: dict[str, Any],
    *,
    is_root: bool,
    is_remote_module: bool,
    target: dict[str, Any],
    allow_import_blocks: bool,
    region_vars: set[str] | None = None,
    backends: list[dict[str, Any]] | None = None,
    local_module_sources: list[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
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
                and all(is_allowed_provider_source(name, cfg, allowed_registries=allowed_registries) for name, cfg in providers.items()),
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
                        str(config["workspace_key_prefix"]).rstrip("/") == workspace_key_prefix(target).rstrip("/"),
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

    approved_ns = approved_module_namespaces()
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
                        module_namespace(str(source)) in approved_ns,
                        f"Remote module namespace is not in MSP_APPROVED_MODULE_NAMESPACES ({source!r})",
                    )
                has_remote = True

    for kind in ("data", "resource"):
        for block in doc.get(kind, []):
            require(all(is_allowed_tf_type(name) for name in block), "Only AWS-safe resources supported")
            for instances in block.values():
                require(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")

    for check_block in doc.get("check", []):
        for body_raw in (check_block.values() if isinstance(check_block, dict) else ()):
            for body in (body_raw if isinstance(body_raw, list) else [body_raw]):
                if not isinstance(body, dict):
                    continue
                for dblock in body.get("data", []):
                    require(all(is_allowed_tf_type(name) for name in dblock), "Only AWS-safe resources supported in check blocks")
                    for instances in dblock.values():
                        require(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")
                require("provisioner" not in body, "Provisioner requires review")

    return has_remote


def validate_lockfile(lockfile: Path, *, allowed_prefixes: tuple[str, ...] = ("registry.terraform.io/hashicorp/",)) -> None:
    import hcl2

    require(not lockfile.is_symlink(), "Provider lockfile may not be a symlink")
    with lockfile.open(encoding="utf-8") as stream:
        lock_doc = hcl2.load(stream)
    for prov_block in lock_doc.get("provider", []):
        for fqdn in prov_block:
            matched = False
            if isinstance(fqdn, str):
                for prefix in allowed_prefixes:
                    if fqdn.startswith(prefix) and fqdn[len(prefix) :] in _SAFE_PROVIDERS:
                        matched = True
                        break
            require(matched, f"Unsupported provider binary in lockfile: {fqdn!r}")


def copy_config(base: Path, projection: Path, target: dict[str, Any], *, allow_import_blocks: bool = False) -> list[str]:
    """Project reviewed HCL, local modules, and pinned registry modules into a clean isolated directory."""
    import hcl2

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
            inspect_tf_doc(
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
        validate_lockfile(lockfile)
        copy(lockfile)
    for auto in [*root.glob("terraform.tfvars*"), *root.glob("*.auto.tfvars"), *root.glob("*.auto.tfvars.json")]:
        if auto.name in ("terraform.tfvars", "terraform.tfvars.json") or ".auto.tfvars" in auto.name:
            copy(auto)
    for name in target["var_files"]:
        copy(root / name)
    return sorted(region_vars)


def scan_module_file(fpath: Path, modules_resolved: Path, target: dict[str, Any], local_sources: list[str] | None = None) -> None:
    import hcl2

    require(not fpath.is_symlink(), f"Symlink detected in downloaded module: {fpath.name}")
    fname = fpath.name
    if fname.endswith(".tf.json") or fname == "override.tf" or fname.endswith("_override.tf"):
        raise ValueError(f"Unsupported file in downloaded module: {fname}")
    if not fname.endswith(".tf"):
        return
    require(fpath.resolve().is_relative_to(modules_resolved), "Downloaded module file escapes module directory")
    with fpath.open(encoding="utf-8") as stream:
        doc = hcl2.load(stream)
    inspect_tf_doc(
        doc,
        is_root=False,
        is_remote_module=True,
        target=target,
        allow_import_blocks=False,
        local_module_sources=local_sources,
    )


def scan_downloaded_modules(tf_root: Path, target: dict[str, Any]) -> None:
    """AST-validate active downloaded .terraform/modules and .terraform.lock.hcl before passing AWS credentials."""
    lockfile = tf_root / ".terraform.lock.hcl"
    if lockfile.is_file():
        validate_lockfile(lockfile)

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
                scan_module_file(entry_path, modules_resolved, target, local_sources)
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
            scan_module_file(cur_dir / fname, modules_resolved, target)


def tf_root_in(base: Path, target: dict[str, Any]) -> Path:
    return base if target["root"] == "." else base / target["root"]


def has_remote_modules(projection: Path, target: dict[str, Any]) -> bool:
    import hcl2

    tf_root = tf_root_in(projection, target)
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
    image_prefix: str = "hashicorp/terraform",
    version_field: str = "terraform_version",
    error_prefix: str = "Terraform",
) -> subprocess.CompletedProcess[bytes]:
    workdir = "/source" if target["root"] == "." else f"/source/{target['root']}"
    env_vars = {
        "TF_WORKSPACE": target["workspace"],
        "TF_IN_AUTOMATION": "true",
    }
    return run_container(
        f"{image_prefix}:{target[version_field]}",
        workdir,
        projection,
        *args,
        env_vars=env_vars,
        pass_aws_creds=pass_aws_creds,
        aws_region=target["region"],
        check=check,
        error_prefix=error_prefix,
    )


def var_args(target: dict[str, Any], region_vars: list[str]) -> list[str]:
    args = [f"-var-file={name}" for name in target["var_files"]]
    args.extend(f"-var={v}={target['region']}" for v in region_vars)
    return args


def check_state(projection: Path, target: dict[str, Any], *, runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None) -> tuple[str, Any]:
    run_fn = runner or run_tf_docker
    state = json.loads(run_fn(projection, target, "state", "pull").stdout)
    lineage = state.get("lineage")
    serial = state.get("serial")
    require(
        isinstance(lineage, str) and re.fullmatch(r"[A-Za-z0-9-]+", lineage) and type(serial) is int and serial >= 0,
        "Terraform state metadata is missing or invalid.",
    )
    return lineage, serial


def init_and_check_state(
    projection: Path,
    target: dict[str, Any],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
) -> tuple[str, Any]:
    run_fn = runner or run_tf_docker
    tf_root = tf_root_in(projection, target)
    has_remote = has_remote_modules(projection, target)
    if has_remote:
        run_fn(
            projection,
            target,
            "init",
            "-backend=false",
            "-input=false",
            "-no-color",
            pass_aws_creds=False,
        )
        scan_downloaded_modules(tf_root, target)
    init_args = [
        "init",
        "-input=false",
        "-no-color",
        *(["-get=false"] if has_remote else []),
        f"-backend-config=bucket={target['state_bucket']}",
        f"-backend-config=key={target['state_key']}",
        f"-backend-config=region={target['region']}",
    ]
    ws_prefix = workspace_key_prefix(target)
    if ws_prefix != "env:":
        init_args.append(f"-backend-config=workspace_key_prefix={ws_prefix}")
    run_fn(projection, target, *init_args)
    ws = run_fn(projection, target, "workspace", "show").stdout.decode("utf-8").strip()
    require(ws == target["workspace"], f"Wrong Terraform workspace ({ws!r} != {target['workspace']!r})")
    return check_state(projection, target, runner=run_fn)


def is_git_ancestor(repo_dir: Path, ancestor: str, descendant: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "merge-base", "--is-ancestor", ancestor, descendant],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def verify_checkout_revision(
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
            is_git_ancestor(repo_dir, target_rev, actual_head),
            f"Checked-out HEAD {actual_head[:8]} does not descend from target revision {target_rev[:8]}.",
        )
        if expected_commit:
            require(
                is_git_ancestor(repo_dir, target_rev, expected_commit),
                f"Expected commit {expected_commit[:8]} does not descend from target revision {target_rev[:8]}.",
            )
    return actual_head


def target_to_bound_unit(target: dict[str, Any], *, engine: EngineKind = "terraform") -> BoundUnit:
    parsed = parse_target(target)
    eff_key = effective_state_key(parsed)
    state_id = f"s3://{parsed['state_bucket']}/{eff_key}"
    identity = UnitIdentity(
        engine=engine,
        repo=parsed["repo"].lower(),
        path=parsed["root"],
        workspace=parsed["workspace"],
        environment=str(target.get("environment") or parsed["workspace"]),
        account_id=parsed["account_id"],
        region=parsed["region"],
        state_id=state_id,
        engine_version=parsed["terraform_version"],
        target_id=parsed.get("target_id"),
    )
    engine_cfg: dict[str, Any] = {
        "workspace": parsed["workspace"],
        "state_bucket": parsed["state_bucket"],
        "state_key": parsed["state_key"],
        "engine_version": parsed["terraform_version"],
        "var_files": list(parsed["var_files"]),
    }
    if target.get("workspace_key_prefix"):
        engine_cfg["workspace_key_prefix"] = workspace_key_prefix(parsed)
    return BoundUnit(
        target_id=parsed.get("target_id"),
        identity=identity,
        branch=str(parsed.get("branch") or "main"),
        revision=str(parsed.get("revision") or ""),
        plan_role_arn=parsed["plan_role_arn"],
        apply_role_arn=str(parsed.get("apply_role_arn") or "") or None,
        runner=str(target.get("runner") or "central"),  # type: ignore[arg-type]
        engine_config=engine_cfg,
    )


def bound_unit_to_target(unit: BoundUnit) -> dict[str, Any]:
    cfg = unit.engine_config
    target: dict[str, Any] = {
        "repo": unit.identity.repo,
        "branch": unit.branch,
        "root": unit.identity.path,
        "workspace": unit.identity.workspace,
        "account_id": unit.identity.account_id,
        "region": unit.identity.region,
        "state_bucket": cfg["state_bucket"],
        "state_key": cfg["state_key"],
        "var_files": list(cfg.get("var_files") or []),
        "plan_role_arn": unit.plan_role_arn,
        "terraform_version": cfg.get("engine_version") or unit.identity.engine_version or "1.10.5",
    }
    if unit.revision:
        target["revision"] = unit.revision
    if unit.apply_role_arn:
        target["apply_role_arn"] = unit.apply_role_arn
    if unit.target_id:
        target["target_id"] = unit.target_id
    if cfg.get("workspace_key_prefix"):
        target["workspace_key_prefix"] = cfg["workspace_key_prefix"]
    return target


class HclPlanAdapter:
    """Shared EngineAdapter implementation for HCL-based Terraform/OpenTofu engines."""

    engine: EngineKind = "terraform"
    image_prefix: str = "hashicorp/terraform"
    min_version: tuple[int, ...] = (1, 5, 0)
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",)
    allowed_lock_prefixes: tuple[str, ...] = ("registry.terraform.io/hashicorp/",)

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            drift_scan=True,
            update_iac=True,
            restore_aws=True,
            targeted_restore=True,
            attribute_adoption=True,
            requires_code_sandbox=False,
            supports_existing_runner=(self.engine == "terraform"),
        )

    def _filtered_tree_files(self, repo_tree: RepoTree) -> dict[str, list[str]]:
        by_dir: dict[str, list[str]] = {}
        for rel in sorted(repo_tree.files):
            posix = PurePosixPath(rel)
            if any(part in _IGNORED_DISCOVERY_DIRS for part in posix.parts):
                continue
            if rel.endswith((".tf", ".tf.json")):
                parent = str(posix.parent)
                by_dir.setdefault(parent, []).append(rel)
        return by_dir

    def detect(self, repo_tree: RepoTree) -> list[DetectedUnit]:
        by_dir = self._filtered_tree_files(repo_tree)
        if not by_dir:
            return []

        has_backend: dict[str, bool] = {}
        referenced_local_modules: set[str] = set()
        prefills: dict[str, dict[str, Any]] = {d: {} for d in by_dir}

        if repo_tree.can_read_text():
            try:
                import hcl2
            except ImportError:
                hcl2 = None  # type: ignore[assignment]

            for d, files in by_dir.items():
                has_backend[d] = False
                for rel in files:
                    try:
                        raw = repo_tree.read_text(rel)
                    except (OSError, ValueError, FileNotFoundError):
                        continue
                    try:
                        doc = json.loads(raw) if rel.endswith(".tf.json") else (hcl2.loads(raw) if hcl2 else {})
                    except Exception:
                        continue
                    if not isinstance(doc, dict):
                        continue
                    tf_blocks = doc.get("terraform") or []
                    for blk in tf_blocks if isinstance(tf_blocks, list) else [tf_blocks]:
                        if not isinstance(blk, dict):
                            continue
                        if "backend" in blk or "cloud" in blk:
                            has_backend[d] = True
                        for be in blk.get("backend") or []:
                            if isinstance(be, dict) and isinstance(be.get("s3"), dict):
                                s3 = be["s3"]
                                for src_k, dst_k in (("bucket", "state_bucket"), ("key", "state_key"), ("region", "region"), ("workspace_key_prefix", "workspace_key_prefix")):
                                    if isinstance(s3.get(src_k), str) and "${" not in s3[src_k]:
                                        prefills[d][dst_k] = s3[src_k]
                        if isinstance(blk.get("required_version"), str):
                            prefills[d].setdefault("required_version", blk["required_version"])
                    for mblk in doc.get("module") or []:
                        if not isinstance(mblk, dict):
                            continue
                        for conf in mblk.values():
                            if isinstance(conf, dict) and isinstance(conf.get("source"), str):
                                src = conf["source"]
                                if src.startswith(("./", "../")):
                                    target_dir = posixpath.normpath(posixpath.join(d, src))
                                    if target_dir != ".." and not target_dir.startswith("../"):
                                        referenced_local_modules.add(target_dir)

                tf_ver_file = ".terraform-version" if d == "." else f"{d}/.terraform-version"
                if tf_ver_file in repo_tree.files:
                    try:
                        ver = repo_tree.read_text(tf_ver_file).strip()
                        if re.fullmatch(r"\d+\.\d+\.\d+", ver):
                            prefills[d]["engine_version"] = ver
                    except Exception:
                        pass
                var_files = [
                    PurePosixPath(f).name
                    for f in sorted(repo_tree.files)
                    if str(PurePosixPath(f).parent) == d and f.endswith((".tfvars", ".tfvars.json"))
                ]
                if var_files:
                    prefills[d]["var_files"] = var_files

        units: list[DetectedUnit] = []
        for d in sorted(by_dir):
            if d in referenced_local_modules and not has_backend.get(d, False):
                continue
            units.append(
                DetectedUnit(
                    engine=self.engine,
                    path=d,
                    suggested_workspace="default",
                    evidence_files=tuple(sorted(by_dir[d])),
                    prefill=prefills.get(d, {}),
                )
            )
        return units

    def validate_binding(self, raw_binding: dict[str, Any]) -> BoundUnit:
        require(isinstance(raw_binding, dict), "Binding must be a mapping")
        extra = set(raw_binding) - _ALLOWED_BINDING_KEYS
        require(not extra, f"Unknown binding fields: {sorted(extra)}")

        flat = dict(raw_binding)
        eng_cfg = flat.pop("engine_config", None)
        if eng_cfg is not None:
            require(isinstance(eng_cfg, dict), "Invalid engine_config")
            extra_cfg = set(eng_cfg) - _ALLOWED_ENGINE_CONFIG_KEYS
            require(not extra_cfg, f"Unknown engine_config fields: {sorted(extra_cfg)}")
            for k, v in eng_cfg.items():
                flat.setdefault(k, v)

        if "path" in flat and "root" not in flat and "root_dir" not in flat:
            flat["root"] = flat["path"]
        if "variable_files" in flat and "var_files" not in flat:
            flat["var_files"] = flat["variable_files"]
        if "engine_version" in flat and "terraform_version" not in flat:
            flat["terraform_version"] = flat["engine_version"]
        if "state_locator" in flat and ("state_bucket" not in flat or "state_key" not in flat):
            loc = str(flat["state_locator"] or "")
            require(loc.startswith("s3://"), "Invalid state_locator")
            b, _, k = loc.removeprefix("s3://").partition("/")
            flat.setdefault("state_bucket", b)
            flat.setdefault("state_key", k)
        if flat.get("engine") is not None:
            require(flat["engine"] == self.engine, f"Engine mismatch: expected {self.engine!r}")
        runner = str(flat.get("runner") or "central")
        require(runner in ("central", "existing"), f"Invalid runner: {runner!r}")
        if runner == "existing":
            require(self.capabilities().supports_existing_runner, f"Engine {self.engine} requires central runner")

        parsed = parse_target(flat, min_version=self.min_version)
        return target_to_bound_unit({**flat, **parsed, "runner": runner}, engine=self.engine)

    def compatibility(self, unit: BoundUnit | DetectedUnit, repo_tree: RepoTree) -> CompatibilityReport:
        unit_path = unit.identity.path if isinstance(unit, BoundUnit) else unit.path
        revision = unit.revision if isinstance(unit, BoundUnit) else repo_tree.revision
        prefill = unit.prefill if isinstance(unit, DetectedUnit) else {}
        caps = self.capabilities()
        base_caps = {
            "drift_scan": caps.drift_scan,
            "update_iac": caps.update_iac,
            "restore_aws": caps.restore_aws,
            "targeted_restore": caps.targeted_restore,
            "attribute_adoption": caps.attribute_adoption,
        }
        all_caps = ("drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption")

        dir_files = [
            f
            for f in sorted(repo_tree.files)
            if (PurePosixPath(f).parent == PurePosixPath(".") if unit_path == "." else str(PurePosixPath(f).parent) == unit_path)
        ]
        tf_files = [f for f in dir_files if f.endswith(".tf")]
        tf_json_files = [f for f in dir_files if f.endswith(".tf.json")]
        override_files = [f for f in dir_files if PurePosixPath(f).name in ("override.tf", "override.tf.json") or PurePosixPath(f).name.endswith(("_override.tf", "_override.tf.json"))]
        lockfile = ".terraform.lock.hcl" if unit_path == "." else f"{unit_path}/.terraform.lock.hcl"

        s3_backend_found = False
        prov_issues: list[RuleLocation] = []
        provider_issues: list[RuleLocation] = []
        module_issues: list[RuleLocation] = []
        file_read_issues: list[RuleLocation] = []

        if repo_tree.can_read_text():
            try:
                import hcl2
            except ImportError:
                hcl2 = None  # type: ignore[assignment]

            for rel in tf_files + tf_json_files:
                try:
                    raw = repo_tree.read_text(rel)
                except Exception:
                    continue
                if re.search(r"\b(?:file|templatefile)\s*\([^)]*\.\./", raw):
                    file_read_issues.append(RuleLocation(path=rel))
                try:
                    doc = json.loads(raw) if rel.endswith(".tf.json") else (hcl2.loads(raw) if hcl2 else {})
                except Exception:
                    continue
                if not isinstance(doc, dict):
                    continue
                for tb in doc.get("terraform") or []:
                    if isinstance(tb, dict):
                        for be in tb.get("backend") or []:
                            if isinstance(be, dict) and set(be) == {"s3"}:
                                s3_backend_found = True
                        for reqp in tb.get("required_providers") or []:
                            if isinstance(reqp, dict):
                                for pname, pcfg in reqp.items():
                                    if not is_allowed_provider_source(pname, pcfg, allowed_registries=self.allowed_registries):
                                        provider_issues.append(RuleLocation(path=rel))
                for pblk in doc.get("provider") or []:
                    if isinstance(pblk, dict):
                        for pname in pblk:
                            if pname not in _SAFE_PROVIDERS:
                                provider_issues.append(RuleLocation(path=rel))
                for mblk in doc.get("module") or []:
                    if isinstance(mblk, dict):
                        for mconf in mblk.values():
                            if isinstance(mconf, dict):
                                src = str(mconf.get("source") or "")
                                if src.startswith(("./", "../")):
                                    target_dir = posixpath.normpath(posixpath.join(unit_path, src))
                                    if target_dir == ".." or target_dir.startswith("../"):
                                        module_issues.append(RuleLocation(path=rel))
                                elif not is_pinned_registry_module(src, mconf.get("version")):
                                    module_issues.append(RuleLocation(path=rel))
                for kind in ("data", "resource"):
                    for blk in doc.get(kind) or []:
                        if isinstance(blk, dict):
                            if not all(is_allowed_tf_type(t) for t in blk):
                                prov_issues.append(RuleLocation(path=rel))
                            for insts in blk.values():
                                if isinstance(insts, dict) and any(
                                    isinstance(p, dict) and "provisioner" in p for p in insts.values()
                                ):
                                    prov_issues.append(RuleLocation(path=rel))

        rules: list[CompatibilityRule] = [
            CompatibilityRule(
                rule_id="TF_S3_BACKEND",
                category="backend",
                severity="blocker",
                status="pass" if (s3_backend_found or not repo_tree.can_read_text()) else "fail",
                title="S3 backend configured",
                message="Root module declares an S3 backend."
                if (s3_backend_found or not repo_tree.can_read_text())
                else "No S3 backend block found in root module.",
                fix_hint='Configure a terraform { backend "s3" { ... } } block in the root module.',
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_NO_PROVISIONERS",
                category="security",
                severity="blocker",
                status="fail" if prov_issues else "pass",
                title="No provisioners or unsafe data sources",
                message="Provisioners or non-allow-listed resources/data sources detected."
                if prov_issues
                else "No provisioners or disallowed data sources detected.",
                fix_hint="Remove local-exec/remote-exec provisioners and external data sources.",
                locations=tuple(prov_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_PROVIDERS_PINNED",
                category="dependencies",
                severity="blocker",
                status="fail" if provider_issues else ("warn" if lockfile not in repo_tree.files else "pass"),
                title="Allow-listed providers and lockfile",
                message="Non-allow-listed provider declared."
                if provider_issues
                else ("Commit .terraform.lock.hcl for pinned provider checksums." if lockfile not in repo_tree.files else "All providers are allow-listed and locked."),
                fix_hint="Use allow-listed hashicorp/* providers and commit .terraform.lock.hcl.",
                locations=tuple(provider_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_MODULE_SOURCES",
                category="dependencies",
                severity="blocker",
                status="fail" if module_issues else "pass",
                title="Pinned module sources",
                message="Unpinned or escaping module source detected."
                if module_issues
                else "All local and registry module sources are pinned.",
                fix_hint="Use relative local paths within the repo or exact registry versions.",
                locations=tuple(module_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_FILE_READS_INTERNAL",
                category="security",
                severity="blocker",
                status="fail" if file_read_issues else "pass",
                title="Repository-internal file reads",
                message="file()/templatefile() path traversal detected."
                if file_read_issues
                else "All static file references stay within the repository.",
                fix_hint="Keep file() and templatefile() paths inside the repository root.",
                locations=tuple(file_read_issues),
                affects_capabilities=all_caps,
            ),
        ]
        if tf_json_files or override_files:
            rules.append(
                CompatibilityRule(
                    rule_id="TF_PLAIN_HCL_ONLY",
                    category="security",
                    severity="blocker",
                    status="fail",
                    title="Plain HCL configuration required",
                    message="Found .tf.json or override files which are blocked in central execution.",
                    fix_hint="Convert .tf.json / override files to standard .tf HCL files.",
                    locations=tuple(RuleLocation(path=p) for p in tf_json_files + override_files),
                    affects_capabilities=all_caps,
                )
            )

        return build_compatibility_report(
            engine=self.engine,
            unit_path=unit_path,
            revision=revision,
            rules=rules,
            base_capabilities=base_caps,
            prefill=prefill,
        )

    def static_security_check(
        self,
        unit: BoundUnit,
        repo_dir: Path,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        *,
        mode: Literal["bot", "human"],
        protect_adoption: bool,
    ) -> StaticCheckResult:
        if mode == "human":
            res = scan_pr_security_full(base_rev, head_rev, repo_dir=repo_dir)
        else:
            res = run_git_static_check(
                base_rev,
                head_rev,
                allowed_roots=[unit.identity.path],
                repo_dir=repo_dir,
                protect_adoption=protect_adoption,
            )
        return StaticCheckResult(
            errors=tuple(res.get("errors") or ()),
            warnings=tuple(res.get("warnings") or ()),
            changed_paths=tuple(res.get("changed_paths") or changed_paths),
        )

    def consumers(
        self,
        repo_tree: RepoTree,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        registered_units: list[BoundUnit],
    ) -> ConsumerResolution:
        if repo_tree.local_dir is None:
            raise ValueError("Terraform consumers() requires RepoTree.local_dir.")
        registered_paths = tuple(u.identity.path for u in registered_units)
        fallback_keys = {u.identity.path: u.engine_config.get("state_key", "") for u in registered_units if u.engine_config.get("state_key")}
        matrix, covered = adoption_coverage(
            repo_tree.local_dir,
            base_rev,
            head_rev,
            registered_paths,
            changed_paths,
            fallback_keys=fallback_keys or None,
        )
        hit_paths = {m["root_dir"] for m in matrix}
        affected = tuple(u for u in registered_units if u.identity.path in hit_paths)
        shared_map = {
            p: tuple(m["root_dir"] for m in matrix)
            for p in changed_paths
            if p
        }
        return ConsumerResolution(
            affected_registered=affected,
            affected_unregistered=(),
            opaque_dependencies=(),
            shared_path_consumers=shared_map,
            trust_boundary_violations=(),
            scoped_paths=frozenset(covered),
        )

    def session_policy(
        self,
        unit: BoundUnit,
        phase: Literal["verify", "drift", "preview", "apply"],
        *,
        state_resource_types: set[str] | None = None,
    ) -> dict[str, Any]:
        target = bound_unit_to_target(unit)
        if phase in ("verify", "drift", "preview"):
            return plan_session_policy(target)
        # Apply phase uses target apply_role_arn without read-only restriction
        bucket_arn = f"arn:aws:s3:::{target['state_bucket']}"
        state_arn = f"{bucket_arn}/{effective_state_key(target)}"
        return {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                    "Resource": [state_arn, f"{state_arn}.tflock"],
                }
            ],
        }

    def prepare(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> dict[str, Any]:
        require(not ctx.aws_credentials_active, "prepare() must run before AWS credentials are active.")
        target = bound_unit_to_target(unit)
        projection = ctx.work_dir / "projection"
        region_vars = copy_config(
            ctx.repo_dir,
            projection,
            target,
            allow_import_blocks=revision.allow_import_blocks,
        )
        return {"projection": str(projection), "region_vars": region_vars}

    def _runner_from_ctx(self, ctx: ExecutionContext) -> Callable[..., subprocess.CompletedProcess[bytes]]:
        return ctx.metadata.get("tf_runner") or run_tf_docker

    def verify_onboarding(self, unit: BoundUnit, ctx: ExecutionContext) -> StateSnapshot:
        require(ctx.aws_credentials_active, "verify_onboarding() requires active AWS credentials.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])
        lineage, serial = init_and_check_state(projection, target, runner=runner)
        state = json.loads(runner(projection, target, "state", "pull").stdout)
        require(
            isinstance(lineage, str)
            and re.fullmatch(r"[a-zA-Z0-9-]+", lineage)
            and any(x.get("mode") == "managed" and x.get("instances") for x in state.get("resources", [])),
            "Expected existing managed resources in target state",
        )
        runner(projection, target, "plan", "-input=false", "-lock=false", "-no-color", *var_args(target, region_vars), "-out=.msp-verify.tfplan")
        planned = json.loads(runner(projection, target, "show", "-json", ".msp-verify.tfplan").stdout)
        actions = [x["change"]["actions"] for x in planned.get("resource_changes", []) if x.get("mode") == "managed"]
        require(any(a != ["create"] for a in actions), "Plan contains no existing managed resource; review the target identity")
        return StateSnapshot(commit_sha=unit.revision or None, lineage=lineage, serial=serial)

    def drift(self, unit: BoundUnit, ctx: ExecutionContext) -> ChangeSet:
        require(ctx.aws_credentials_active, "drift() requires active AWS credentials.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])
        lineage_before, serial_before = init_and_check_state(projection, target, runner=runner)
        plan_res = runner(
            projection,
            target,
            "plan",
            "-detailed-exitcode",
            "-input=false",
            "-lock=false",
            "-no-color",
            *var_args(target, region_vars),
            "-out=.msp-drift.tfplan",
            check=False,
        )
        if plan_res.returncode not in (0, 2):
            raise RuntimeError(plan_res.stderr.decode("utf-8", errors="replace")[:1500])
        state_after = json.loads(runner(projection, target, "state", "pull").stdout)
        require(
            state_after.get("lineage") == lineage_before and state_after.get("serial") == serial_before,
            "Terraform state changed during drift scan.",
        )
        raw_plan = json.loads(runner(projection, target, "show", "-json", ".msp-drift.tfplan").stdout)
        ctx.metadata["last_raw_plan"] = raw_plan
        state = StateSnapshot(
            commit_sha=ctx.metadata.get("commit_sha") or unit.revision or None,
            lineage=lineage_before,
            serial=serial_before,
        )
        return terraform_plan_to_changeset(raw_plan, unit=unit.identity, state=state, mode="drift")

    def preview(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> PreviewResult:
        require(ctx.aws_credentials_active, "preview() requires active AWS credentials.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])

        lineage, serial = init_and_check_state(projection, target, runner=runner)
        expected_lineage = ctx.metadata.get("expected_lineage")
        expected_serial = ctx.metadata.get("expected_serial")
        if expected_lineage is not None and expected_serial is not None:
            require(
                lineage == expected_lineage and str(serial) == str(expected_serial),
                "Terraform state changed. Sync a fresh scan and review again.",
            )

        plan_file = "restore.tfplan" if revision.mode == "restore" else ".msp-pr.tfplan"
        t_flags = [f"-target={addr}" for addr in sorted(set(revision.target_addresses))] if revision.target_addresses else []
        runner(
            projection,
            target,
            "plan",
            "-input=false",
            "-lock=false",
            "-no-color",
            *var_args(target, region_vars),
            *t_flags,
            f"-out={plan_file}",
        )
        lineage_after, serial_after = check_state(projection, target, runner=runner)
        require(
            (lineage, serial) == (lineage_after, serial_after),
            f"Terraform state changed during {'restore' if revision.mode == 'restore' else 'PR'} plan.",
        )
        raw_plan = json.loads(runner(projection, target, "show", "-json", plan_file).stdout)
        ctx.metadata["last_raw_plan"] = raw_plan
        state = StateSnapshot(commit_sha=revision.commit_sha, lineage=lineage, serial=serial)
        cs_mode: Literal["restore_plan", "preview"] = "restore_plan" if revision.mode == "restore" else "preview"
        cs = terraform_plan_to_changeset(
            raw_plan,
            unit=unit.identity,
            state=state,
            mode=cs_mode,
            targeted=bool(revision.target_addresses),
        )

        artifact: ReviewedArtifact | None = None
        if revision.mode == "restore":
            saved_plan = tf_root_in(projection, target) / plan_file
            if saved_plan.is_file():
                sha = hashlib.sha256(saved_plan.read_bytes()).hexdigest()
                artifact = ReviewedArtifact(
                    engine=self.engine,
                    artifact_kind="tfplan_binary",
                    unit=unit.identity,
                    state=state,
                    changeset_signature=cs.signature(),
                    artifact_digest=sha,
                    local_path=saved_plan,
                )

        baseline_cs: ChangeSet | None = None
        if revision.baseline_commit_sha and ctx.metadata.get("baseline_projection"):
            base_proj = Path(ctx.metadata["baseline_projection"])
            base_rvars = list(ctx.metadata.get("baseline_region_vars") or [])
            base_lin, base_ser = init_and_check_state(base_proj, target, runner=runner)
            require((base_lin, base_ser) == (lineage, serial), "Terraform state mismatch between PR plan and baseline plan.")
            runner(
                base_proj,
                target,
                "plan",
                "-input=false",
                "-lock=false",
                "-no-color",
                *var_args(target, base_rvars),
                "-out=.msp-base.tfplan",
            )
            base_lin_after, base_ser_after = check_state(base_proj, target, runner=runner)
            require((base_lin_after, base_ser_after) == (lineage, serial), "Terraform state changed during baseline plan.")
            raw_base = json.loads(runner(base_proj, target, "show", "-json", ".msp-base.tfplan").stdout)
            ctx.metadata["last_raw_baseline"] = raw_base
            baseline_cs = terraform_plan_to_changeset(
                raw_base,
                unit=unit.identity,
                state=StateSnapshot(commit_sha=revision.baseline_commit_sha, lineage=base_lin, serial=base_ser),
                mode="preview",
            )

        return PreviewResult(changeset=cs, artifact=artifact, baseline_changeset=baseline_cs)

    def apply_reviewed(self, unit: BoundUnit, artifact: ReviewedArtifact, ctx: ExecutionContext) -> ApplyResult:
        require(ctx.aws_credentials_active, "apply_reviewed() requires active AWS credentials.")
        require(artifact.local_path is not None and artifact.local_path.is_file(), "Reviewed plan artifact missing.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])
        plan_dst = tf_root_in(projection, target) / "restore.tfplan"
        if artifact.local_path.resolve() != plan_dst.resolve():
            shutil.copyfile(artifact.local_path, plan_dst)
        require(hashlib.sha256(plan_dst.read_bytes()).hexdigest() == artifact.artifact_digest, "Reviewed plan SHA mismatch.")

        lineage, serial = init_and_check_state(projection, target, runner=runner)
        if artifact.state.lineage is not None and artifact.state.serial is not None:
            require(
                lineage == artifact.state.lineage and str(serial) == str(artifact.state.serial),
                "Terraform state changed before apply.",
            )

        target_flags = list(ctx.metadata.get("target_flags") or [])
        runner(projection, target, "plan", "-input=false", "-lock-timeout=60s", "-no-color", *var_args(target, region_vars), *target_flags, "-out=fresh.tfplan")
        rev_raw = json.loads(runner(projection, target, "show", "-json", "restore.tfplan").stdout)
        fresh_raw = json.loads(runner(projection, target, "show", "-json", "fresh.tfplan").stdout)
        rev_cs = terraform_plan_to_changeset(rev_raw, unit=unit.identity, state=artifact.state, mode="restore_plan", targeted=bool(target_flags))
        fresh_cs = terraform_plan_to_changeset(fresh_raw, unit=unit.identity, state=artifact.state, mode="restore_plan", targeted=bool(target_flags))
        require(rev_cs.signature() == fresh_cs.signature(), "Terraform plan changed after review. Prepare a new restore plan.")
        runner(projection, target, "apply", "-input=false", "-lock-timeout=300s", "-no-color", "restore.tfplan")
        post_lin, post_ser = check_state(projection, target, runner=runner)
        applied = tuple(rc.address for rc in rev_cs.resource_changes if not rc.is_noop)
        return ApplyResult(
            succeeded=True,
            post_state=StateSnapshot(commit_sha=artifact.state.commit_sha, lineage=post_lin, serial=post_ser),
            applied_addresses=applied,
        )

    def verify(
        self,
        unit: BoundUnit,
        expected_addresses: tuple[str, ...],
        pre_state: StateSnapshot,
        ctx: ExecutionContext,
    ) -> ChangeSet:
        require(ctx.aws_credentials_active, "verify() requires active AWS credentials.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])
        lineage, serial = init_and_check_state(projection, target, runner=runner)
        if pre_state.lineage is not None:
            require(lineage == pre_state.lineage, "Terraform state lineage changed during restore verification.")
        runner(projection, target, "plan", "-input=false", "-lock=false", "-no-color", *var_args(target, region_vars), "-out=verification.tfplan")
        raw_plan = json.loads(runner(projection, target, "show", "-json", "verification.tfplan").stdout)
        ctx.metadata["last_raw_plan"] = raw_plan
        return terraform_plan_to_changeset(
            raw_plan,
            unit=unit.identity,
            state=StateSnapshot(commit_sha=pre_state.commit_sha, lineage=lineage, serial=serial),
            mode="verify",
        )
