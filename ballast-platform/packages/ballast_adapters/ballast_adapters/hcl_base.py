"""Shared HCL/Terraform/OpenTofu adapter base, projection, session policy, and execution helpers."""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Iterator, Literal

from ballast_policy.changeset import (
    ChangeSet,
    Completeness,
    EngineKind,
    StateSnapshot,
    UnitIdentity,
    terraform_plan_to_changeset,
)
from ballast_policy.compatibility import (
    CompatibilityReport,
    CompatibilityRule,
    RuleLocation,
    build_compatibility_report,
)
from ballast_policy.coverage import (
    _norm_dir as _norm_root,
    adoption_coverage,
    extract_git_module_target,
    extract_private_registry_target,
    extract_static_file_reads,
    is_approved_remote_module,
    is_exact_version_pin,
    is_valid_version_constraint,
)
from ballast_policy.static_check import _strip_hcl_block_comments, run_git_static_check, scan_pr_security_full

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
from .managed_inventory import build_managed_inventory
from .provider_lock import (
    LOCK_PLATFORM,
    MANAGED_LOCK_KEYS,
    MAX_LOCK_BYTES,
    MISSING_LOCK_MESSAGE,
    STALE_PIN_MESSAGE,
    lock_providers,
    pinned_message,
    pins_satisfy,
)
from .provider_roles import write_provider_overrides
from .runner_credentials import assume_plan_session, fetch_secret_env, module_fetch_env
from .session_policy import (
    build_apply_session_policy,
    build_session_policy_bundle,
    reviewed_operations,
    extract_config_resource_types,
    extract_state_resource_types,
    normalize_remote_state_entries,
    secret_resource_arn,
    secret_entries,
    validate_secret_var_allowed,
    validate_passphrase_ref,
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
    {"bucket", "key", "region", "encrypt", "use_lockfile", "dynamodb_table", "kms_key_id", "workspace_key_prefix", "role_arn", "assume_role", "profile"}
)
_BACKEND_AUTH_KEYS = frozenset({"profile", "role_arn", "assume_role", "assume_role_with_web_identity",
                                    "access_key", "secret_key", "token", "shared_credentials_file",
                                    "shared_credentials_files", "shared_config_files"})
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
_PHASE2_FIELDS = frozenset({
    "provider_roles", "allowed_assume_roles", "allowed_assume_role_accounts", "allowed_regions",
    "provider_variables", "remote_state_keys", "secret_vars", "encryption_kms_key_arn",
    "encryption_passphrase_secret_ref",
    "state_region", "state_account_id", "state_role_arn",
})
_VAR_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]+"
_PROVIDER_POLICY_VAR = "ballast_provider_session_policy"
# Ballast passes bound provider roles as ephemeral variables with this prefix. Nothing else may set them.
_BALLAST_ROLE_VAR_PREFIX = "ballast_role_"
# Ballast writes generated projection files with this prefix. A repository file with it is refused.
_BALLAST_GENERATED_PREFIX = "zzzz_ballast_"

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
        "pr_group",
        "runner",
        "engine_config",
        "managed_lockfile",
    }
) | _PHASE2_FIELDS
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
        "managed_lockfile",
    }
) | _PHASE2_FIELDS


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
    raw = os.environ.get("BALLAST_APPROVED_MODULE_NAMESPACES", "").strip()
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
    require(target.get("pr_group", "repo") in {"repo", "root"}, "Invalid target pr_group")
    engine_config = target.get("engine_config")
    if engine_config is not None:
        require(isinstance(engine_config, dict) and not set(engine_config) - _ALLOWED_ENGINE_CONFIG_KEYS,
                "Invalid engine_config fields")
        for key, value in engine_config.items():
            require(key not in target or target[key] == value, f"Conflicting engine_config field {key}")
            target.setdefault(key, value)
    if "engine_version" in target:
        target.setdefault("terraform_version", target["engine_version"])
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
    for field, pattern in (("state_region", _REGION), ("state_account_id", r"[0-9]{12}")):
        if target.get(field):
            require(isinstance(target[field], str) and re.fullmatch(pattern, target[field]), f"Invalid target {field}")
        elif field in target:
            target.pop(field)
    for field in ("state_role_arn",):
        if target.get(field):
            require(isinstance(target[field], str) and _ARN_RE.fullmatch(target[field]), f"Invalid target {field}")
            require(target[field].split(":")[4] == target.get("state_account_id", target["account_id"]),
                    f"{field} must belong to state_account_id")
        elif field in target:
            target.pop(field)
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
    if target.get("engine") == "opentofu":
        require(ver_parts >= (1, 7, 0), "OpenTofu version must be >= 1.7.0")
        require(target.get("runner", "central") == "central", "OpenTofu requires central runner")
    if target.get("managed_lockfile") is not None:
        validate_managed_lockfile(target["managed_lockfile"], target)
    if _PHASE2_FIELDS.intersection(target):
        validate_phase2_binding(target, require_apply_role=require_apply_role)
    return target


def validate_phase2_binding(target: dict[str, Any], require_apply_role: bool = False) -> None:
    def string_list(field: str, pattern: str) -> list[str]:
        values = target.get(field, [])
        require(isinstance(values, list) and all(
            isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII) for value in values
        ), f"Invalid {field}")
        return values

    roles = target.get("provider_roles", {})
    require(isinstance(roles, dict), "Invalid provider_roles")
    for key, role in roles.items():
        require(isinstance(key, str) and re.fullmatch(r"(?:(?:module\.[A-Za-z_][A-Za-z0-9_-]*\.)*module\.[A-Za-z_][A-Za-z0-9_-]*:)?(?:aws|awscc)(?:\.[A-Za-z_][A-Za-z0-9_]*)?", key), "Invalid provider_roles config key")
        require(isinstance(role, dict) and not set(role) - {"account_id", "region", "plan_role_arn", "apply_role_arn"}, "Invalid provider_roles entry")
        require(isinstance(role.get("account_id"), str) and re.fullmatch(r"[0-9]{12}", role["account_id"]), "Invalid provider_roles account_id")
        for phase in ("plan", "apply"):
            arn = role.get(f"{phase}_role_arn")
            if phase == "apply" and not arn and not require_apply_role:
                continue
            require(isinstance(arn, str) and _ARN_RE.fullmatch(arn) and arn.split(":")[4] == role["account_id"], "Provider role and expected account disagree")
        require("region" not in role or isinstance(role["region"], str) and re.fullmatch(_REGION, role["region"]), "Invalid provider_roles region")
    accounts = {target["account_id"], *string_list("allowed_assume_role_accounts", r"[0-9]{12}")}
    for role in string_list("allowed_assume_roles", _ARN_RE.pattern):
        require(role.split(":")[4] in accounts, "Role account must match account_id or allowed_assume_role_accounts")
    string_list("allowed_regions", _REGION)
    variables = target.get("provider_variables", {})
    require(isinstance(variables, dict) and all(
        isinstance(name, str) and re.fullmatch(_VAR_NAME, name)
        and name != _PROVIDER_POLICY_VAR and not name.startswith(_BALLAST_ROLE_VAR_PREFIX) and isinstance(value, str)
        and (_ARN_RE.fullmatch(value) or re.fullmatch(_REGION, value))
        for name, value in variables.items()
    ), "Invalid provider_variables")
    normalize_remote_state_entries(target.get("remote_state_keys"), default_bucket=target["state_bucket"])
    secret_vars = target.get("secret_vars", [])
    require(isinstance(secret_vars, list), "Invalid secret_vars")
    names = set()
    for entry in secret_vars:
        require(isinstance(entry, dict) and set(entry) == {"name", "source", "ref"}
                and all(isinstance(value, str) for value in entry.values()), "Invalid secret_vars entry")
        name, source, ref = entry["name"], entry["source"], entry["ref"]
        require(re.fullmatch(_VAR_NAME, name) and name not in {*names, *variables, _PROVIDER_POLICY_VAR, "TF_ENCRYPTION"}
                and not name.startswith(_BALLAST_ROLE_VAR_PREFIX),
                "Invalid or duplicate secret_vars name")
        secret_resource_arn(source, ref, target)
        validate_secret_var_allowed(source, ref, target)
        names.add(name)
    if "encryption_passphrase_secret_ref" in target:
        ref = target["encryption_passphrase_secret_ref"]
        require(target.get("engine") == "opentofu" and isinstance(ref, str) and bool(ref),
                "encryption_passphrase_secret_ref requires an OpenTofu secret reference")
        item = secret_entries(target)[-1]
        secret_resource_arn(item["source"], item["ref"], target)
        validate_secret_var_allowed(item["source"], item["ref"], target)
        if item["source"] == "ssm":
            try:
                validate_passphrase_ref(item["ref"], target.get("repo", ""))
            except ValueError as exc:
                raise ValueError(f"encryption_passphrase_secret_ref: {exc}") from exc
    kms = target.get("encryption_kms_key_arn")
    if kms is not None:
        prefix = f"arn:aws:kms:{target['region']}:{target['account_id']}:key/"
        require(target.get("engine") == "opentofu" and isinstance(kms, str)
                and re.fullmatch(re.escape(prefix) + r"[a-fA-F0-9-]{36}", kms),
                "encryption_kms_key_arn must pin an OpenTofu KMS key in the target account and region")


def module_source_allowed(source: Any, version: Any, target: dict[str, Any]) -> bool:
    if not is_approved_remote_module(source, version, allow_version_ranges=True,
                                     allowed_registries=provider_registries(target)):
        return False
    if extract_git_module_target(source) is not None or extract_private_registry_target(source) is not None:
        return True
    approved = approved_module_namespaces()
    return approved is None or module_namespace(source) in approved


def provider_registries(target: dict[str, Any]) -> tuple[str, ...]:
    if target.get("engine") == "opentofu":
        return ("registry.opentofu.org", "registry.terraform.io")
    return ("registry.terraform.io",)


def _bound_provider_key(name: str, cfg: dict[str, Any], target: dict[str, Any], is_root: bool) -> str | None:
    """The provider_roles key Ballast overrides for this root provider block, if any."""
    key = name + ("." + str(cfg["alias"]) if cfg.get("alias") else "")
    return key if is_root and key in (target.get("provider_roles") or {}) else None


def _validate_aws_provider(
    name: str, cfg: dict[str, Any], target: dict[str, Any], *, is_root: bool,
    region_vars: set[str] | None,
) -> None:
    require(set(cfg) <= {"region", "alias", "default_tags", "assume_role"},
            f"Custom {name} provider identity or endpoints require review")
    alias = cfg.get("alias")
    require(alias is None or isinstance(alias, str) and re.fullmatch(_VAR_NAME, alias),
            "Provider alias must be literal")
    variables = target.get("provider_variables", {}) if is_root else {}
    region = cfg.get("region", target.get("region"))
    ref = re.fullmatch(r"\$\{var\.(" + _VAR_NAME + r")\}", str(region))
    if ref and is_root:
        variable = ref.group(1)
        require(variable not in {item["name"] for item in target.get("secret_vars", [])},
                "Provider region cannot use secret_vars")
        region = variables.get(variable, target.get("region"))
        if region_vars is not None and variable not in variables:
            region_vars.add(variable)
    require(region is None or region in [target.get("region"), *target.get("allowed_regions", [])],
            f"{name} provider region requires allowed_regions")
    if "assume_role" not in cfg or _bound_provider_key(name, cfg, target, is_root):
        return
    roles = cfg["assume_role"]
    if name == "awscc" and isinstance(roles, dict):
        roles = [roles]
    require(is_root and isinstance(roles, list) and len(roles) == 1 and isinstance(roles[0], dict),
            "Provider assume_role requires one root provider role in allowed_assume_roles")
    role = roles[0]
    require(set(role) <= {"role_arn", "session_name", "external_id"},
            "Unsupported provider assume_role settings")
    arn = role.get("role_arn")
    ref = re.fullmatch(r"\$\{var\.(" + _VAR_NAME + r")\}", str(arn))
    if ref:
        arn = variables.get(ref.group(1))
    require(isinstance(arn, str) and arn in target.get("allowed_assume_roles", [])
            and arn.split(":")[4] in [target.get("account_id"), *target.get("allowed_assume_role_accounts", [])],
            "Provider role requires allowed_assume_roles and allowed_assume_role_accounts; bind var references in provider_variables")
    for field in ("session_name", "external_id"):
        if field in role:
            require(isinstance(role[field], str) and re.fullmatch(r"[A-Za-z0-9_+=,.@:/-]+", role[field]),
                    f"Provider assume_role {field} must be literal")
    require(ephemeral_supported(target), "Provider assume_role requires Terraform >= 1.10 or OpenTofu >= 1.11 for scoped sessions")


def ephemeral_supported(target: dict[str, Any]) -> bool:
    version = tuple(map(int, target.get("terraform_version", "0.0.0").split(".")))
    return version >= ((1, 11, 0) if target.get("engine") == "opentofu" else (1, 10, 0))


def validate_remote_state(instances: dict[str, Any], target: dict[str, Any]) -> None:
    pairs = normalize_remote_state_entries(target.get("remote_state_keys"), default_bucket=target.get("state_bucket", ""))
    for props in instances.values():
        require(set(props) <= {"backend", "config", "workspace", "defaults", "count", "for_each", "depends_on"}
                and props.get("backend") == "s3" and props.get("workspace", "default") == "default",
                "terraform_remote_state requires S3 and the default workspace")
        config = props.get("config")
        require(isinstance(config, dict) and set(config) <= {"bucket", "key", "region", "encrypt"}
                and (config.get("bucket"), config.get("key")) in pairs
                and config.get("region", target.get("region")) in [target.get("region"), target.get("state_region"), *target.get("allowed_regions", [])]
                and type(config.get("encrypt", True)) is bool,
                "terraform_remote_state requires literal bucket/key in remote_state_keys and allowed_regions")


def check_approved_role(role_arn: str, *, kind: str = "plan") -> None:
    specific_roles_var = "BALLAST_APPROVED_APPLY_ROLES" if kind == "apply" else "BALLAST_APPROVED_PLAN_ROLES"
    multi = os.environ.get(specific_roles_var, "").strip() or os.environ.get("BALLAST_APPROVED_ROLES", "").strip()
    multi_label = specific_roles_var if os.environ.get(specific_roles_var, "").strip() else "BALLAST_APPROVED_ROLES"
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
        single = os.environ.get("BALLAST_APPROVED_APPLY_ROLE", "").strip() or os.environ.get("BALLAST_APPROVED_ROLE", "").strip()
    else:
        single = os.environ.get("BALLAST_APPROVED_ROLE", "").strip()
    if single:
        hub_plan = os.environ.get("BALLAST_HUB_PLAN_ROLE_ARN", "").strip()
        prefix = os.environ.get("BALLAST_ROLE_PREFIX", "").strip()
        role_pattern = rf"{re.escape(prefix)}member-plan" if prefix else r"[A-Za-z0-9+=,.@_-]*member-plan"
        if (
            kind == "plan"
            and hub_plan
            and single == hub_plan
            and re.fullmatch(rf"arn:aws[a-z-]*:iam::[0-9]{{12}}:role/{role_pattern}", role_arn)
        ):
            return
        require(role_arn == single, f"Target must use the approved {kind} role.")
        return
    raise ValueError("Configure BALLAST_APPROVED_ROLES or the approved IAM role secret before running central runner.")


def effective_state_key(target: dict[str, Any]) -> str:
    key = target["state_key"]
    if target["workspace"] != "default":
        prefix = workspace_key_prefix(target).rstrip("/")
        key = f"{prefix}/{target['workspace']}/{key}"
    return key


def plan_session_policy(target: dict[str, Any]) -> dict[str, Any]:
    return build_session_policy_bundle(target)[0]


def checked_path(base: Path, path: Path) -> Path:
    base = base.absolute()
    path = path.absolute()
    require(path.is_relative_to(base), "Target path escapes checkout or traverses a link")
    current = base
    for part in path.relative_to(base).parts:
        current = current.parent if part == ".." else current / part
        require(current.is_relative_to(base) and not current.is_symlink() and not current.is_junction(),
                "Target path escapes checkout or traverses a link")
    return current.resolve()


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
    warnings: list[str] | None = None,
) -> bool:
    """Collect compatibility notices while validating the bound backend identity."""
    def advise(ok: Any, message: str) -> None:
        if not ok and warnings is not None:
            warnings.append(message)

    def inspect(check, *args, **kwargs) -> None:
        try:
            check(*args, **kwargs)
        except (ValueError, TypeError, KeyError) as exc:
            advise(False, str(exc))

    has_remote = False
    allowed_top = set(_SAFE_TOP_BLOCKS) if allow_import_blocks else set(_SAFE_TOP_BLOCKS) - {"import"}
    if target.get("engine") == "opentofu":
        allowed_top.add("ephemeral")
    advise(not (set(doc) - allowed_top), "Unsupported Terraform top-level block")
    allowed_tf_keys = {"required_providers", "required_version"} if is_remote_module else {"backend", "required_providers", "required_version"}
    for block in doc.get("terraform", []):
        encryption = {"encryption"} if is_root and target.get("engine") == "opentofu" else set()
        advise(set(block) <= allowed_tf_keys | encryption, "Unsupported Terraform settings")
        for enc in block.get("encryption", []):
            inspect(validate_encryption, enc, target)
        for providers in block.get("required_providers", []):
            advise(
                isinstance(providers, dict)
                and all(is_allowed_provider_source(name, cfg, allowed_registries=allowed_registries) for name, cfg in providers.items()),
                "Requires official supported Terraform providers",
            )
        if not is_remote_module:
            for backend in block.get("backend", []):
                if not is_root or set(backend) != {"s3"}:
                    advise(False, "Expected root S3 backend")
                    continue
                config = backend["s3"]
                advise(set(config) <= _SAFE_BACKEND_KEYS, "Custom backend routing requires review")
                advise(not set(config) & _BACKEND_AUTH_KEYS,
                       "Repository backend role/profile is a hint only; Ballast uses its bound state credentials")
                for flag in ("encrypt", "use_lockfile"):
                    advise(flag not in config or type(config[flag]) is bool, "Backend flags must be literal")
                for name in ("kms_key_id", "dynamodb_table"):
                    advise(name not in config or isinstance(config[name], str)
                            and re.fullmatch(r"[A-Za-z0-9_:/.-]+", config[name]), f"Backend {name} must be literal")
                for k, field in [("bucket", "state_bucket"), ("key", "state_key"), ("region", "state_region")]:
                    require(k not in config or config[k] == target.get(field, target["region"]), f"Registered backend {k} mismatch")
                if "workspace_key_prefix" in config:
                    require(
                        str(config["workspace_key_prefix"]).rstrip("/") == workspace_key_prefix(target).rstrip("/"),
                        "Registered backend workspace_key_prefix mismatch",
                    )
                if backends is not None:
                    backends.append(config)

    if is_remote_module:
        advise(not doc.get("provider"), "Remote modules may not declare provider blocks")
    for provider in doc.get("provider", []):
        advise(isinstance(provider, dict) and provider, "Invalid provider configuration")
        for prov_name, raw_cfg in provider.items():
            advise(prov_name in _SAFE_PROVIDERS, f"Unsupported provider {prov_name!r}")
            for p_cfg in (raw_cfg if isinstance(raw_cfg, list) else [raw_cfg]):
                advise(isinstance(p_cfg, dict), "Invalid provider block structure")
                if prov_name in ("aws", "awscc"):
                    bound = _bound_provider_key(prov_name, p_cfg, target, is_root)
                    advise(not (bound and "assume_role" in p_cfg),
                           f"Repository {bound} assume_role is a hint; Ballast overrides it with the bound phase role")
                    inspect(_validate_aws_provider, prov_name, p_cfg, target, is_root=is_root, region_vars=region_vars)
                else:
                    advise(set(p_cfg) <= {"alias"}, f"Unsupported configuration in {prov_name} provider block")

    for block in doc.get("module", []):
        for conf in block.values():
            source = conf.get("source", "")
            if isinstance(source, str) and source.startswith(("./", "../")):
                if local_module_sources is not None:
                    local_module_sources.append(source)
            else:
                advise(module_source_allowed(source, conf.get("version"), target),
                        "Remote module requires a registry version or an exact pin in BALLAST_APPROVED_MODULE_SOURCES")
                has_remote = True

    for kind in ("data", "resource", "ephemeral"):
        for block in doc.get(kind, []):
            for name, instances in block.items():
                if kind == "data" and name == "terraform_remote_state":
                    inspect(validate_remote_state, instances, target)
                else:
                    advise(is_allowed_tf_type(name), "Only AWS-safe resources supported")
            for instances in block.values():
                advise(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")

    for check_block in doc.get("check", []):
        for body_raw in (check_block.values() if isinstance(check_block, dict) else ()):
            for body in (body_raw if isinstance(body_raw, list) else [body_raw]):
                if not isinstance(body, dict):
                    continue
                for dblock in body.get("data", []):
                    for name, instances in dblock.items():
                        if name == "terraform_remote_state":
                            inspect(validate_remote_state, instances, target)
                        else:
                            advise(is_allowed_tf_type(name), "Only AWS-safe resources supported in check blocks")
                    for instances in dblock.values():
                        advise(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")
                advise("provisioner" not in body, "Provisioner requires review")

    return has_remote


def validate_lockfile(lockfile: Path, *, allowed_prefixes: tuple[str, ...] = ("registry.terraform.io/hashicorp/",),
                      require_hashes: bool = False) -> None:
    import hcl2

    require(not lockfile.is_symlink(), "Provider lockfile may not be a symlink")
    with lockfile.open(encoding="utf-8") as stream:
        lock_doc = hcl2.load(stream)
    validate_lock_document(lock_doc, allowed_prefixes=allowed_prefixes, require_hashes=require_hashes)


def validate_lock_document(lock_doc: dict[str, Any], *, allowed_prefixes: tuple[str, ...],
                           require_hashes: bool) -> None:
    require(set(lock_doc) <= {"provider"}, "Unexpected provider lockfile contents")
    require(not require_hashes or lock_doc.get("provider"), "Provider lockfile has no provider pins")
    for prov_block in lock_doc.get("provider", []):
        for fqdn, pin in prov_block.items():
            require(isinstance(fqdn, str) and re.fullmatch(r"[a-zA-Z0-9._-]+/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+", fqdn)
                    and isinstance(pin, dict), "Invalid provider entry in lockfile")
            if require_hashes:
                hashes = pin.get("hashes")
                require(is_exact_version_pin(pin.get("version")) and isinstance(hashes, list) and hashes
                        and all(isinstance(value, str) and re.fullmatch(r"(?:zh:[0-9a-f]{64}|h1:[A-Za-z0-9+/]{43}=)", value)
                                for value in hashes), "Provider lockfile requires exact versions and checksums")


def provider_requirements(providers: dict[str, Any]) -> list[tuple[str, Any]]:
    """``(provider name, version constraint or None)`` for each entry of a ``required_providers`` block."""
    found = []
    for local_name, entry in providers.items():
        source = entry.get("source") if isinstance(entry, dict) else None
        name = source.rsplit("/", 1)[-1] if isinstance(source, str) and source else local_name
        found.append((name, entry.get("version") if isinstance(entry, dict) else entry))
    return found


def _lock_prefixes(target: dict[str, Any]) -> tuple[str, ...]:
    return tuple(f"{registry}/hashicorp/" for registry in provider_registries(target))


def _managed_lock_providers(content: Any, target: dict[str, Any]) -> dict[str, str]:
    """Validate lockfile text as an Ballast pin with exact versions and checksums."""
    import hcl2

    require(isinstance(content, str) and 0 < len(content.encode("utf-8")) <= MAX_LOCK_BYTES,
            "Managed provider lockfile is empty or too large")
    try:
        doc = hcl2.loads(content)
    except Exception as exc:
        raise ValueError("Managed provider lockfile is not valid HCL") from exc
    validate_lock_document(doc, allowed_prefixes=_lock_prefixes(target), require_hashes=True)
    return lock_providers(doc)


def build_managed_lockfile(content: str, *, engine: str, created_at: str) -> dict[str, Any]:
    """The binding record for an Ballast-managed lockfile. Raises ValueError unless the text is a valid pin."""
    providers = _managed_lock_providers(content, {"engine": engine})
    return {"content": content, "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "providers": providers, "created_at": created_at}


def validate_managed_lockfile(managed: Any, target: dict[str, Any]) -> None:
    """A binding's ``managed_lockfile`` must be exactly what Ballast pinned: hash, providers and checksums agree."""
    require(isinstance(managed, dict) and set(managed) == MANAGED_LOCK_KEYS, "Invalid managed_lockfile")
    require(isinstance(managed["created_at"], str) and 0 < len(managed["created_at"]) <= 64,
            "Invalid managed_lockfile created_at")
    providers = _managed_lock_providers(managed["content"], target)
    require(managed["sha256"] == hashlib.sha256(managed["content"].encode("utf-8")).hexdigest(),
            "Managed provider lockfile checksum does not match its content")
    require(managed["providers"] == providers, "Managed provider lockfile providers do not match its content")


def literal_absolute_file_reads(raw: str) -> bool:
    """Identify literal absolute paths without interpreting comments or template text as HCL."""
    import hcl2

    raw = _strip_hcl_block_comments(raw)
    for call in hcl2.parses(raw).find_data("function_call"):
        name = str(call.children[0].children[0])
        if name not in {"file", "filebase64", "fileexists", "fileset", "templatefile", "filemd5", "filesha1",
                        "filesha256", "filesha512", "filebase64sha256", "filebase64sha512"}:
            continue
        arguments = call.children[1].children
        if arguments:
            first = arguments[0]
            operand = raw[first.meta.start_pos:first.meta.end_pos]
            if re.match(r'^"(?:(?:[A-Za-z]:)?[/\\]|file:)', operand):
                return True
    return False


def validate_template(path: Path) -> None:
    validate_template_content(path.read_text(encoding="utf-8"))


def validate_template_content(template: str) -> None:
    require(not re.search(
        r"\b(?:templatestring|templatefile|fileset|file(?:base64(?:sha(?:256|512))?|exists|md5|sha(?:1|256|512))?)"
        r"\s*(?:/\*.*?\*/\s*)*\(", template, re.DOTALL),
        "Nested file reads in templatefile require review")


def inject_provider_session_policy(raw: str) -> str:
    import hcl2

    edits = []
    body = hcl2.parses(raw).children[0]
    for block in body.children:
        if getattr(block, "data", None) != "block" or str(block.children[0].children[0]) != "provider":
            continue
        for child in block.children[-1].children:
            if getattr(child, "data", None) == "block" and str(child.children[0].children[0]) == "assume_role":
                edits.append(child.meta.end_pos - 1)
            elif getattr(child, "data", None) == "attribute" and str(child.children[0].children[0]) == "assume_role":
                objects = list(child.find_data("object"))
                require(len(objects) == 1, "Provider assume_role must be a literal object")
                edits.append(objects[0].meta.end_pos - 1)
    for position in sorted(edits, reverse=True):
        raw = raw[:position] + f"\n  policy = var.{_PROVIDER_POLICY_VAR}\n" + raw[position:]
    return raw


def requires_encryption(target: dict[str, Any]) -> bool:
    return target.get("engine") == "opentofu" and bool(
        target.get("encryption_kms_key_arn") or target.get("encryption_passphrase_secret_ref")
    )


def restore_backend_config(root: Path, target: dict[str, Any] | None = None) -> dict[str, Any]:
    target = target or {"engine": "opentofu"}
    matching = [
        block["s3"]
        for path in config_files(root, target)
        for cfg in read_config(path.read_text(encoding="utf-8"), json_config=path.name.endswith(".json")).get("terraform", [])
        for block in cfg.get("backend", [])
        if "s3" in block
    ]
    override = root / "zz_ballast_backend_override.tf.json"
    partial = root / "backend.hcl"
    config = read_config(partial.read_text(encoding="utf-8"), json_config=False) if partial.is_file() else {}
    if override.is_file():
        return {**json.loads(override.read_text(encoding="utf-8"))["terraform"]["backend"]["s3"], **config}
    require(len(matching) == 1, "Expected exactly one reviewed S3 backend for restore apply.")
    return {**matching[0], **config}


def check_saved_plan_encryption(path: Path, target: dict[str, Any]) -> None:
    if not requires_encryption(target):
        return
    try:
        envelope = json.loads(path.read_bytes())
        valid = (
            isinstance(envelope, dict)
            and set(envelope) == {"encryption_version", "meta", "encrypted_data"}
            and envelope["encryption_version"] == "v0"
            and isinstance(envelope["meta"], dict) and bool(envelope["meta"])
            and len(base64.b64decode(envelope["encrypted_data"], validate=True)) > 28
        )
    except (ValueError, TypeError, binascii.Error):
        valid = False
    require(valid, "OpenTofu saved plan is missing its encrypted plan envelope.")


def validate_encryption(
    block: dict[str, Any], target: dict[str, Any], *, targets: tuple[str, ...] = ("state", "plan"),
) -> None:
    require(target.get("engine") == "opentofu", "Encryption requires OpenTofu")
    providers: set[str] = set()
    for entry in block.get("key_provider", []):
        for kind, configs in entry.items():
            require(kind in {"aws_kms", "pbkdf2"}, "Unsupported OpenTofu encryption key_provider")
            for name, cfg in configs.items():
                require(re.fullmatch(_VAR_NAME, name), "Encryption key provider name must be literal")
                if kind == "pbkdf2":
                    require(not cfg and target.get("encryption_passphrase_secret_ref"),
                            "Use an empty pbkdf2 key provider with encryption_passphrase_secret_ref")
                else:
                    require(set(cfg) == {"kms_key_id", "key_spec", "region"} and bool(target.get("encryption_kms_key_arn"))
                            and cfg["kms_key_id"] == target["encryption_kms_key_arn"]
                            and cfg["region"] == target.get("region")
                            and cfg["key_spec"] in {"AES_256", "AES_128"},
                            "Pin the OpenTofu key in encryption_kms_key_arn")
                providers.add(f"${{key_provider.{kind}.{name}}}")
    require(bool(providers) and set(block) <= {"key_provider", "method", "state", "plan"},
            "Unsupported OpenTofu encryption settings")
    methods = set()
    for entry in block.get("method", []):
        require(set(entry) == {"aes_gcm"}, "OpenTofu encryption requires aes_gcm")
        for name, cfg in entry["aes_gcm"].items():
            require(set(cfg) == {"keys"} and cfg["keys"] in providers, "Encryption method key must be pinned")
            methods.add(f"${{method.aes_gcm.{name}}}")
    for kind in targets:
        configs = block.get(kind, [])
        if requires_encryption(target):
            require(len(configs) == 1 and configs[0].get("enforced") is True,
                    f"OpenTofu requires explicit {kind} encryption with enforced = true")
        for cfg in configs:
            require(set(cfg) <= {"method", "enforced"} and cfg.get("method") in methods
                    and type(cfg.get("enforced", True)) is bool, "Unsupported OpenTofu encryption method")



def read_config(raw: str, *, json_config: bool) -> dict[str, Any]:
    import hcl2

    if not json_config:
        return hcl2.loads(_strip_hcl_block_comments(raw))
    doc = json.loads(raw)
    require(isinstance(doc, dict), "Expected a Terraform JSON configuration object")

    def blocks(node: dict[str, Any], keys: Iterable[str]) -> None:
        for key in keys:
            if key in node and isinstance(node[key], dict):
                node[key] = [node[key]]

    blocks(doc, _SAFE_TOP_BLOCKS | {"ephemeral"})
    for block in doc.get("terraform", []):
        blocks(block, ("backend", "required_providers", "encryption"))
    for block in doc.get("check", []):
        for body in block.values():
            blocks(body, ("data",))
    return doc


def config_files(directory: Path, target: dict[str, Any]) -> list[Path]:
    patterns = ("*.tf", "*.tf.json")
    if target.get("engine") == "opentofu":
        patterns += ("*.tofu", "*.tofu.json")
    files = {path for pattern in patterns for path in directory.glob(pattern)}
    if target.get("engine") == "opentofu":
        for path in tuple(files):
            if ".tofu" in path.suffixes:
                files.discard(path.with_name(path.name.removesuffix(".json").removesuffix(".tofu") +
                                             (".tf.json" if path.name.endswith(".json") else ".tf")))
    return sorted(files)


def config_file_reads(raw: str, *, json_config: bool, warnings: list[str]) -> list[tuple[str, str, str]]:
    if json_config:
        raw = raw.replace(r'\"', '"')
    refs, opaque = extract_static_file_reads(raw, is_json=json_config, allow_parent=True)
    if opaque:
        warnings.append("Some file reads could not be resolved statically")
    return refs


def copy_config(base: Path, projection: Path, target: dict[str, Any], *, allow_import_blocks: bool = False) -> list[str]:
    """Copy the checkout root and its local module closure into a clean directory.

    A committed ``.terraform.lock.hcl`` always wins. Without one, the binding's Ballast-managed lockfile is written
    into the projection root. Verify creates that pin next.
    """
    if projection.exists():
        shutil.rmtree(projection)
    projection.mkdir(parents=True, exist_ok=True)

    root = checked_path(base, base if target["root"] == "." else base / target["root"])
    todo = [root]
    seen: set[Path] = set()
    backends: list[dict[str, Any]] = []
    encryption_blocks = []
    region_vars: set[str] = set()
    secret_names = {entry["name"] for entry in target.get("secret_vars", [])}
    root_variables: dict[str, Any] = {}
    provider_rewrites: dict[Path, str] = {}
    notices: list[dict[str, str]] = []
    scoped = os.environ.get("BALLAST_SCOPED_SESSIONS") == "1"
    registries = provider_registries(target)
    has_range = False
    module_range = False
    provider_names: set[str] = set()
    provider_constraints: dict[str, list[str]] = {}

    ignored = {".git", ".terraform", ".terragrunt-cache", ".terragrunt-stack"}
    git_modes = {}
    if (base / ".git").exists():
        index = subprocess.check_output(["git", "-C", str(base), "ls-files", "--stage", "-z"]).decode("utf-8")
        git_modes = {name: meta.split()[0] for meta, name in
                     (row.split("\t", 1) for row in index.split("\0") if row)}

    def contained(path: Path) -> Path:
        resolved = checked_path(base, path)
        name = resolved.relative_to(base.resolve()).as_posix()
        require(git_modes.get(name) not in {"120000", "160000"},
                f"Target path is a Git symlink or submodule: {name}")
        return resolved

    def copy(path: Path) -> None:
        contained(path)
        require(path.is_file(), f"Missing referenced file {path.name}")
        dest = projection / path.resolve().relative_to(base.resolve())
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)

    def copy_tree(directory: Path) -> None:
        for path in sorted(directory.iterdir()):
            if path.name.lower() in ignored:
                continue
            # Ballast owns this prefix for its generated provider files. A repository file with it could be
            # mistaken for Ballast's own file and skipped by the provider checks, so it is refused.
            require(not path.name.lower().startswith(_BALLAST_GENERATED_PREFIX),
                    f"{path.name} uses the {_BALLAST_GENERATED_PREFIX} prefix Ballast reserves for generated files. Rename it.")
            contained(path)
            if path.is_dir():
                copy_tree(path)
            else:
                copy(path)

    while todo:
        module = todo.pop()
        if module in seen:
            continue
        seen.add(module)
        checked_path(base, module)
        require(not {part.lower() for part in module.relative_to(base).parts} & ignored, "Unsafe local module path")
        files = config_files(module, target)
        require(files, "Expected Terraform configuration in the local module")
        copy_tree(module)
        for path in files:
            contained(path)
            issues: list[str] = []
            is_json = path.name.endswith(".json")
            raw = path.read_text(encoding="utf-8")
            doc = read_config(raw, json_config=is_json)
            if is_json or path.name.startswith(("override.", "_override.")) or "_override." in path.name:
                issues.append("JSON or override configuration is active")
            if module == root:
                for block in doc.get("variable", []):
                    require(not scoped or _PROVIDER_POLICY_VAR not in block, "Reserved Ballast variable")
                    require(not any(str(name).startswith(_BALLAST_ROLE_VAR_PREFIX) for name in block),
                            f"Variables named {_BALLAST_ROLE_VAR_PREFIX}* are reserved for Ballast's bound provider roles")
                    root_variables.update(block)
            for block in doc.get("terraform", []):
                for providers in block.get("required_providers", []):
                    for name, version in provider_requirements(providers):
                        provider_names.add(name)
                        if version is not None:
                            require(is_valid_version_constraint(version), "Unsupported provider version constraint")
                            if not is_exact_version_pin(version):
                                has_range = True
                                issues.append("Provider version is a range; the lockfile pins the resolved provider.")
                            provider_constraints.setdefault(name, []).append(version)
            for block in doc.get("module", []):
                for cfg in block.values():
                    version = cfg.get("version")
                    if version is not None and not is_exact_version_pin(version):
                        module_range = True
                        issues.append("Module version is a range; review the resolved version.")
            require(is_json or not literal_absolute_file_reads(raw), "Literal file read escapes the checkout")
            for func, scope, name in config_file_reads(raw, json_config=is_json, warnings=issues):
                require(not re.search(r"(?:^|/)[A-Za-z]:", name), "Literal file read escapes the checkout")
                asset = contained((root if scope == "root" else module) / name)
                if asset.is_file():
                    copy(asset)
                    if func == "templatefile":
                        try:
                            validate_template(asset)
                        except ValueError as exc:
                            issues.append(str(exc))
                elif func != "fileexists":
                    issues.append("A referenced file is missing")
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
                allowed_registries=registries,
                warnings=issues,
            )
            for source in local_sources:
                todo.append(contained(module / source))
            for message in dict.fromkeys(issues):
                notices.append({"path": path.relative_to(base).as_posix(), "message": message})
            remote_overrides = {}
            for data in doc.get("data", []):
                for name, props in data.get("terraform_remote_state", {}).items():
                    config = props.get("config")
                    if props.get("backend") == "s3" and isinstance(config, dict):
                        clean = {k: v for k, v in config.items() if k in _SAFE_BACKEND_KEYS - _BACKEND_AUTH_KEYS}
                        clean.setdefault("region", target.get("state_region") or target["region"])
                        if target.get("state_role_arn"):
                            clean.update(profile="ballast-state")
                        remote_overrides[name] = {"config": clean}
            if remote_overrides:
                dest = projection / module.relative_to(base) / "zz_ballast_remote_state_override.tf.json"
                existing = json.loads(dest.read_text()) if dest.exists() else {"data": {"terraform_remote_state": {}}}
                existing["data"]["terraform_remote_state"].update(remote_overrides)
                dest.write_text(json.dumps(existing), encoding="utf-8")
            if module == root:
                encryption_blocks.extend(enc for cfg in doc.get("terraform", []) for enc in cfg.get("encryption", []))
            rewritten = raw
            if scoped and ephemeral_supported(target) and not is_json and "assume_role" in raw:
                try:
                    rewritten = inject_provider_session_policy(raw)
                except ValueError:
                    notices.append({"path": path.relative_to(base).as_posix(),
                                    "message": "The provider assume-role policy could not be scoped."})
            if rewritten != raw:
                provider_rewrites[projection / path.relative_to(base)] = rewritten

    if requires_encryption(target):
        require(len(encryption_blocks) == 1, "OpenTofu requires one encryption block with enforced state and plan encryption")
    require(len(backends) == 1, "Expected one S3 backend")
    backend = {k: v for k, v in backends[0].items() if k in _SAFE_BACKEND_KEYS - _BACKEND_AUTH_KEYS}
    backend_file = root / "backend.hcl"
    if backend_file.is_file():
        # Preserve lock/encryption options from partial backend configuration, but never
        # let repository credentials or endpoints replace Ballast's bound state identity.
        contained(backend_file)
        config = read_config(backend_file.read_text(encoding="utf-8"), json_config=False)
        clean = {k: v for k, v in config.items() if k in _SAFE_BACKEND_KEYS - _BACKEND_AUTH_KEYS}
        (tf_root_in(projection, target) / "backend.hcl").write_text(
            "\n".join(f"{k} = {json.dumps(v)}" for k, v in clean.items()) + "\n", encoding="utf-8")
    if set(backends[0]) & _BACKEND_AUTH_KEYS or target.get("state_role_arn"):
        # Terraform overrides replace the entire backend block, removing repository auth settings.
        (tf_root_in(projection, target) / "zz_ballast_backend_override.tf.json").write_text(
            json.dumps({"terraform": {"backend": {"s3": backend}}}), encoding="utf-8")
    lockfile = root / ".terraform.lock.hcl"
    committed_lock = lockfile.is_file() or lockfile.is_symlink()
    managed = target.get("managed_lockfile") if not committed_lock else None
    needs_lock = has_range or module_range
    if needs_lock and not (committed_lock or managed):
        notices.append({"path": target["root"], "message": "Version ranges have no provider lockfile; review resolved dependencies."})
    if committed_lock:
        try:
            validate_lockfile(lockfile, allowed_prefixes=tuple(f"{r}/hashicorp/" for r in registries),
                              require_hashes=has_range or module_range)
        except ValueError as exc:
            notices.append({"path": target["root"], "message": str(exc)})
        copy(lockfile)
    elif managed:
        validate_managed_lockfile(managed, target)
        if pins_satisfy(managed["providers"], provider_constraints, provider_names):
            dest = tf_root_in(projection, target) / ".terraform.lock.hcl"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(managed["content"].encode("utf-8"))
        else:
            notices.append({"path": target["root"], "message": STALE_PIN_MESSAGE})
    for path, raw in provider_rewrites.items():
        path.write_text(raw, encoding="utf-8")
    if provider_rewrites:
        (tf_root_in(projection, target) / "ballast_provider_session.tf").open("x", encoding="utf-8").write(
            f'variable "{_PROVIDER_POLICY_VAR}" {{\n  type = string\n  ephemeral = true\n  sensitive = true\n  default = null\n}}\n')
    require(not secret_names or ephemeral_supported(target),
            "secret_vars require ephemeral inputs (Terraform >= 1.10 or OpenTofu >= 1.11)")
    for name in secret_names:
        variable = root_variables.get(name, {})
        require(variable.get("ephemeral") is True and variable.get("sensitive") is True and "default" not in variable,
                "Each secret_vars entry requires a sensitive, ephemeral root variable with no default")

    for auto in [*root.glob("terraform.tfvars*"), *root.glob("*.auto.tfvars"), *root.glob("*.auto.tfvars.json")]:
        if auto.name in ("terraform.tfvars", "terraform.tfvars.json") or ".auto.tfvars" in auto.name:
            validate_tfvars(checked_path(base, auto), secret_names)
            copy(auto)
    for name in target["var_files"]:
        path = checked_path(base, root / name)
        validate_tfvars(path, secret_names)
        copy(path)
    (projection / ".ballast-config-warnings.json").write_text(json.dumps(notices), encoding="utf-8")
    return sorted(region_vars)


def validate_tfvars(path: Path, secret_names: set[str]) -> None:
    require(not path.is_symlink() and path.is_file(), "Expected regular variable file")
    import hcl2

    raw = path.read_text(encoding="utf-8")
    doc = json.loads(raw) if path.name.endswith(".json") else hcl2.loads(raw)
    validate_tfvars_document(doc, secret_names)


def validate_tfvars_document(doc: Any, secret_names: set[str]) -> None:
    require(isinstance(doc, dict) and not set(doc).intersection({*secret_names, _PROVIDER_POLICY_VAR}),
            "Variable files may not override secret_vars or Ballast session policy")
    require(not any(str(name).startswith(_BALLAST_ROLE_VAR_PREFIX) for name in doc),
            f"Variable files may not set {_BALLAST_ROLE_VAR_PREFIX}* variables; Ballast passes bound provider roles through them")


def scan_module_file(fpath: Path, modules_resolved: Path, target: dict[str, Any],
                     local_sources: list[str] | None = None, warnings: list[dict[str, str]] | None = None) -> None:
    require(not fpath.is_symlink(), f"Symlink detected in downloaded module: {fpath.name}")
    suffixes = (".tf", ".tf.json", ".tofu", ".tofu.json") if target.get("engine") == "opentofu" else (".tf", ".tf.json")
    if not fpath.name.endswith(suffixes):
        return
    require(fpath.resolve().is_relative_to(modules_resolved), "Downloaded module file escapes module directory")
    raw = fpath.read_text(encoding="utf-8")
    doc = read_config(raw, json_config=fpath.name.endswith(".json"))
    messages: list[str] = []
    inspect_tf_doc(
        doc,
        is_root=False,
        is_remote_module=True,
        target=target,
        allow_import_blocks=False,
        local_module_sources=local_sources,
        allowed_registries=provider_registries(target),
        warnings=messages,
    )
    if warnings is not None:
        name = fpath.relative_to(modules_resolved).as_posix()
        warnings.extend({"path": f".terraform/modules/{name}", "message": message}
                        for message in dict.fromkeys(messages))


def scan_downloaded_modules(tf_root: Path, target: dict[str, Any],
                            warnings: list[dict[str, str]] | None = None) -> None:
    """AST-validate active downloaded .terraform/modules and .terraform.lock.hcl before passing AWS credentials."""
    lockfile = tf_root / ".terraform.lock.hcl"
    if lockfile.is_file():
        try:
            validate_lockfile(lockfile, allowed_prefixes=tuple(f"{r}/hashicorp/" for r in provider_registries(target)),
                              require_hashes=True)
        except ValueError as exc:
            if warnings is not None:
                warnings.append({"path": ".terraform.lock.hcl", "message": str(exc)})

    modules_dir = tf_root / ".terraform" / "modules"
    if not modules_dir.exists():
        return
    checked_path(tf_root, modules_dir)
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
            require(".git" not in cur_dir.relative_to(modules_dir).parts, "Unsafe downloaded local module path")
            for entry_path in sorted(cur_dir.iterdir()):
                if entry_path.is_dir() and not entry_path.is_symlink():
                    continue
                local_sources: list[str] = []
                scan_module_file(entry_path, modules_resolved, target, local_sources, warnings)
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
            scan_module_file(cur_dir / fname, modules_resolved, target, warnings=warnings)


def tf_root_in(base: Path, target: dict[str, Any]) -> Path:
    return base if target["root"] == "." else base / target["root"]


def has_remote_modules(projection: Path, target: dict[str, Any]) -> bool:
    tf_root = tf_root_in(projection, target)
    pending, seen = [tf_root], set()
    while pending:
        directory = pending.pop()
        if directory in seen:
            continue
        seen.add(directory)
        for path in config_files(directory, target):
            doc = read_config(path.read_text(encoding="utf-8"), json_config=path.name.endswith(".json"))
            for block in doc.get("module", []):
                for conf in block.values():
                    source = conf.get("source", "")
                    if not (isinstance(source, str) and source.startswith(("./", "../"))):
                        return True
                    pending.append(checked_path(projection, directory / source))
    # A .terraform directory alone (for example from credential-free provider pinning) does not mean remote
    # modules. Only a downloaded non-local module in the manifest does.
    manifest = tf_root / ".terraform" / "modules" / "modules.json"
    if not manifest.is_file():
        return False
    try:
        entries = json.loads(manifest.read_text(encoding="utf-8")).get("Modules") or []
    except (OSError, ValueError, AttributeError):
        return True  # unreadable manifest: treat as remote so the strict path validates it
    return any(
        isinstance(entry, dict) and entry.get("Key") and entry.get("Source")
        and not str(entry["Source"]).startswith(("./", "../"))
        for entry in entries
    )


def _root_hcl_files(root: Path, target: dict[str, Any]) -> list[Path]:
    return sorted([*root.glob("*.tf"), *(root.glob("*.tofu") if target.get("engine") == "opentofu" else ())])


def _without_encryption(raw: str) -> str:
    import hcl2

    edits = []
    for block in hcl2.parses(raw).find_data("block"):
        if str(block.children[0].children[0]) == "encryption":
            edits.append((block.meta.start_pos, block.meta.end_pos))
    for start, end in sorted(edits, reverse=True):
        raw = raw[:start] + raw[end:]
    return raw


def _encryption_env(root: Path, target: dict[str, Any], passphrase: str) -> str:
    import hcl2

    names = set()
    for path in _root_hcl_files(root, target):
        for cfg in hcl2.loads(path.read_text(encoding="utf-8")).get("terraform", []):
            for enc in cfg.get("encryption", []):
                for entry in enc.get("key_provider", []):
                    names.update(entry.get("pbkdf2", {}))
    require(names and len(passphrase) >= 16 and not any(ord(c) < 32 for c in passphrase),
            "OpenTofu PBKDF2 requires a matching key provider and a passphrase of at least 16 characters")
    quoted = json.dumps(passphrase, ensure_ascii=False).replace("${", "$${").replace("%{", "%%{")
    return "\n".join(f'key_provider "pbkdf2" "{name}" {{ passphrase = {quoted} }}' for name in sorted(names))


@contextlib.contextmanager
def _encryption_stripped(root: Path, target: dict[str, Any]) -> Iterator[None]:
    """OpenTofu cannot parse its encryption block without the passphrase. Credential-free init runs without it."""
    sources: dict[Path, str] = {}
    try:
        if target.get("engine") == "opentofu":
            for path in _root_hcl_files(root, target):
                raw = path.read_text(encoding="utf-8")
                stripped = _without_encryption(raw)
                if raw != stripped:
                    sources[path] = raw
                    path.write_text(stripped, encoding="utf-8")
        yield
    finally:
        for path, raw in sources.items():
            path.write_text(raw, encoding="utf-8")


def pin_managed_lockfile(
    projection: Path, target: dict[str, Any], *, runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> dict[str, Any] | None:
    """Create Ballast's provider pin for a root with no committed lockfile.

    Runs credential-free: ``init -backend=false`` resolves providers, ``providers lock`` records checksums for the
    runner platform. The result is validated like a committed lockfile with checksums required. Returns the lock
    text and its sha256, or None when the configuration needs no providers.
    """
    root = tf_root_in(projection, target)
    lockfile = root / ".terraform.lock.hcl"
    require(not lockfile.exists() and not lockfile.is_symlink(), "A lockfile already exists in the projection")
    try:
        with _encryption_stripped(root, target):
            runner(projection, target, "init", "-backend=false", "-input=false", "-no-color", pass_aws_creds=False)
            runner(projection, target, "providers", "lock", f"-platform={LOCK_PLATFORM}", pass_aws_creds=False)
    except (RuntimeError, subprocess.SubprocessError) as exc:
        raise ValueError("Provider pinning failed") from exc
    finally:
        # Keep only the lockfile. The downloaded providers and module manifest from this pinning init must not
        # leak into the later prepare stage, which runs its own readonly init against the pin.
        work = root / ".terraform"
        if work.is_dir() and not work.is_symlink():
            shutil.rmtree(work)
    if not lockfile.is_file():
        return None
    validate_lockfile(lockfile, allowed_prefixes=_lock_prefixes(target), require_hashes=True)
    content = lockfile.read_bytes().decode("utf-8")
    require(len(content.encode("utf-8")) <= MAX_LOCK_BYTES, "Provider lockfile is too large")
    return {"content": content, "sha256": hashlib.sha256(lockfile.read_bytes()).hexdigest()}


def prepare_dependencies(
    projection: Path, target: dict[str, Any], *, runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> dict[str, Any]:
    root = tf_root_in(projection, target)
    has_remote = has_remote_modules(projection, target)
    lockfile = root / ".terraform.lock.hcl"
    lock_hash = hashlib.sha256(lockfile.read_bytes()).hexdigest() if lockfile.is_file() else None
    if has_remote or lock_hash or os.environ.get("BALLAST_SCOPED_SESSIONS") == "1":
        try:
            with _encryption_stripped(root, target):
                runner(projection, target, "init", "-backend=false", *(["-lockfile=readonly"] if lock_hash else []),
                       "-input=false", "-no-color", pass_aws_creds=False)
        except (RuntimeError, subprocess.SubprocessError) as exc:
            managed = target.get("managed_lockfile")
            if managed and lock_hash == managed["sha256"]:
                # Terraform diagnostics are withheld from this stage, so name the likeliest cause instead.
                raise RuntimeError(
                    "Terraform init failed with the Ballast-managed provider pin. If the repository constraints changed, "
                    "re-pin providers in Ballast.") from exc
            raise
        actual_hash = hashlib.sha256(lockfile.read_bytes()).hexdigest() if lockfile.is_file() else None
        require(lock_hash is None or actual_hash == lock_hash, "Provider lockfile changed during initialization")
        lock_hash = actual_hash
        notices = configuration_warnings(projection)
        previous = len(notices)
        scan_downloaded_modules(root, target, notices)
        if len(notices) > previous:
            unique = {(item["path"], item["message"]): item for item in notices}
            (projection / ".ballast-config-warnings.json").write_text(json.dumps(list(unique.values())), encoding="utf-8")
    evidence = {
        "engine_image": engine_image(target),
        "provider_lock_sha256": lock_hash,
        "modules": [],
    }
    if has_remote:
        module_dir = root / ".terraform" / "modules"
        manifest = json.loads((module_dir / "modules.json").read_text(encoding="utf-8"))
        for entry in manifest["Modules"]:
            source, key = entry.get("Source"), entry.get("Key")
            if not key or not source or source.startswith(("./", "../")):
                continue
            version = entry.get("Version")
            directory = checked_path(module_dir, root / entry["Dir"])
            files = {}
            for path in sorted(directory.rglob("*")):
                require(not path.is_symlink(), "Symlink in downloaded module package")
                if path.is_file() and ".git" not in path.relative_to(directory).parts:
                    files[path.relative_to(directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
            digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
            evidence["modules"].append({"key": key, "source_sha256": hashlib.sha256(source.encode()).hexdigest(), "version": version, "sha256": digest})
        require(evidence["modules"], "Missing remote module resolutions")
        evidence["modules"].sort(key=lambda item: item["key"])
    (projection / ".ballast-dependencies.json").write_text(json.dumps(evidence, sort_keys=True), encoding="utf-8")
    return evidence


def configuration_warnings(projection: Path) -> list[dict[str, str]]:
    path = projection / ".ballast-config-warnings.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


def dependency_evidence(projection: Path) -> dict[str, Any]:
    path = projection / ".ballast-dependencies.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def dependency_digest(evidence: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()


# Terraform images pinned by digest. Each was last pushed before HashiCorp's CI compromise (HCSEC-2026-64, found
# 5 December 2026) and before 25 November 2026, so a moved tag cannot change what Ballast runs. Add a version only after
# checking its push date and digest against a second source.
TERRAFORM_IMAGE_DIGESTS = {
    "1.9.8": "sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd",
    "1.10.5": "sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28",
    "1.11.4": "sha256:5820b87995595425074f881500a037b0ccd41158d0d9b44d78f5f120612f2d3d",
    "1.12.2": "sha256:f5ac787eee9d292b6a3b97d40f04019ce08189d356233fc73d5ec7ef8529cce2",
    "1.13.5": "sha256:6bbb82d575aa7bd4f0a2c6e3a0838ab9590426c08a71d7a2783643f01004d356",
    "1.14.9": "sha256:1d10ec4073f4ddbdf34a28540a3b9250852ab500cb1c53f68c8bd17d82f474d8",
    "1.15.9": "sha256:fd5debae63188975d6febc6aa5bd1a982a588f55e4a4ddb7de28be923f250456",
    "1.16.7": "sha256:c9c77f5b9820832cbc7b88d16df406ac6e75fee5a9077e5437db0c54e5ff33e3",
    "1.17.2": "sha256:6e9c1e647c31a960dc9b59e13272f9111d90010c10b717f77ffb324767660475",
}


def engine_image(target: dict[str, Any], *, image_prefix: str = "hashicorp/terraform",
                 version_field: str = "terraform_version") -> str:
    version = target[version_field]
    if target.get("engine") != "opentofu":
        if image_prefix != "hashicorp/terraform":
            return f"{image_prefix}:{version}"
        digest = TERRAFORM_IMAGE_DIGESTS.get(version)
        require(digest is not None,
                f"Terraform {version} is not a pinned version. Use one of: {', '.join(TERRAFORM_IMAGE_DIGESTS)}")
        return f"{image_prefix}:{version}@{digest}"
    image = os.environ.get("BALLAST_OPENTOFU_IMAGE", "")
    require(re.fullmatch(r"ghcr\.io/opentofu/opentofu:" + re.escape(version) + r"-minimal@sha256:[0-9a-f]{64}", image),
            "Configure BALLAST_OPENTOFU_IMAGE as ghcr.io/opentofu/opentofu:<engine_version>-minimal@sha256:<digest>")
    return image


def run_tf_docker(
    projection: Path,
    target: dict[str, Any],
    *args: str,
    check: bool = True,
    pass_aws_creds: bool = True,
    image_prefix: str = "hashicorp/terraform",
    version_field: str = "terraform_version",
    error_prefix: str = "Terraform",
    runtime_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    workdir = "/source" if target["root"] == "." else f"/source/{target['root']}"
    env_vars = {
        "TF_WORKSPACE": target["workspace"],
        "TF_IN_AUTOMATION": "true",
    }
    image = engine_image(target, image_prefix=image_prefix, version_field=version_field)
    if target.get("engine") == "opentofu":
        error_prefix = "OpenTofu"
    phase_env = runtime_env or {}
    if not pass_aws_creds:
        phase_env = module_fetch_env()
    return run_container(
        image,
        workdir,
        projection,
        *args,
        env_vars=env_vars,
        secret_env_vars=phase_env,
        pass_aws_creds=pass_aws_creds,
        aws_region=target["region"],
        check=check,
        error_prefix=error_prefix,
        # Map AccessDenied to state guidance only for targets that use a separate state role. Otherwise the real
        # Terraform error (for example a provider reading another bucket) must reach the engineer.
        state_access={"account": target.get("state_account_id") or target["account_id"],
                      "bucket": target["state_bucket"], "key": effective_state_key(target),
                      "role": (None if args and args[0] == "apply" else target.get("state_role_arn")) or ""}
        if target.get("state_role_arn") else None,
    )


def var_args(target: dict[str, Any], region_vars: list[str]) -> list[str]:
    args = [f"-var-file={name}" for name in target["var_files"]]
    variables = {v: target["region"] for v in region_vars}
    variables.update(target.get("provider_variables", {}))
    args.extend(f"-var={name}={value}" for name, value in sorted(variables.items()))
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
    prepared = dependency_evidence(projection)
    require(prepared or os.environ.get("BALLAST_SCOPED_SESSIONS") != "1", "Missing credential-free preparation")
    if not prepared and has_remote_modules(projection, target):
        prepared = prepare_dependencies(projection, target, runner=run_fn)
    lock = tf_root / ".terraform.lock.hcl"
    if prepared:
        require(prepared["engine_image"] == engine_image(target), "Prepared engine image changed")
    if prepared.get("provider_lock_sha256"):
        require(lock.is_file() and hashlib.sha256(lock.read_bytes()).hexdigest() == prepared["provider_lock_sha256"],
                "Prepared provider lockfile changed")
    init_args = [
        "init",
        "-input=false",
        "-no-color",
        "-get=false",
        *(["-lockfile=readonly"] if prepared.get("provider_lock_sha256") or lock.is_file() else []),
        *(["-backend-config=backend.hcl"] if (tf_root / "backend.hcl").is_file() else []),
        f"-backend-config=bucket={target['state_bucket']}",
        f"-backend-config=key={target['state_key']}",
        f"-backend-config=region={target.get('state_region') or target['region']}",
    ]
    if target.get("state_role_arn"):
        init_args.append("-backend-config=profile=ballast-state")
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
    engine_cfg.update({key: parsed[key] for key in _PHASE2_FIELDS if key in parsed})
    # Read the parsed target: the runner passes an already-parsed target and the backend a raw payload, and both
    # must produce the same binding. The default prefix is left out so it can't change the binding hash.
    if workspace_key_prefix(parsed) != "env:":
        engine_cfg["workspace_key_prefix"] = workspace_key_prefix(parsed)
    if parsed.get("managed_lockfile"):
        engine_cfg["managed_lockfile"] = parsed["managed_lockfile"]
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
        "engine": unit.identity.engine,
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
    target.update({key: cfg[key] for key in _PHASE2_FIELDS if key in cfg})
    if unit.revision:
        target["revision"] = unit.revision
    if unit.apply_role_arn:
        target["apply_role_arn"] = unit.apply_role_arn
    if unit.target_id:
        target["target_id"] = unit.target_id
    if cfg.get("workspace_key_prefix"):
        target["workspace_key_prefix"] = cfg["workspace_key_prefix"]
    if cfg.get("managed_lockfile"):
        target["managed_lockfile"] = cfg["managed_lockfile"]
    return target


@dataclass(frozen=True)
class HclConsumerScan:
    """Phase 4 consumer resolution for HCL units, before it is shaped into ConsumerResolution."""

    matrix: list[dict[str, Any]]
    covered: frozenset[str]
    unregistered: list[dict[str, Any]]
    affected: tuple[BoundUnit, ...]
    opaque: tuple[OpaqueDependency, ...]
    trust_boundary_violations: tuple[str, ...]


def _repo_path(root: str, name: str) -> str:
    root = _norm_root(root)
    return posixpath.normpath(name if root == "." else posixpath.join(root, name))


def _auto_loaded_var_file(path: str) -> bool:
    """Terraform loads these without -var-file, so they reach every workspace of the root."""
    name = PurePosixPath(path).name
    return name in {"terraform.tfvars", "terraform.tfvars.json"} or name.endswith((".auto.tfvars", ".auto.tfvars.json"))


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
        suffixes = (".tf", ".tf.json", ".tofu", ".tofu.json") if self.engine == "opentofu" else (".tf", ".tf.json")
        for rel in sorted(repo_tree.files):
            posix = PurePosixPath(rel)
            if any(part in _IGNORED_DISCOVERY_DIRS for part in posix.parts):
                continue
            if rel.endswith(suffixes):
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
                        doc = json.loads(raw) if rel.endswith(".json") else (hcl2.loads(raw) if hcl2 else {})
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

                ver_names = (".opentofu-version", ".terraform-version") if self.engine == "opentofu" else (".terraform-version",)
                ver_candidates = [
                    fname if d == "." else f"{d}/{fname}"
                    for fname in ver_names
                ] + [fname for fname in ver_names if d != "."]
                for tf_ver_file in ver_candidates:
                    if tf_ver_file in repo_tree.files:
                        try:
                            ver = repo_tree.read_text(tf_ver_file).strip()
                            if re.fullmatch(r"\d+\.\d+\.\d+", ver):
                                prefills[d]["engine_version"] = ver
                                break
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
                require(k not in flat or flat[k] == v, f"Conflicting engine_config field {k}")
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
        flat["engine"] = self.engine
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

        suffixes = (".tf", ".tofu") if self.engine == "opentofu" else (".tf",)
        tree_files = sorted(repo_tree.files)
        lockfile = posixpath.join(unit_path, ".terraform.lock.hcl").removeprefix("./")
        target = bound_unit_to_target(unit) if isinstance(unit, BoundUnit) else {
            **prefill, "engine": self.engine, "terraform_version": "0.0.0",
        }
        s3_backend_found = False
        prov_issues: list[RuleLocation] = []
        provider_issues: list[RuleLocation] = []
        module_issues: list[RuleLocation] = []
        file_read_issues: list[RuleLocation] = []
        tf_json_files: list[str] = []
        override_files: list[str] = []
        parse_issues: list[RuleLocation] = []
        trust_issues: dict[str, list[RuleLocation]] = {
            "TF_PROVIDER_IDENTITY": [], "TF_REMOTE_STATE": [], "TF_SECRET_VARS": [], "OT_ENCRYPTION": [],
            "TF_EXECUTION_POLICY": [], "TF_SESSION_POLICY": [],
            "OT_RUNTIME_IMAGE": [],
        }
        needs_checksums = False
        requires_lock = False
        required_names: set[str] = set()
        constraints: dict[str, list[str]] = {}
        encryption_blocks = []
        resource_types: set[str] = set()
        root_variables: dict[str, Any] = {}
        pending = [unit_path]
        seen = set()
        import hcl2

        while pending:
            directory = pending.pop()
            if directory in seen:
                continue
            seen.add(directory)
            files = [rel for rel in tree_files if str(PurePosixPath(rel).parent) == directory]
            for rel in files:
                if rel.endswith(tuple(ext + ".json" for ext in suffixes)):
                    tf_json_files.append(rel)
                elif not rel.endswith(suffixes):
                    continue
                if PurePosixPath(rel).stem == "override" or PurePosixPath(rel).stem.endswith("_override"):
                    override_files.append(rel)
                where = RuleLocation(path=rel)
                try:
                    raw = repo_tree.read_text(rel)
                    doc = read_config(raw, json_config=rel.endswith(".json"))
                except Exception:
                    parse_issues.append(where)
                    continue
                for kind in ("resource", "data", "ephemeral"):
                    for block in doc.get(kind, []):
                        resource_types.update(block)
                requires_lock |= any("assume_role" in cfg for block in doc.get("provider", [])
                                     for cfg in block.values() if isinstance(cfg, dict))
                issues: list[str] = []
                try:
                    inspect_tf_doc(doc, is_root=directory == unit_path, is_remote_module=False,
                                   target=target, allow_import_blocks=True, warnings=issues,
                                   allowed_registries=self.allowed_registries)
                except (ValueError, TypeError, KeyError):
                    issues.append("Configuration differs from the runner binding")
                if issues:
                    trust_issues["TF_EXECUTION_POLICY"].append(where)
                reads: list[str] = []
                for func, scope, name in config_file_reads(raw, json_config=rel.endswith(".json"), warnings=reads):
                    location = posixpath.normpath(posixpath.join(unit_path if scope == "root" else directory, name))
                    try:
                        if func == "templatefile":
                            validate_template_content(repo_tree.read_text(location))
                        elif location not in repo_tree.files and func != "fileexists":
                            reads.append("Referenced file is missing")
                    except (OSError, ValueError, RuntimeError):
                        reads.append("Template could not be inspected")
                if reads:
                    file_read_issues.append(where)
                if directory == unit_path:
                    for variables in doc.get("variable", []):
                        root_variables.update(variables)
                for cfg in doc.get("terraform", []):
                    if directory == unit_path and any(set(be) == {"s3"} for be in cfg.get("backend", [])):
                        s3_backend_found = True
                    for enc in cfg.get("encryption", []):
                        if directory == unit_path:
                            encryption_blocks.append(enc)
                        try:
                            validate_encryption(enc, target)
                        except (ValueError, TypeError, KeyError):
                            trust_issues["OT_ENCRYPTION"].append(where)
                    for providers in cfg.get("required_providers", []):
                        for name, entry in providers.items():
                            if not is_allowed_provider_source(name, entry, allowed_registries=self.allowed_registries):
                                provider_issues.append(where)
                            version = entry.get("version") if isinstance(entry, dict) else entry
                            if version is not None:
                                needs_checksums |= not is_exact_version_pin(version)
                                if not is_valid_version_constraint(version):
                                    provider_issues.append(where)
                        for pname, pversion in provider_requirements(providers):
                            required_names.add(pname)
                            if isinstance(pversion, str) and is_valid_version_constraint(pversion):
                                constraints.setdefault(pname, []).append(pversion)
                for block in doc.get("provider", []):
                    for name, cfg in block.items():
                        if name not in _SAFE_PROVIDERS:
                            provider_issues.append(where)
                        elif name in ("aws", "awscc"):
                            for instance in cfg if isinstance(cfg, list) else [cfg]:
                                try:
                                    _validate_aws_provider(name, instance, target, is_root=directory == unit_path, region_vars=None)
                                except (ValueError, TypeError, KeyError):
                                    trust_issues["TF_PROVIDER_IDENTITY"].append(where)
                for block in doc.get("module", []):
                    for cfg in block.values():
                        source = cfg.get("source")
                        version = cfg.get("version")
                        if isinstance(source, str) and source.startswith(("./", "../")):
                            child = posixpath.normpath(posixpath.join(directory, source))
                            if (child == ".." or child.startswith("../")
                                    or not any(str(PurePosixPath(file).parent) == child and file.endswith(suffixes)
                                               for file in tree_files)):
                                module_issues.append(where)
                            else:
                                pending.append(child)
                        elif not module_source_allowed(source, version, target):
                            module_issues.append(where)
                        elif version is not None and not is_exact_version_pin(version):
                            needs_checksums = True
                data_blocks = list(doc.get("data", []))
                for check in doc.get("check", []):
                    for body in check.values():
                        data_blocks.extend(body.get("data", []))
                for kind, blocks in (("data", data_blocks), ("resource", doc.get("resource", [])),
                                     ("ephemeral", doc.get("ephemeral", []))):
                    for block in blocks:
                        for name, instances in block.items():
                            if kind == "data" and name == "terraform_remote_state":
                                try:
                                    validate_remote_state(instances, target)
                                except (ValueError, TypeError, KeyError):
                                    trust_issues["TF_REMOTE_STATE"].append(where)
                            elif not is_allowed_tf_type(name) or any("provisioner" in props for props in instances.values()):
                                prov_issues.append(where)

        requires_lock |= bool(target.get("secret_vars"))
        secret_names = {entry["name"] for entry in target.get("secret_vars", [])}
        variable_files = {
            posixpath.join(unit_path, name).removeprefix("./") for name in target.get("var_files", [])
        }
        variable_files.update(rel for rel in tree_files if str(PurePosixPath(rel).parent) == unit_path
                              and (PurePosixPath(rel).name in {"terraform.tfvars", "terraform.tfvars.json"}
                                   or rel.endswith((".auto.tfvars", ".auto.tfvars.json"))))
        for rel in sorted(variable_files):
            try:
                raw = repo_tree.read_text(rel)
            except (OSError, ValueError):
                parse_issues.append(RuleLocation(path=rel))
                continue
            try:
                validate_tfvars_document(json.loads(raw) if rel.endswith(".json") else hcl2.loads(raw), secret_names)
            except Exception:
                trust_issues["TF_SECRET_VARS" if secret_names else "TF_EXECUTION_POLICY"].append(RuleLocation(path=rel))
        if isinstance(unit, BoundUnit):
            if self.engine == "opentofu":
                try:
                    engine_image(target)
                except ValueError:
                    trust_issues["OT_RUNTIME_IMAGE"].append(RuleLocation(path=unit_path))
            try:
                validate_phase2_binding(target)
            except (ValueError, TypeError, KeyError):
                if secret_entries(target):
                    trust_issues["TF_SECRET_VARS"].append(RuleLocation(path=unit_path))
            try:
                if os.environ.get("BALLAST_SCOPED_SESSIONS") == "1":
                    build_session_policy_bundle(target, config_resource_types=resource_types)
                    if target.get("allowed_assume_roles"):
                        build_session_policy_bundle(target, config_resource_types=resource_types, chained=True)
            except (ValueError, TypeError, KeyError):
                trust_issues["TF_SESSION_POLICY"].append(RuleLocation(path=unit_path))
        managed = target.get("managed_lockfile") if isinstance(unit, BoundUnit) else None
        lock_invalid = False
        stale_pin = False
        if lockfile in repo_tree.files:
            try:
                validate_lock_document(hcl2.loads(repo_tree.read_text(lockfile)),
                                       allowed_prefixes=self.allowed_lock_prefixes,
                                       require_hashes=needs_checksums or requires_lock or self.engine == "opentofu")
            except Exception:
                lock_invalid = True
                provider_issues.append(RuleLocation(path=lockfile))
        elif managed and not pins_satisfy(managed["providers"], constraints, required_names):
            stale_pin = True
            provider_issues.append(RuleLocation(path=lockfile))
        for entry in secret_entries(target):
            if entry["name"] == "TF_ENCRYPTION":
                continue
            variable = root_variables.get(entry["name"], {})
            if (not ephemeral_supported(target) or variable.get("ephemeral") is not True
                    or variable.get("sensitive") is not True or "default" in variable):
                trust_issues["TF_SECRET_VARS"].append(RuleLocation(path=unit_path))

        rules: list[CompatibilityRule] = [
            CompatibilityRule(
                rule_id="TF_S3_BACKEND",
                category="backend",
                severity="blocker",
                status="pass" if s3_backend_found else "fail",
                title="S3 backend configured",
                message="Root module declares an S3 backend."
                if s3_backend_found
                else "No S3 backend block found in root module.",
                fix_hint='Configure a terraform { backend "s3" { ... } } block in the root module.',
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_NO_PROVISIONERS",
                category="security",
                severity="warning",
                status="warn" if prov_issues else "pass",
                title="No provisioners or unsafe data sources",
                message="Provisioners or non-allow-listed resources/data sources detected."
                if prov_issues
                else "No provisioners or disallowed data sources detected.",
                fix_hint="Review provisioners and provider or data-source behavior as part of repository CI.",
                locations=tuple(prov_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_PROVIDERS_PINNED",
                category="dependencies",
                severity="warning",
                status="warn" if provider_issues or lockfile not in repo_tree.files else "pass",
                title="Provider sources and lockfile",
                message=(
                    STALE_PIN_MESSAGE
                    if stale_pin
                    else "Custom provider source, provider version constraint or lockfile needs review."
                )
                if provider_issues
                else (
                    "Providers are locked." if lockfile in repo_tree.files
                    else pinned_message(managed["providers"]) if managed
                    else MISSING_LOCK_MESSAGE
                ),
                fix_hint=(
                    "Re-pin providers on the target in Ballast, or commit .terraform.lock.hcl."
                    if stale_pin
                    else "Review provider sources and commit a valid .terraform.lock.hcl."
                ) if provider_issues else (
                    "Keep provider versions reproducible with .terraform.lock.hcl." if lockfile in repo_tree.files
                    else "Optional: commit .terraform.lock.hcl so the repository's own CI uses the same providers as Ballast."
                ),
                locations=tuple(provider_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_MODULE_SOURCES",
                category="dependencies",
                severity="warning",
                status="warn" if module_issues else "pass",
                title="Pinned module sources",
                message="Unpinned or escaping module source detected."
                if module_issues
                else "All local and registry module sources are pinned.",
                fix_hint="Keep local modules inside the checkout. Pin remote sources for reproducible runs.",
                locations=tuple(module_issues),
                affects_capabilities=all_caps,
            ),
            CompatibilityRule(
                rule_id="TF_FILE_READS_INTERNAL",
                category="security",
                severity="warning",
                status="warn" if file_read_issues else "pass",
                title="Repository-internal file reads",
                message="Some file or template reads could not be resolved statically."
                if file_read_issues
                else "All static file references stay within the repository.",
                fix_hint="Keep assets inside the checkout. Review dynamic file access against the repository CI setup.",
                locations=tuple(file_read_issues),
                affects_capabilities=all_caps,
            ),
        ]
        # These rules depend on binding values (allow-lists, secret refs). Before a binding exists they mean
        # "needs input", not "repository blocked"; once bound they are hard blockers, and the runner enforces
        # the same checks during projection regardless.
        advisory = {"TF_PROVIDER_IDENTITY", "TF_REMOTE_STATE", "TF_SESSION_POLICY", "TF_EXECUTION_POLICY", "OT_ENCRYPTION"}
        is_bound = isinstance(unit, BoundUnit)
        for rule_id, title, hint in [
            ("TF_PROVIDER_IDENTITY", "Allow-listed provider identity",
             "Set allowed_regions, allowed_assume_roles, allowed_assume_role_accounts, and provider_variables."),
            ("TF_REMOTE_STATE", "Allow-listed S3 remote state",
             "Set remote_state_keys to exact bucket/key entries and use an S3 remote state with literal values."),
            ("TF_SECRET_VARS", "Runner-only secret inputs",
             "Set secret_vars and BALLAST_APPROVED_SECRET_PREFIXES, and declare sensitive ephemeral variables."),
            ("OT_ENCRYPTION", "OpenTofu encryption key provider",
             "Set encryption_kms_key_arn or encryption_passphrase_secret_ref and BALLAST_APPROVED_SECRET_PREFIXES."),
            ("TF_EXECUTION_POLICY", "Runner configuration policy",
             "Use supported HCL settings and match the state_bucket, state_key, region and provider allow-list binding fields."),
            ("TF_SESSION_POLICY", "Bounded runner session policy",
             "Check secret_vars against BALLAST_APPROVED_SECRET_PREFIXES and reduce allowed_regions, allowed_assume_roles or remote_state_keys to fit the 2048-character STS limit."),
            ("OT_RUNTIME_IMAGE", "Digest-pinned OpenTofu image",
             "Set BALLAST_OPENTOFU_IMAGE to ghcr.io/opentofu/opentofu:<engine_version>-minimal@sha256:<digest>."),
        ]:
            if rule_id.startswith("OT_") and self.engine != "opentofu" and not trust_issues[rule_id]:
                continue
            locations = trust_issues[rule_id]
            status = "fail" if locations else "pass"
            if locations and (rule_id in advisory or (rule_id == "TF_SECRET_VARS" and not is_bound)):
                status = "warn"
            rules.append(CompatibilityRule(
                rule_id=rule_id, category="security",
                severity="blocker" if status != "warn" else "warning", status=status,
                title=title, message=hint if locations else title + " verified.", fix_hint=hint,
                locations=tuple(locations), affects_capabilities=all_caps,
            ))
        if self.engine == "opentofu":
            for kind in ("state", "plan"):
                valid = False
                if len(encryption_blocks) == 1:
                    enc = encryption_blocks[0]
                    configs = enc.get(kind, [])
                    if len(configs) == 1 and configs[0].get("enforced") is True:
                        try:
                            validate_encryption(enc, target, targets=(kind,))
                        except (ValueError, TypeError, KeyError):
                            pass
                        else:
                            valid = True
                required = requires_encryption(target)
                rules.append(CompatibilityRule(
                    rule_id=f"OT_{kind.upper()}_ENCRYPTION", category="security",
                    severity="blocker" if required else "warning",
                    status="pass" if valid or not required else "fail",
                    title=f"OpenTofu {kind} encryption",
                    message=f"{kind.capitalize()} encryption is " + (
                        "configured and enforced." if valid else
                        "missing or invalid." if required else "optional for this binding."
                    ),
                    fix_hint=f"Configure a pinned AES-GCM {kind} method with enforced = true.",
                    affects_capabilities=all_caps,
                ))
        if parse_issues:
            rules.append(CompatibilityRule(
                rule_id="TF_CONFIG_READABLE", category="security", severity="blocker", status="fail",
                title="Configuration must be readable", message="Configuration could not be read or parsed.",
                fix_hint="Provide the committed HCL files for validation.", locations=tuple(parse_issues),
                affects_capabilities=all_caps,
            ))
        if tf_json_files or override_files:
            rules.append(
                CompatibilityRule(
                    rule_id="TF_PLAIN_HCL_ONLY",
                    category="security",
                    severity="warning",
                    status="warn",
                    title="JSON or override configuration",
                    message="Found JSON or override files that Terraform loads.",
                    fix_hint="Review Terraform configuration precedence in the repository CI.",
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
            res = scan_pr_security_full(base_rev, head_rev, repo_dir=repo_dir, allow_version_ranges=True,
                                        allowed_registries=self.allowed_registries)
        else:
            res = run_git_static_check(
                base_rev,
                head_rev,
                allowed_roots=[unit.identity.path],
                repo_dir=repo_dir,
                protect_adoption=protect_adoption,
                allow_version_ranges=True,
                allowed_registries=self.allowed_registries,
            )
        return StaticCheckResult(
            errors=tuple(res.get("errors") or ()),
            warnings=tuple(res.get("warnings") or ()),
            changed_paths=tuple(res.get("changed_paths") or changed_paths),
        )

    def scan_consumers(
        self,
        repo_dir: Path,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        registered_units: list[BoundUnit],
    ) -> HclConsumerScan:
        """Resolve every onboarded unit whose dependency closure includes a changed path.

        Units are root x workspace x var files x account. A code change reaches every unit that
        shares the root. A change to a non-auto-loaded var file reaches only the units that list it.
        Affected roots that are not onboarded are returned as unregistered consumers.
        """
        changed = [p for p in changed_paths if p]
        listed: dict[str, list[BoundUnit]] = {}
        for unit in registered_units:
            for name in unit.engine_config.get("var_files") or ():
                listed.setdefault(_repo_path(unit.identity.path, str(name)), []).append(unit)
        var_changes = [p for p in changed if p in listed and not _auto_loaded_var_file(p)]
        code_changes = [p for p in changed if p not in var_changes]
        registered_paths = tuple(dict.fromkeys(u.identity.path for u in registered_units))
        fallback_keys = {
            u.identity.path: u.engine_config.get("state_key", "")
            for u in registered_units if u.engine_config.get("state_key")
        }
        suffixes = (".tf", ".tf.json", ".tofu", ".tofu.json") if self.engine == "opentofu" else (".tf", ".tf.json")
        unregistered: list[dict[str, Any]] = []
        warnings: list[tuple[str, str]] = []
        try:
            matrix, covered = adoption_coverage(
                repo_dir,
                base_rev,
                head_rev,
                registered_paths,
                code_changes,
                fallback_keys=fallback_keys or None,
                allow_version_ranges=True,
                allowed_registries=self.allowed_registries,
                file_suffixes=suffixes,
                unregistered_out=unregistered,
                warnings_out=warnings,
            )
        except ValueError as exc:
            message = str(exc)
            trust = message.startswith(("Terraform backend or provider", "Terraform remote module"))
            return HclConsumerScan(
                matrix=[], covered=frozenset(), unregistered=[], affected=(),
                opaque=() if trust else (OpaqueDependency("*", "", message),),
                trust_boundary_violations=(message,) if trust else (),
            )
        hit_roots = {str(row["root_dir"]) for row in matrix}
        affected_ids = {id(u) for u in registered_units if _norm_root(u.identity.path) in {_norm_root(r) for r in hit_roots}}
        for path in var_changes:
            affected_ids.update(id(u) for u in listed[path])
        return HclConsumerScan(
            matrix=matrix,
            covered=frozenset(covered),
            unregistered=unregistered,
            affected=tuple(u for u in registered_units if id(u) in affected_ids),
            opaque=tuple(OpaqueDependency(root, "", message) for root, message in warnings),
            trust_boundary_violations=(),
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
        scan = self.scan_consumers(repo_tree.local_dir, base_rev, head_rev, changed_paths, registered_units)
        affected_roots = tuple(dict.fromkeys(u.identity.path for u in scan.affected))
        return ConsumerResolution(
            affected_registered=scan.affected,
            affected_unregistered=tuple(
                UnregisteredConsumer(self.engine, str(u["path"]), str(u["howto"]), tuple(u["shared_paths"]))
                for u in scan.unregistered
            ),
            opaque_dependencies=scan.opaque,
            shared_path_consumers={p: affected_roots for p in changed_paths if p},
            trust_boundary_violations=scan.trust_boundary_violations,
            scoped_paths=scan.covered,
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
            return build_session_policy_bundle(target, state_resource_types=state_resource_types,
                                               include_secrets=os.environ.get("BALLAST_SCOPED_SESSIONS") != "1")[0]
        raise ValueError("HCL apply session policy requires the gated plan operations and validated backend.")

    def prepare(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> dict[str, Any]:
        require(not ctx.aws_credentials_active, "prepare() must run before AWS credentials are active.")
        target = bound_unit_to_target(unit)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        pin = bool(ctx.metadata.get("pin_managed_lock"))
        runner = self._runner_from_ctx(ctx)
        region_vars = copy_config(
            ctx.repo_dir,
            projection,
            target,
            allow_import_blocks=revision.allow_import_blocks,
        )
        pinned = None
        if pin and not (tf_root_in(projection, target) / ".terraform.lock.hcl").exists():
            pinned = pin_managed_lockfile(projection, target, runner=runner)
        evidence = prepare_dependencies(projection, target, runner=runner)
        return {"projection": str(projection), "region_vars": region_vars, "dependencies": evidence,
                "managed_lockfile": pinned, "warnings": configuration_warnings(projection)}

    def _runner_from_ctx(self, ctx: ExecutionContext) -> Callable[..., subprocess.CompletedProcess[bytes]]:
        run_fn = ctx.metadata.get("tf_runner") or run_tf_docker
        if not ctx.aws_credentials_active:
            return run_fn
        scoped = os.environ.get("BALLAST_SCOPED_SESSIONS") == "1"
        state_types: set[str] = set()
        config_types: dict[Path, set[str]] = {}
        sessions: dict[str, dict[str, str]] = {}
        secrets: dict[str, str] | None = None

        def run(projection: Path, target: dict[str, Any], *args: str, **kwargs: Any):
            nonlocal secrets
            if not kwargs.get("pass_aws_creds", True):
                return run_fn(projection, target, *args, **kwargs)
            root = tf_root_in(projection, target)
            apply = args[0] == "apply"
            provider_env = write_provider_overrides(root, target, apply=apply, scoped=scoped)
            runtime_env = dict(provider_env)
            types = set()
            if scoped:
                if projection not in config_types:
                    config_types[projection] = extract_config_resource_types(root)
                    manifest = root / ".terraform" / "modules" / "modules.json"
                    if manifest.is_file():
                        for entry in json.loads(manifest.read_text(encoding="utf-8"))["Modules"]:
                            if entry.get("Key"):
                                config_types[projection].update(extract_config_resource_types(root / entry["Dir"]))
                types = config_types[projection] | state_types
                if not apply:
                    policy, _ = build_session_policy_bundle(target, state_resource_types=types, include_secrets=False)
                    key = json.dumps(policy, sort_keys=True)
                    if key not in sessions:
                        sessions[key] = assume_plan_session(target, policy)
                    runtime_env.update(sessions[key])
            elif ctx.metadata.get("restore_apply") and not apply and (args[0] in ("plan", "show") or target.get("state_role_arn")):
                if "role" not in sessions:
                    sessions["role"] = assume_plan_session(target, None)
                runtime_env.update(sessions["role"])
            if secret_entries(target) and (target.get("encryption_passphrase_secret_ref") or args[0] in ("plan", "apply")):
                if secrets is None:
                    policy = build_session_policy_bundle(target)[0] if scoped else None
                    secrets, versions = fetch_secret_env(target, policy)
                    ctx.metadata["secret_versions"] = versions
                if "TF_ENCRYPTION" in secrets:
                    runtime_env["TF_ENCRYPTION"] = _encryption_env(root, target, secrets["TF_ENCRYPTION"])
            if args[0] in ("plan", "apply"):
                runtime_env.update({key: value for key, value in (secrets or {}).items() if key.startswith("TF_VAR_")})
                if (root / "ballast_provider_session.tf").is_file():
                    if apply:
                        chained = build_apply_session_policy(
                            target, ctx.metadata["reviewed_operations"], state_resource_types=types, chained=True)
                    else:
                        chained, _ = build_session_policy_bundle(
                            target, state_resource_types=types, include_secrets=False, chained=True)
                    if chained is not None:
                        runtime_env[f"TF_VAR_{_PROVIDER_POLICY_VAR}"] = json.dumps(chained, separators=(",", ":"))
            state_profile = projection / ".ballast-state-config"
            state_role = None if apply else target.get("state_role_arn")
            has_state_role = target.get("state_role_arn")
            if has_state_role:
                require(state_role or apply, "Bind state_role_arn for read-only state access")
                runtime_env.update(AWS_CONFIG_FILE="/source/.ballast-state-config", AWS_SDK_LOAD_CONFIG="1")
                # Saved plans retain this reader profile. Apply uses the repository
                # session directly through the AWS environment provider.
                # A saved plan explicitly selects ballast-state, so the SDK cannot fall back to
                # its environment provider. credential_source alone requires role_arn.
                # A process returns the *current* session without persisting credentials.
                environment_process = r'printf "{\"Version\":1,\"AccessKeyId\":\"%s\",\"SecretAccessKey\":\"%s\",\"SessionToken\":\"%s\"}" "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" "$AWS_SESSION_TOKEN"'
                state_profile.write_text(
                    (f"[profile ballast-state]\nrole_arn = {state_role}\ncredential_source = Environment\n"
                     "duration_seconds = 3600\n" if state_role else
                     f"[profile ballast-state]\ncredential_process = /bin/sh -c '{environment_process}'\n"), encoding="utf-8")
            try:
                result = run_fn(projection, target, *args, **({"runtime_env": runtime_env} if runtime_env else {}), **kwargs)
            finally:
                if has_state_role:
                    state_profile.unlink(missing_ok=True)
            if scoped and args[:2] == ("state", "pull") and result.returncode == 0:
                state_types.update(extract_state_resource_types(json.loads(result.stdout)))
            return result

        return run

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
        runner(projection, target, "plan", "-input=false", "-lock=false", "-no-color", *var_args(target, region_vars), "-out=.ballast-verify.tfplan")
        planned = json.loads(runner(projection, target, "show", "-json", ".ballast-verify.tfplan").stdout)
        actions = [x["change"]["actions"] for x in planned.get("resource_changes", []) if x.get("mode") == "managed"]
        require(any(a != ["create"] for a in actions), "Plan contains no existing managed resource; review the target identity")
        require(not planned.get("errored") and planned.get("complete") is not False, "Onboarding plan is incomplete")
        require(check_state(projection, target, runner=runner) == (lineage, serial),
                "State changed during onboarding verification")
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
            "-out=.ballast-drift.tfplan",
            check=False,
        )
        if plan_res.returncode not in (0, 2):
            raise RuntimeError(plan_res.stderr.decode("utf-8", errors="replace")[:1500])
        state_after = json.loads(runner(projection, target, "state", "pull").stdout)
        require(
            state_after.get("lineage") == lineage_before and state_after.get("serial") == serial_before,
            "Terraform state changed during drift scan.",
        )
        raw_plan = json.loads(runner(projection, target, "show", "-json", ".ballast-drift.tfplan").stdout)
        ctx.metadata["last_raw_plan"] = raw_plan
        # Identifiers only; the redacted plan drops prior_state, so the runner reports this through meta.json.
        ctx.metadata["managed_inventory"] = build_managed_inventory(state_after)
        state = StateSnapshot(
            commit_sha=ctx.metadata.get("commit_sha") or unit.revision or None,
            lineage=lineage_before,
            serial=serial_before,
        )
        return terraform_plan_to_changeset(raw_plan, unit=unit.identity, provider_roles=target.get("provider_roles"), state=state, mode="drift")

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

        plan_file = "restore.tfplan" if revision.mode == "restore" else ".ballast-pr.tfplan"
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
            unit=unit.identity, provider_roles=target.get("provider_roles"),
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
                    metadata={"dependencies": dependency_evidence(projection),
                              "secret_versions": ctx.metadata.get("secret_versions", {})},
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
                "-out=.ballast-base.tfplan",
            )
            base_lin_after, base_ser_after = check_state(base_proj, target, runner=runner)
            require((base_lin_after, base_ser_after) == (lineage, serial), "Terraform state changed during baseline plan.")
            raw_base = json.loads(runner(base_proj, target, "show", "-json", ".ballast-base.tfplan").stdout)
            ctx.metadata["last_raw_baseline"] = raw_base
            baseline_cs = terraform_plan_to_changeset(
                raw_base,
                unit=unit.identity, provider_roles=target.get("provider_roles"),
                state=StateSnapshot(commit_sha=revision.baseline_commit_sha, lineage=base_lin, serial=base_ser),
                mode="preview",
            )

        return PreviewResult(changeset=cs, artifact=artifact, baseline_changeset=baseline_cs)

    def apply_reviewed(self, unit: BoundUnit, artifact: ReviewedArtifact, ctx: ExecutionContext) -> ApplyResult:
        require(ctx.aws_credentials_active, "apply_reviewed() requires active AWS credentials.")
        require(artifact.engine == unit.identity.engine and artifact.unit == unit.identity
                and artifact.artifact_kind == "tfplan_binary", "Reviewed plan does not match the bound unit")
        require(artifact.local_path is not None and artifact.local_path.is_file(), "Reviewed plan artifact missing.")
        target = bound_unit_to_target(unit)
        runner = self._runner_from_ctx(ctx)
        projection = Path(ctx.metadata.get("projection") or (ctx.work_dir / "projection"))
        region_vars = list(ctx.metadata.get("region_vars") or [])
        if not dependency_evidence(projection) and has_remote_modules(projection, target):
            prepare_dependencies(projection, target, runner=runner)
        actual_dependencies = dependency_evidence(projection)
        reviewed_dependencies = artifact.metadata.get("dependency_digest")
        if reviewed_dependencies or actual_dependencies or artifact.metadata.get("dependencies"):
            reviewed_dependencies = reviewed_dependencies or (
                dependency_digest(artifact.metadata["dependencies"]) if artifact.metadata.get("dependencies") else None)
            require(reviewed_dependencies == dependency_digest(actual_dependencies),
                    "Module or provider resolution changed after review")
        check_saved_plan_encryption(artifact.local_path, target)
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
        runner(projection, target, "plan", "-input=false", "-lock=false", "-no-color", *var_args(target, region_vars), *target_flags, "-out=fresh.tfplan")
        secret_versions = ctx.metadata.get("secret_versions", {})
        if secret_entries(target):
            reviewed_secrets = artifact.metadata.get("secret_version_digest") or (
                dependency_digest(artifact.metadata["secret_versions"]) if artifact.metadata.get("secret_versions") else None)
            require(secret_versions and reviewed_secrets == dependency_digest(secret_versions),
                    "A secret version changed after review; prepare a new restore plan")
        rev_raw = json.loads(runner(projection, target, "show", "-json", "restore.tfplan").stdout)
        fresh_raw = json.loads(runner(projection, target, "show", "-json", "fresh.tfplan").stdout)
        rev_cs = terraform_plan_to_changeset(rev_raw, unit=unit.identity, provider_roles=target.get("provider_roles"), state=artifact.state, mode="restore_plan", targeted=bool(target_flags))
        fresh_cs = terraform_plan_to_changeset(fresh_raw, unit=unit.identity, provider_roles=target.get("provider_roles"), state=artifact.state, mode="restore_plan", targeted=bool(target_flags))
        require(not artifact.changeset_signature or artifact.changeset_signature == rev_cs.signature(),
                "Reviewed change-set signature mismatch")
        require(rev_cs.signature() == fresh_cs.signature(), "Terraform plan changed after review. Prepare a new restore plan.")
        operations = reviewed_operations(rev_cs.resource_changes)
        if "reviewed_operations" in artifact.metadata or os.environ.get("BALLAST_SCOPED_SESSIONS") == "1":
            require(operations == artifact.metadata.get("reviewed_operations"),
                    "The scoped apply policy does not match the reviewed plan operations.")
        ctx.metadata["reviewed_operations"] = operations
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
        target_flags = list(ctx.metadata.get("target_flags") or [])
        runner(projection, target, "plan", "-input=false", "-lock=false", "-no-color", *var_args(target, region_vars), *target_flags, "-out=verification.tfplan")
        require(check_state(projection, target, runner=runner) == (lineage, serial),
                "State changed during restore verification")
        raw_plan = json.loads(runner(projection, target, "show", "-json", "verification.tfplan").stdout)
        ctx.metadata["last_raw_plan"] = raw_plan
        cs = terraform_plan_to_changeset(
            raw_plan,
            unit=unit.identity, provider_roles=target.get("provider_roles"),
            state=StateSnapshot(commit_sha=pre_state.commit_sha, lineage=lineage, serial=serial),
            mode="verify",
            targeted=bool(target_flags),
        )
        # -target makes complete=false normal, but is not proof that each
        # selected instance was checked. Deferred instances can be absent from
        # resource_changes entirely. Require positive, known no-op evidence.
        deferred = {entry.get("resource_change", {}).get("address")
                    for entry in raw_plan.get("deferred_changes") or []}
        for address in expected_addresses if target_flags else ():
            rows = [row for row in cs.resource_changes if row.address == address]
            require(address not in deferred and len(rows) == 1,
                    f"Verification did not check selected resource: {address}")
            row = rows[0]
            require(row.actions == ("no-op",) and not row.has_effective_operation
                    and not row.instance_disambiguator
                    and isinstance(row.before, dict) and row.before == row.after
                    and not row.after_unknown_paths,
                    f"Verification still sees drift or changes on: {address}")
        return cs
