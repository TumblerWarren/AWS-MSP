"""The one serializer from an onboarded target record to the binding payload the central runner loads.

Verification, drift scans, restore and the PR gate matrix all dispatch the payload this module builds. The runner
validates it with the adapter that owns the engine (``bound_unit_from_payload``), so no entry point can drop native
fields such as a Pulumi backend or Terragrunt versions by serializing through another engine's shape.
"""

from __future__ import annotations

from typing import Any, Mapping

HCL_ENGINES = frozenset({"terraform", "opentofu"})
DEFAULT_TERRAFORM_VERSION = "1.10.5"

# Optional record fields copied verbatim into a dispatched HCL payload.
_HCL_DISPATCH_FIELDS = (
    "engine", "engine_config", "environment", "allowed_regions", "allowed_assume_roles", "allowed_assume_role_accounts",
    "provider_variables", "remote_state_keys", "secret_vars", "encryption_kms_key_arn", "encryption_passphrase_secret_ref",
    "managed_lockfile", "provider_roles",
)


def engine_of(target: Mapping[str, Any]) -> str:
    return str(target.get("engine") or "terraform").strip().lower()


def _native(target: Mapping[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "engine": engine_of(target), "engine_config": target.get("engine_config") or {},
        "repo": target["repo"], "branch": target["branch"], "revision": target["revision"], "path": target["root_dir"],
        "environment": target["environment"], "account_id": target["account_id"], "region": target["region"],
        "plan_role_arn": target["plan_role_arn"], "runner": "central",
    }
    if target.get("apply_role_arn"):
        payload["apply_role_arn"] = target["apply_role_arn"]
    return payload


def _hcl_state(target: Mapping[str, Any]) -> tuple[str, str]:
    bucket, _, key = str(target.get("state_locator") or "").removeprefix("s3://").partition("/")
    return bucket, key


def _hcl_verification(target: Mapping[str, Any], default_terraform_version: str) -> dict[str, Any]:
    bucket, key = _hcl_state(target)
    payload: dict[str, Any] = {
        "repo": target["repo"], "revision": target["revision"], "root": target["root_dir"],
        "workspace": target["workspace"], "account_id": target["account_id"], "region": target["region"],
        "state_bucket": bucket, "state_key": key, "var_files": target["variable_files"],
        "plan_role_arn": target["plan_role_arn"],
        "terraform_version": target.get("terraform_version") or default_terraform_version,
    }
    # Keep the legacy receipt shape for Terraform runs already in flight.
    if target.get("engine") and (target["engine"] != "terraform" or target.get("engine_config")):
        payload["engine"] = target["engine"]
        payload["engine_config"] = target.get("engine_config") or {}
    prefix = (target.get("workspace_key_prefix") or "").strip()
    if prefix and prefix != "env:":
        payload["workspace_key_prefix"] = prefix
    # Verify access reuses the current pin. A re-pin sends none, so the worker creates a fresh one.
    if target.get("managed_lockfile") and not target.get("verification_repin"):
        payload["managed_lockfile"] = target["managed_lockfile"]
    return payload


def _hcl_dispatch(target: Mapping[str, Any], default_terraform_version: str) -> dict[str, Any]:
    bucket, key = _hcl_state(target)
    payload: dict[str, Any] = {
        "target_id": target.get("id"), "repo": target["repo"], "branch": target.get("branch") or "main",
        "revision": target.get("revision") or "", "root": target["root_dir"],
        "workspace": target.get("workspace") or "default", "account_id": target["account_id"],
        "region": target["region"], "state_bucket": bucket, "state_key": key,
        "var_files": target.get("variable_files") or [], "plan_role_arn": target.get("plan_role_arn") or "",
        "terraform_version": target.get("terraform_version") or default_terraform_version,
    }
    prefix = str(target.get("workspace_key_prefix") or "").strip()
    if prefix and prefix != "env:":
        payload["workspace_key_prefix"] = prefix
    if target.get("apply_role_arn"):
        payload["apply_role_arn"] = target["apply_role_arn"]
    for field in _HCL_DISPATCH_FIELDS:
        if field in target and (field != "managed_lockfile" or target[field]):
            payload[field] = target[field]
    return payload


def serialize_target(
    target: Mapping[str, Any], default_terraform_version: str = DEFAULT_TERRAFORM_VERSION, *, dispatch: bool = True,
) -> dict[str, Any]:
    """Serialize an onboarded target record. ``dispatch`` adds the target id carried by scans, restores and PR gates."""
    if target.get("pr_group", "repo") not in {"repo", "root"}:
        raise ValueError("Invalid target pr_group")
    # PR grouping is repository orchestration metadata, never part of the hashed binding.
    state = {k: target[k] for k in ("state_region", "state_account_id", "state_role_arn") if target.get(k)}
    if engine_of(target) not in HCL_ENGINES:
        payload = _native(target)
        if dispatch:
            payload["target_id"] = target.get("id")
        return {**payload, **state}
    if dispatch:
        return {**_hcl_dispatch(target, default_terraform_version), **state}
    return {**_hcl_verification(target, default_terraform_version), **state}
