"""Set the Actions variables an IaC repository needs, from the approved binding only.

Ballast writes repository Actions variables (never secrets) after the engineer approves a binding. Every value comes
from the approved binding or from the pinned image table in code. An existing variable that holds a different
value is never overwritten, unless Ballast wrote that exact value earlier and nobody changed it since, or it is
the known pre-rename hub plan role. Migration removes MSP_* variables, never secrets or customer apply identities.
A conflict is shown to the engineer for other existing values.
"""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from ..config import Settings
from ..store import Store
from .engine_images import IMAGE_VARIABLES, pinned_image, required_images
from .github_client import GitHubClient, GitHubError

logger = logging.getLogger(__name__)

PLAN_ROLE = "AWS_CI_PLAN_ROLE_ARN"
PLAN_ROLES = "BALLAST_APPROVED_PLAN_ROLES"
APPLY_ROLES = "BALLAST_APPROVED_APPLY_ROLES"
SECRET_PREFIXES = "BALLAST_APPROVED_SECRET_PREFIXES"
#: The only variables Ballast writes. Secrets are never written.
MANAGED_VARIABLES = (PLAN_ROLE, PLAN_ROLES, APPLY_ROLES, SECRET_PREFIXES, *IMAGE_VARIABLES)

HUB_PLAN_ROLE = "ballast-ci-plan-readonly"
_ROLE_ARN = re.compile(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+")
_ACTIVE = frozenset({"approved", "verified", "verification_failed", "verifying"})
_WRITE_ERRORS = {
    401: "The GitHub token was rejected.",
    403: "The GitHub token cannot write Actions variables in this repository. Grant it Variables: read and write.",
    404: "The repository was not found, or the token cannot see its Actions variables.",
    409: "GitHub reported a conflict. Retry.",
    422: "GitHub rejected the variable name or value.",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _config(target: dict[str, Any]) -> dict[str, Any]:
    value = target.get("engine_config")
    return value if isinstance(value, dict) else {}


def provider_roles(target: dict[str, Any]) -> dict[str, dict[str, Any]]:
    roles = _config(target).get("provider_roles") or target.get("provider_roles") or {}
    return {key: role for key, role in roles.items() if isinstance(role, dict)} if isinstance(roles, dict) else {}


def hub_plan_role(settings: Settings, targets: list[dict[str, Any]]) -> str:
    """The hub plan role ARN, or "" when neither the hub account nor a hub-role binding is known."""
    account = (settings.hub_account_id or os.environ.get("BALLAST_HUB_ACCOUNT_ID", "")).strip()
    if account:
        return f"arn:aws:iam::{account}:role/{HUB_PLAN_ROLE}"
    for target in targets:
        for arn in (target.get("plan_role_arn"), *(r.get("plan_role_arn") for r in provider_roles(target).values())):
            if isinstance(arn, str) and arn.endswith(f":role/{HUB_PLAN_ROLE}") and _ROLE_ARN.fullmatch(arn):
                return arn
    return ""


def _valid_roles(values) -> set[str]:
    return {value for value in values if isinstance(value, str) and _ROLE_ARN.fullmatch(value)}


def plan_roles(targets: list[dict[str, Any]], hub: str) -> set[str]:
    roles = _valid_roles([hub, *(t.get("plan_role_arn") for t in targets),
                          *(r.get("plan_role_arn") for t in targets for r in provider_roles(t).values())])
    return roles


def apply_roles(targets: list[dict[str, Any]]) -> set[str]:
    return _valid_roles([*(t.get("apply_role_arn") for t in targets),
                         *(r.get("apply_role_arn") for t in targets for r in provider_roles(t).values())])


def secret_prefixes(targets: list[dict[str, Any]]) -> set[str]:
    """The per-repository SSM namespace for every passphrase or secret reference the bindings use.

    Binding approval already refuses SSM references outside /ballast/iac-secrets/<owner>/<repo>/, so the prefix is
    that namespace, never anything wider.
    """
    prefixes: set[str] = set()
    for target in targets:
        config = _config(target)
        refs: list[Any] = [config.get("passphrase_secret_ref"), config.get("encryption_passphrase_secret_ref")]
        entries = config.get("secret_vars")
        if isinstance(entries, list):
            refs += [entry.get("ref") for entry in entries if isinstance(entry, dict)]
        var_refs = config.get("secret_var_refs")
        if isinstance(var_refs, dict):
            refs += list(var_refs.values())
        namespace = f"/ballast/iac-secrets/{str(target.get('repo', '')).lower()}/"
        for ref in refs:
            if isinstance(ref, str) and ref.removeprefix("ssm:").startswith(namespace):
                prefixes.add(f"ssm:{namespace}")
    return prefixes


def active_targets(store: Store, repo: str) -> list[dict[str, Any]]:
    return [t for t in store.list_targets() if str(t.get("repo", "")).lower() == repo.lower() and t.get("status") in _ACTIVE]


def desired_variables(settings: Settings, targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Variables the repository needs, derived only from the approved bindings and the pinned image table.

    An entry without a ``value`` cannot be derived. ``message`` then says what the engineer must provide.
    """
    wanted: list[dict[str, Any]] = []
    hub = hub_plan_role(settings, targets)
    if hub:
        wanted.append({"name": PLAN_ROLE, "value": hub, "kind": "role",
                       "reason": "The hub plan role the Ballast workflows assume before chaining into member accounts."})
    else:
        wanted.append({"name": PLAN_ROLE, "value": None, "kind": "role",
                       "message": "Set BALLAST_HUB_ACCOUNT_ID on the platform, or bind a target to the hub plan role "
                                  f"({HUB_PLAN_ROLE}), so Ballast can derive this role."})
    plans = plan_roles(targets, hub)
    applies = apply_roles(targets)
    if len(plans) > 1:
        wanted.append({"name": PLAN_ROLES, "value": json.dumps(sorted(plans)), "kind": "role_list",
                       "reason": "Every plan role this repository's bindings use: the hub role plus each member-plan."})
        if applies:
            wanted.append({"name": APPLY_ROLES, "value": json.dumps(sorted(applies)), "kind": "role_list",
                           "reason": "The apply roles the engineer entered for this repository."})
    prefixes = secret_prefixes(targets)
    if prefixes:
        wanted.append({"name": SECRET_PREFIXES, "value": ",".join(sorted(prefixes)), "kind": "prefix_list",
                       "reason": "The repository's own SSM namespace for the passphrase and secret references its bindings use."})
    images: dict[str, dict[str, Any]] = {}
    for target in targets:
        for variable, key in required_images(target):
            pin = pinned_image(variable, key)
            entry = images.setdefault(variable, {"name": variable, "kind": "image", "value": None, "choices": set(), "missing": []})
            if pin:
                entry["choices"].add(pin.image)
                entry["reason"] = pin.note
            else:
                entry["missing"].append(key)
    for variable, entry in images.items():
        choices, missing = entry.pop("choices"), entry.pop("missing")
        if len(choices) == 1 and not missing:
            entry["value"] = next(iter(choices))
        else:
            entry.pop("reason", None)
            which = ", ".join(sorted(str(key) for key in missing if key is not None)) or "this binding"
            entry["message"] = (
                f"Two bindings need different {variable} images. Set one image that serves both." if len(choices) > 1
                else f"Ballast has no pinned {variable} image for {which}. Set a digest-pinned image "
                     "(see docs/supply-chain-pins.md).")
        wanted.append(entry)
    return wanted


def _parse_roles(raw: str) -> set[str] | None:
    """The role set a variable holds. None when the value is not a role list Ballast can compare."""
    text = raw.strip()
    try:
        items = json.loads(text) if text.startswith("[") else [part for part in text.split(",")]
    except ValueError:
        return None
    if not isinstance(items, list):
        return None
    return {str(item).strip() for item in items if str(item).strip()}


def _owned_map(history: list[dict[str, Any]]) -> dict[str, str]:
    """For each variable, the exact value Ballast last wrote and has not seen change, from the repository's target records."""
    owned: dict[str, str] = {}
    for target in sorted(history, key=lambda item: item.get("repo_variables_at") or ""):
        owned.update({name: value for name, value in (target.get("repo_variables_owned") or {}).items()
                      if isinstance(name, str) and isinstance(value, str)})
    return owned

def _same(kind: str, existing: str, value: str) -> bool:
    if kind in {"role_list", "prefix_list"}:
        return _parse_roles(existing) == _parse_roles(value)
    return existing.strip() == value


def _classify(item: dict[str, Any], existing: str | None, owned: str | None) -> tuple[str, str]:
    """What an existing value means for a wanted variable.

    ``unchanged`` and ``kept`` need no write. ``missing`` and ``outdated`` (Ballast wrote the old value itself) are what
    a write would fix. ``conflict`` is a value Ballast will not overwrite. Pure, so the checklist can use it read-only.
    """
    name, kind, value = item["name"], item["kind"], item["value"]
    if existing is None:
        return "missing", "Not set yet."
    if _same(kind, existing, value):
        return "unchanged", "Already set to this value."
    if kind in {"role_list", "prefix_list"}:
        have, need = _parse_roles(existing), _parse_roles(value) or set()
        if have is not None and (have >= need or "*" in have):
            return "kept", "Already allows every role Ballast needs. Ballast left it as it is."
    if owned is None or existing != owned:
        return "conflict", (f"{name} already holds a different value and Ballast will not overwrite it. "
                            "Change it in the repository's Actions variables, or delete it and retry.")
    return "outdated", "Ballast set an older value and can update it."


def _base_result(item: dict[str, Any]) -> dict[str, Any]:
    return {"name": item["name"], "kind": item["kind"], "value": item.get("value"), "reason": item.get("reason", ""),
            "status": "needs_input", "message": item.get("message", ""), "existing": None}


async def _apply_one(gh: GitHubClient, item: dict[str, Any], owned: str | None) -> dict[str, Any]:
    name, value = item["name"], item.get("value")
    result = _base_result(item)
    if value is None:
        return result
    try:
        existing = await gh.get_actions_variable(name)
        if (name == PLAN_ROLE and isinstance(existing, str)
                and existing == value.replace(":role/ballast-ci-plan-readonly", ":role/msp-ci-plan-readonly")
                and existing != value):
            # Only the known old plan role in the same hub account is migratable.
            # Customer deploy/apply roles retain their original names.
            await gh.delete_actions_variable(name)
            logger.info("Removed legacy Actions variable %s from %s", name, gh.repo)
            result["legacy_removed"] = True
            existing = None
        if existing is not None:
            result["existing"] = existing
        status, message = _classify(item, existing, owned)
        if status in {"unchanged", "kept", "conflict"}:
            return {**result, "status": status, "message": message}
        await gh.write_actions_variable(name, value, exists=existing is not None)
        return {**result, "status": "updated" if existing is not None else "set", "written_value": value,
                "message": "Ballast updated the value it set earlier." if existing is not None else "Ballast set this variable."}
    except GitHubError as exc:
        message = _WRITE_ERRORS.get(exc.status_code or 0, "GitHub did not accept the request.")
        return {**result, "status": "failed", "message": message}
    except httpx.HTTPError:
        return {**result, "status": "failed", "message": "GitHub could not be reached."}


async def evaluate_repo_variables(settings: Settings, store: Store, repo: str, gh: GitHubClient) -> list[dict[str, Any]]:
    """The state of the repository's variables right now against its approved bindings. Reads only, never writes.

    Raises GitHubError or httpx.HTTPError when a variable cannot be read; the caller decides what to show then.
    """
    targets = active_targets(store, repo)
    if not targets:
        return []
    owned = _owned_map([t for t in store.list_targets() if str(t.get("repo", "")).lower() == repo.lower()])
    results = []
    for item in desired_variables(settings, targets):
        result = _base_result(item)
        if item.get("value") is not None:
            existing = await gh.get_actions_variable(item["name"])
            result["existing"] = existing
            result["status"], result["message"] = _classify(item, existing, owned.get(item["name"]))
        results.append(result)
    return results

async def sync_repo_variables(settings: Settings, store: Store, repo: str, branch: str | None = None,
                              gh: GitHubClient | None = None) -> list[dict[str, Any]]:
    """Set the repository's variables and record what happened on each of its active targets."""
    targets = active_targets(store, repo)
    if not targets:
        return []
    history = [t for t in store.list_targets() if str(t.get("repo", "")).lower() == repo.lower()]
    owned_before = _owned_map(history)
    wanted = desired_variables(settings, targets)
    cleanup = []
    if gh is None and (not settings.github_token.strip() or settings.dry_run_github):
        results = [{"name": item["name"], "kind": item["kind"], "value": item.get("value"), "reason": "", "existing": None,
                    "status": "failed", "message": "Configure live GitHub access so Ballast can set repository variables."}
                   for item in wanted]
    else:
        gh = gh or GitHubClient(repo, settings.github_token, branch or targets[0].get("branch") or "main")
        try:
            for name, previous in (await gh.list_actions_variables()).items():
                if name.startswith("MSP_"):
                    # Re-read immediately before deletion; never remove a value edited since inventory.
                    if await gh.get_actions_variable(name) != previous:
                        cleanup.append({"name": name, "status": "kept", "message": "Value changed during migration."})
                        continue
                    await gh.delete_actions_variable(name)
                    cleanup.append({"name": name, "status": "removed"})
                    logger.info("Removed legacy Actions variable %s from %s", name, repo)
        except (GitHubError, httpx.HTTPError):
            cleanup.append({"name": "MSP_*", "status": "failed", "message": "Could not clean up legacy repository variables. Retry."})
        results = [await _apply_one(gh, item, owned_before.get(item["name"])) for item in wanted]
    owned_after = {}
    for result in results:
        name = result["name"]
        if isinstance(result.get("written_value"), str):
            owned_after[name] = result["written_value"]
        elif isinstance(owned_before.get(name), str) and (
                result["status"] in {"failed", "needs_input"} or result["existing"] == owned_before[name]):
            # A failed call tells us nothing about the value. An unchanged one proves nobody edited it.
            owned_after[name] = owned_before[name]
    now = _now()
    for target in targets:
        fresh = store.get_target(target["id"]) or target
        store.transition_target(fresh["id"], fresh, {
            "repo_variables": results, "repo_variables_owned": owned_after, "repo_variables_at": now,
            "repo_variables_legacy_cleanup": cleanup})
    return results

async def sync_after_binding(settings: Settings, store: Store, target: dict[str, Any]) -> dict[str, Any]:
    """Best effort after approve or edit. A failure here never blocks approval; the checklist shows it with a retry."""
    try:
        await sync_repo_variables(settings, store, target["repo"], target.get("branch"))
    except (GitHubError, httpx.HTTPError, ValueError):
        logger.warning("Could not set repository variables for %s", target.get("repo"))
    return store.get_target(target["id"]) or target
