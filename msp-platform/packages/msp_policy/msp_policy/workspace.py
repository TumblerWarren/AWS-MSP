"""CI checks for a reviewed restore plan. Raw state and plans stay on the runner."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

from typing import Any

from .changeset import ChangeSet
from .drift import drift_entries
from .plan import VOLATILE_ATTRIBUTES, attribute_changes, canonical_ordered, load_plan, resource_changes
from .redact import redact_changeset, redact_plan

_TF_ADDR_RE = re.compile(
    r'^(?:module\.[A-Za-z_][A-Za-z0-9_-]*(?:\[(?:\d+|"[A-Za-z0-9_.:/@*+=,-]+")\])?\.)*'
    r'[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z_][A-Za-z0-9_-]*(?:\[(?:\d+|"[A-Za-z0-9_.:/@*+=,-]+")\])?\Z'
)


def _target_args() -> None:
    """Validate ALLOWED_ADDRESSES and emit safe -target=<addr> flags one per line."""
    raw = os.environ.get("ALLOWED_ADDRESSES", "")
    try:
        addresses = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid ALLOWED_ADDRESSES JSON: {exc}") from exc
    if not isinstance(addresses, list) or not addresses or not all(isinstance(a, str) for a in addresses):
        raise SystemExit("Targeted restore requires a non-empty list of resource address strings.")
    cleaned: list[str] = []
    for addr in sorted(set(addresses)):
        if not _TF_ADDR_RE.fullmatch(addr):
            raise SystemExit(f"Unsafe or invalid Terraform resource address: {addr!r}")
        cleaned.append(f"-target={addr}")
    for arg in cleaned:
        print(arg)


def _check_workspace(verify: bool = False) -> None:
    env = os.environ
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    state = json.loads(subprocess.check_output(["terraform", "state", "pull"], stderr=subprocess.DEVNULL))
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    keys = ("ACCOUNT", "REGION", "ROOT", "COMMIT", "LINEAGE", "SERIAL")
    actual = (account, env["AWS_REGION"], env["TF_WORKING_DIR"], checkout, state.get("lineage") or "", str(state.get("serial", "")))
    expected = tuple(env[f"EXPECTED_{key}"] for key in keys)
    pairs = list(zip(keys, expected, actual))
    checked = pairs[:-1] if verify else pairs
    mismatches = [f"{k} (expected={exp!r}, actual={act!r})" for k, exp, act in checked if exp != act]
    if mismatches:
        raise SystemExit(
            "Workspace, revision, or state changed [" + "; ".join(mismatches) + "]. Sync a fresh scan and review again."
        )
    if not verify:
        head = subprocess.check_output(["git", "ls-remote", "--refs", "origin", env["GITHUB_REF"]], text=True).split()
        if not head or head[0] != env["GITHUB_SHA"]:
            raise SystemExit(
                f"The reviewed Git branch moved (expected={env['GITHUB_SHA']!r}, head={(head[0] if head else None)!r}). "
                "Sync a fresh scan and review again."
            )


def _has_output_changes(plan: dict[str, Any]) -> bool:
    for ch in (plan.get("output_changes") or {}).values():
        actions = tuple((ch or {}).get("actions") or ("no-op",))
        if set(actions) - {"no-op", "read"}:
            return True
    return False


def _strip_volatile_resource(resource_type: str, obj: Any) -> Any:
    if not isinstance(obj, dict):
        return obj
    ignored = VOLATILE_ATTRIBUTES["*"] | VOLATILE_ATTRIBUTES.get(resource_type, frozenset())
    return {k: v for k, v in obj.items() if k not in ignored}


def changeset_signature(cs: ChangeSet, *, targeted: bool = False) -> str:
    """Return canonical SHA-256 signature for an engine-neutral ChangeSet."""
    has_eff = any(c.has_effective_operation for c in cs.resource_changes) or any(
        not o.is_noop for o in cs.output_changes
    )
    if not cs.completeness.applyable and has_eff:
        raise SystemExit("Plan is unapplyable.")
    if cs.completeness.errored or (not targeted and not cs.completeness.targeted and not cs.completeness.complete):
        raise SystemExit("Plan is errored or incomplete.")
    return cs.signature()


def _plan_signature(plan: ChangeSet | dict[str, Any], *, targeted: bool = False) -> dict[str, Any]:
    """Return a lossless canonical signature of managed plan operations, outputs, and drift."""
    if isinstance(plan, ChangeSet):
        has_eff = any(c.has_effective_operation for c in plan.resource_changes) or any(
            not o.is_noop for o in plan.output_changes
        )
        if not plan.completeness.applyable and has_eff:
            raise SystemExit("Terraform plan is unapplyable.")
        if plan.completeness.errored or (not targeted and not plan.completeness.targeted and not plan.completeness.complete):
            raise SystemExit("Terraform plan is errored or incomplete.")
        return plan.signature_payload()
    all_rc = resource_changes(plan)
    has_eff = any(c.has_effective_operation for c in all_rc) or _has_output_changes(plan)
    if plan.get("applyable") is False and has_eff:
        raise SystemExit("Terraform plan is unapplyable.")
    if plan.get("errored") or (not targeted and plan.get("complete") is False):
        raise SystemExit("Terraform plan is errored or incomplete.")

    after_unknown_by_key: dict[tuple[str, str], Any] = {}
    for entry in plan.get("resource_changes") or []:
        if entry.get("mode", "managed") == "managed" and "address" in entry:
            key = (str(entry["address"]), str(entry.get("deposed") or ""))
            after_unknown_by_key[key] = canonical_ordered((entry.get("change") or {}).get("after_unknown"))

    changes = []
    for change in all_rc:
        if not change.has_effective_operation:
            continue
        diffs = []
        for diff in attribute_changes(change.type, change.before, change.after):
            leaf = diff.path.split(".")[-1]
            diffs.append(
                {
                    "path": diff.path,
                    "before": canonical_ordered(diff.before, leaf),
                    "after": canonical_ordered(diff.after, leaf),
                }
            )
        diffs.sort(key=lambda d: d["path"])
        changes.append(
            {
                "address": change.address,
                "deposed": change.deposed or "",
                "type": change.type,
                "actions": list(change.actions),
                "action_reason": change.action_reason,
                "importing_id": change.importing_id,
                "importing_unknown": change.importing_unknown,
                "previous_address": change.previous_address,
                "replace_paths": [list(p) for p in change.replace_paths],
                "before": canonical_ordered(_strip_volatile_resource(change.type, change.before)),
                "after": canonical_ordered(_strip_volatile_resource(change.type, change.after)),
                "before_sensitive": canonical_ordered(change.before_sensitive),
                "after_sensitive": canonical_ordered(change.after_sensitive),
                "changes": diffs,
                "after_unknown": after_unknown_by_key.get(change.instance_key),
            }
        )
    changes.sort(key=lambda item: (item["address"], item["deposed"]))

    drift = sorted(
        (
            {
                "address": entry.address,
                "type": entry.type,
                "kind": entry.kind,
                "resource_id": entry.resource_id,
                "changes": sorted((diff.hash_dict() for diff in entry.changes), key=lambda d: d["path"]),
            }
            for entry in drift_entries(plan)
        ),
        key=lambda item: item["address"],
    )

    raw_outputs = plan.get("output_changes") or {}
    outputs = {
        name: {
            "actions": list((ch or {}).get("actions") or []),
            "before": canonical_ordered((ch or {}).get("before")),
            "after": canonical_ordered((ch or {}).get("after")),
            "after_unknown": canonical_ordered((ch or {}).get("after_unknown")),
            "before_sensitive": canonical_ordered((ch or {}).get("before_sensitive")),
            "after_sensitive": canonical_ordered((ch or {}).get("after_sensitive")),
        }
        for name, ch in sorted(raw_outputs.items())
    }

    return {
        "resource_changes": changes,
        "resource_drift": drift,
        "output_changes": outputs,
    }


def _diff_addresses(rev_items: list[dict[str, Any]], fresh_items: list[dict[str, Any]]) -> list[str]:
    rev_map = {(item["address"], item.get("deposed", "")): item for item in rev_items}
    fresh_map = {(item["address"], item.get("deposed", "")): item for item in fresh_items}
    return sorted(
        {key[0] for key in set(rev_map) | set(fresh_map) if rev_map.get(key) != fresh_map.get(key)}
    )


def _compare(reviewed_path: str, fresh_path: str) -> None:
    compare_plans(load_plan(reviewed_path), load_plan(fresh_path))


def compare_plans(reviewed: dict, fresh: dict) -> None:
    targeted = os.environ.get("TARGETED_RESTORE", "").lower() == "true"
    rev_sig = _plan_signature(reviewed, targeted=targeted)
    fresh_sig = _plan_signature(fresh, targeted=targeted)
    if rev_sig != fresh_sig:
        parts: list[str] = []
        for section in ("resource_changes", "resource_drift"):
            if rev_sig[section] != fresh_sig[section]:
                addrs = _diff_addresses(rev_sig[section], fresh_sig[section])
                parts.append(f"{section}: {', '.join(addrs)}" if addrs else section)
        if rev_sig["output_changes"] != fresh_sig["output_changes"]:
            rev_out, fresh_out = rev_sig["output_changes"], fresh_sig["output_changes"]
            names = sorted(k for k in set(rev_out) | set(fresh_out) if rev_out.get(k) != fresh_out.get(k))
            parts.append(f"output_changes: {', '.join(names)}" if names else "output_changes")
        detail = "; ".join(parts)
        raise SystemExit(f"Terraform plan changed after review ({detail}). Prepare a new restore plan.")


def _compare_revisions(reviewed_path: str, fresh_path: str) -> None:
    compare_plan_revisions(load_plan(reviewed_path), load_plan(fresh_path))


def compare_plan_revisions(approved: dict, current: dict) -> None:
    for field in ("configuration", "terraform_version", "variables"):
        if field not in approved or approved[field] != current.get(field):
            raise SystemExit(f"Terraform {field} changed or could not be verified. Sync a fresh scan and review again.")
    compare_plans(approved, current)


def _review(path: str) -> None:
    plan = load_plan(path)
    targeted = os.environ.get("TARGETED_RESTORE", "").lower() == "true"
    all_rc = resource_changes(plan)
    if any(c.is_state_only for c in all_rc):
        raise SystemExit("Restore plan cannot perform import, move, or forget operations.")
    changes = [change for change in all_rc if not change.is_noop]
    selected = set(json.loads(os.environ["ALLOWED_ADDRESSES"]))
    if (
        plan.get("errored")
        or (plan.get("applyable") is False and bool(changes))
        or (not targeted and plan.get("complete") is False)
        or {change.address for change in changes} != selected
    ):
        raise SystemExit("The full plan must contain every reviewed resource and no additional changes.")
    print("\n### Proposed changes\n")
    for change in changes:
        print(f"- {change.address} ({', '.join(change.actions)})")
        for difference in attribute_changes(change.type, change.before, change.after):
            evidence = json.dumps(difference.hash_dict(), ensure_ascii=True).replace("`", "\\u0060").replace("<", "\\u003c")
            print(f"  - `{evidence}`")


def _has_changes(path: str) -> None:
    plan = load_plan(path)
    if plan.get("errored") or plan.get("complete") is False:
        raise SystemExit("Terraform plan is errored or incomplete.")
    has_eff = any(c.has_effective_operation for c in resource_changes(plan)) or _has_output_changes(plan)
    if has_eff:
        print("true")
    else:
        print("false")
        raise SystemExit(10)


def _verify(path: str) -> None:
    _check_workspace(verify=True)
    targets = set(json.loads(os.environ["ALLOWED_ADDRESSES"]))
    plan = redact_plan(load_plan(path))
    unresolved = targets & (
        {entry.address for entry in drift_entries(plan)}
        | {entry.address for entry in resource_changes(plan) if not entry.is_noop}
    )
    if plan.get("errored") or plan.get("complete") is False or unresolved:
        raise SystemExit("Verification still sees drift or planned changes on: " + ", ".join(sorted(unresolved)))
    print("Verified restored resources: " + ", ".join(sorted(targets)))


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    {
        "check": _check_workspace,
        "compare-revisions": _compare_revisions,
        "compare": _compare,
        "review": _review,
        "verify": _verify,
        "target-args": _target_args,
        "has-changes": _has_changes,
    }[command](*args)
