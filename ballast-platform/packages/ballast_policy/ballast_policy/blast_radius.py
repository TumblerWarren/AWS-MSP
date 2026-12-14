"""Cross-environment blast-radius gating (Phase 4).

A change to shared code (a module, template, construct) can alter every onboarded unit
that consumes it. This module holds the engine-neutral, stdlib-only rules for that:

* ``unit_key`` / ``unit_id``: one stable identity per consumer unit.
* Approval v2: the approved target keeps the v1 top-level fields. Every other consumer
  is listed under ``unit_approvals`` as a ``collateral`` unit. That entry only binds the unit's
  identity and reviewed state. No engineer approval is required for what a PR changes there.
* ``evaluate_consumer``: gates one consumer's plan against its own baseline. Hard-safety violations
  block. Any other planned change is a ``review`` item for the merge review.
* ``aggregate_verdicts``: one decision for the whole PR. It blocks on any blocking unit,
  unregistered consumer, opaque dependency, missing unit result, or fan-out above the cap.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Callable, Iterable, Mapping

from .changeset import ChangeSet, terraform_plan_to_changeset
from .gate import _change_signature_map, _output_signature_map, evaluate

SCHEMA_VERSION = "2.0"
ROLE_TARGET = "approved_target"
ROLE_COLLATERAL = "collateral"
#: Role names written by earlier releases. They are read as ``collateral`` and never grant anything.
_LEGACY_COLLATERAL_ROLES = ("collateral_unchanged", "collateral_approved")
DEFAULT_MAX_CONSUMER_UNITS = 25


def max_consumer_units(environ: Mapping[str, str] | None = None) -> int:
    """Read ``BALLAST_MAX_CONSUMER_UNITS`` (default 25). An invalid value fails closed."""
    raw = str((environ if environ is not None else os.environ).get("BALLAST_MAX_CONSUMER_UNITS", "")).strip()
    if not raw:
        return DEFAULT_MAX_CONSUMER_UNITS
    if not raw.isascii() or not raw.isdigit() or int(raw) < 1:
        raise ValueError("BALLAST_MAX_CONSUMER_UNITS must be a positive integer.")
    return int(raw)


def _var_files_digest(var_files: Iterable[str] | None) -> str:
    files = sorted(str(f) for f in (var_files or ()))
    if not files:
        return "-"
    return hashlib.sha256(json.dumps(files, separators=(",", ":")).encode()).hexdigest()[:8]


def unit_key(engine: str, account_id: str, region: str, path: str, workspace: str, var_files: Iterable[str] | None = None) -> str:
    """Stable identity: engine, account, region, root/template path, workspace/stack, var-file set."""
    return "|".join(
        (
            str(engine or "terraform").lower(),
            str(account_id),
            str(region),
            str(path),
            str(workspace or "default"),
            _var_files_digest(var_files),
        )
    )


def unit_id(key: str) -> str:
    """Short filesystem and matrix safe handle for a unit key."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


# ---------------------------------------------------------------------------
# Approval v2
# ---------------------------------------------------------------------------


def build_approval_v2(
    record: dict[str, Any],
    *,
    target_key: str,
    consumers: Iterable[Mapping[str, Any]],
    unregistered: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Upgrade a v1 approval record with the explicit per-consumer blast-radius section.

    ``consumers`` are ``{"key", "identity"}`` rows for every onboarded unit that consumes
    the changed code, including the approved target. Every other consumer is ``collateral``.
    """
    rows = {str(c["key"]): dict(c.get("identity") or {}) for c in consumers}
    keys = sorted(rows)
    out = dict(record)
    out["version"] = SCHEMA_VERSION
    out["schema_version"] = SCHEMA_VERSION
    out["target_unit"] = target_key
    out["registered_consumers_snapshot"] = keys
    out["unit_approvals"] = {
        key: {"role": ROLE_COLLATERAL, "unit_identity": rows[key]} for key in keys if key != target_key
    }
    out["unregistered_consumers"] = sorted(
        {f"{u.get('engine', '')}:{u.get('path', '')}" for u in unregistered}
    )
    return out


def is_v2(record: Mapping[str, Any]) -> bool:
    return record.get("schema_version") == SCHEMA_VERSION and isinstance(record.get("unit_approvals"), dict)


def validate_unit_approval(entry: Any, *, key: str) -> dict[str, Any]:
    """Validate one ``unit_approvals`` entry and return a normalized ``collateral`` entry. Raises ValueError."""
    if not isinstance(entry, dict):
        raise ValueError(f"Approval for consumer {key!r} must be an object.")
    role = entry.get("role")
    if role != ROLE_COLLATERAL and role not in _LEGACY_COLLATERAL_ROLES:
        raise ValueError(f"Approval for consumer {key!r} has unsupported role {role!r}.")
    return {"role": ROLE_COLLATERAL, "unit_identity": dict(entry.get("unit_identity") or {})}


def effective_unit_approvals(record: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The validated collateral entries of an approval record."""
    return {key: validate_unit_approval(entry, key=key) for key, entry in (record.get("unit_approvals") or {}).items()}


# ---------------------------------------------------------------------------
# Per-consumer gate
# ---------------------------------------------------------------------------


def _as_changeset(plan: ChangeSet | dict[str, Any]) -> ChangeSet:
    return plan if isinstance(plan, ChangeSet) else terraform_plan_to_changeset(plan)


def plan_delta(head: ChangeSet | dict[str, Any], baseline: ChangeSet | dict[str, Any]) -> dict[str, Any]:
    """Canonical difference between a head plan and its own baseline plan."""
    def signatures(cs: ChangeSet) -> dict[tuple[str, ...], dict[str, Any]]:
        resource_evidence = {
            (r["address"], r["instance_disambiguator"]): r for r in cs.signature_payload()["resource_changes"]
        }
        sigs = {
            ("resource", *key): {**sig, "evidence": resource_evidence[key]}
            for key, sig in _change_signature_map(cs).items()
        }
        sigs.update({
            ("output", name): {"address": f"output.{name}", "type": "output", **sig}
            for name, sig in _output_signature_map(cs).items()
        })
        return sigs

    head_sigs = signatures(_as_changeset(head))
    base_sigs = signatures(_as_changeset(baseline))
    changed: dict[str, Any] = {}
    for key in sorted(set(head_sigs) | set(base_sigs)):
        if head_sigs.get(key) != base_sigs.get(key):
            changed[canonical_json(key).decode()] = {"head": head_sigs.get(key), "baseline": base_sigs.get(key)}
    return changed


def plan_digest(delta: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(delta)).hexdigest()


def delta_summary(delta: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Reviewable, value-free summary of a delta: address, actions and changed attribute paths."""
    rows: list[dict[str, Any]] = []
    for item in delta.values():
        head, base = item.get("head"), item.get("baseline")
        sig = head or base or {}
        paths = {".".join(str(seg) for seg in change.get("path_segments") or ()) for change in sig.get("changes") or ()}
        for field in ("before_sensitive_paths", "after_sensitive_paths", "after_unknown_paths"):
            paths.update(".".join(path) for path in sig.get(field, ()))
        rows.append(
            {
                "address": sig.get("address", ""),
                "type": sig.get("type", ""),
                "actions": list((head or {}).get("actions") or ["cleared"]),
                "paths": sorted(filter(None, paths)),
                "cleared_baseline": head is None,
            }
        )
    return sorted(rows, key=lambda row: row["address"])


def consumer_summary_counts(summary: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in summary:
        for action in row.get("actions") or ():
            counts[action] = counts.get(action, 0) + 1
    return counts


def evaluate_consumer(
    head_plan: ChangeSet | dict[str, Any],
    baseline_plan: ChangeSet | dict[str, Any] | None,
    *,
    evaluate_fn: Callable[..., dict[str, Any]] = evaluate,
) -> dict[str, Any]:
    """Gate one collateral consumer against its own baseline.

    The consumer is an environment the engineer did not select, so no change there is pre-approved.
    Hard-safety violations (plan errors, protected delete or replace, self-tamper, unsafe imports or
    forgets) block. Every other planned change is a ``review`` item for the merge review.
    """
    if baseline_plan is None:
        raise ValueError("A baseline plan is required to gate a collateral consumer.")
    delta = plan_delta(head_plan, baseline_plan)
    result = evaluate_fn(head_plan, "update", [], baseline_plan=baseline_plan, collateral=True)
    summary = delta_summary(delta)
    result["blast_radius"] = {
        "role": ROLE_COLLATERAL,
        "plan_digest": plan_digest(delta),
        "changed": bool(delta),
        "changes": summary,
        "counts": consumer_summary_counts(summary),
    }
    return result


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def aggregate_verdicts(
    expected: Iterable[Mapping[str, Any]],
    verdicts: Mapping[str, Mapping[str, Any]],
    *,
    unregistered: Iterable[Mapping[str, Any]] = (),
    opaque: Iterable[Mapping[str, Any]] = (),
    limit: int | None = None,
    prepare_errors: Iterable[str] = (),
    expect_results: bool = True,
    review_items: Iterable[str] = (),
) -> dict[str, Any]:
    """Combine per-unit verdicts into one decision. Anything unaccounted for blocks.

    ``expected`` is the consumer list that ``prepare`` resolved. ``verdicts`` maps ``unit_id`` to
    the verdict each matrix job uploaded. Missing, mismatched or malformed verdicts block.
    `expect_results=False` means prepare stopped before planning: units are listed as not planned.
    """
    limit = max_consumer_units() if limit is None else limit
    expected_rows = [dict(row) for row in expected]
    reasons: list[str] = [str(e) for e in prepare_errors]
    units: list[dict[str, Any]] = []
    for row in expected_rows:
        uid = str(row["unit_id"])
        verdict = verdicts.get(uid)
        unit: dict[str, Any] = {**{k: row.get(k) for k in ("unit_id", "key", "engine", "path", "workspace", "account_id", "region", "role")}}
        if not expect_results:
            unit.update(decision="not planned", missing=False, summary=[], counts={})
        elif not isinstance(verdict, Mapping) or verdict.get("unit_id") != uid or verdict.get("key") != row.get("key"):
            unit.update(decision="block", missing=True, summary=[], counts={})
            reasons.append(f"MISSING_CONSUMER_RESULT: no gate result for {row.get('key')}.")
        else:
            decision = "allow" if verdict.get("decision") == "allow" else "block"
            unit.update(
                decision=decision,
                missing=False,
                summary=list(verdict.get("changes") or ()),
                counts=dict(verdict.get("counts") or {}),
                plan_digest=verdict.get("plan_digest"),
                checks=[c for c in verdict.get("checks") or () if c.get("status") == "fail"],
                review=[c for c in verdict.get("review") or () if c.get("status") == "review"],
            )
            if decision == "block":
                reasons.append(f"CONSUMER_BLOCKED: {row.get('key')} did not pass its gate.")
        units.append(unit)
    expected_ids = {str(row["unit_id"]) for row in expected_rows}
    for uid in sorted(set(verdicts) - expected_ids):
        reasons.append(f"UNEXPECTED_CONSUMER_RESULT: result for unknown unit {uid}.")
    review = list(review_items)
    unreg = [dict(u) for u in unregistered]
    for item in unreg:
        review.append(
            f"UNREGISTERED_CONSUMERS_AFFECTED: {item.get('engine', '')} {item.get('path', '')} is not onboarded. {item.get('howto', '')}".strip()
        )
    opq = [dict(o) for o in opaque]
    for item in opq:
        review.append(f"OPAQUE_DEPENDENCY: {item.get('unit_path', '')} {item.get('reason', '')}".strip())
    if len(expected_rows) > limit:
        review.append(f"BLAST_RADIUS_EXCEEDS_LIMIT: {len(expected_rows)} consumers exceed BALLAST_MAX_CONSUMER_UNITS={limit}.")
    if not expected_rows:
        reasons.append("NO_CONSUMERS: the PR does not affect any onboarded unit.")
    if not expect_results and not reasons:
        reasons.append("NOT_PLANNED: preparation stopped before any consumer was planned.")
    return {
        "decision": "block" if reasons else "allow",
        "reasons": reasons,
        "review": review,
        "units": units,
        "unregistered": unreg,
        "opaque": opq,
        "limit": limit,
        "expected_count": len(expected_rows),
    }


def aggregate_markdown(result: Mapping[str, Any]) -> str:
    """Markdown for an aggregate result that has no per-environment plan details."""
    from .pr_report import render_pr_report

    return render_pr_report(result, {})["markdown"]
