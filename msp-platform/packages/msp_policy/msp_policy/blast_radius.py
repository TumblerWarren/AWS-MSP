"""Cross-environment blast-radius gating (Phase 4).

A change to shared code (a module, template, construct) can alter every onboarded unit
that consumes it. This module holds the engine-neutral, stdlib-only rules for that:

* ``unit_key`` / ``unit_id``: one stable identity per consumer unit.
* Approval v2: the approved target keeps the v1 top-level fields. Every other consumer
  is listed under ``unit_approvals`` as either ``collateral_unchanged`` (its plan must be
  a no-op against its own baseline) or ``collateral_approved`` (an engineer approved the
  exact planned change, bound by ``approved_plan_digest``).
* ``evaluate_consumer``: gates one consumer's plan against its own approval.
* ``aggregate_verdicts``: one decision for the whole PR. It blocks on any blocking unit,
  unregistered consumer, opaque dependency, missing unit result, or fan-out above the cap.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Callable, Iterable, Mapping

from .changeset import ChangeSet, terraform_plan_to_changeset
from .gate import _change_signature_map, _output_signature_map, evaluate

SCHEMA_VERSION = "2.0"
ROLE_TARGET = "approved_target"
ROLE_UNCHANGED = "collateral_unchanged"
ROLE_APPROVED = "collateral_approved"
COLLATERAL_ROLES = (ROLE_UNCHANGED, ROLE_APPROVED)
DEFAULT_MAX_CONSUMER_UNITS = 25
MAX_APPROVED_ADDRESSES = 200

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ADDRESS_MAX = 512


def max_consumer_units(environ: Mapping[str, str] | None = None) -> int:
    """Read ``MSP_MAX_CONSUMER_UNITS`` (default 25). An invalid value fails closed."""
    raw = str((environ if environ is not None else os.environ).get("MSP_MAX_CONSUMER_UNITS", "")).strip()
    if not raw:
        return DEFAULT_MAX_CONSUMER_UNITS
    if not raw.isascii() or not raw.isdigit() or int(raw) < 1:
        raise ValueError("MSP_MAX_CONSUMER_UNITS must be a positive integer.")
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
    the changed code, including the approved target. Other consumers default to
    ``collateral_unchanged``. Engineers upgrade them through an amendment document.
    """
    rows = {str(c["key"]): dict(c.get("identity") or {}) for c in consumers}
    keys = sorted(rows)
    out = dict(record)
    out["version"] = SCHEMA_VERSION
    out["schema_version"] = SCHEMA_VERSION
    out["target_unit"] = target_key
    out["registered_consumers_snapshot"] = keys
    out["unit_approvals"] = {
        key: {"role": ROLE_UNCHANGED, "unit_identity": rows[key]} for key in keys if key != target_key
    }
    out["unregistered_consumers"] = sorted(
        {f"{u.get('engine', '')}:{u.get('path', '')}" for u in unregistered}
    )
    return out


def is_v2(record: Mapping[str, Any]) -> bool:
    return record.get("schema_version") == SCHEMA_VERSION and isinstance(record.get("unit_approvals"), dict)


def _clean_addresses(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_APPROVED_ADDRESSES:
        raise ValueError(f"{field} must be a list of at most {MAX_APPROVED_ADDRESSES} addresses.")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > _ADDRESS_MAX or any(ord(c) < 32 for c in item):
            raise ValueError(f"{field} contains an invalid address.")
        if item.strip() not in out:
            out.append(item.strip())
    return out


def validate_unit_approval(entry: Any, *, key: str) -> dict[str, Any]:
    """Validate one ``unit_approvals`` entry and return a normalized copy. Raises ValueError."""
    if not isinstance(entry, dict):
        raise ValueError(f"Approval for consumer {key!r} must be an object.")
    role = entry.get("role")
    if role not in COLLATERAL_ROLES:
        raise ValueError(f"Approval for consumer {key!r} has unsupported role {role!r}.")
    clean: dict[str, Any] = {"role": role, "unit_identity": dict(entry.get("unit_identity") or {})}
    if role == ROLE_UNCHANGED:
        return clean
    addresses = _clean_addresses(entry.get("approved_addresses"), "approved_addresses")
    outputs = _clean_addresses(entry.get("approved_outputs"), "approved_outputs")
    if not addresses and not outputs:
        raise ValueError(f"Approving consumer {key!r} requires at least one approved address.")
    digest = entry.get("approved_plan_digest")
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise ValueError(f"Approving consumer {key!r} requires the reviewed approved_plan_digest.")
    clean.update(
        approved_addresses=addresses,
        approved_companions=_clean_addresses(entry.get("approved_companions"), "approved_companions"),
        acknowledged_high_risk=_clean_addresses(entry.get("acknowledged_high_risk"), "acknowledged_high_risk"),
        approved_replaces=_clean_addresses(entry.get("approved_replaces"), "approved_replaces"),
        approved_plan_digest=digest,
    )
    if outputs:
        clean["approved_outputs"] = outputs
    return clean


def build_consumer_amendment(
    record: Mapping[str, Any],
    approvals: Iterable[Mapping[str, Any]],
    *,
    approved_by: str,
    rationale: str,
    approved_at: str,
) -> dict[str, Any]:
    """Build the immutable, content-addressed engineer approval of collateral consumers.

    Each input row is ``{"unit_key", "approved_addresses", "approved_plan_digest", ...}``.
    Only consumers listed in the record's snapshot, other than the approved target, can be approved.
    """
    if not is_v2(record):
        raise ValueError("This approval record predates cross-environment approvals.")
    snapshot = set(record.get("registered_consumers_snapshot") or ())
    target_key = record.get("target_unit")
    entries: dict[str, Any] = {}
    for row in approvals:
        key = str(row.get("unit_key") or "")
        if key == target_key:
            raise ValueError("The approved target cannot be approved as a collateral consumer.")
        if key not in snapshot or key not in record["unit_approvals"]:
            raise ValueError(f"Consumer {key!r} is not affected by this PR.")
        if key in entries:
            raise ValueError(f"Consumer {key!r} was approved twice.")
        entry = validate_unit_approval(
            {**row, "role": ROLE_APPROVED, "unit_identity": record["unit_approvals"][key].get("unit_identity") or {}},
            key=key,
        )
        if entry.get("acknowledged_high_risk") and not rationale.strip():
            raise ValueError("Acknowledging high-risk changes on a consumer requires a rationale.")
        entries[key] = entry
    if not entries:
        raise ValueError("Select at least one consumer to approve.")
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "consumer_approvals",
        "repo": record.get("repo"),
        "branch": record.get("branch"),
        "head_sha": record.get("head_sha"),
        "base_sha": record.get("base_sha"),
        "target_unit": target_key,
        "approved_by": approved_by,
        "rationale": rationale,
        "approved_at": approved_at,
        "unit_approvals": {key: entries[key] for key in sorted(entries)},
    }


def amendment_digest(amendment: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(amendment)).hexdigest()


def effective_unit_approvals(
    record: Mapping[str, Any], amendment: Mapping[str, Any] | None = None
) -> dict[str, dict[str, Any]]:
    """Merge the record defaults with an engineer amendment, validating every binding."""
    base = {key: validate_unit_approval(entry, key=key) for key, entry in (record.get("unit_approvals") or {}).items()}
    if amendment is None:
        return base
    for field in ("repo", "branch", "head_sha", "base_sha", "target_unit"):
        if amendment.get(field) != record.get(field):
            raise ValueError(f"Consumer approvals do not match the approval record ({field}).")
    if amendment.get("kind") != "consumer_approvals" or amendment.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported consumer approval document.")
    for key, entry in (amendment.get("unit_approvals") or {}).items():
        if key not in base or key == record.get("target_unit"):
            raise ValueError(f"Consumer approval {key!r} is not part of this approval record.")
        clean = validate_unit_approval(entry, key=key)
        if clean["role"] != ROLE_APPROVED:
            raise ValueError(f"Consumer approval {key!r} must use the {ROLE_APPROVED} role.")
        if clean.get("acknowledged_high_risk") and not str(amendment.get("rationale") or "").strip():
            raise ValueError("Acknowledging high-risk changes on a consumer requires a rationale.")
        base[key] = clean
    return base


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
    role: str,
    entry: Mapping[str, Any] | None,
    head_plan: ChangeSet | dict[str, Any],
    baseline_plan: ChangeSet | dict[str, Any] | None,
    *,
    evaluate_fn: Callable[..., dict[str, Any]] = evaluate,
) -> dict[str, Any]:
    """Gate one collateral consumer against its own approval.

    ``collateral_unchanged`` runs the baseline comparison with no approved change.
    ``collateral_approved`` runs the scoped gate for the approved addresses and also requires the
    plan delta to equal the digest the engineer reviewed. Anything else fails closed.
    """
    if baseline_plan is None:
        raise ValueError("A baseline plan is required to gate a collateral consumer.")
    delta = plan_delta(head_plan, baseline_plan)
    digest = plan_digest(delta)
    if role == ROLE_UNCHANGED:
        result = evaluate_fn(head_plan, "update", [], baseline_plan=baseline_plan, compare_unchanged=True)
        if delta and result["decision"] == "allow":
            # The comparison is the authority, but never allow while a plan delta remains.
            result["checks"].append(
                {"id": "COLLATERAL_MUST_BE_NOOP", "status": "fail", "message": "Consumer plan changed but no approval exists for it.", "addresses": sorted({r["address"] for r in delta_summary(delta)})}
            )
            result["decision"] = "block"
    elif role == ROLE_APPROVED and entry is not None:
        approved = validate_unit_approval({**entry, "role": ROLE_APPROVED}, key="consumer")
        result = evaluate_fn(
            head_plan,
            "update",
            approved["approved_addresses"],
            baseline_plan=baseline_plan,
            allow_scoped_changes=True,
            scoped_custom_addresses=approved["approved_addresses"],
            approved_companions=approved["approved_companions"],
            approved_outputs=approved.get("approved_outputs", ()),
            acknowledged_high_risk=approved["acknowledged_high_risk"],
            approved_replaces=approved["approved_replaces"],
        )
        if digest != approved["approved_plan_digest"]:
            result["checks"].append(
                {"id": "COLLATERAL_PLAN_MISMATCH", "status": "fail", "message": "Consumer plan differs from the change the engineer approved.", "addresses": sorted({r["address"] for r in delta_summary(delta)})}
            )
            result["decision"] = "block"
        elif not delta:
            result["checks"].append(
                {"id": "COLLATERAL_PLAN_MISMATCH", "status": "fail", "message": "An approved consumer change is no longer planned. Review again.", "addresses": []}
            )
            result["decision"] = "block"
    else:
        raise ValueError(f"Unsupported consumer role {role!r}.")
    summary = delta_summary(delta)
    result["blast_radius"] = {
        "role": role,
        "plan_digest": digest,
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
            )
            if decision == "block":
                reasons.append(f"CONSUMER_BLOCKED: {row.get('key')} did not pass its gate.")
        units.append(unit)
    expected_ids = {str(row["unit_id"]) for row in expected_rows}
    for uid in sorted(set(verdicts) - expected_ids):
        reasons.append(f"UNEXPECTED_CONSUMER_RESULT: result for unknown unit {uid}.")
    unreg = [dict(u) for u in unregistered]
    for item in unreg:
        reasons.append(
            f"UNREGISTERED_CONSUMERS_AFFECTED: {item.get('engine', '')} {item.get('path', '')} is not onboarded. {item.get('howto', '')}".strip()
        )
    opq = [dict(o) for o in opaque]
    for item in opq:
        reasons.append(f"OPAQUE_DEPENDENCY: {item.get('unit_path', '')} {item.get('reason', '')}".strip())
    if len(expected_rows) > limit:
        reasons.append(f"BLAST_RADIUS_EXCEEDS_LIMIT: {len(expected_rows)} consumers exceed MSP_MAX_CONSUMER_UNITS={limit}.")
    if not expected_rows:
        reasons.append("NO_CONSUMERS: the PR does not affect any onboarded unit.")
    if not expect_results and not reasons:
        reasons.append("NOT_PLANNED: preparation stopped before any consumer was planned.")
    return {
        "decision": "block" if reasons else "allow",
        "reasons": reasons,
        "units": units,
        "unregistered": unreg,
        "opaque": opq,
        "limit": limit,
        "expected_count": len(expected_rows),
    }


def aggregate_markdown(result: Mapping[str, Any]) -> str:
    verdict = "ALLOWED" if result["decision"] == "allow" else "BLOCKED"
    lines = [f"## MSP Policy Gate: **{verdict}** across {result['expected_count']} environment(s)", ""]
    if result["units"]:
        lines += ["| Environment | Account | Root | Role | Planned change | Gate |", "|---|---|---|---|---|---|"]
        for unit in result["units"]:
            counts = unit.get("counts") or {}
            planned = ", ".join(f"{n} {a}" for a, n in sorted(counts.items())) or ("n/a" if unit.get("missing") else "no change")
            gate = "missing" if unit.get("missing") else unit["decision"]
            lines.append(
                f"| `{unit.get('workspace')}` | `{unit.get('account_id')}` | `{unit.get('path')}` | {unit.get('role')} | {planned} | {gate} |"
            )
        lines.append("")
    for reason in result["reasons"]:
        lines.append(f"- {reason}")
    return "\n".join(lines) + "\n"
