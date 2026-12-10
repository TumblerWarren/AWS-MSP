"""Cross-environment blast radius for the backend: approval v2, the consumer view and collateral approvals.

The trusted central runner is the authority. The backend resolves consumers only to write the
default per-consumer approvals into the immutable approval record and to show engineers what a PR
changes beyond the selected target. Collateral approvals are validated here and re-validated by CI.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Iterable

from msp_adapters.blast_radius import BlastRadius, key_for_unit, resolve_blast_radius
from msp_adapters.blast_radius import bound_unit_from_payload
from msp_adapters.review_identity import require_reviewed_binding
from msp_policy.blast_radius import (
    ROLE_APPROVED,
    ROLE_TARGET,
    ROLE_UNCHANGED,
    SCHEMA_VERSION,
    amendment_digest,
    build_approval_v2,
    build_consumer_amendment,
    effective_unit_approvals,
    is_v2,
)

#: Reserved key inside Remediation.approval_record_json. Never copied into the immutable S3 record.
AMENDMENT_KEY = "_consumer_approvals"
#: GitHub caps all workflow_dispatch inputs at 65,535 characters.
MAX_DISPATCH_INPUT_CHARS = 50_000


def consumer_targets_input(payloads: Iterable[dict[str, Any]]) -> str:
    """Serialize candidate consumers for the workflow, or fail closed when they cannot fit."""
    text = json.dumps(list(payloads), separators=(",", ":"), sort_keys=True)
    if len(text) > MAX_DISPATCH_INPUT_CHARS:
        raise ValueError(
            "This repository has too many onboarded units to plan together in one PR gate. "
            "Archive unused targets before opening a PR."
        )
    return text


def resolve_for_publication(
    work_dir: Path, base_sha: str, head_sha: str, target_payload: dict[str, Any], candidates: list[dict[str, Any]]
) -> tuple[BlastRadius | None, str, str | None]:
    """Resolve consumers for the approval record. Returns (radius, approved unit key, error)."""
    try:
        target_key = key_for_unit(bound_unit_from_payload(target_payload))
        changed = subprocess.check_output(
            ["git", "-C", str(work_dir), "diff", "--name-only", "--no-renames", "-z", base_sha, head_sha],
            text=True, encoding="utf-8",
        ).split("\0")
        radius = resolve_blast_radius(work_dir, base_sha, head_sha, [p for p in changed if p], [target_payload, *candidates])
        return radius, target_key, None
    except Exception as exc:  # advisory only: CI re-resolves and decides
        return None, locals().get("target_key", ""), f"{type(exc).__name__}: {exc}"[:500]


def approval_v2(
    record: dict[str, Any], radius: BlastRadius | None, target_key: str, error: str | None,
    reviewed_scans: dict[str, Any],
) -> dict[str, Any]:
    consumers = []
    for consumer in radius.consumers if radius else ():
        identity = consumer.identity
        if consumer.key != target_key:
            reviewed = reviewed_scans.get(consumer.unit.target_id)
            require_reviewed_binding(consumer.unit, reviewed)
            identity["reviewed_identity"] = reviewed
        consumers.append({"key": consumer.key, "identity": identity})
    if not any(c["key"] == target_key for c in consumers):
        consumers.append({"key": target_key, "identity": {}})
    out = build_approval_v2(record, target_key=target_key, consumers=consumers, unregistered=radius.unregistered if radius else [])
    if error:
        out["consumer_resolution_error"] = error
    if radius and radius.unregistered:
        out["unregistered_detail"] = [
            {"engine": u["engine"], "path": u["path"], "howto": u["howto"]} for u in radius.unregistered
        ]
    return out


def split_record(raw: str | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return the immutable approval record and the stored engineer amendment, if any."""
    record = json.loads(raw) if raw else {}
    amendment = record.pop(AMENDMENT_KEY, None)
    return record, amendment


def make_amendment(
    record: dict[str, Any],
    approvals: list[dict[str, Any]],
    *,
    approved_by: str,
    rationale: str,
    approved_at: str,
    reported_digests: dict[str, str],
) -> tuple[dict[str, Any], str]:
    """Validate engineer approvals against what CI reported and build the content-addressed document."""
    for row in approvals:
        key = str(row.get("unit_key") or "")
        reported = reported_digests.get(key)
        if reported is None:
            raise ValueError(f"Consumer {key!r} has no planned change to approve. Wait for the PR gate to report.")
        if row.get("approved_plan_digest") != reported:
            raise ValueError(f"The plan for {key!r} changed since you reviewed it. Reload and review again.")
    doc = build_consumer_amendment(record, approvals, approved_by=approved_by, rationale=rationale, approved_at=approved_at)
    # Prove the merged result is accepted by the same validation CI applies.
    effective_unit_approvals(record, doc)
    return doc, amendment_digest(doc)


def consumer_view(
    record: dict[str, Any], report: dict[str, Any] | None, amendment: dict[str, Any] | None, *, head_sha: str | None
) -> dict[str, Any]:
    """Everything the UI shows for consumers beyond the selected target."""
    if not is_v2(record):
        return {"applicable": False, "consumers": [], "unregistered": [], "reasons": [], "gate": "none"}
    target_key = record.get("target_unit")
    try:
        approvals = effective_unit_approvals(record, amendment)
    except ValueError:
        approvals = effective_unit_approvals(record, None)
        amendment = None
    fresh = bool(report) and report.get("head_sha") == head_sha and report.get("base_sha") == record.get("base_sha")
    by_unit = {u.get("key"): u for u in (report or {}).get("units") or []} if fresh else {}
    consumers: list[dict[str, Any]] = []
    keys = [target_key, *sorted(k for k in record.get("registered_consumers_snapshot") or [] if k != target_key)]
    for key in keys:
        if key is None:
            continue
        unit = by_unit.get(key) or {}
        identity = (approvals.get(key) or {}).get("unit_identity") or {}
        entry = approvals.get(key)
        approval = "approved_target" if key == target_key else ("approved" if entry and entry["role"] == ROLE_APPROVED else "must_be_noop")
        changes = list(unit.get("summary") or [])
        if unit.get("missing"):
            gate = "missing"
        elif not unit:
            gate = "pending"
        else:
            gate = unit.get("decision", "pending")
        needs = bool(changes) and key != target_key and approval != "approved"
        consumers.append(
            {
                "unit_key": key,
                "role": ROLE_TARGET if key == target_key else "collateral",
                "environment": unit.get("workspace") or identity.get("workspace") or identity.get("environment") or "",
                "account_id": unit.get("account_id") or identity.get("account_id") or "",
                "region": unit.get("region") or identity.get("region") or "",
                "path": unit.get("path") or identity.get("path") or "",
                "engine": unit.get("engine") or identity.get("engine") or "",
                "approval": approval,
                "approved_plan_digest": (entry or {}).get("approved_plan_digest"),
                "approved_outputs": list((entry or {}).get("approved_outputs") or []),
                "plan_digest": unit.get("plan_digest"),
                "planned_changes": changes,
                "counts": unit.get("counts") or {},
                "gate": gate,
                "needs_approval": needs,
                "failed_checks": [c.get("id") for c in unit.get("checks") or []],
            }
        )
    reasons = list((report or {}).get("reasons") or []) if fresh else []
    return {
        "applicable": len(consumers) > 1 or bool(record.get("unregistered_consumers")),
        "schema_version": SCHEMA_VERSION,
        "consumers": consumers,
        "unregistered": list(record.get("unregistered_detail") or []) + [
            u for u in (report or {}).get("unregistered") or [] if fresh
        ],
        "reasons": reasons,
        "gate": ((report or {}).get("decision") or "pending") if fresh else "pending",
        "head_sha": head_sha,
        "base_sha": record.get("base_sha"),
        "approvals_digest": amendment_digest(amendment) if amendment else None,
        "approved_by": (amendment or {}).get("approved_by"),
        "approved_at": (amendment or {}).get("approved_at"),
    }


def reported_digests(report: dict[str, Any] | None, record: dict[str, Any], head_sha: str | None) -> dict[str, str]:
    """Plan digests CI reported for this PR revision, for consumers that still change."""
    if not report or report.get("head_sha") != head_sha or report.get("base_sha") != record.get("base_sha"):
        return {}
    return {
        u["key"]: u["plan_digest"]
        for u in report.get("units") or []
        if u.get("plan_digest") and u.get("summary") and u["key"] != record.get("target_unit")
    }


async def fetch_gate_report(central_gh: Any, pr_number: int, head_sha: str, base_sha: str) -> dict[str, Any] | None:
    """Latest completed central PR gate aggregate for this PR revision, or None."""
    runs = await central_gh.list_workflow_runs("central-pr-plan.yml", per_page=30)
    for run in runs:
        if run.get("status") != "completed" or run.get("display_title") != f"Central PR Policy Gate (#{pr_number})":
            continue
        for artifact in await central_gh.list_run_artifacts(run["id"]):
            if artifact.get("name") == f"central-pr-plan-{pr_number}" and not artifact.get("expired"):
                files = await central_gh.download_artifact_files(artifact["id"])
                report = files.get("aggregate.json")
                if (isinstance(report, dict) and report.get("head_sha") == head_sha
                        and report.get("base_sha") == base_sha and _run_provenance_matches(report, run)):
                    report["run_url"] = run.get("html_url")
                    if report.get("decision") == "allow" and run.get("conclusion") != "success":
                        report = {**report, "decision": "block",
                                  "reasons": [*(report.get("reasons") or []), "RUN_NOT_SUCCESSFUL: the workflow run did not succeed."]}
                    return report
    return None


def _run_provenance_matches(report: dict[str, Any], run: dict[str, Any]) -> bool:
    """The aggregate names the run and attempt that produced it. A file copied from another run does not match."""
    attempt = run.get("run_attempt")
    return (str(report.get("run_id") or "") == str(run.get("id")) and report.get("schema_version") == "2.0"
            and (attempt is None or str(report.get("run_attempt") or "") == str(attempt)))
