"""State observations: was a target's Terraform state written by the repository pipeline or by something else?

Every trusted scan reports the state's lineage and serial. Comparing them with the previous scan shows that the
state changed. Correlating the change with GitHub Actions runs shows whether the repository pipeline could have
written it. A change with no such run is a notice for the engineer, never a finding.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from ..models import StateObservation

# Callers Ballast installs (or the legacy drift workflow) that only read state. Every other workflow in the
# repository, including ballast-restore.yml, can write it.
READ_ONLY_WORKFLOWS = frozenset({"ballast-drift", "ballast-verify", "ballast-pr-check", "drift-check"})
WINDOW_MARGIN = timedelta(minutes=5)
# GitHub lists runs by creation time. A writer may have started well before the window and still be running.
CREATED_LOOKBEHIND = timedelta(hours=24)
RUNS_PER_PAGE = 100
MAX_RUN_PAGES = 5
CLASSIFICATIONS = ("baseline", "unchanged", "state_replaced", "pipeline", "outside_pipeline", "unknown")
NOTICE_CLASSIFICATIONS = ("outside_pipeline", "state_replaced")


def utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def parse_time(value: Any) -> datetime | None:
    try:
        return utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except (TypeError, ValueError):
        return None


def _stem(value: Any) -> str:
    name = str(value or "").split("@", 1)[0].rsplit("/", 1)[-1].strip().lower()
    for suffix in (".yml", ".yaml"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def is_read_only_run(run: dict[str, Any]) -> bool:
    """A Ballast read-only caller (drift, verify, PR check) or the legacy drift workflow."""
    return _stem(run.get("path")) in READ_ONLY_WORKFLOWS or _stem(run.get("name")) in READ_ONLY_WORKFLOWS


def _summarize(run: dict[str, Any]) -> dict[str, Any]:
    actor = (run.get("triggering_actor") or run.get("actor") or {}).get("login")
    return {
        "id": run.get("id"), "name": run.get("name") or run.get("display_title"), "path": run.get("path"),
        "event": run.get("event"), "actor": actor, "head_branch": run.get("head_branch"),
        "status": run.get("status"), "conclusion": run.get("conclusion"), "url": run.get("html_url"),
        "created_at": run.get("created_at"), "updated_at": run.get("updated_at"),
    }


def writer_runs(runs: list[dict[str, Any]], start: datetime, end: datetime) -> list[dict[str, Any]]:
    """Runs that could have written state in [start, end]: not a read-only caller, on any branch.

    A run counts when its lifetime overlaps the window. A run still in progress counts from its creation.
    A skipped run never started a job and does not count.
    """
    out = []
    for run in runs:
        if is_read_only_run(run) or run.get("conclusion") == "skipped":
            continue
        created = parse_time(run.get("created_at") or run.get("run_started_at"))
        if created is None or created > end:
            continue
        if run.get("status") == "completed":
            finished = parse_time(run.get("updated_at"))
            if finished is None or finished < start:
                continue
        out.append(_summarize(run))
    return out


async def fetch_writer_runs(gh: Any, start: datetime, end: datetime) -> dict[str, Any]:
    """Runs of the repository that could have written state between ``start`` and ``end``.

    Raises when GitHub fails. ``truncated`` is true when the listing was cut off before every run in range.
    """
    created = f"{(start - CREATED_LOOKBEHIND).strftime('%Y-%m-%dT%H:%M:%SZ')}..{end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    runs: list[dict[str, Any]] = []
    total = 0
    for page in range(1, MAX_RUN_PAGES + 1):
        body = await gh.list_repository_runs(created=created, per_page=RUNS_PER_PAGE, page=page)
        batch = body.get("workflow_runs") or []
        total = int(body.get("total_count") or 0)
        runs.extend(batch)
        if len(batch) < RUNS_PER_PAGE or len(runs) >= total:
            break
    return {"runs": writer_runs(runs, start, end), "truncated": len(runs) < total}


def classify(
    previous: StateObservation | None,
    *,
    lineage: str | None,
    serial: int | None,
    lookup: Callable[[datetime], dict[str, Any]],
    window_end: datetime,
) -> tuple[str, dict[str, Any]]:
    """Classification and evidence for a new observation. ``lookup(start)`` correlates writer runs on demand."""
    if previous is None:
        return "baseline", {}
    evidence: dict[str, Any] = {"previous": {
        "lineage": previous.lineage, "serial": previous.serial, "run_id": previous.run_id,
        "observed_at": utc(previous.observed_at).isoformat() if previous.observed_at else None,
    }}
    if previous.lineage != lineage:
        return "state_replaced", evidence
    if previous.serial == serial:
        return "unchanged", evidence
    if previous.serial is None or serial is None:
        return "unknown", {**evidence, "error": "the state serial is missing from a scan"}
    evidence["serial_delta"] = serial - previous.serial
    start = utc(previous.observed_at) - WINDOW_MARGIN
    end = max(window_end, start)
    evidence["window"] = {"start": start.isoformat(), "end": end.isoformat()}
    if serial < previous.serial:
        # No pipeline run lowers a serial. The state was restored from a backup or another copy.
        return "outside_pipeline", {**evidence, "serial_decreased": True}
    try:
        found = lookup(start)
    except Exception as exc:  # GitHub unreachable, token missing or rate limited: say so, do not guess
        return "unknown", {**evidence, "error": f"GitHub run lookup failed: {str(exc)[:200]}"}
    evidence["runs"] = found["runs"]
    if found["runs"]:
        return "pipeline", evidence
    if found.get("truncated"):
        return "unknown", {**evidence, "error": "GitHub listed too many runs to rule out a pipeline write"}
    return "outside_pipeline", evidence


def describe(obs: StateObservation) -> str:
    evidence = json.loads(obs.evidence_json or "{}")
    previous = evidence.get("previous") or {}
    if obs.classification == "state_replaced":
        return (f"The Terraform state at this target has a new lineage ({previous.get('lineage')} to {obs.lineage}). "
                "It was replaced or recreated, so earlier findings may describe a different state.")
    if obs.classification == "outside_pipeline":
        move = f"serial {previous.get('serial')} to {obs.serial}"
        return (f"The Terraform state changed ({move}) with no GitHub Actions run in the repository that could "
                "have written it. Someone may have run Terraform from a workstation or script.")
    return ""


def notice_for(obs: StateObservation | None) -> dict[str, Any] | None:
    """The finding-detail notice for a target whose latest observation is outside_pipeline or state_replaced."""
    if obs is None or obs.classification not in NOTICE_CLASSIFICATIONS:
        return None
    return {
        "classification": obs.classification, "observed_at": utc(obs.observed_at).isoformat(),
        "serial": obs.serial, "lineage": obs.lineage, "run_id": obs.run_id, "summary": describe(obs),
        "evidence": json.loads(obs.evidence_json or "{}"),
    }


def serialize(obs: StateObservation) -> dict[str, Any]:
    return {
        "id": obs.id, "target_id": obs.target_id, "repo": obs.repo, "root_dir": obs.root_dir,
        "workspace": obs.workspace, "lineage": obs.lineage, "serial": obs.serial, "state_digest": obs.state_digest,
        "commit_sha": obs.commit_sha, "run_id": obs.run_id, "observed_at": utc(obs.observed_at).isoformat(),
        "classification": obs.classification, "evidence": json.loads(obs.evidence_json or "{}"),
        "summary": describe(obs),
    }
