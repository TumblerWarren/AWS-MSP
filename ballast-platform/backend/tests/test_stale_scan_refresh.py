"""A scan older than the target's settings never blocks a fix.

Live case: after a rebind and re-verify, every Restore/Update choice returned
"Reviewed binding or state changed" and rescans didn't clear it, because the ingest
check dropped the scan's evidence without saying why. Now Ballast records the reason,
re-scans with the current settings itself, and continues the engineer's choice
when the drift is unchanged. Only a fix that is already running or waiting stops it.
"""

import asyncio
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from ballast_adapters.blast_radius import bound_unit_from_payload
from ballast_adapters.review_identity import binding_field_digests
from ballast_policy import redact_plan

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.models import ExecuteDecisionSurfaceRequest
from app.services.orchestrator import Orchestrator
from app.store import Store

from test_central_runner import reviewed_identity

REV_OLD, REV_NEW = "a" * 40, "b" * 40


def _setup(tmp_path):
    cfg = Settings(
        _env_file=None, database_url=f"sqlite:///{tmp_path / 'test.db'}", api_token="engineer-test",
        agent_token="agent-test", github_repo="acme/worker", github_token="github",
        github_default_branch="main", dry_run_github=False,
    )
    store = Store(cfg.database_url)
    store.init_db()
    target = {
        "id": "target", "repo": "acme/infra", "root_dir": ".", "workspace": "default", "account_id": "123456789012",
        "region": "us-east-1", "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
             "apply_role_arn": "arn:aws:iam::123456789012:role/repository-apply",
        "state_locator": "s3://state-test/app.tfstate", "terraform_version": "1.10.5", "engine": "terraform",
        "status": "verified", "runner": "central", "revision": REV_NEW, "branch": "main",
    }
    store.insert_targets([target])
    return cfg, store, Orchestrator(store, cfg), store.get_target("target")


def _ingest(orch, target_payload, run_id, *, plan=None):
    unit = bound_unit_from_payload(target_payload)
    plan = redact_plan({**(plan or ec2_tag_drift_plan()), "timestamp": datetime.now(timezone.utc).isoformat()})
    meta = {
        "engine": "terraform", "target_id": "target", "repo": "acme/infra", "root_dir": ".", "workspace": "default",
        "account_id": "123456789012", "region": "us-east-1", "state_lineage": "lin-1", "state_serial": 1,
        "state_digest": None, "commit_sha": REV_NEW, "workflow": "central-drift-check", "run_id": str(run_id),
        "ref": "refs/heads/main", "reviewed_identity": reviewed_identity(target_payload),
        "binding_fields": binding_field_digests(unit),
    }
    run = {"head_branch": "main", "id": run_id, "status": "completed", "conclusion": "success"}
    return orch._ingest_workflow_report(plan, meta, "acme/infra", run)


def _request(finding):
    return ExecuteDecisionSurfaceRequest(
        decided_by="engineer", rationale="restore", expected_fingerprint=finding.fingerprint,
        decision_version="v", selections=[{"item_id": "item", "option_id": "restore_aws"}],
    )


def test_a_scan_from_an_older_binding_names_what_changed(tmp_path):
    _, store, orch, target = _setup(tmp_path)
    stale_payload = {**orch._target_payload(target), "revision": REV_OLD}
    [finding] = _ingest(orch, stale_payload, 17)

    reason = store.get_target("target")["scan_review_error"]["reason"]
    assert "binding changed after the scan" in reason and "revision" in reason
    assert orch._review_error(finding, store.get_target("target")) == reason
    with pytest.raises(HTTPException) as exc:
        orch.reviewed_identity(finding, store.get_target("target"))
    assert "Reason:" in exc.value.detail and "revision" in exc.value.detail


def test_a_stale_scan_refreshes_and_continues_the_choice(tmp_path, monkeypatch):
    _, store, orch, target = _setup(tmp_path)
    [finding] = _ingest(orch, {**orch._target_payload(target), "revision": REV_OLD}, 17)
    dispatched = AsyncMock()
    monkeypatch.setattr(orch, "_start_scan_specs", dispatched)
    monkeypatch.setattr(orch, "_background", lambda coro: coro.close())

    result = asyncio.run(orch._queue_for_fresh_scan(finding, _request(finding), "engineer@example.com"))
    assert result["executed_lanes"] == ["refresh_scan"] and "Refreshing evidence first" in result["summary"]
    [spec] = dispatched.call_args.args[0]
    assert spec["workflow_file"] == "ballast-drift.yml"
    assert json.loads(spec["inputs"]["target"])["revision"] == REV_NEW

    # A second engineer choosing while the first one waits is the only block.
    waiting = store.get_finding(finding.id)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch._queue_for_fresh_scan(waiting, _request(waiting), "other@example.com"))
    assert exc.value.status_code == 409 and "already waiting" in exc.value.detail

    resumed = []

    async def execute(finding_id, req, *, authorized_by=None):
        resumed.append((finding_id, req, authorized_by))
        return {}

    monkeypatch.setattr(orch, "execute_decision_plan", execute)
    monkeypatch.setattr(orch, "_current_decision_version", lambda f: "current-version")
    [fresh] = _ingest(orch, orch._target_payload(store.get_target("target")), 18)
    asyncio.run(orch._resume_pending_decisions("target"))

    assert orch._review_error(fresh, store.get_target("target")) == ""
    [(finding_id, req, authorized_by)] = resumed
    assert finding_id == finding.id and authorized_by == "engineer@example.com"
    assert req.expected_fingerprint == store.get_finding(finding.id).fingerprint
    assert req.decision_version == "current-version"
    assert store.get_finding(finding.id).pending_decision_json is None
    assert "decision_resumed" in [event.event_type for event in store.list_audit(finding.id)]


def test_changed_drift_asks_the_engineer_to_choose_again(tmp_path, monkeypatch):
    _, store, orch, target = _setup(tmp_path)
    [finding] = _ingest(orch, {**orch._target_payload(target), "revision": REV_OLD}, 17)
    monkeypatch.setattr(orch, "_start_scan_specs", AsyncMock())
    monkeypatch.setattr(orch, "_background", lambda coro: coro.close())
    asyncio.run(orch._queue_for_fresh_scan(finding, _request(finding), None))
    pending = json.loads(store.get_finding(finding.id).pending_decision_json)
    pending["drift_hash"] = "different"
    waiting = store.get_finding(finding.id)
    waiting.pending_decision_json = json.dumps(pending)
    store.save_finding(waiting)

    executed = AsyncMock()
    monkeypatch.setattr(orch, "execute_decision_plan", executed)
    _ingest(orch, orch._target_payload(store.get_target("target")), 18)
    asyncio.run(orch._resume_pending_decisions("target"))

    executed.assert_not_called()
    assert "decision_needs_review" in [event.event_type for event in store.list_audit(finding.id)]


def test_a_current_scan_does_not_trigger_a_refresh(tmp_path, monkeypatch):
    _, _, orch, target = _setup(tmp_path)
    [finding] = _ingest(orch, orch._target_payload(target), 17)
    dispatched = AsyncMock()
    monkeypatch.setattr(orch, "_start_scan_specs", dispatched)
    assert asyncio.run(orch._queue_for_fresh_scan(finding, _request(finding), None)) is None
    dispatched.assert_not_called()


@pytest.mark.parametrize("engine_config, record", [
    ({"workspace_key_prefix": "env:"}, {}),
    ({"workspace_key_prefix": "env:", "workspace": "default"}, {"workspace_key_prefix": "env:"}),
    ({"workspace_key_prefix": "tenants"}, {"workspace_key_prefix": "tenants"}),
])
def test_runner_and_backend_compute_the_same_binding(tmp_path, engine_config, record):
    """Live case: a target whose engine_config held the default prefix "env:" got a different binding hash in the
    runner than in the backend, so no scan could ever authorize Restore or Update IaC."""
    import os
    import sys
    from pathlib import Path
    from ballast_adapters.review_identity import binding_identity
    os.environ.setdefault("RUNNER_TEMP", str(tmp_path))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import central_runner as runner

    _, _, orch, target = _setup(tmp_path)
    payload = orch._target_payload({**target, **record, "engine_config": engine_config})
    raw = json.loads(json.dumps(payload))
    raw["engine"] = runner._resolve_engine(raw)
    in_runner = runner.target_to_bound_unit(runner.parse_target(raw, engine=raw["engine"]), engine=raw["engine"])
    assert binding_identity(in_runner) == binding_identity(bound_unit_from_payload(payload))


def test_opentofu_plan_without_complete_key_authorizes_when_not_errored(tmp_path):
    """Live case: OpenTofu show -json omits 'complete' when errored=false; it must authorize actions while complete=False still blocks."""
    _, store, orch, target = _setup(tmp_path)
    plan_missing_complete = ec2_tag_drift_plan()
    plan_missing_complete.pop("complete", None)
    [finding] = _ingest(orch, orch._target_payload(target), 17, plan=plan_missing_complete)
    assert not store.get_target("target").get("scan_review_error")
    assert orch._review_error(finding, store.get_target("target")) == ""

    plan_incomplete = {**ec2_tag_drift_plan(), "complete": False}
    _ingest(orch, orch._target_payload(target), 18, plan=plan_incomplete)
    assert "incomplete or errored" in store.get_target("target")["scan_review_error"]["reason"]

