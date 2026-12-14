from datetime import datetime, timezone

import pytest

from app.config import Settings
from app.models import Finding
from app.services.orchestrator import Orchestrator
from app.store import Store


@pytest.mark.parametrize("case", ["clean", "adopted", "first_scan", "wrong_root", "stale", "different_instance", "incomplete", "missing_address", "untrusted_branch", "direct_ingest"])
def test_workflow_resolution_requires_fresh_matching_resource(tmp_path, case):
    store = Store(f"sqlite:///{tmp_path / 'findings.db'}")
    store.init_db()
    repo = "example/infra"
    orchestrator = Orchestrator(store, Settings(github_repo=repo, github_default_branch="main"))
    finding = Finding(
        repo=repo, account_id="123456789012", region="ap-south-1", root_dir="ec2", address="aws_instance.app",
        resource_type="aws_instance", resource_id="i-123", state_lineage="lineage", state_serial=4,
        fingerprint="fingerprint", drift_hash="hash",
    )
    if case != "first_scan":
        finding = store.save_finding(finding)
    resource_id = "i-another" if case == "different_instance" else "i-123"
    observed = datetime.now(timezone.utc).isoformat() if case != "stale" else "2020-01-01T00:00:00Z"
    plan = {
        "complete": case != "incomplete", "errored": False, "timestamp": observed, "resource_drift": [],
        "ballast_redacted": True, "resource_changes": [] if case == "missing_address" else [{
            "address": finding.address, "type": finding.resource_type, "mode": "managed",
            "change": {"actions": ["no-op"], "before": {"id": resource_id}, "after": {"id": resource_id}},
        }],
    }
    if case in {"adopted", "first_scan"}:
        plan["resource_changes"][0]["change"].update(before={"id": resource_id, "disabled": True}, after={"id": resource_id, "disabled": True})
        plan["resource_drift"] = [{"address": finding.address, "type": finding.resource_type, "name": "app", "mode": "managed",
                                   "change": {"actions": ["update"], "before": {"id": resource_id, "disabled": False},
                                              "after": {"id": resource_id, "disabled": True}}}]
    meta = dict(workflow="drift-check", root_dir="network" if case == "wrong_root" else "ec2",
                commit_sha="sha", state_lineage="lineage", state_serial=4, ref="refs/heads/main",
                account_id=finding.account_id, region=finding.region, run_id="123")
    run = dict(id=123, conclusion="success", status="completed", head_sha="sha",
               head_branch="feature" if case == "untrusted_branch" else "main")
    if case == "direct_ingest":
        orchestrator.ingest_plan(plan, {**meta, "repo": repo})
    else:
        orchestrator._ingest_workflow_report(plan, meta, repo, run)
    if case == "first_scan":
        assert store.list_findings() == []
        return
    assert store.get_finding(finding.id).status == ("resolved" if case in {"clean", "adopted"} else "open")
    assert len(store.list_audit(finding.id)) == int(case in {"clean", "adopted"})
