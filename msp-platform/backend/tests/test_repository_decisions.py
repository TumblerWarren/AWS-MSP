"""Repository submissions are complete, idempotent, and partitioned before dispatch."""
import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.config import Settings
from app.models import Finding, RepositoryDecisionRequest, RepositoryDecisionBatch
from app.services.orchestrator import Orchestrator
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store


def setup(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'batch.db'}")
    store.init_db()
    orch = Orchestrator(store, Settings(_env_file=None))
    for i in range(2):
        store.save_finding(Finding(id=f"f{i}", repo="acme/infra", address=f"aws_instance.app{i}",
            resource_type="aws_instance", drift_hash=f"drift{i}", fingerprint=f"fp{i}",
            changes_json=json.dumps([{"path": "instance_type", "before": "t3.micro", "after": "t3.small"}])))
    return store, orch, RepositoryDecisions(orch)


def request(service, lane="defer", request_id="request"):
    entries = []
    for f in service.findings("acme/infra"):
        surface = service.surface(f)
        selections = []
        for item in surface["compiledItems"]:
            opt = next(o for o in item["options"] if o["execution_kind"] == lane)
            selections.append({"item_id": item["item_id"], "option_id": opt["option_id"]})
        entries.append({"finding_id": f.id, "decision": {"expected_fingerprint": f.fingerprint,
            "decision_version": surface["decisionVersion"], "selections": selections}})
    return RepositoryDecisionRequest(request_id=request_id, findings=entries)


def test_undecided_lists_every_missing_item(tmp_path):
    _, _, service = setup(tmp_path)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(service.submit("acme/infra", RepositoryDecisionRequest(request_id="missing"), "engineer", None))
    assert exc.value.status_code == 422
    assert {i["finding_id"] for i in exc.value.detail["undecided"]} == {"f0", "f1"}


def test_defer_persists_and_replays_exact_request(tmp_path):
    store, _, service = setup(tmp_path)
    req = request(service)
    result = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert result["status"] == "completed"
    again = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert again == result
    assert len(store.list_repository_batches("acme/infra")) == 1
    assert all(any(a.event_type == "drift_deferred" for a in store.list_audit(f"f{i}")) for i in range(2))


def test_second_running_batch_is_conflict(tmp_path):
    store, _, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="first"))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(service.submit("acme/infra", request(service), "engineer", None))
    assert exc.value.status_code == 409 and exc.value.detail["batch_id"] == batch.id


def test_stale_fingerprint_refreshes_instead_of_conflict(tmp_path, monkeypatch):
    _, _, service = setup(tmp_path)
    req = request(service)
    req.findings[0].decision.expected_fingerprint = "old"
    refresh = AsyncMock()
    monkeypatch.setattr(service, "refresh", refresh)
    asyncio.run(service.submit("acme/infra", req, "engineer", None))
    refresh.assert_awaited_once()


def test_refresh_with_new_drift_requires_new_decision(tmp_path, monkeypatch):
    store, _, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="first", status="refreshing", evidence_json=json.dumps({"f0": "drift0"}),
        lanes_json=json.dumps({"pending_targets": ["target"]})))
    dispatch = AsyncMock()
    monkeypatch.setattr(service, "dispatch", dispatch)
    asyncio.run(service.resume("target"))
    assert store.list_repository_batches("acme/infra")[0].status == "needs_decisions"
    dispatch.assert_not_awaited()


def test_restore_grouped_once_per_workspace(tmp_path, monkeypatch):
    _, orch, service = setup(tmp_path)
    from types import SimpleNamespace
    restore = AsyncMock(return_value=([], SimpleNamespace(id="run")))
    monkeypatch.setattr(orch, "restore_workspace", restore)
    asyncio.run(service.restore([{"finding_id": "f0"}, {"finding_id": "f1"}], "engineer", "signed-in"))
    restore.assert_awaited_once()
    assert len(restore.call_args.args[0]) == 2


def test_all_updates_are_collected_for_one_publication(tmp_path, monkeypatch):
    _, _, service = setup(tmp_path)
    publish = AsyncMock(return_value={"url": "https://github.com/acme/infra/pull/1", "number": 1, "remediation_id": "r"})
    monkeypatch.setattr(service, "publish", publish)
    result = asyncio.run(service.submit("acme/infra", request(service, "terraform_pr"), "engineer", None))
    publish.assert_awaited_once()
    assert len(publish.call_args.args[1]) == 2
    assert result["status"] == "waiting_pr"


def test_changed_held_restore_never_runs(tmp_path, monkeypatch):
    store, _, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="held", status="refreshing_held", lanes_json=json.dumps({"held_restores": [
            {"finding_id": "f0", "reviewed_changes": [{"path": "instance_type", "before": "different"}]}]})))
    restore = AsyncMock()
    monkeypatch.setattr(service, "restore", restore)
    asyncio.run(service.resume_held(batch))
    assert batch.status == "needs_decisions"
    restore.assert_not_awaited()


def test_different_resource_restore_starts_before_publication(tmp_path, monkeypatch):
    _, _, service = setup(tmp_path)
    req = request(service, "terraform_pr")
    restore_req = request(service, "restore_aws")
    req.findings[1] = restore_req.findings[1]
    order = []
    async def restore(items, actor, authorized_by):
        order.append("restore")
        assert len(items) == 1
        return [{"remediation_id": "restore", "finding_ids": [items[0]["finding_id"]]}]
    async def publish(*args):
        order.append("publish")
        return {"url": "https://example.com/pr", "number": 1, "remediation_id": "pr"}
    monkeypatch.setattr(service, "restore", restore)
    monkeypatch.setattr(service, "publish", publish)
    result = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert order == ["restore", "publish"]
    assert result["lanes"]["held_restores"] == []


def test_same_resource_restore_resumes_after_merge_and_scan(tmp_path, monkeypatch):
    from app.models import Remediation
    store, _, service = setup(tmp_path)
    f = store.get_finding("f0")
    changes = json.loads(f.changes_json)
    restore_change = {"path": "monitoring", "before": False, "after": True}
    f.changes_json = json.dumps(changes + [restore_change])
    store.save_finding(f)
    req = request(service, "terraform_pr")
    entry = next(e for e in req.findings if e.finding_id == "f0")
    item = next(it for it in service.surface(f)["compiledItems"] if it["attribute_path"] == "monitoring")
    sel = next(s for s in entry.decision.selections if s.item_id == item["item_id"])
    sel.option_id = next(o["option_id"] for o in item["options"] if o["execution_kind"] == "restore_aws")
    rem = Remediation(finding_id="f0", direction="update_iac", status="pr_open",
                      bound_fingerprint=f.fingerprint, bound_drift_hash=f.drift_hash)
    async def publish(*args):
        store.save_remediation(rem)
        return {"url": "https://example.com/pr", "number": 1, "remediation_id": rem.id}
    monkeypatch.setattr(service, "publish", publish)
    restore = AsyncMock(return_value=[])
    monkeypatch.setattr(service, "restore", restore)
    result = asyncio.run(service.submit("acme/infra", req, "engineer", "signed-in"))
    assert len(result["lanes"]["held_restores"]) == 1
    assert restore.call_args.args[0] == []
    rem.status = "pr_merged"
    store.save_remediation(rem)
    async def refresh(batch, findings, *, held=False):
        assert held
        service.save(batch, "refreshing_held", pending_targets=["target"])
    monkeypatch.setattr(service, "refresh", refresh)
    asyncio.run(service.advance())
    fresh = store.get_finding("f0")
    fresh.changes_json = json.dumps([restore_change])
    fresh.fingerprint = "post-merge"
    store.save_finding(fresh)
    asyncio.run(service.resume("target"))
    assert len(restore.call_args.args[0]) == 1
    assert restore.call_args.args[2] == "signed-in"
    assert store.list_repository_batches("acme/infra")[0].status == "completed"
