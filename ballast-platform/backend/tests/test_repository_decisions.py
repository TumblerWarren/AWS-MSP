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


@pytest.mark.parametrize("engine", ["terraform", "terragrunt"])
def test_prepare_adoption_reads_verified_target_dictionary(tmp_path, monkeypatch, engine):
    from types import SimpleNamespace
    from unittest.mock import Mock

    store, orch, service = setup(tmp_path)
    finding = store.get_finding("f0")
    target = {"engine": engine, "id": "target"}
    adoptions = [{"address": finding.address, "path": "instance_type", "value": "t3.small"}]
    monkeypatch.setattr(orch, "_verified_target_for", lambda f: target)
    monkeypatch.setattr(orch, "reviewed_identity", Mock(return_value={}))
    monkeypatch.setattr(orch, "_target_payload", Mock(return_value={"var_files": ["prod.tfvars"]}))
    monkeypatch.setattr("app.services.orchestrator._approved_adoptions", lambda *args: adoptions)
    prepare = Mock(return_value="prepared")
    monkeypatch.setattr("app.agents.patcher_workspace.prepare_adoption", prepare)
    patch = AsyncMock(return_value=SimpleNamespace(modified_files=["main.tf"], diff="changed", summary="adopt"))
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    monkeypatch.setattr(orch, "_validate_and_scan_patch_files", lambda *args: ({"main.tf"}, []))
    updates = [{"finding_id": finding.id, "expected_fingerprint": finding.fingerprint,
                "extra_instructions": "", "scoped_addresses": [finding.address]}]

    files, _, scope, meta = asyncio.run(service.prepare(tmp_path, updates))

    assert files == {"main.tf"} and scope == {finding.address}
    assert meta["approved_adoptions"] == adoptions
    if engine == "terraform":
        prepare.assert_called_once()
        assert prepare.call_args.args[2] == ("prod.tfvars",)
        assert patch.call_args.kwargs["prepared_adoption"] == "prepared"
        assert patch.call_args.kwargs["allow_dirty"] is True
    else:
        prepare.assert_not_called()
        assert "prepared_adoption" not in patch.call_args.kwargs
        assert patch.call_args.kwargs["allow_dirty"] is True


def test_defer_persists_and_replays_exact_request(tmp_path):
    store, _, service = setup(tmp_path)
    req = request(service)
    result = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert result["status"] == "completed"
    again = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert again == result
    assert len(store.list_repository_batches("acme/infra")) == 1
    assert all(any(a.event_type == "drift_deferred" for a in store.list_audit(f"f{i}")) for i in range(2))
    assert all(store.get_finding(f"f{i}").status == "deferred" for i in range(2))
    assert service.view("acme/infra")["summary"]["undecided"] == []


def test_deferred_findings_do_not_block_decisions_on_new_drift(tmp_path):
    store, _, service = setup(tmp_path)
    asyncio.run(service.submit("acme/infra", request(service), "engineer", None))
    store.save_finding(Finding(id="new", repo="acme/infra", address="aws_instance.new",
        resource_type="aws_instance", drift_hash="new-drift", fingerprint="new-fp",
        changes_json=json.dumps([{"path": "instance_type", "before": "t3.micro", "after": "t3.small"}])))
    req = request(service, request_id="new-drift")
    assert [entry.finding_id for entry in req.findings] == ["new"]
    result = asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert result["status"] == "completed"
    assert all(store.get_finding(f"f{i}").status == "deferred" for i in range(2))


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


def test_branch_merge_refreshes_before_patching(tmp_path, monkeypatch):
    from types import SimpleNamespace
    _, orch, service = setup(tmp_path)
    orch.settings.github_repo, orch.settings.github_token = "acme/infra", "test"
    target = {"repo": "acme/infra", "branch": "main"}
    monkeypatch.setattr(orch, "_verified_target_for", lambda finding: target)
    head = AsyncMock(return_value="new-head")
    monkeypatch.setattr(orch, "_repo_workflow_client", lambda target: SimpleNamespace(get_branch_head=head))
    refresh, dispatch = AsyncMock(), AsyncMock()
    monkeypatch.setattr(service, "refresh", refresh)
    monkeypatch.setattr(service, "dispatch", dispatch)
    asyncio.run(service.submit("acme/infra", request(service), "engineer", None))
    refresh.assert_awaited_once()
    dispatch.assert_not_awaited()
    head.assert_awaited_once_with("main")


def test_restore_only_batch_recovers_without_patch_updates(tmp_path):
    store, _, service = setup(tmp_path)
    store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="interrupted", status="running", lanes_json=json.dumps({"plan": {"restores": [{}]}})))
    asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    assert batch.status == "needs_decisions"
    assert batch.active_repo is None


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


def test_combined_publication_uses_batch_branch_and_records_every_finding(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    _, orch, service = setup(tmp_path)
    batch = service.store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="patch"))
    updates = [{"finding_id": f.id, "expected_fingerprint": f.fingerprint,
        "extra_instructions": "approved custom value", "scoped_addresses": [f.address],
        "approval_meta": {"expected_values": [{"address": f.address, "attribute_path": "instance_type", "desired_value": "t3.small"}]}}
        for f in service.findings("acme/infra")]
    monkeypatch.setattr(orch, "_prepare_repo_workspace", Mock())
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", AsyncMock(return_value=SimpleNamespace(
        diff="changed", modified_files=["main.tf"], summary="Update approved values")))
    monkeypatch.setattr(orch, "_validate_and_scan_patch_files", Mock(return_value=({"main.tf"}, [])))
    commit = AsyncMock(return_value=({"number": 1, "html_url": "https://example.com/pr"}, "a"*40, "b"*40, {}))
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", commit)
    asyncio.run(service.publish(batch, updates, "engineer"))
    commit.assert_awaited_once()
    assert commit.call_args.args[1] == f"ballast/drift-fix-{batch.id}"
    record = commit.call_args.kwargs["approval_meta"]
    assert {r["finding_id"] for r in record["repository_decisions"]} == {"f0", "f1"}
    assert len(record["expected_values"]) == 2
    rem = service.store.list_remediations(updates[0]["finding_id"])[0]
    assert rem.branch_name == f"ballast/drift-fix-{batch.id}"


def test_combined_patch_still_rejects_added_provisioner(tmp_path):
    import subprocess
    _, orch, _ = setup(tmp_path)
    repo = tmp_path / "git"
    repo.mkdir()
    base = 'resource "aws_instance" "a" { ami = "ami-123" }\nresource "aws_instance" "b" { ami = "ami-456" }\n'
    (repo / "main.tf").write_text(base)
    for args in (["init", "-q"], ["config", "user.email", "test@example.com"], ["config", "user.name", "Test"],
                 ["add", "main.tf"], ["commit", "-qm", "baseline"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True)
    (repo / "main.tf").write_text(base + 'resource "null_resource" "exec" { provisioner "local-exec" { command = "echo forbidden" } }\n')
    with pytest.raises(RuntimeError, match="security checks"):
        orch._validate_and_scan_patch_files(repo, ".")


def test_repository_api_lists_all_items_and_rejects_incomplete_submit(tmp_path):
    from app.main import create_app
    from fastapi.testclient import TestClient
    store, _, _ = setup(tmp_path)
    app = create_app(Settings(_env_file=None, database_url=str(store.engine.url), api_token="engineer-token", agent_token="agent-token"))
    with TestClient(app) as client:
        headers = {"Authorization": "Bearer engineer-token"}
        response = client.get("/api/repositories/acme/infra/decisions", headers=headers)
        assert response.status_code == 200
        assert len(response.json()["findings"]) == 2
        response = client.post("/api/repositories/acme/infra/decisions", headers=headers,
                               json={"request_id": "incomplete", "findings": []})
        assert response.status_code == 422
        assert len(response.json()["detail"]["undecided"]) == 2


def test_one_finding_can_mix_adoption_and_custom_update_in_one_batch(tmp_path, monkeypatch):
    import app.services.orchestrator as orchestration
    import app.services.repository_decisions as repository
    store, _, service = setup(tmp_path)
    f = store.get_finding("f0")
    f.changes_json = json.dumps(json.loads(f.changes_json) + [{"path": "monitoring", "before": False, "after": True}])
    store.save_finding(f)
    compile_surface = orchestration.compile_decision_surface
    def compile_with_custom(finding, report):
        surface = compile_surface(finding, report)
        for item in surface["compiledItems"]:
            if item["attribute_path"] == "monitoring":
                template = next(o for o in item["options"] if o["execution_kind"] == "terraform_pr")
                item["options"].append({**template, "option_id": "customize_value", "inputs": [
                    {"name": "desired_value", "label": "Desired", "input_type": "text", "required": True}]})
        return surface
    monkeypatch.setattr(orchestration, "compile_decision_surface", compile_with_custom)
    monkeypatch.setattr(repository, "compile_decision_surface", compile_with_custom)
    req = request(service, "terraform_pr")
    entry = next(e for e in req.findings if e.finding_id == "f0")
    item = next(i for i in service.surface(f)["compiledItems"] if i["attribute_path"] == "monitoring")
    selection = next(s for s in entry.decision.selections if s.item_id == item["item_id"])
    selection.option_id = "customize_value"
    selection.inputs = {"desired_value": "false"}
    publish = AsyncMock(return_value={"url": "https://example.com/pr", "number": 1, "remediation_id": "pr"})
    monkeypatch.setattr(service, "publish", publish)
    asyncio.run(service.submit("acme/infra", req, "engineer", None))
    assert len(publish.call_args.args[1]) == 3
    assert len([u for u in publish.call_args.args[1] if u["finding_id"] == "f0"]) == 2


def test_publication_recovery_keeps_the_repository_branch(tmp_path, monkeypatch):
    from app.models import Remediation
    store, orch, service = setup(tmp_path)
    f = store.get_finding("f0")
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="recover"))
    branch = f"ballast/drift-fix-{batch.id}"
    rem = Remediation(finding_id=f.id, direction="update_iac", status="running",
                      bound_fingerprint=f.fingerprint, bound_drift_hash=f.drift_hash)
    key, op, _ = orch.operations.claim(f, "request-digest", rem, request_id=batch.id)
    def expire(document):
        document["operation"].update(phase="publishing", lease=0)
    orch.operations.mutate(key, expire)
    service.save(batch, update_operation={"key": key, "id": rem.id, "finding_id": f.id})
    monkeypatch.setattr(orch, "_recover_publication", AsyncMock(return_value=(
        {"number": 1, "html_url": "https://example.com/pr"}, "a"*40, "b"*40, {"branch": branch})))
    asyncio.run(service.advance())
    recovered = store.get_remediation(rem.id)
    assert recovered.branch_name == branch and recovered.status == "pr_open"
    assert store.list_repository_batches("acme/infra")[0].status == "waiting_pr"


@pytest.mark.parametrize("shared", [False, True])
def test_root_publications_have_independent_approvals_and_merge_shared_files(tmp_path, monkeypatch, shared):
    from types import SimpleNamespace
    from unittest.mock import Mock
    store, orch, service = setup(tmp_path)
    for i, root in enumerate(("stacks/orders", "stacks/payments")):
        f = store.get_finding(f"f{i}")
        f.root_dir, f.target_id = root, f"target{i}"
        store.save_finding(f)
    monkeypatch.setattr(orch, "_verified_target_for", lambda f: {"id": f.target_id, "root_dir": f.root_dir, "pr_group": "root"})
    monkeypatch.setattr(orch, "reviewed_identity", Mock(return_value={}))
    def checkout(work, branch, finding):
        work.mkdir(parents=True)
    monkeypatch.setattr(orch, "_prepare_repo_workspace", checkout)
    async def patch(**kwargs):
        f, work = kwargs["finding"], kwargs["repo_dir"]
        name = "modules/shared/main.tf" if shared else f.root_dir + "/main.tf"
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((path.read_text() if path.exists() else "") + f.id)
        return SimpleNamespace(modified_files=[name], diff="changed", summary=f.id)
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    monkeypatch.setattr(orch, "_validate_and_scan_patch_files", lambda work, root: ({p.relative_to(work).as_posix() for p in work.rglob("*.tf")}, []))
    commit = AsyncMock(side_effect=lambda *args, **kwargs: ({"number": len(store.list_remediations("f0")) + len(store.list_remediations("f1")) + 1, "html_url": "https://example.com/pr"}, "a"*40, "b"*40, kwargs["approval_meta"]))
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", commit)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="group"))
    updates = [{"finding_id": f.id, "expected_fingerprint": f.fingerprint, "extra_instructions": "", "scoped_addresses": [f.address], "approval_meta": {"expected_values": [{"address": f.address}]}} for f in service.findings("acme/infra")]
    asyncio.run(service.publish_groups(batch, updates, "engineer"))
    lanes = json.loads(batch.lanes_json)
    assert len(lanes["prs"]) == (1 if shared else 2)
    assert len(lanes["update_operations"]) == len(lanes["prs"])
    assert len({call.args[1] for call in commit.call_args_list}) == len(lanes["prs"])
    approvals = [call.kwargs["approval_meta"]["repository_decisions"] for call in commit.call_args_list]
    assert sorted(a["finding_id"] for group in approvals for a in group) == ["f0", "f1"]
    assert all(call.args[1].startswith(f"ballast/drift-fix-{batch.id}-") for call in commit.call_args_list)
    assert bool(lanes.get("merged_groups")) == shared
    count = commit.await_count
    asyncio.run(service.publish_groups(batch, updates, "engineer"))
    assert commit.await_count == count
    assert len({store.get_remediation(pr["remediation_id"]).approval_record_json for pr in lanes["prs"]}) == len(lanes["prs"])


def test_held_restore_only_waits_for_its_group(tmp_path, monkeypatch):
    from app.models import Remediation
    store, _, service = setup(tmp_path)
    prs = []
    for i, status in enumerate(("pr_merged", "pr_open")):
        rem = store.save_remediation(Remediation(finding_id=f"f{i}", direction="update_iac", status=status, bound_fingerprint=f"fp{i}", bound_drift_hash=f"drift{i}"))
        prs.append({"group": str(i), "remediation_id": rem.id})
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="held-group", status="waiting_pr",
        lanes_json=json.dumps({"prs": prs, "pr_groups": [{"group": str(i), "updates": [{"finding_id": f"f{i}"}]} for i in range(2)],
            "held_restores": [{"finding_id": f"f{i}"} for i in range(2)]})))
    refresh = AsyncMock()
    monkeypatch.setattr(service, "refresh", refresh)
    asyncio.run(service.advance())
    assert [f.id for f in refresh.call_args.args[1]] == ["f0"]
    assert batch.active_repo


def test_root_group_uses_target_path_and_ignores_workspace(tmp_path, monkeypatch):
    store, orch, service = setup(tmp_path)
    monkeypatch.setattr(orch, "_verified_target_for", lambda f: {"root_dir": "stacks/orders", "pr_group": "root"})
    f = store.get_finding("f1")
    f.workspace = "production"
    store.save_finding(f)
    assert list(service.update_groups([{"finding_id": "f0"}, {"finding_id": "f1"}])) == ["root:stacks/orders"]



def test_each_group_recovers_its_own_publication_journal(tmp_path, monkeypatch):
    from app.models import Remediation
    store, orch, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="recover-groups", request_json=json.dumps({"actor": "engineer"})))
    journals, groups = {}, []
    for i in range(2):
        f = store.get_finding(f"f{i}")
        f.root_dir = f"stacks/root{i}"
        store.save_finding(f)
        group = f"root:{f.root_dir}"
        rem = Remediation(finding_id=f.id, direction="update_iac", status="running",
                          bound_fingerprint=f.fingerprint, bound_drift_hash=f.drift_hash)
        key, op, _ = orch.operations.claim(f, f"request{i}", rem, request_id=batch.id + ":" + group)
        orch.operations.mutate(key, lambda document: document["operation"].update(phase="publishing", lease=0))
        journals[group] = {"key": key, "id": rem.id, "finding_id": f.id}
        groups.append({"group": group, "updates": [{"finding_id": f.id}]})
    service.save(batch, "running", update_operations=journals, pr_groups=groups, plan={"updates": []})
    async def recover(f, key, op):
        return ({"number": int(f.id[-1])+1, "html_url": "https://example.com/" + f.id}, "a"*40, "b"*40,
                {"branch": f"ballast/drift-fix-{batch.id}-" + f.id})
    recovery = AsyncMock(side_effect=recover)
    monkeypatch.setattr(orch, "_recover_publication", recovery)
    asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    lanes = json.loads(batch.lanes_json)
    assert recovery.await_count == 2
    assert len(lanes["prs"]) == 2
    assert batch.status == "waiting_pr" and batch.active_repo
    asyncio.run(service.advance())
    assert recovery.await_count == 2


def test_advance_isolates_errors_across_repositories(tmp_path, monkeypatch):
    from app.models import Remediation
    store, orch, service = setup(tmp_path)
    other = store.get_finding("f1")
    other.repo = "acme/other"
    store.save_finding(other)
    store.save_repository_batch(RepositoryDecisionBatch(
        repo="acme/infra", active_repo="acme/infra", request_id="broken", status="waiting_error",
        request_json=json.dumps({"actor": "engineer"}),
        lanes_json=json.dumps({"plan": {"updates": [{"finding_id": "f0"}]}}),
    ))
    rem = store.save_remediation(Remediation(
        finding_id="f1", direction="restore", status="blocked",
        bound_fingerprint=other.fingerprint, bound_drift_hash=other.drift_hash,
    ))
    store.save_repository_batch(RepositoryDecisionBatch(
        repo="acme/other", active_repo="acme/other", request_id="healthy", status="waiting_restore",
        lanes_json=json.dumps({"restore_runs": [{"remediation_id": rem.id, "finding_ids": ["f1"]}]}),
    ))
    monkeypatch.setattr(service, "publish_groups", AsyncMock(side_effect=RuntimeError("boom")))
    asyncio.run(service.advance())
    healthy = store.list_repository_batches("acme/other")[0]
    assert healthy.status == "needs_decisions"
    assert healthy.active_repo is None


def test_cancel_releases_repository_and_preserves_started_work(tmp_path):
    store, _, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="old", status="waiting_error", lanes_json=json.dumps({"prs": [{"number": 7}]})))
    result = service.cancel("acme/infra", batch.id, "engineer")
    assert result["status"] == "cancelled"
    assert result["lanes"]["prs"] == [{"number": 7}]
    assert any(a.get("event") == "batch_cancelled" for a in result["audit"])
    asyncio.run(service.advance())
    assert not store.list_repository_batches("acme/infra")[0].active_repo
    assert asyncio.run(service.submit("acme/infra", request(service), "engineer", None))["status"] == "completed"


def test_restart_stale_lane_refreshes_then_resumes_unchanged_choices(tmp_path, monkeypatch):
    store, orch, service = setup(tmp_path)
    req = request(service)
    for f in service.findings("acme/infra"):
        f.target_id = "target"
        store.save_finding(f)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="old", status="waiting_error",
        request_json=json.dumps({"request": req.model_dump(mode="json"), "actor": "engineer", "authorized_by": None}),
        evidence_json=json.dumps({f.id: f.drift_hash for f in service.findings("acme/infra")}),
        lanes_json=json.dumps({"plan": {"updates": [{"finding_id": "f0"}]}})))
    # A new service instance loads the persisted waiting_error batch after restart.
    service = RepositoryDecisions(orch)
    monkeypatch.setattr(service, "publish_groups", AsyncMock(side_effect=HTTPException(409, "Sync a fresh drift scan before approving Terraform adoption.")))
    monkeypatch.setattr(orch, "_verified_target_for", lambda f: {"id": "target"})
    monkeypatch.setattr(orch, "_dispatch_target_scan", AsyncMock())
    monkeypatch.setattr(orch, "_watch_refresh_scan", AsyncMock())
    monkeypatch.setattr(orch, "_background", lambda coro: coro.close())
    monkeypatch.setattr(orch, "_review_error", lambda *args: None)
    asyncio.run(service.advance())
    assert store.list_repository_batches("acme/infra")[0].status == "refreshing"
    f = store.get_finding("f1")
    f.status = "resolved"
    store.save_finding(f)
    dispatch = AsyncMock()
    monkeypatch.setattr(service, "dispatch", dispatch)
    asyncio.run(service.resume("target"))
    assert [e.finding_id for e in dispatch.call_args.args[1].findings] == ["f0"]


def test_repeated_lane_errors_are_bounded_and_release_repository(tmp_path, monkeypatch):
    store, _, service = setup(tmp_path)
    store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="old", status="waiting_error", request_json=json.dumps({"actor": "engineer"}),
        lanes_json=json.dumps({"plan": {"updates": [{"finding_id": "f0"}]}})))
    monkeypatch.setattr(service, "publish_groups", AsyncMock(side_effect=RuntimeError("patch failed")))
    for _ in range(5):
        asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    assert batch.status == "failed" and batch.active_repo is None
    assert json.loads(batch.lanes_json)["lane_attempts"] == 3


def test_cancel_cannot_be_overwritten_by_inflight_worker(tmp_path):
    from app.services.repository_decisions import BatchCancelled
    store, _, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="old"))
    service.cancel("acme/infra", batch.id, "engineer")
    with pytest.raises(BatchCancelled):
        service.save(batch, "running")
    assert store.list_repository_batches("acme/infra")[0].status == "cancelled"


@pytest.mark.parametrize("changed", [False, True])
def test_refresh_checks_remaining_changes(tmp_path, monkeypatch, changed):
    store, orch, service = setup(tmp_path)
    req = request(service)
    reviewed = {f.id: json.loads(f.changes_json) for f in service.findings("acme/infra")}
    evidence = {f.id: f.drift_hash for f in service.findings("acme/infra")}
    f = store.get_finding("f0")
    f.target_id = "target"
    f.drift_hash = "new-hash"
    if changed:
        f.changes_json = json.dumps([{"path": "instance_type", "before": "t3.micro", "after": "t3.large"}])
    store.save_finding(f)
    store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="old", status="refreshing", evidence_json=json.dumps(evidence),
        request_json=json.dumps({"request": req.model_dump(mode="json"), "actor": "engineer", "authorized_by": None}),
        lanes_json=json.dumps({"pending_targets": ["target"], "reviewed_changes": reviewed})))
    monkeypatch.setattr(orch, "_review_error", lambda *args: None)
    dispatch = AsyncMock()
    monkeypatch.setattr(service, "dispatch", dispatch)
    asyncio.run(service.resume("target"))
    if changed:
        dispatch.assert_not_awaited()
        assert store.list_repository_batches("acme/infra")[0].status == "needs_decisions"
    else:
        dispatch.assert_awaited_once()


def test_watcher_refreshes_failed_restore_after_batch_becomes_inactive(tmp_path, monkeypatch):
    from app.models import Remediation
    store, orch, service = setup(tmp_path)
    rem = store.save_remediation(Remediation(
        finding_id="f0", direction="restore", status="running", correlation_id="restore-orphan",
        bound_fingerprint="fp0", bound_drift_hash="drift0",
    ))
    store.save_repository_batch(RepositoryDecisionBatch(
        repo="acme/infra", request_id="inactive", status="waiting_restore", active_repo=None,
        lanes_json=json.dumps({"restore_runs": [{"remediation_id": rem.id}]}),
    ))
    async def refresh(remediation_id):
        row = store.get_remediation(remediation_id)
        row.status = "blocked"
        store.save_remediation(row)
    refresh_mock = AsyncMock(side_effect=refresh)
    monkeypatch.setattr(orch, "refresh_workspace_restore", refresh_mock)
    asyncio.run(service.refresh_started_restores())
    refresh_mock.assert_awaited_once_with(rem.id)
    assert store.get_remediation(rem.id).status == "blocked"
    asyncio.run(service.refresh_started_restores())
    assert refresh_mock.await_count == 1


def _restore_batch(store, statuses, *, active, status="waiting_restore", lanes=None):
    from app.models import Remediation
    runs = []
    for i, st in enumerate(statuses):
        if st is None:
            runs.append({"remediation_id": f"missing-{i}", "finding_ids": ["f0"]})
            continue
        rem = store.save_remediation(Remediation(
            finding_id="f0", direction="restore", status=st, correlation_id=f"restore-{i}",
            bound_fingerprint="fp0", bound_drift_hash="drift0"))
        runs.append({"remediation_id": rem.id, "finding_ids": ["f0"]})
    return store.save_repository_batch(RepositoryDecisionBatch(
        repo="acme/infra", request_id="r", status=status, active_repo="acme/infra" if active else None,
        lanes_json=json.dumps({"restore_runs": runs, **(lanes or {})})))


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("statuses,expected", [
    (["succeeded"], "completed"),
    (["succeeded", "resolved"], "completed"),
    (["failed"], "needs_decisions"),
    (["succeeded", "blocked"], "needs_decisions"),
    (["succeeded", "cancelled"], "needs_decisions"),
    (["succeeded", None], "needs_decisions"),
    ([], "completed"),
])
def test_finished_restores_leave_waiting_restore(tmp_path, active, statuses, expected):
    store, _, service = setup(tmp_path)
    _restore_batch(store, statuses, active=active)
    asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    assert batch.status == expected
    assert batch.active_repo is None


def test_running_restore_keeps_waiting_restore(tmp_path, monkeypatch):
    store, orch, service = setup(tmp_path)
    monkeypatch.setattr(orch, "refresh_workspace_restore", AsyncMock())
    _restore_batch(store, ["succeeded", "running"], active=True)
    asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    assert (batch.status, batch.active_repo) == ("waiting_restore", "acme/infra")


def test_watcher_settles_finished_batch_even_when_pr_sync_fails(tmp_path, monkeypatch):
    store, orch, service = setup(tmp_path)
    _restore_batch(store, ["succeeded"], active=True)
    monkeypatch.setattr("app.services.pr_sync.sync_pr_statuses", AsyncMock(side_effect=RuntimeError("github down")))

    async def one_cycle():
        calls = 0
        real_sleep = asyncio.sleep

        async def sleep(_):
            nonlocal calls
            calls += 1
            if calls > 1:
                raise asyncio.CancelledError
            await real_sleep(0)
        monkeypatch.setattr("app.services.repository_decisions.asyncio.sleep", sleep)
        with pytest.raises(asyncio.CancelledError):
            await service.watch()
    asyncio.run(one_cycle())
    assert store.list_repository_batches("acme/infra")[0].status == "completed"


def test_watcher_settles_inactive_waiting_restore_batch(tmp_path, monkeypatch):
    store, orch, service = setup(tmp_path)
    _restore_batch(store, ["failed"], active=False)

    async def one_cycle():
        calls = 0

        async def sleep(_):
            nonlocal calls
            calls += 1
            if calls > 1:
                raise asyncio.CancelledError
        monkeypatch.setattr("app.services.repository_decisions.asyncio.sleep", sleep)
        with pytest.raises(asyncio.CancelledError):
            await service.watch()
    asyncio.run(one_cycle())
    assert store.list_repository_batches("acme/infra")[0].status == "needs_decisions"


def test_publication_leased_by_another_worker_is_a_wait_not_an_error(tmp_path, monkeypatch):
    from app.services.repository_decisions import PublicationBusy
    store, _, service = setup(tmp_path)
    store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra",
        request_id="old", status="running", request_json=json.dumps({"actor": "engineer"}),
        lanes_json=json.dumps({"plan": {"updates": [{"finding_id": "f0"}]}})))
    monkeypatch.setattr(service, "publish_groups", AsyncMock(side_effect=PublicationBusy()))
    for _ in range(5):
        asyncio.run(service.advance())
    batch = store.list_repository_batches("acme/infra")[0]
    lanes = json.loads(batch.lanes_json)
    # Still running and owning the repository lane: not waiting_error, no error text, nothing counted toward the retry bound.
    assert batch.status == "running" and batch.active_repo == "acme/infra"
    assert "error" not in lanes and "lane_attempts" not in lanes
    # The next tick publishes once the lease is free.
    monkeypatch.setattr(service, "publish_groups", AsyncMock())
    asyncio.run(service.advance())
    service.publish_groups.assert_awaited_once()


def test_publish_signals_a_wait_when_another_worker_holds_the_operation(tmp_path, monkeypatch):
    from app.services.repository_decisions import PublicationBusy
    store, orch, service = setup(tmp_path)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo="acme/infra", active_repo="acme/infra", request_id="old"))
    updates = [{"finding_id": "f0"}]
    rem = {"id": "rem1", "finding_id": "f0", "direction": "update_iac", "status": "running",
           "bound_fingerprint": "fp0", "bound_drift_hash": "drift0"}
    monkeypatch.setattr(orch.operations, "claim", lambda *a, **k: ("key", {"phase": "generating"}, False))
    monkeypatch.setattr(orch.operations, "remediation", lambda op: rem)
    with pytest.raises(PublicationBusy) as busy:
        asyncio.run(service.publish(batch, updates, "engineer"))
    assert busy.value.status_code == 409 and "another worker" in busy.value.detail