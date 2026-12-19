"""State ahead of code: state tracks a resource the default branch does not declare.

A local `terraform apply` from an unmerged branch writes the resource to the shared state. Planned from the default
branch, it is a delete with reason `delete_because_no_resource_config`. Drift mode used to ignore such rows.
"""

import asyncio
import json
import time
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from ballast_policy import (
    StateSnapshot, UnitIdentity, redact_changeset, redact_plan, state_ahead_entries, terraform_plan_to_changeset,
)

from app.config import Settings
from app.models import Finding
from app.services.a2ui_compiler import compile_decision_surface
from app.services.orchestrator import Orchestrator
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store

REPO = "example/infra"
ADDRESS = "aws_instance.extra"
NO_CONFIG = "delete_because_no_resource_config"


def make(tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'findings.db'}")
    store.init_db()
    settings = Settings(_env_file=None, github_repo=REPO, github_default_branch="main")
    return store, Orchestrator(store, settings)


def delete_row(address=ADDRESS, reason=NO_CONFIG, actions=("delete",), mode="managed", **extra):
    row = {
        "address": address, "type": "aws_instance", "name": address.split(".")[-1], "mode": mode,
        "change": {"actions": list(actions), "before": {"id": "i-0abc", "instance_type": "t3.micro"}, "after": None},
        **extra,
    }
    if reason:
        row["action_reason"] = reason
    return row


def plan_of(rows=(), drift=(), *, complete=True, when=None):
    return {
        "complete": complete, "errored": False, "ballast_redacted": True, "resource_drift": list(drift),
        "resource_changes": list(rows), "timestamp": (when or datetime.now(timezone.utc)).isoformat(),
    }


def report(orch, plan, run_id, serial=4, root_dir="ec2"):
    meta = dict(workflow="drift-check", root_dir=root_dir, commit_sha="sha", state_lineage="lineage",
                state_serial=serial, ref="refs/heads/main", account_id="123456789012", region="ap-south-1",
                run_id=str(run_id))
    run = dict(id=run_id, conclusion="success", status="completed", head_sha="sha", head_branch="main")
    return orch._ingest_workflow_report(plan, meta, REPO, run)


def ahead(store):
    return [f for f in store.list_findings() if f.drift_kind == "state_ahead_of_code"]


def test_delete_with_no_resource_config_becomes_a_high_severity_finding(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    assert (finding.drift_kind, finding.severity, finding.status) == ("state_ahead_of_code", "high", "open")
    assert (finding.address, finding.resource_type, finding.resource_id) == (ADDRESS, "aws_instance", "i-0abc")
    assert (finding.repo, finding.root_dir, finding.state_lineage, finding.state_serial) == (REPO, "ec2", "lineage", 4)
    assert json.loads(finding.changes_json) == []
    assert [e.event_type for e in store.list_audit(finding.id)] == ["drift_detected"]


@pytest.mark.parametrize("reason", [
    "delete_because_wrong_repetition", "delete_because_count_index", "delete_because_each_key",
    "delete_because_no_module", "replace_because_cannot_update", None,
])
def test_other_delete_reasons_are_code_shape_changes_and_stay_excluded(tmp_path, reason):
    store, orch = make(tmp_path)
    assert report(orch, plan_of([delete_row(reason=reason)]), 1) == []
    assert store.list_findings() == []


@pytest.mark.parametrize("actions", [("create",), ("update",), ("delete", "create"), ("create", "delete"), ("no-op",)])
def test_only_a_plain_delete_counts(tmp_path, actions):
    store, orch = make(tmp_path)
    report(orch, plan_of([delete_row(actions=actions)]), 1)
    assert ahead(store) == []


def test_data_sources_and_deposed_objects_are_ignored(tmp_path):
    store, orch = make(tmp_path)
    rows = [delete_row("data.aws_ami.x", mode="data"), delete_row("aws_instance.old", deposed="abcd1234")]
    assert report(orch, plan_of(rows), 1) == []


def test_an_address_with_a_resource_drift_row_is_drift_not_state_ahead(tmp_path):
    store, orch = make(tmp_path)
    drift = [{"address": ADDRESS, "type": "aws_instance", "name": "extra", "mode": "managed",
              "change": {"actions": ["update"], "before": {"id": "i-0abc", "instance_type": "t3.micro"},
                         "after": {"id": "i-0abc", "instance_type": "t3.large"}}}]
    findings = report(orch, plan_of([delete_row()], drift), 1)
    assert [f.drift_kind for f in findings] == ["modified"]


def test_the_same_delete_updates_one_finding_instead_of_adding_another(tmp_path):
    store, orch = make(tmp_path)
    [first] = report(orch, plan_of([delete_row()]), 1)
    [second] = report(orch, plan_of([delete_row()]), 2)
    assert first.id == second.id and len(ahead(store)) == 1
    assert {e.event_type for e in store.list_audit(first.id)} == {"drift_detected", "drift_reconfirmed"}


def test_several_unmerged_resources_each_get_a_finding(tmp_path):
    store, orch = make(tmp_path)
    findings = report(orch, plan_of([delete_row("aws_instance.a"), delete_row("aws_s3_bucket.b")]), 1)
    assert sorted(f.address for f in findings) == ["aws_instance.a", "aws_s3_bucket.b"]


def typed_changeset(rows, *, mode="drift", drift=()):
    unit = UnitIdentity(engine="terraform", repo=REPO, path="ec2", workspace="default", environment="default",
                        account_id="123456789012", region="ap-south-1", state_id="s", target_id="target")
    state = StateSnapshot(commit_sha="a" * 40, lineage="lineage", serial=4)
    cs = terraform_plan_to_changeset(plan_of(rows, drift), unit=unit, state=state, mode=mode)
    return redact_changeset(cs).to_dict()


def test_typed_changeset_path_creates_the_finding_and_keeps_the_reason(tmp_path):
    store, orch = make(tmp_path)
    changeset = typed_changeset([delete_row()])
    assert changeset["resource_changes"][0]["action_reason"] == NO_CONFIG
    meta = {"repo": REPO, "root_dir": "ec2", "state_lineage": "lineage", "state_serial": 4, "commit_sha": "a" * 40,
            "account_id": "123456789012", "region": "ap-south-1", "target_id": "target"}
    [finding] = orch.ingest_plan(changeset, meta, trusted_runner=True)
    assert (finding.drift_kind, finding.severity, finding.target_id) == ("state_ahead_of_code", "high", "target")
    assert finding.resource_id == "i-0abc"


def test_typed_changeset_in_preview_mode_is_not_drift_evidence(tmp_path):
    store, orch = make(tmp_path)
    assert orch.ingest_plan(typed_changeset([delete_row()], mode="preview"), {"repo": REPO}, trusted_runner=True) == []


def test_typed_path_leaves_other_delete_reasons_out(tmp_path):
    store, orch = make(tmp_path)
    rows = [delete_row(reason="delete_because_each_key"), delete_row("aws_instance.n", reason=None)]
    assert orch.ingest_plan(typed_changeset(rows), {"repo": REPO}, trusted_runner=True) == []


def test_decision_surface_offers_update_iac_and_defer_never_restore(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    # An AI report cannot add Restore AWS to this kind.
    hostile = {"decision_items": [{"item_id": "x", "title": ADDRESS, "scope_kind": "managed_resource",
                                   "options": [{"option_id": "restore_aws", "execution_kind": "restore_aws"}]}]}
    for ai_report in (None, hostile):
        surface = compile_decision_surface(finding, ai_report)
        [item] = surface["compiledItems"]
        kinds = [o["execution_kind"] for o in item["options"]]
        assert sorted(kinds) == ["defer", "no_action", "terraform_pr"]
        assert "restore_aws" not in json.dumps(surface)
        update = next(o for o in item["options"] if o["execution_kind"] == "terraform_pr")
        assert update["option_id"] == "update_iac" and update["recommended"] and not update["inputs"]
        assert item["category"] == "State Ahead of Code" and item["risk"] == "high"
        assert "delete" in item["warning_banner"]


def test_restore_is_refused_for_state_ahead_findings(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_restore(finding.id, decided_by="e", rationale="r",
                                        expected_fingerprint=finding.fingerprint))
    assert exc.value.status_code == 409 and "delete it" in exc.value.detail
    assert store.get_finding(finding.id).status == "open"


def local_make(tmp_path):
    """An orchestrator in local preview mode over a throwaway infra repository: no GitHub, no AWS."""
    origin = tmp_path / "origin"
    (origin / "infra").mkdir(parents=True)
    (origin / "infra" / "main.tf").write_text('resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n')
    store = Store(f"sqlite:///{tmp_path / 'findings.db'}")
    store.init_db()
    settings = Settings(_env_file=None, github_repo="", github_token="", local_infra_repo_path=str(origin))
    return store, Orchestrator(store, settings)


def declares(address=ADDRESS, extra=""):
    rtype, name = address.split(".")
    return {"infra/declared.tf": f'resource "{rtype}" "{name}" {{\n  instance_type = "t3.micro"\n}}\n{extra}'}


def writes(files):
    from pathlib import Path
    from app.agents.patcher import PATCHER_ENGINE, PatchResult

    async def patch(*, repo_dir, finding, **kwargs):
        for rel, content in files(finding).items() if callable(files) else files.items():
            path = Path(repo_dir) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return PatchResult("Declared the resource.", "diff --git a/x b/x", ["infra/declared.tf"], engine=PATCHER_ENGINE)

    return AsyncMock(side_effect=patch)


def ahead_finding(orch, *, address=ADDRESS):
    [finding] = report(orch, plan_of([delete_row(address)]), 1, root_dir="infra")
    return finding


def test_update_iac_for_state_ahead_declares_the_resource_under_the_codify_task(tmp_path, monkeypatch):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    patcher = writes(declares())
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    result = asyncio.run(orch.decide_update_iac(finding.id, decided_by="e", rationale="r",
                                                expected_fingerprint=finding.fingerprint))
    kwargs = patcher.await_args.kwargs
    assert kwargs["task_kind"] == "codify_state" and kwargs["approved_adoptions"] is None
    assert kwargs["task_context"]["address"] == ADDRESS
    assert kwargs["task_context"]["masked_paths"] == []
    [rem] = store.list_remediations(finding.id)
    assert (rem.direction, rem.status) == ("update_iac", "pr_open") and result.status == "remediating"
    prompt = store.list_model_traces(finding.id)[0].user_prompt
    assert "## Codify state task" in prompt and f"`{ADDRESS}`" in prompt
    assert "Add no import block" in prompt


def test_the_codify_prompt_carries_the_redacted_state_values(tmp_path):
    from app.agents.patcher import build_patch_prompt
    from app.services import patch_tasks
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    context = {"address": finding.address, **patch_tasks.state_values(finding)}
    assert context["values"]["instance_type"] == "t3.micro" and context["values"]["id"] == "i-0abc"
    assert "i-0abc" in build_patch_prompt(finding, task_kind="codify_state", task_context=context)


@pytest.mark.parametrize("files,fragment", [
    (declares(extra='resource "aws_instance" "other" {\n  instance_type = "t3.micro"\n}\n'), "added resource block"),
    (declares(extra='import {\n  to = aws_instance.extra\n  id = "i-0abc"\n}\n'), "no import block"),
    (declares(extra='module "m" {\n  source = "./m"\n}\n'), "may not add a module"),
    ({**declares(), "infra/main.tf": 'resource "aws_s3_bucket" "logs" {\n  bucket = "changed"\n}\n'}, "may not change"),
    (declares("aws_instance.elsewhere"), "added resource block"),
    ({"infra/declared.tf": "# nothing declared\n"}, "added resource block"),
])
def test_a_codify_patch_beyond_the_approved_block_fails_with_no_pr(tmp_path, monkeypatch, files, fragment):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", writes(files))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(finding.id, decided_by="e", rationale="r",
                                           expected_fingerprint=finding.fingerprint))
    assert exc.value.status_code == 500
    [rem] = store.list_remediations(finding.id)
    assert rem.status == "failed" and rem.pr_number is None
    failed = [e.summary for e in store.list_audit(finding.id) if e.event_type == "update_terraform_failed"]
    assert failed and fragment in failed[0]
    assert store.get_finding(finding.id).status == "open"


@pytest.mark.parametrize("update", [
    {"address": "module.app.aws_instance.extra"}, {"address": 'aws_instance.extra["a"]'}, {"address": "aws_instance.extra[0]"},
    {"engine": "terragrunt"}, {"engine": "cloudformation"}, {"engine": "pulumi"},
])
def test_codify_is_refused_for_addresses_and_engines_it_cannot_declare(tmp_path, monkeypatch, update):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    for key, value in update.items():
        setattr(finding, key, value)
    store.save_finding(finding)
    patcher = writes(declares())
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(finding.id, decided_by="e", rationale="r",
                                           expected_fingerprint=finding.fingerprint))
    assert exc.value.status_code == 409
    patcher.assert_not_awaited()
    assert store.list_remediations(finding.id) == []


def test_codify_cannot_be_claimed_by_another_kind_of_finding(tmp_path):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    finding.drift_kind = "modified"
    store.save_finding(finding)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(finding.id, decided_by="e", rationale="r",
                                           expected_fingerprint=finding.fingerprint,
                                           approval_meta={"task_kind": "codify_state"}))
    assert exc.value.status_code == 422


def decision(finding, orch, option="update_iac"):
    from app.models import ExecuteDecisionSurfaceRequest
    surface = compile_decision_surface(finding, None)
    [item] = surface["compiledItems"]
    return ExecuteDecisionSurfaceRequest(
        expected_fingerprint=finding.fingerprint, decision_version=surface["decisionVersion"], decided_by="e",
        selections=[{"item_id": item["item_id"], "option_id": option}],
    )


def test_the_single_finding_decision_surface_routes_update_iac_to_the_codify_task(tmp_path, monkeypatch):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    patcher = writes(declares())
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    result = asyncio.run(orch.execute_decision_plan(finding.id, decision(finding, orch)))
    assert result["executed_lanes"] == ["terraform_pr"]
    assert patcher.await_args.kwargs["task_kind"] == "codify_state"
    [rem] = store.list_remediations(finding.id)
    assert rem.status == "pr_open"


def test_the_decision_surface_passes_a_dedicated_approval_never_an_attribute_adoption(tmp_path, monkeypatch):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    update = AsyncMock()
    monkeypatch.setattr(Orchestrator, "decide_update_terraform", update)
    asyncio.run(orch.execute_decision_plan(finding.id, decision(finding, orch)))
    kwargs = update.await_args.kwargs
    assert kwargs["adoption_paths"] is None and kwargs["scoped_addresses"] == [ADDRESS]
    assert kwargs["approval_meta"]["task_kind"] == "codify_state"
    assert not kwargs["approval_meta"]["allowed_imports"] and not kwargs["approval_meta"]["expected_values"]


def test_defer_still_works_and_runs_no_patch(tmp_path, monkeypatch):
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    patcher = writes(declares())
    monkeypatch.setattr("app.services.orchestrator.patch_terraform_workspace", patcher)
    result = asyncio.run(orch.execute_decision_plan(finding.id, decision(finding, orch, "defer")))
    assert result["executed_lanes"] == ["defer"]
    patcher.assert_not_awaited()


def batch_updates(store, orch, findings):
    plan: dict = {}
    for finding in findings:
        asyncio.run(orch.execute_decision_plan(
            finding.id, decision(finding, orch), repository_plan=plan))
    return plan["updates"]


def test_repository_batches_publish_each_state_ahead_resource_in_its_own_task_pr(tmp_path, monkeypatch):
    import subprocess
    from pathlib import Path
    from app.models import RepositoryDecisionBatch
    store, orch = local_make(tmp_path)
    report(orch, plan_of([delete_row("aws_instance.a"), delete_row("aws_instance.b")]), 1, root_dir="infra")
    findings = [f for f in store.list_findings() if f.drift_kind == "state_ahead_of_code"]
    assert len(findings) == 2
    updates = batch_updates(store, orch, findings)
    assert all(u["approval_meta"]["task_kind"] == "codify_state" and u["adoption_paths"] is None for u in updates)
    service = RepositoryDecisions(orch)
    assert sorted(service.update_groups(updates)) == sorted(f"task:{f.id}" for f in findings)

    def checkout(work, branch, finding):
        work.mkdir(parents=True)
        (work / "infra").mkdir()
        (work / "infra" / "main.tf").write_text("# base\n")
        for args in (["init", "-q"], ["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                     ["commit", "-qm", "base"]):
            subprocess.check_call(["git", "-C", str(work), *args])

    async def patch(**kwargs):
        finding, work = kwargs["finding"], Path(kwargs["repo_dir"])
        assert kwargs["task_kind"] == "codify_state" and kwargs["approved_adoptions"] is None
        name = f"infra/{finding.address.split('.')[1]}.tf"
        rtype, rname = finding.address.split(".")
        (work / name).write_text(f'resource "{rtype}" "{rname}" {{\n  instance_type = "t3.micro"\n}}\n')
        from types import SimpleNamespace
        return SimpleNamespace(modified_files=[name], diff="changed", summary=finding.address)

    monkeypatch.setattr(orch, "_prepare_repo_workspace", checkout)
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    commit = AsyncMock(side_effect=lambda *a, **k: (
        {"number": 1, "html_url": "https://example.com/pr"}, "a" * 40, "b" * 40, k["approval_meta"]))
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", commit)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo=REPO, active_repo=REPO, request_id="codify"))
    asyncio.run(service.publish_groups(batch, updates, "engineer"))

    assert commit.await_count == 2
    metas = [call.kwargs["approval_meta"] for call in commit.call_args_list]
    assert all(m["task_kind"] == "codify_state" and "approved_adoptions" not in m for m in metas)
    assert sorted(m["repository_decisions"][0]["finding_id"] for m in metas) == sorted(f.id for f in findings)
    assert all(len(m["repository_decisions"]) == 1 for m in metas)
    assert len({call.args[1] for call in commit.call_args_list}) == 2


def test_a_single_state_ahead_finding_in_a_batch_is_published_as_one_task_pr(tmp_path, monkeypatch):
    import subprocess
    from pathlib import Path
    from types import SimpleNamespace
    from app.models import RepositoryDecisionBatch
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    updates = batch_updates(store, orch, [finding])

    def checkout(work, branch, finding):
        work.mkdir(parents=True)
        (work / "infra").mkdir()
        (work / "infra" / "main.tf").write_text("# base\n")
        for args in (["init", "-q"], ["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                     ["commit", "-qm", "base"]):
            subprocess.check_call(["git", "-C", str(work), *args])

    async def patch(**kwargs):
        (Path(kwargs["repo_dir"]) / "infra" / "x.tf").write_text('resource "aws_instance" "extra" {\n  instance_type = "t3.micro"\n}\n')
        return SimpleNamespace(modified_files=["infra/x.tf"], diff="changed", summary="s")

    monkeypatch.setattr(orch, "_prepare_repo_workspace", checkout)
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    commit = AsyncMock(side_effect=lambda *a, **k: (
        {"number": 3, "html_url": "https://example.com/pr"}, "a" * 40, "b" * 40, k["approval_meta"]))
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", commit)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo=REPO, active_repo=REPO, request_id="single"))
    asyncio.run(RepositoryDecisions(orch).publish_groups(batch, updates, "engineer"))
    meta = commit.await_args.kwargs["approval_meta"]
    assert meta["task_kind"] == "codify_state" and "approved_adoptions" not in meta
    assert commit.await_args.kwargs["scoped_addresses"] == [ADDRESS]
    [rem] = store.list_remediations(finding.id)
    assert rem.pr_number == 3


def test_a_batch_patch_that_adds_another_block_is_rejected_before_publication(tmp_path, monkeypatch):
    import subprocess
    from pathlib import Path
    from types import SimpleNamespace
    from app.models import RepositoryDecisionBatch
    store, orch = local_make(tmp_path)
    finding = ahead_finding(orch)
    updates = batch_updates(store, orch, [finding])

    def checkout(work, branch, finding):
        work.mkdir(parents=True)
        (work / "infra").mkdir()
        (work / "infra" / "main.tf").write_text("# base\n")
        for args in (["init", "-q"], ["config", "user.email", "t@local"], ["config", "user.name", "T"], ["add", "-A"],
                     ["commit", "-qm", "base"]):
            subprocess.check_call(["git", "-C", str(work), *args])

    async def patch(**kwargs):
        (Path(kwargs["repo_dir"]) / "infra" / "x.tf").write_text(
            'resource "aws_instance" "extra" {\n  instance_type = "t3.micro"\n}\n'
            'resource "aws_instance" "smuggled" {\n  instance_type = "t3.micro"\n}\n')
        return SimpleNamespace(modified_files=["infra/x.tf"], diff="changed", summary="s")

    monkeypatch.setattr(orch, "_prepare_repo_workspace", checkout)
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    commit = AsyncMock()
    monkeypatch.setattr(orch, "_commit_push_and_open_pr", commit)
    batch = store.save_repository_batch(RepositoryDecisionBatch(repo=REPO, active_repo=REPO, request_id="smuggle"))
    with pytest.raises(RuntimeError, match="task checks"):
        asyncio.run(RepositoryDecisions(orch).publish(batch, updates, "engineer"))
    commit.assert_not_awaited()


def test_two_updates_sharing_a_task_never_share_a_pr(tmp_path, monkeypatch):
    store, orch = local_make(tmp_path)
    findings = report(orch, plan_of([delete_row("aws_instance.a"), delete_row("aws_instance.b")]), 1, root_dir="infra")
    updates = batch_updates(store, orch, findings)
    with pytest.raises(RuntimeError, match="published alone"):
        asyncio.run(RepositoryDecisions(orch).prepare(tmp_path / "work", updates))


def test_repository_decisions_list_it_with_only_update_and_defer(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    view = RepositoryDecisions(orch).view(REPO)
    [row] = view["findings"]
    assert row["finding_id"] == finding.id and row["structured_fields"] == []
    kinds = {o["execution_kind"] for o in row["items"][0]["options"]}
    assert kinds == {"no_action", "terraform_pr", "defer"}


def test_finding_resolves_when_a_later_plan_declares_the_resource(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    time.sleep(0.05)
    noop = {"address": ADDRESS, "type": "aws_instance", "name": "extra", "mode": "managed",
            "change": {"actions": ["no-op"], "before": {"id": "i-0abc"}, "after": {"id": "i-0abc"}}}
    report(orch, plan_of([noop]), 2, serial=5)
    assert store.get_finding(finding.id).status == "resolved"
    assert "verified_clean" in {e.event_type for e in store.list_audit(finding.id)}


def test_finding_resolves_when_the_plan_no_longer_mentions_the_address(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    time.sleep(0.05)
    assert report(orch, plan_of([]), 2, serial=5) == []
    assert store.get_finding(finding.id).status == "resolved"
    [event] = [e for e in store.list_audit(finding.id) if e.event_type == "state_ahead_resolved"]
    assert json.loads(event.details_json)["run_id"] == "2"


def test_only_the_cleared_address_resolves(tmp_path):
    store, orch = make(tmp_path)
    first, second = report(orch, plan_of([delete_row("aws_instance.a"), delete_row("aws_instance.b")]), 1)
    time.sleep(0.05)
    report(orch, plan_of([delete_row("aws_instance.b")]), 2, serial=5)
    states = {f.address: f.status for f in store.list_findings()}
    assert states == {"aws_instance.a": "resolved", "aws_instance.b": "open"}


@pytest.mark.parametrize("case", ["incomplete", "stale", "other_root", "other_lineage"])
def test_no_resolution_without_fresh_complete_evidence_of_the_same_state(tmp_path, case):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    time.sleep(0.05)
    plan = plan_of([], complete=case != "incomplete",
                   when=datetime(2020, 1, 1, tzinfo=timezone.utc) if case == "stale" else None)
    meta = dict(workflow="drift-check", root_dir="network" if case == "other_root" else "ec2", commit_sha="sha",
                state_lineage="other" if case == "other_lineage" else "lineage", state_serial=5,
                ref="refs/heads/main", account_id="123456789012", region="ap-south-1", run_id="2")
    run = dict(id=2, conclusion="success", status="completed", head_sha="sha", head_branch="main")
    orch._ingest_workflow_report(plan, meta, REPO, run)
    assert store.get_finding(finding.id).status == "open"


def test_untrusted_ingest_never_resolves(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    time.sleep(0.05)
    meta = {"repo": REPO, "root_dir": "ec2", "state_lineage": "lineage", "state_serial": 5,
            "account_id": "123456789012", "region": "ap-south-1"}
    orch.ingest_plan(plan_of([]), meta)
    assert store.get_finding(finding.id).status == "open"


def test_policy_function_matches_the_rule_on_plans_and_changesets():
    rows = [delete_row("aws_instance.a"), delete_row("aws_instance.b", reason="delete_because_each_key"),
            delete_row("aws_instance.c", actions=("delete", "create"))]
    assert [e.address for e in state_ahead_entries(plan_of(rows))] == ["aws_instance.a"]
    [entry] = state_ahead_entries(plan_of(rows[:1]))
    assert (entry.kind, entry.resource_id, entry.restore_reason, entry.changes) == (
        "state_ahead_of_code", "i-0abc", NO_CONFIG, [])
    cs = terraform_plan_to_changeset(plan_of(rows), mode="drift")
    assert [e.address for e in state_ahead_entries(cs)] == ["aws_instance.a"]
    assert state_ahead_entries(terraform_plan_to_changeset(plan_of(rows), mode="preview")) == []


def test_redaction_keeps_action_reason_and_masks_secrets():
    row = delete_row()
    row["change"]["before"]["user_data"] = "super-secret-token"
    row["change"]["before_sensitive"] = {"user_data": True}
    redacted = redact_plan(plan_of([row]))
    assert redacted["resource_changes"][0]["action_reason"] == NO_CONFIG
    assert "super-secret-token" not in json.dumps(redacted)
    cs = redact_changeset(terraform_plan_to_changeset(redacted, mode="drift"))
    assert cs.resource_changes[0].action_reason == NO_CONFIG
    assert "super-secret-token" not in json.dumps(cs.to_dict())


def test_other_drift_kinds_keep_their_options(tmp_path):
    finding = Finding(address="aws_instance.app", resource_type="aws_instance", drift_hash="h", fingerprint="f",
                      changes_json=json.dumps([{"path": "instance_type", "before": "t3.micro", "after": "t3.small"}]))
    kinds = {o["execution_kind"] for it in compile_decision_surface(finding)["compiledItems"] for o in it["options"]}
    assert "restore_aws" in kinds
