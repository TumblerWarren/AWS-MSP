"""State ahead of code: state tracks a resource the default branch does not declare.

A local `terraform apply` from an unmerged branch writes the resource to the shared state. Planned from the default
branch, it is a delete with reason `delete_because_no_resource_config`. Drift mode used to ignore such rows.
"""

import asyncio
import json
import time
from datetime import datetime, timezone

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


def report(orch, plan, run_id, serial=4):
    meta = dict(workflow="drift-check", root_dir="ec2", commit_sha="sha", state_lineage="lineage",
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


def test_update_iac_execution_is_not_available_yet_and_fails_closed(tmp_path):
    store, orch = make(tmp_path)
    [finding] = report(orch, plan_of([delete_row()]), 1)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(finding.id, decided_by="e", rationale="r",
                                           expected_fingerprint=finding.fingerprint))
    assert exc.value.status_code == 409 and "not provide yet" in exc.value.detail
    assert store.list_remediations(finding.id) == []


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
