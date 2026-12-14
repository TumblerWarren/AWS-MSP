"""Update IaC consumes the same typed evidence that fresh HCL scans persist."""
import asyncio
import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from ballast_policy import StateSnapshot, UnitIdentity, terraform_plan_to_changeset

from app.agents.patcher import build_patch_prompt
from app.config import Settings
from app.services.orchestrator import Orchestrator, _approved_adoptions
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store


@pytest.fixture(params=[("terraform", False), ("terraform", True), ("terragrunt", False)])
def scanned(request, tmp_path):
    engine, aliased = request.param
    store = Store(f"sqlite:///{tmp_path / 'scan.db'}")
    store.init_db()
    orch = Orchestrator(store, Settings(_env_file=None, github_repo="", github_token=""))
    unit = UnitIdentity(engine=engine, repo="acme/infra", path="envs/prod", workspace="default",
                        environment="prod", account_id="111111111111", region="us-east-1",
                        state_id="state", target_id="target")
    address = "aws_instance.member"
    before = {"instance_type": "t3.micro", "tags": {"Cost.Center/Team": "old"},
              "tags_all": {"Cost.Center/Team": "old"}}
    after = {**before, "instance_type": "t3.small", "tags": {"Cost.Center/Team": "new"},
             "tags_all": {"Cost.Center/Team": "new"}}
    row = {"address": address, "type": "aws_instance", "name": "member", "mode": "managed"}
    raw = {"complete": True, "errored": False,
           "resource_drift": [{**row, "change": {"actions": ["update"], "before": before, "after": after}}],
           "resource_changes": [{**row, "change": {"actions": ["update"], "before": after, "after": before}}],
           "configuration": {"root_module": {"resources": [{"address": address,
               "provider_config_key": "aws.member" if aliased else "aws"}]}}}
    roles = {"aws.member": {"account_id": "222222222222", "region": "us-west-2"}} if aliased else {}
    state = StateSnapshot(commit_sha="scan-head", lineage="lineage", serial=3)
    typed = terraform_plan_to_changeset(raw, unit=unit, state=state, mode="drift", provider_roles=roles)
    meta = {"engine": engine, "repo": unit.repo, "root_dir": unit.path, "workspace": unit.workspace,
            "account_id": unit.account_id, "region": unit.region, "target_id": "target",
            "commit_sha": state.commit_sha, "state_lineage": state.lineage, "state_serial": state.serial}
    finding, = orch.ingest_plan(typed.to_dict(), meta, trusted_runner=True)
    stored = json.loads(finding.redacted_plan_json)
    assert "resource_drift" not in stored and "ballast_redacted" not in stored
    assert stored == json.loads(finding.changeset_json)
    assert finding.account_id == ("222222222222" if aliased else unit.account_id)
    assert stored["drift_entries"][0]["provider_config_key"] == ("aws.member" if aliased else "aws")
    return store, orch, finding, raw, unit, state, meta


def test_fresh_scan_approval_and_repository_prepare(scanned, tmp_path, monkeypatch):
    store, orch, finding, *_ = scanned
    approvals = _approved_adoptions(finding, ["instance_type", "tags.Cost.Center/Team"])
    assert approvals == [
        {"address": finding.address, "path": ["instance_type"], "intended": "t3.micro", "live": "t3.small"},
        {"address": finding.address, "path": ["tags", "Cost.Center/Team"], "intended": "old", "live": "new"},
        {"address": finding.address, "path": ["tags_all", "Cost.Center/Team"], "intended": "old", "live": "new"}]
    prompt = build_patch_prompt(finding, approved_adoptions=approvals)
    assert "drift_entries.changes: before = saved state" in prompt
    assert '"provider_config_key"' in prompt
    patch = AsyncMock(return_value=SimpleNamespace(modified_files=["envs/prod/main.tf"], diff="diff", summary="adopt"))
    monkeypatch.setattr("app.agents.patcher.patch_terraform_workspace", patch)
    prepare = Mock(return_value="prepared")
    monkeypatch.setattr("app.agents.patcher_workspace.prepare_adoption", prepare)
    monkeypatch.setattr(orch, "_validate_and_scan_patch_files", lambda *args: ({"envs/prod/main.tf"}, []))
    # Keep the real approval and repository freshness checks; external target verification is separate.
    monkeypatch.setattr(orch, "_verified_target_for", lambda f: {"engine": finding.engine, "id": "target"})
    monkeypatch.setattr(orch, "reviewed_identity", lambda *args: {})
    monkeypatch.setattr(orch, "_target_payload", lambda *args: {})
    updates = [{"finding_id": finding.id, "expected_fingerprint": finding.fingerprint,
                "adoption_paths": ["instance_type", "tags.Cost.Center/Team"],
                "extra_instructions": "", "scoped_addresses": [finding.address]}]
    service = RepositoryDecisions(orch)
    _, _, scope, metadata = asyncio.run(service.prepare(tmp_path, updates))
    assert scope == {finding.address}
    assert metadata["approved_adoptions"] == approvals
    assert patch.call_args.kwargs["approved_adoptions"] == approvals
    assert prepare.called == (finding.engine != "terragrunt")
    updates[0]["expected_fingerprint"] = "previous-scan"
    with pytest.raises(RuntimeError, match="Evidence changed"):
        asyncio.run(service.prepare(tmp_path, updates))


@pytest.mark.parametrize("fault", ["hash", "redacted", "incomplete", "errored", "duplicate", "type", "deleted", "raw"])
def test_invalid_scan_cannot_authorize_adoption(scanned, fault):
    _, _, finding, *_ = scanned
    plan = json.loads(finding.redacted_plan_json)
    if fault == "hash":
        plan["drift_entries"][0]["changes"][0]["after"] = "changed-after-review"
    elif fault == "redacted":
        plan["redacted"] = False
    elif fault in {"incomplete", "errored"}:
        plan["completeness"]["complete" if fault == "incomplete" else "errored"] = fault == "errored"
    elif fault == "duplicate":
        plan["drift_entries"].append(copy.deepcopy(plan["drift_entries"][0]))
    elif fault == "type":
        plan["drift_entries"][0]["resource_type"] = "aws_db_instance"
    elif fault == "deleted":
        plan["drift_entries"][0]["kind"] = "deleted"
    else:
        plan = {"ballast_redacted": True, "resource_drift": []}
    finding.redacted_plan_json = json.dumps(plan)
    with pytest.raises(HTTPException) as exc:
        _approved_adoptions(finding, ["instance_type"])
    assert exc.value.status_code == 409


@pytest.mark.parametrize("marker", ["after_unknown", "before_sensitive", "after_sensitive", "deposed"])
def test_scan_preserves_adoption_safety_markers(scanned, marker):
    _, orch, _, raw, unit, state, meta = scanned
    if marker == "deposed":
        raw["resource_drift"][0]["deposed"] = "old-instance"
    else:
        raw["resource_drift"][0]["change"][marker] = {"instance_type": True}
    typed = terraform_plan_to_changeset(raw, unit=unit, state=state, mode="drift")
    finding, = orch.ingest_plan(typed.to_dict(), meta, trusted_runner=True)
    with pytest.raises(HTTPException) as exc:
        _approved_adoptions(finding, ["instance_type"])
    assert exc.value.status_code == (409 if marker == "deposed" else 422)


@pytest.mark.parametrize("paths", [[], ["instance_type", "instance_type"], ["unreviewed"]])
def test_selection_must_be_distinct_reviewed_fields(scanned, paths):
    _, _, finding, *_ = scanned
    with pytest.raises(HTTPException) as exc:
        _approved_adoptions(finding, paths)
    assert exc.value.status_code == 422


def test_ambiguous_display_path_cannot_authorize_literal_keys(scanned):
    _, _, finding, *_ = scanned
    plan = json.loads(finding.redacted_plan_json)
    row = plan["drift_entries"][0]
    row["changes"] = [
        {"path_segments": ["tags", "a.b"], "before": "old", "after": "new"},
        {"path_segments": ["tags", "a", "b"], "before": "old", "after": "new"}]
    from ballast_policy import ChangeSet, drift_hash
    finding.drift_hash = drift_hash(ChangeSet.from_dict(plan), [finding.address])
    finding.redacted_plan_json = json.dumps(plan)
    finding.changes_json = json.dumps([{"path": "tags.a.b", "before": "old", "after": "new"}])
    with pytest.raises(HTTPException) as exc:
        _approved_adoptions(finding, ["tags.a.b"])
    assert exc.value.status_code == 422


@pytest.mark.parametrize("old,new", [(["sg-original"], ["sg-added", "sg-original"]), (None, "live"), ("old", None)])
def test_typed_values_preserve_lists_and_nulls(scanned, old, new):
    _, orch, _, raw, unit, state, meta = scanned
    raw["resource_drift"][0]["change"]["before"]["custom"] = old
    raw["resource_drift"][0]["change"]["after"]["custom"] = new
    typed = terraform_plan_to_changeset(raw, unit=unit, state=state, mode="drift")
    finding, = orch.ingest_plan(typed.to_dict(), meta, trusted_runner=True)
    assert _approved_adoptions(finding, ["custom"]) == [
        {"address": finding.address, "path": ["custom"], "intended": old, "live": new}]
