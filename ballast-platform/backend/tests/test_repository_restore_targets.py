"""Repository restores follow state targets, retaining provider account bindings."""
import asyncio
import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.services.orchestrator import Orchestrator
from app.services.repository_decisions import RepositoryDecisions
from app.store import Store
from ballast_adapters import get_adapter
from ballast_adapters.session_policy import build_apply_session_policy
from ballast_policy import redact_changeset
from ballast_policy.changeset import StateSnapshot, terraform_plan_to_changeset
from test_central_runner import reviewed_identity
from test_restore_autonomy import TF_TARGET, REVIEWED


@pytest.mark.parametrize("layout, expected_runs", [
    ("cross-account", 1), ("single-account", 1), ("different-root", 2), ("different-workspace", 2),
])
def test_repository_restore_uses_state_target(tmp_path, monkeypatch, layout, expected_runs):
    store = Store(f"sqlite:///{tmp_path / 'restore.db'}")
    store.init_db()
    orch = Orchestrator(store, Settings(_env_file=None, github_repo="acme/infra", github_token="test"))
    roles = {"aws.shared": {
        "account_id": "222222222222", "region": "eu-west-1",
        "plan_role_arn": "arn:aws:iam::222222222222:role/plan",
        "apply_role_arn": "arn:aws:iam::222222222222:role/apply",
    }} if layout == "cross-account" else {}
    target = {**TF_TARGET, "apply_role_arn": "arn:aws:iam::123456789012:role/apply",
              "engine_config": {"provider_roles": roles}}
    targets = [target]
    if expected_runs == 2:
        targets.append({**target, "id": "other", "state_locator": "s3://state-test/other.tfstate",
                        **({"root_dir": "other"} if layout == "different-root" else {"workspace": "other"})})
    store.insert_targets(targets)
    findings = []
    evidence_accounts = {}
    for index, binding in enumerate(targets):
        payload = orch._target_payload(binding)
        unit = get_adapter().validate_binding(payload)
        raw = ec2_tag_drift_plan()
        if expected_runs == 1:
            for key in ("resource_drift", "resource_changes"):
                other = copy.deepcopy(raw[key][0])
                other.update(address="aws_instance.other", name="other")
                raw[key].append(other)
        raw["configuration"] = {"root_module": {"resources": [
            {"address": row["address"], "provider_config_key": "aws.shared" if roles and i else "aws"}
            for i, row in enumerate(raw["resource_drift"])]}}
        cs = redact_changeset(terraform_plan_to_changeset(raw, unit=unit.identity,
            state=StateSnapshot(lineage=f"lin-{index}", serial=1), provider_roles=roles))
        meta = {"provider_roles_bound": True, "target_id": binding["id"], "repo": binding["repo"],
                "root_dir": binding["root_dir"], "workspace": binding["workspace"],
                "account_id": binding["account_id"], "region": binding["region"],
                "state_lineage": f"lin-{index}", "state_serial": 1, "commit_sha": REVIEWED,
                "reviewed_identity": reviewed_identity(payload, f"lin-{index}", 1, None)}
        findings.extend(orch.ingest_plan(cs.to_dict(), meta, trusted_runner=True))
        evidence_accounts.update({entry.address: entry.account_id or binding["account_id"] for entry in cs.drift_entries})
    dispatch = AsyncMock(return_value={"workflow_run_id": 77})
    monkeypatch.setattr(orch, "_repo_workflow_client", lambda target: SimpleNamespace(repo=target["repo"], dispatch_workflow=dispatch))
    authorize = Mock(return_value={"sha256": "a" * 64, "key": "approval", "expires_at": 9999999999})
    monkeypatch.setattr("app.services.orchestrator.issue_restore_authorization", authorize)
    service = RepositoryDecisions(orch)
    runs = asyncio.run(service.restore([{"finding_id": f.id} for f in findings], "engineer", "signed-in"))
    assert len(runs) == dispatch.await_count == authorize.call_count == expected_runs
    assert sum(len(run["finding_ids"]) for run in runs) == 2
    for call, approval, run in zip(dispatch.call_args_list, authorize.call_args_list, runs):
        inputs = call.kwargs["inputs"]
        selected = [store.get_finding(fid) for fid in run["finding_ids"]]
        assert json.loads(inputs["allowed_addresses"]) == sorted(f.address for f in selected)
        assert approval.kwargs["finding_fingerprints"] == [f.fingerprint for f in selected]
        dispatched_target = json.loads(inputs["target"])
        assert dispatched_target["engine_config"]["provider_roles"] == roles
        policy = json.loads(store.get_remediation(run["remediation_id"]).policy_result_json)
        assert policy["accounts"] == sorted({f.account_id for f in selected})
        for f in selected:
            assert f.account_id == evidence_accounts[f.address]
            assert f.status == "remediating"
    if roles:
        assert {f.account_id for f in findings} == {target["account_id"], "222222222222"}
        from ballast_adapters.hcl_base import parse_target
        apply_policy = build_apply_session_policy(parse_target(dispatched_target), {"aws_instance": ["update"]})
        assume = next(s for s in apply_policy["Statement"] if s["Action"] == "sts:AssumeRole")
        assert assume["Resource"] == [roles["aws.shared"]["apply_role_arn"]]
    # A second request for this state still fails closed while its restore is active.
    with pytest.raises(HTTPException, match="existing restore"):
        asyncio.run(service.restore([{"finding_id": findings[0].id}], "engineer", "signed-in"))
