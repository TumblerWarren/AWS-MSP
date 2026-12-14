import asyncio
import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
import yaml
from botocore.exceptions import EndpointConnectionError
from fastapi import HTTPException
from fastapi.testclient import TestClient
from ballast_adapters.hcl_base import check_saved_plan_encryption, validate_encryption
from ballast_adapters.session_policy import build_apply_session_policy
from ballast_policy import redact_changeset, redact_plan, terraform_plan_to_changeset

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.models import Remediation
from app.services.orchestrator import Orchestrator
from app.store import Store

from test_central_runner import central_runner, reviewed_identity
from test_cloudformation_adapters import REV, _prepare


def settings(tmp_path, **overrides):
    return Settings(
        _env_file=None, database_url=f"sqlite:///{tmp_path / 'test.db'}",
        api_token="engineer-test", agent_token="agent-test", **overrides,
    )


def test_agent_token_scoped_to_investigation(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    agent = {"Authorization": "Bearer agent-test"}
    engineer = {"Authorization": "Bearer engineer-test"}
    investigate = AsyncMock()
    monkeypatch.setattr(Orchestrator, "run_investigation", investigate)
    with TestClient(create_app(cfg)) as client:
        for action in ("update_iac", "update_terraform", "restore", "approve", "reconcile", "ingest_and_investigate"):
            assert client.post("/invocations", json={"action": action}, headers=agent).status_code == 403
        assert client.post("/invocations", json={"action": "investigate", "finding_id": "x"}, headers=engineer).status_code == 401
        for method, path in (
            ("GET", "/api/findings"),
            ("POST", "/api/findings/x/remediate/restore"),
            ("POST", "/api/onboarding/targets/x/verify"),
            ("POST", "/api/config/credentials"),
        ):
            assert client.request(method, path, headers=agent).status_code == 401
        result = client.post("/api/scans/ingest", headers=engineer, json={"plan": ec2_tag_drift_plan()})
        finding = Store(cfg.database_url).get_finding(result.json()["findings"][0]["id"])
        investigate.return_value = finding
        result = client.post("/invocations", headers=agent, json={"action": "investigate", "finding_id": finding.id})
        assert result.status_code == 200
        assert "redacted_plan" not in result.json()
        investigate.assert_awaited_once_with(finding.id)


@pytest.mark.parametrize("operation", ["move", "import", "forget", "output", "none"])
def test_backend_scan_verification_requires_effective_operations_to_be_clear(tmp_path, operation):
    cfg = settings(tmp_path, github_repo="acme/infra", github_default_branch="main")
    store = Store(cfg.database_url)
    store.init_db()
    orch = Orchestrator(store, cfg)
    before = ec2_tag_drift_plan()
    meta = {"repo": "acme/infra", "root_dir": "infra", "commit_sha": REV, "state_lineage": "lin", "state_serial": 1,
            "account_id": "123456789012", "region": "us-east-1"}
    finding = orch.ingest_plan(before, meta)[0]
    drift = before["resource_drift"][0]
    value = drift["change"]["after"]
    sensitive = drift["change"]["after_sensitive"]
    change = {**drift, "change": {"actions": ["no-op"], "before": value, "after": value,
                                 "before_sensitive": sensitive, "after_sensitive": sensitive}}
    outputs = {}
    if operation == "move":
        change["previous_address"] = "aws_instance.original"
    if operation == "import":
        change["change"]["importing"] = {"id": value["id"]}
    if operation == "forget":
        change["change"]["actions"] = ["forget"]
    if operation == "output":
        outputs = {"instance": {"actions": ["update"], "before": "old", "after": "new"}}
    report = redact_plan({**before, "resource_changes": [change], "output_changes": outputs,
                          "timestamp": datetime.now(timezone.utc).isoformat()})
    orch._ingest_workflow_report(report, {**meta, "workflow": "drift-check", "ref": "refs/heads/main", "run_id": 7},
                                 "acme/infra", {"id": 7, "head_sha": REV, "head_branch": "main",
                                                "status": "completed", "conclusion": "success"})
    assert store.get_finding(finding.id).status == ("resolved" if operation == "none" else "open")


@pytest.mark.parametrize("engine", ["terraform", "cloudformation", "sam", "cdk"])
def test_ingested_restore_evidence_dispatches_bound_target(engine, tmp_path, monkeypatch):
    cfg = settings(tmp_path, github_repo="acme/worker", github_token="github",
                   github_default_branch="main", dry_run_github=False)
    if engine == "terraform":
        evidence = ec2_tag_drift_plan()
        target = {"repo": "acme/infra", "root_dir": ".", "workspace": "default", "account_id": "123456789012",
                  "region": "us-east-1", "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
                  "apply_role_arn": "arn:aws:iam::123456789012:role/repo-apply",
                  "state_locator": "s3://state-test/app.tfstate", "terraform_version": "1.10.5"}
        lineage, serial = "lineage", 1
        digest = None
    else:
        adapter, unit, ctx, _ = _prepare(tmp_path, engine, monkeypatch)
        snapshot = adapter.verify_onboarding(unit, ctx)
        ctx.metadata["commit_sha"] = REV
        evidence = redact_changeset(adapter.drift(unit, ctx)).to_dict()
        target = {
            "repo": unit.identity.repo, "root_dir": unit.identity.path, "account_id": unit.identity.account_id,
            "region": unit.identity.region, "workspace": unit.identity.workspace, "environment": unit.identity.environment,
            "engine_config": unit.engine_config, "plan_role_arn": unit.plan_role_arn,
            "apply_role_arn": unit.apply_role_arn,
        }
        lineage, serial = snapshot.lineage, snapshot.serial
        digest = snapshot.state_digest
    target.update(id="target", engine=engine, status="verified", runner="central", revision=REV, branch="main")
    auth = {"Authorization": "Bearer engineer-test"}
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg)) as client:
        store = Store(cfg.database_url)
        store.insert_targets([target])
        orch = Orchestrator(store, cfg)
        identity = reviewed_identity(orch._target_payload(target), lineage, serial, digest)
        findings = [finding.model_dump() for finding in orch._ingest_workflow_report(
            redact_plan(evidence) if engine == "terraform" else evidence,
            {"engine": engine, "target_id": "target", "repo": target["repo"], "root_dir": target["root_dir"],
             "workspace": target["workspace"], "account_id": target["account_id"], "region": target["region"],
             "state_lineage": lineage, "state_serial": serial, "state_digest": digest, "commit_sha": REV,
             "workflow": "central-drift-check", "run_id": "17", "ref": "refs/heads/main", "reviewed_identity": identity},
            target["repo"], {"head_branch": "main", "id": 17, "status": "completed", "conclusion": "success"},
        )]
        assert findings
        selections = [{"finding_id": f["id"], "fingerprint": f["fingerprint"]} for f in findings]
        if engine != "terraform":
            bad = client.post("/api/remediations/restore-workspace", headers=auth,
                              json={"selections": selections, "targeted": True})
            assert bad.status_code == 409 and "every drifted resource" in bad.text
            for lane in ("update-iac", "update-terraform"):
                update = client.post(f"/api/findings/{findings[0]['id']}/remediate/{lane}", headers=auth,
                                     json={"rationale": "adopt", "expected_fingerprint": findings[0]["fingerprint"]})
                assert update.status_code == 409 and "stack-bound approvals" in update.text

        response = client.post("/api/remediations/restore-workspace", headers=auth, json={"selections": selections})
        assert response.status_code == 200, response.text
        assert dispatch.await_args.args == ("ballast-restore.yml",)
        inputs = dispatch.await_args.kwargs["inputs"]
        assert inputs["engine"] == engine
        assert json.loads(inputs["allowed_addresses"]) == sorted(f["address"] for f in findings)
        dispatched = json.loads(inputs["target"])
        assert dispatched.pop("reviewed_identity") == identity
        central_runner.parse_target(dispatched, require_revision=True)


@pytest.mark.parametrize("typed", [False, True])
def test_caller_redacted_flag_cannot_publish_raw_evidence(tmp_path, typed):
    cfg = settings(tmp_path)
    secret = "plaintext-test-value"
    plan = ec2_tag_drift_plan()
    row = plan["resource_changes"][0]["change"]
    row["after"]["nested"] = [{"plain": secret}]
    row["after_sensitive"] = {"nested": [{"plain": True}]}
    row["generated_config"] = secret
    if typed:
        plan = terraform_plan_to_changeset(plan).to_dict()
        plan["resource_changes"][0]["config_provenance"] = {"path": secret}
        plan["engine_metadata"]["raw_configuration"] = secret
        plan["redacted"] = True
    else:
        plan["ballast_redacted"] = True
        plan["configuration"] = {"private": secret}
    auth = {"Authorization": "Bearer engineer-test"}
    with TestClient(create_app(cfg)) as client:
        ingest = client.post("/api/scans/ingest", headers=auth, json={"plan": plan})
        assert ingest.status_code == 200, ingest.text
        finding_id = ingest.json()["findings"][0]["id"]
        stored = Store(cfg.database_url).get_finding(finding_id)
        assert secret not in stored.redacted_plan_json
        assert secret not in stored.changeset_json
        assert secret not in client.get(f"/api/findings/{finding_id}", headers=auth).text


def test_apply_policy_scopes_writes_state_lock_and_provider_roles():
    target = {
        "state_bucket": "ballast-state", "state_key": "main.tfstate", "workspace": "test",
        "account_id": "123456789012", "region": "us-east-1", "allowed_regions": ["us-west-2"],
        "allowed_assume_roles": ["arn:aws:iam::123456789013:role/provider"],
    }
    ops = {"aws_instance": ["update"]}
    policy = build_apply_session_policy(target, ops, backend={"use_lockfile": True, "dynamodb_table": "locks"})
    records = policy["Statement"]
    assert any(row["Resource"] == "arn:aws:s3:::ballast-state/env:/test/main.tfstate" and row["Action"] == [
        "s3:GetObject", "s3:PutObject",
    ] for row in records)
    assert any(row["Resource"] == "arn:aws:s3:::ballast-state/env:/test/main.tfstate.tflock" for row in records)
    assert any("dynamodb:LeadingKeys" in str(row.get("Condition")) for row in records)
    write = next(row for row in records if "ec2:ModifyInstanceAttribute" in row["Action"])
    assert write["Condition"]["StringEquals"] == {
        "aws:RequestedRegion": ["us-east-1", "us-west-2"], "aws:ResourceAccount": target["account_id"],
    }
    chained = build_apply_session_policy(target, ops, chained=True)["Statement"]
    assert any(row["Effect"] == "Deny" and "sts:AssumeRole" in row["Action"] for row in chained)
    assert not any("ballast-state" in str(row) or row["Action"] == "*" for row in chained)
    assert any("aws:PrincipalAccount" in str(row) for row in chained)
    with pytest.warns(UserWarning, match="No scoped restore write policy"):
        assert build_apply_session_policy(target, {"aws_other": ["update"]}) is None
    oversized = {**target, "allowed_assume_roles": ["arn:aws:iam::123456789013:role/" + str(i) * 40 for i in range(30)]}
    with pytest.raises(ValueError, match="2048-character"):
        build_apply_session_policy(oversized, ops)


def test_required_opentofu_encryption_rejects_plaintext_plan(tmp_path):
    binding = {"engine": "opentofu", "encryption_passphrase_secret_ref": "ref"}
    method = {"method": "${method.aes_gcm.ballast}", "enforced": True}
    block = {
        "key_provider": [{"pbkdf2": {"ballast": {}}}],
        "method": [{"aes_gcm": {"ballast": {"keys": "${key_provider.pbkdf2.ballast}"}}}],
        "state": [method], "plan": [method],
    }
    validate_encryption(block, binding)
    for side in ("state", "plan"):
        with pytest.raises(ValueError, match=side):
            validate_encryption({**block, side: []}, binding)
        with pytest.raises(ValueError, match=side):
            validate_encryption({**block, side: [{**method, "enforced": False}]}, binding)
    path = tmp_path / "restore.tfplan"
    path.write_bytes(b"PKplain")
    with pytest.raises(ValueError, match="encrypted plan envelope"):
        check_saved_plan_encryption(path, binding)
    path.write_text(json.dumps({"encryption_version": "v0", "meta": {"pinned": "key"},
                               "encrypted_data": base64.b64encode(b"x" * 30).decode()}))
    check_saved_plan_encryption(path, binding)


def test_approval_storage_error_is_bounded(tmp_path, monkeypatch, caplog):
    cfg = settings(tmp_path, drift_report_bucket="approval-test")
    orch = Orchestrator(Store(cfg.database_url), cfg)
    failure = EndpointConnectionError(endpoint_url="https://private.internal")
    monkeypatch.setattr("app.services.orchestrator.boto3.client", Mock(side_effect=failure))
    with pytest.raises(HTTPException) as exc:
        orch._write_s3_approval_record("acme/infra", "branch", "head", "base", {})
    assert exc.value.status_code == 502
    assert exc.value.detail == {"code": "approval_storage_failed", "message": "Could not access approval storage."}
    assert "private.internal" in caplog.text
