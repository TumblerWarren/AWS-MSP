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
from msp_adapters.hcl_base import check_saved_plan_encryption, validate_encryption
from msp_adapters.session_policy import build_apply_session_policy
from msp_policy import redact_changeset, redact_plan, terraform_plan_to_changeset

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.models import Remediation
from app.services import restore_approval
from app.services.onboarding_prerequisites import _restore_check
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
        for action in ("update_iac", "update_terraform", "restore", "approve", "ingest_and_investigate"):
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
        assert dispatch.await_args.args == ("central-restore.yml",)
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
        plan["msp_redacted"] = True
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
        "state_bucket": "msp-state", "state_key": "main.tfstate", "workspace": "test",
        "account_id": "123456789012", "region": "us-east-1", "allowed_regions": ["us-west-2"],
        "allowed_assume_roles": ["arn:aws:iam::123456789013:role/provider"],
    }
    ops = {"aws_instance": ["update"]}
    policy = build_apply_session_policy(target, ops, backend={"use_lockfile": True, "dynamodb_table": "locks"})
    records = policy["Statement"]
    assert any(row["Resource"] == "arn:aws:s3:::msp-state/env:/test/main.tfstate" and row["Action"] == [
        "s3:GetObject", "s3:PutObject",
    ] for row in records)
    assert any(row["Resource"] == "arn:aws:s3:::msp-state/env:/test/main.tfstate.tflock" for row in records)
    assert any("dynamodb:LeadingKeys" in str(row.get("Condition")) for row in records)
    write = next(row for row in records if "ec2:ModifyInstanceAttribute" in row["Action"])
    assert write["Condition"]["StringEquals"] == {
        "aws:RequestedRegion": ["us-east-1", "us-west-2"], "aws:ResourceAccount": target["account_id"],
    }
    chained = build_apply_session_policy(target, ops, chained=True)["Statement"]
    assert any(row["Effect"] == "Deny" and "sts:AssumeRole" in row["Action"] for row in chained)
    assert not any("msp-state" in str(row) or row["Action"] == "*" for row in chained)
    assert any("aws:PrincipalAccount" in str(row) for row in chained)
    with pytest.raises(ValueError, match="No scoped restore write policy"):
        build_apply_session_policy(target, {"aws_other": ["update"]})
    oversized = {**target, "allowed_assume_roles": ["arn:aws:iam::123456789013:role/" + str(i) * 40 for i in range(30)]}
    with pytest.raises(ValueError, match="2048-character"):
        build_apply_session_policy(oversized, ops)


def test_required_opentofu_encryption_rejects_plaintext_plan(tmp_path):
    binding = {"engine": "opentofu", "encryption_passphrase_secret_ref": "ref"}
    method = {"method": "${method.aes_gcm.msp}", "enforced": True}
    block = {
        "key_provider": [{"pbkdf2": {"msp": {}}}],
        "method": [{"aes_gcm": {"msp": {"keys": "${key_provider.pbkdf2.msp}"}}}],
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


@pytest.mark.parametrize("rules, status", [([], "fail"), ([{"type": "required_reviewers", "reviewers": [{}]}], "pass")])
def test_restore_readiness_requires_reviewers(rules, status):
    client = Mock()
    client.get = AsyncMock(return_value=httpx.Response(
        200, json={"protection_rules": rules}, request=httpx.Request("GET", "https://api.github.com"),
    ))
    assert asyncio.run(_restore_check(client, "acme/worker"))["status"] == status
    client.get.assert_awaited_once_with("/repos/acme/worker/environments/sandbox")


def test_restore_apply_endpoint_requires_a_signed_in_engineer(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    target = {"id": "target", "repo": "acme/infra", "root_dir": ".", "status": "verified", "workspace": "default",
              "account_id": "123456789012", "region": "us-east-1", "state_locator": "s3://state-test/app.tfstate",
              "plan_role_arn": "arn:aws:iam::123456789012:role/plan", "runner": "central"}
    store = Store(cfg.database_url)
    store.init_db()
    store.insert_targets([target])
    orch = Orchestrator(store, cfg)
    identity = reviewed_identity(orch._target_payload(target))
    finding = orch.ingest_plan(ec2_tag_drift_plan(), {
        "target_id": target["id"], "repo": target["repo"], "root_dir": target["root_dir"],
        "account_id": target["account_id"], "region": target["region"], "state_lineage": "lin-1",
        "state_serial": 1, "reviewed_identity": identity,
    }, trusted_runner=True)[0]
    rem = Remediation(finding_id=finding.id, direction="restore", status="awaiting_approval",
                      policy_result_json=json.dumps({"restore_ci": {"reviewed_identity": identity}}))
    monkeypatch.setattr(Orchestrator, "refresh_workspace_restore", AsyncMock(return_value=rem))
    issue = AsyncMock(return_value={"approved_by": cfg.login_username})
    monkeypatch.setattr("app.main.issue_receipt", issue)
    path = f"/api/remediations/{rem.id}/approve-apply"
    body = {"reviewed_manifest_sha": "b" * 64, "decided_by": "spoofed"}
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        for token in ("engineer-test", "agent-test"):
            assert client.post(path, json=body, headers={"Authorization": f"Bearer {token}"}).status_code == 401
        issue.assert_not_awaited()
        headers = {"Origin": "https://testserver"}
        login = client.post("/api/auth/login", json={"username": cfg.login_username, "password": "engineer-test"}, headers=headers)
        assert login.status_code == 200
        assert client.post(path, json=body, headers={"Origin": "https://other.example"}).status_code == 403
        assert client.post(path, json=body, headers=headers).status_code == 200
        assert issue.await_args.args[3:] == (cfg.login_username, "b" * 64)
        store.transition_target(target["id"], target, {"state_locator": "s3://state-test/rebound.tfstate"})
        assert client.post(path, json=body, headers=headers).status_code == 409
        assert issue.await_count == 1


@pytest.mark.asyncio
async def test_engineer_receipt_is_verified_before_apply_credentials(tmp_path, monkeypatch):
    cfg = settings(tmp_path, restore_receipt_key="x" * 48, drift_report_bucket="approval-test")
    env = {
        "MSP_ENABLE_RESTORE": "true", "MSP_RESTORE_RECEIPT_KEY": cfg.restore_receipt_key,
        "MSP_CORRELATION_ID": "restore-" + "a" * 32, "MSP_FINDING_ID": "finding",
        "MSP_ENGINE": "terraform", "MSP_TARGET": '{"account_id":"123"}', "ALLOWED_ADDRESSES": '["resource"]',
        "EXPECTED_DRIFT_HASH": "drift", "MSP_DISPATCH_COMMIT": "b" * 40, "EXPECTED_LINEAGE": "lineage",
        "EXPECTED_SERIAL": "4", "TARGETED_RESTORE": "false", "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
        "REVIEWED_COMMIT": "c" * 40, "REVIEWED_SHA": hashlib.sha256(b"plan").hexdigest(),
        "REVIEWED_KEY": "restore-plans/acme/app/42/1.tfplan", "RUNNER_TEMP": str(tmp_path),
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    plan = tmp_path / "reviewed.tfplan"
    plan.write_bytes(b"plan")
    review = central_runner._restore_manifest()
    rem = Remediation(finding_id="finding", direction="restore", correlation_id=env["MSP_CORRELATION_ID"],
                      github_run_id=42, status="awaiting_approval")
    monkeypatch.setattr(restore_approval, "load_review", AsyncMock(return_value=review))
    monkeypatch.setattr(restore_approval, "restore_environment_check", AsyncMock(return_value={"status": "pass"}))
    s3 = Mock()
    monkeypatch.setattr(restore_approval.boto3, "client", Mock(return_value=s3))
    with pytest.raises(ValueError, match="requires a valid engineer approval"):
        central_runner._verify_restore_receipt()
    sha = hashlib.sha256(restore_approval.canonical_json(review)).hexdigest()
    await restore_approval.issue_receipt(cfg, Mock(), rem, "engineer", sha)
    kwargs = s3.put_object.call_args.kwargs
    assert kwargs["IfNoneMatch"] == "*"
    (tmp_path / "restore-approval.json").write_bytes(kwargs["Body"])
    assert central_runner._verify_restore_receipt() == review
    for key, value in (("MSP_TARGET", "{}"), ("EXPECTED_SERIAL", "5"), ("REVIEWED_COMMIT", "d" * 40),
                       ("GITHUB_RUN_ATTEMPT", "2"), ("MSP_CORRELATION_ID", "restore-other")):
        with monkeypatch.context() as m:
            m.setenv(key, value)
            with pytest.raises(ValueError, match="does not match"):
                central_runner._verify_restore_receipt()
    plan.write_bytes(b"different plan")
    with pytest.raises(ValueError, match="digest mismatch"):
        central_runner._verify_restore_receipt()
    workflow = yaml.safe_load((Path(__file__).parents[3] / ".github/workflows/central-restore.yml").read_text())
    apply = workflow["jobs"]["apply"]
    assert apply["if"] == "needs.plan-and-gate.outputs.apply_enabled == 'true'"
    mode = next(step for step in workflow["jobs"]["plan-and-gate"]["steps"] if step.get("id") == "restore-mode")
    assert '[[ "$MSP_ENABLE_RESTORE" == "true" ]]' in mode["run"]
    steps = apply["steps"]
    assert next(i for i, step in enumerate(steps) if step.get("id") == "authorization") < next(
        i for i, step in enumerate(steps) if "apply_role_arn" in step.get("with", {}).get("role-to-assume", "")
    )
