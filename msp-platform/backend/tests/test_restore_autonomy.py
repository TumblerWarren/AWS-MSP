"""Restore AWS is one human checkpoint: the engineer's selection in MSP. Nothing after the plan needs a person.

The selection is signed at selection time. The runner verifies it before it plans and again before it assumes
apply credentials, and it checks that the gated plan is the one that was authorized.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
import yaml
from fastapi.testclient import TestClient
from msp_policy import redact_plan
from msp_policy import restore_authorization as auth

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.services.orchestrator import Orchestrator
from app.store import Store

from test_adapter_contract import _valid_binding, pulumi_binding
from test_central_runner import central_runner, reviewed_identity

KEY = "k" * 48
CORRELATION = "restore-" + "a" * 32
COMMIT = "b" * 40
REVIEWED = "c" * 40
WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"
RESTORE_WORKFLOW = WORKFLOWS / "central-restore.yml"


# ---------------------------------------------------------------------------
# The signed authorization (msp_policy.restore_authorization)
# ---------------------------------------------------------------------------

TARGET = {"repo": "acme/infra", "root": ".", "workspace": "default", "account_id": "123456789012", "region": "us-east-1",
          "reviewed_identity": {"state_lineage": "lin", "state_serial": 4}}
FIELDS = dict(
    correlation_id=CORRELATION, finding_id="finding", engine="terraform", target=TARGET,
    allowed_addresses=["aws_instance.web", "aws_instance.api"], expected_drift_hash="drift", expected_commit=COMMIT,
    expected_lineage="lin", expected_serial="4", targeted=False,
)


def token(secret=KEY, **overrides):
    payload = auth.build_payload(authorized_by="alice", finding_fingerprints=["fp-2", "fp-1"], **{**FIELDS, **overrides})
    return auth.sign(secret, payload)


def test_a_valid_authorization_round_trips_and_binds_every_input():
    payload = auth.verify(KEY, token())
    assert payload["authorized_by"] == "alice" and payload["finding_fingerprints"] == ["fp-1", "fp-2"]
    assert payload["allowed_addresses"] == ["aws_instance.api", "aws_instance.web"]
    assert payload["target_digest"] == auth.target_digest(TARGET)
    assert auth.binding_mismatches(payload, **FIELDS) == []
    changed = {
        "correlation_id": "restore-other", "finding_id": "other", "engine": "pulumi", "target": {**TARGET, "region": "eu-west-1"},
        "allowed_addresses": ["aws_instance.web"], "expected_drift_hash": "other", "expected_commit": "d" * 40,
        "expected_lineage": "other", "expected_serial": "5", "targeted": True,
    }
    for name, value in changed.items():
        mismatched = auth.binding_mismatches(payload, **{**FIELDS, name: value})
        assert mismatched == [("target_digest" if name == "target" else name)], name


@pytest.mark.parametrize("break_it, message", [
    (lambda t: t.replace('"authorized_by":"alice"', '"authorized_by":"mallory"'), "signature is invalid"),
    (lambda t: t.replace("aws_instance.web", "aws_instance.db"), "signature is invalid"),
    (lambda t: "{}", "malformed"),
    (lambda t: "not json", "malformed"),
    (lambda t: "", "requires an engineer authorization"),
    (lambda t: t + " " * 30000, "requires an engineer authorization"),
])
def test_a_forged_malformed_or_missing_authorization_is_rejected(break_it, message):
    with pytest.raises(auth.AuthorizationError, match=message):
        auth.verify(KEY, break_it(token()))


def test_the_wrong_key_an_expired_token_and_a_short_key_are_rejected():
    with pytest.raises(auth.AuthorizationError, match="signature is invalid"):
        auth.verify("z" * 48, token())
    old = auth.build_payload(authorized_by="alice", finding_fingerprints=["fp"], now=time.time() - 3 * 3600, **FIELDS)
    with pytest.raises(auth.AuthorizationError, match="expired"):
        auth.verify(KEY, auth.sign(KEY, old))
    with pytest.raises(auth.AuthorizationError, match="at least 32"):
        auth.sign("short", old)
    with pytest.raises(auth.AuthorizationError, match="at least 32"):
        auth.verify("short", token())


def test_an_authorization_needs_an_engineer_a_fingerprint_addresses_and_a_full_commit():
    for overrides in ({"allowed_addresses": []}, {"expected_commit": "abc"}):
        with pytest.raises(auth.AuthorizationError):
            auth.build_payload(authorized_by="alice", finding_fingerprints=["fp"], **{**FIELDS, **overrides})
    for who, prints in (("  ", ["fp"]), ("alice", [])):
        with pytest.raises(auth.AuthorizationError):
            auth.build_payload(authorized_by=who, finding_fingerprints=prints, **FIELDS)


def test_the_gated_plan_must_stay_inside_what_the_engineer_authorized():
    payload = auth.verify(KEY, token())
    ok = dict(plan_addresses=["aws_instance.web"], plan_drift_hash="drift", plan_lineage="lin", plan_serial="4", plan_commit=REVIEWED)
    assert auth.plan_mismatches(payload, **ok) == []
    assert auth.plan_mismatches(payload, **{**ok, "plan_addresses": []}) == []  # already restored: nothing to change
    assert "did not select" in auth.plan_mismatches(payload, **{**ok, "plan_addresses": ["aws_instance.web", "aws_db_instance.x"]})[0]
    assert auth.plan_mismatches(payload, **{**ok, "plan_drift_hash": "other"}) == ["drift hash"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_lineage": "other"}) == ["state lineage or serial"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_serial": 5}) == ["state lineage or serial"]
    assert auth.plan_mismatches(payload, **{**ok, "plan_commit": "short"}) == ["commit"]


# ---------------------------------------------------------------------------
# The runner: verify the authorization, not a post-plan receipt
# ---------------------------------------------------------------------------


def runner_env(monkeypatch, tmp_path, *, authorization=None, plan_bytes=b"reviewed plan", **overrides):
    values = {
        "MSP_CORRELATION_ID": CORRELATION, "MSP_FINDING_ID": "finding", "MSP_ENGINE": "terraform",
        "MSP_TARGET": json.dumps(TARGET), "ALLOWED_ADDRESSES": json.dumps(FIELDS["allowed_addresses"]),
        "EXPECTED_DRIFT_HASH": "drift", "MSP_DISPATCH_COMMIT": COMMIT, "EXPECTED_LINEAGE": "lin", "EXPECTED_SERIAL": "4",
        "TARGETED_RESTORE": "false", "RUNNER_TEMP": str(tmp_path), "MSP_RESTORE_RECEIPT_KEY": KEY,
        "MSP_RESTORE_AUTHORIZATION": token() if authorization is None else authorization,
        "REVIEWED_COMMIT": REVIEWED, "REVIEWED_SHA": hashlib.sha256(plan_bytes).hexdigest(), "REVIEWED_KEY": "restore-plans/acme/1.tfplan",
        "REVIEWED_OPERATIONS": json.dumps({"aws_instance": ["update"]}), "REVIEWED_ADDRESSES": json.dumps(["aws_instance.web"]),
        "REVIEWED_DRIFT_HASH": "drift", "REVIEWED_LINEAGE": "lin", "REVIEWED_SERIAL": "4",
    }
    values.update(overrides)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("MSP_ENABLE_RESTORE", raising=False)
    (tmp_path / "reviewed.tfplan").write_bytes(plan_bytes)


def test_restore_applies_with_the_signed_selection_and_no_post_plan_receipt(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path)
    assert list(tmp_path.glob("*approval*")) == []  # no receipt was ever downloaded
    manifest = central_runner._verify_restore_authorization(reviewed_plan=True)
    assert manifest["operations"] == {"aws_instance": ["update"]} and manifest["revision"] == REVIEWED
    assert manifest["artifact_sha"] == hashlib.sha256(b"reviewed plan").hexdigest()


@pytest.mark.parametrize("name, value", [
    ("MSP_CORRELATION_ID", "restore-" + "f" * 32), ("MSP_FINDING_ID", "someone-else"), ("MSP_ENGINE", "pulumi"),
    ("MSP_TARGET", json.dumps({**TARGET, "account_id": "999999999999"})),
    ("ALLOWED_ADDRESSES", json.dumps(["aws_instance.web", "aws_db_instance.prod"])), ("EXPECTED_DRIFT_HASH", "other"),
    ("MSP_DISPATCH_COMMIT", "d" * 40), ("EXPECTED_LINEAGE", "other"), ("EXPECTED_SERIAL", "5"), ("TARGETED_RESTORE", "true"),
])
def test_a_dispatch_that_differs_from_the_signed_selection_is_refused_before_planning(monkeypatch, tmp_path, name, value):
    runner_env(monkeypatch, tmp_path, **{name: value})
    with pytest.raises(ValueError, match="does not match this restore"):
        central_runner._verify_restore_authorization(reviewed_plan=False)


@pytest.mark.parametrize("name, value, message", [
    ("REVIEWED_ADDRESSES", json.dumps(["aws_instance.web", "aws_db_instance.prod"]), "did not select"),
    ("REVIEWED_DRIFT_HASH", "other", "drift hash"),
    ("REVIEWED_LINEAGE", "other", "state lineage or serial"),
    ("REVIEWED_SERIAL", "9", "state lineage or serial"),
    ("REVIEWED_COMMIT", "not-a-sha", "commit"),
])
def test_a_gated_plan_that_differs_from_the_authorization_is_refused_before_apply_credentials(monkeypatch, tmp_path, name, value, message):
    runner_env(monkeypatch, tmp_path, **{name: value})
    central_runner._verify_restore_authorization(reviewed_plan=False)  # the dispatch itself is fine
    with pytest.raises(ValueError, match=message):
        central_runner._verify_restore_authorization(reviewed_plan=True)


def test_a_swapped_plan_file_is_refused(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path)
    (tmp_path / "reviewed.tfplan").write_bytes(b"a different plan")
    with pytest.raises(ValueError, match="digest mismatch"):
        central_runner._verify_restore_authorization(reviewed_plan=True)


def test_a_missing_forged_expired_or_wrongly_keyed_authorization_is_refused(monkeypatch, tmp_path):
    runner_env(monkeypatch, tmp_path, authorization="")
    with pytest.raises(ValueError, match="valid engineer authorization"):
        central_runner._verify_restore_authorization(reviewed_plan=False)
    runner_env(monkeypatch, tmp_path, authorization=token("z" * 48))
    with pytest.raises(ValueError, match="signature is invalid"):
        central_runner._verify_restore_authorization(reviewed_plan=False)
    old = auth.build_payload(authorized_by="alice", finding_fingerprints=["fp"], now=time.time() - 3 * 3600, **FIELDS)
    runner_env(monkeypatch, tmp_path, authorization=auth.sign(KEY, old))
    with pytest.raises(ValueError, match="expired"):
        central_runner._verify_restore_authorization(reviewed_plan=False)
    runner_env(monkeypatch, tmp_path, MSP_RESTORE_RECEIPT_KEY="short")
    with pytest.raises(ValueError, match="verification key"):
        central_runner._verify_restore_authorization(reviewed_plan=False)


@pytest.mark.parametrize("value, enabled", [
    (None, True), ("", True), ("true", True), ("TRUE", True), ("1", True), ("false", False), ("False", False),
    ("0", False), ("no", False), ("off", False), ("disabled", False),
])
def test_the_enable_restore_variable_is_only_a_kill_switch_that_defaults_to_enabled(monkeypatch, tmp_path, value, enabled):
    runner_env(monkeypatch, tmp_path)
    if value is None:
        monkeypatch.delenv("MSP_ENABLE_RESTORE", raising=False)
    else:
        monkeypatch.setenv("MSP_ENABLE_RESTORE", value)
    assert central_runner.restore_apply_enabled() is enabled
    if enabled:
        central_runner._verify_restore_authorization(reviewed_plan=True)
    else:
        with pytest.raises(ValueError, match="disabled by the operator"):
            central_runner._verify_restore_authorization(reviewed_plan=True)


def test_the_plan_job_check_verifies_without_a_plan_and_drops_the_key(monkeypatch, tmp_path, capsys):
    runner_env(monkeypatch, tmp_path)
    for name in ("REVIEWED_COMMIT", "REVIEWED_SHA", "REVIEWED_ADDRESSES"):
        monkeypatch.delenv(name)
    central_runner.cmd_restore_verify_authorization({})
    assert "authorization verified" in capsys.readouterr().out
    import os

    assert "MSP_RESTORE_RECEIPT_KEY" not in os.environ


class _Calls(list):
    def add(self, name, *args):
        self.append((name, *args))


class _Overlay:
    def __init__(self, real, fake):
        self._real, self._fake = real, fake

    def __getattr__(self, name):
        return getattr(self._fake, name) if hasattr(self._fake, name) else getattr(self._real, name)


def _pulumi_runner(monkeypatch, tmp_path, calls):
    target = central_runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True)

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def apply_session_policy_from_receipt(self, unit, data, digest):
            calls.add("policy", data, digest)
            return {"Version": "2012-10-17", "Statement": []}

    real = central_runner.get_adapter
    monkeypatch.setattr(central_runner, "get_adapter", lambda engine: _Overlay(real(engine), Adapter()))
    monkeypatch.setattr(central_runner, "_restore_reviewed_state", lambda unit: {"lineage": "l", "serial": 1, "digest": "r" * 64})
    outputs = {}
    monkeypatch.setattr(central_runner, "_write_github_outputs", outputs.update)
    return target, outputs


def test_apply_credentials_are_scoped_only_after_the_authorization_and_gated_plan_check_out(monkeypatch, tmp_path):
    calls = _Calls()
    target, outputs = _pulumi_runner(monkeypatch, tmp_path, calls)
    runner_env(monkeypatch, tmp_path, plan_bytes=b"plan-bytes", MSP_ENGINE="pulumi", authorization=token(engine="pulumi"))
    # The dispatched target must be the one that was signed.
    monkeypatch.setenv("MSP_TARGET", json.dumps(TARGET))
    central_runner.cmd_restore_authorize(target)
    assert [c[0] for c in calls] == ["egress", "policy"] and "policy" in outputs

    calls.clear()
    outputs.clear()
    runner_env(monkeypatch, tmp_path, plan_bytes=b"plan-bytes", MSP_ENGINE="pulumi", authorization=token(engine="pulumi"),
               REVIEWED_ADDRESSES=json.dumps(["aws_db_instance.prod"]))
    with pytest.raises(ValueError, match="did not select"):
        central_runner.cmd_restore_authorize(target)
    assert calls == [] and outputs == {}  # no policy is issued, so no apply credentials can be assumed


def test_apply_runs_end_to_end_from_the_signed_selection_alone(monkeypatch, tmp_path):
    calls = _Calls()
    runner = central_runner
    target = runner.parse_target({**_valid_binding("terragrunt"), "target_id": "tgt"}, require_apply_role=True, require_revision=True)
    runner_env(monkeypatch, tmp_path, MSP_ENGINE="terragrunt", authorization=token(engine="terragrunt"),
               MSP_TARGET=json.dumps(TARGET), EXPECTED_COMMIT=REVIEWED,
               REVIEWED_RENDERED_SHA="r" * 64)
    monkeypatch.setattr(runner, "_restore_reviewed_state", lambda unit: {"lineage": "lin", "serial": 4, "digest": "r" * 64})
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"])
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: REVIEWED)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))
    monkeypatch.setattr(runner, "check_saved_plan_encryption", lambda path, tgt: calls.add("encryption"))

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def restore_authorization_context(self, unit, projection):
            return tmp_path, {"inner": True}

        def apply_reviewed(self, unit, artifact, ctx):
            calls.add("apply", artifact.artifact_digest)

    real = runner.get_adapter
    monkeypatch.setattr(runner, "get_adapter", lambda engine: _Overlay(real(engine), Adapter()))
    runner.cmd_restore_apply(target)
    assert [c[0] for c in calls] == ["egress", "encryption", "apply"]
    assert calls[-1][1] == hashlib.sha256(b"reviewed plan").hexdigest()


def test_the_runner_and_the_backend_use_the_same_authorization_code():
    assert central_runner.restore_auth is auth


# ---------------------------------------------------------------------------
# The workflow: no environment reviewers, no receipt step, one automatic path
# ---------------------------------------------------------------------------


def _jobs():
    return yaml.safe_load(RESTORE_WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_the_restore_workflow_runs_plan_gate_apply_and_verify_with_no_human_step_in_between():
    jobs = _jobs()
    assert set(jobs) == {"plan-and-gate", "apply", "verify"}
    assert jobs["apply"]["needs"] == "plan-and-gate" and set(jobs["verify"]["needs"]) == {"apply", "plan-and-gate"}
    assert jobs["apply"]["if"] == "needs.plan-and-gate.outputs.apply_enabled == 'true'"
    text = RESTORE_WORKFLOW.read_text(encoding="utf-8")
    for removed in ("restore-approval.json", "approvals/restore", "Download the reviewed plan and engineer approval",
                    "Record the gated review manifest", "central-restore-review"):
        assert removed not in text, removed
    assert "required_reviewers" not in text and "deployment review" not in text.lower()


def test_the_job_names_match_the_ones_the_status_refresh_reads():
    """``refresh_workspace_restore`` finds the jobs by name. A renamed job would leave every restore ``running``."""
    names = {job["name"] for job in _jobs().values()}
    source = (Path(__file__).resolve().parents[1] / "app" / "services" / "orchestrator.py").read_text(encoding="utf-8")
    for name in ("Plan & Deterministic Policy Gate", "Apply Approved Restore Plan", "Verify Restored Resources"):
        assert name in names and f'"{name}"' in source

def test_the_apply_job_keeps_the_sandbox_environment_only_for_the_oidc_subject_claim():
    apply_job = _jobs()["apply"]
    assert apply_job["environment"] == "sandbox"
    text = RESTORE_WORKFLOW.read_text(encoding="utf-8")
    assert "needs no required reviewers" in text and "OIDC trust" in text
    bootstrap = (Path(__file__).resolve().parents[2] / "bootstrap" / "main.tf").read_text(encoding="utf-8")
    assert "environment:sandbox" in bootstrap  # the apply role's trust is why the name stays


def test_the_authorization_is_verified_before_the_candidate_runs_and_before_apply_credentials():
    jobs = _jobs()
    plan_steps = jobs["plan-and-gate"]["steps"]
    names = [step.get("name") or step.get("id") or step.get("uses") for step in plan_steps]
    check = next(i for i, step in enumerate(plan_steps) if "restore-verify-authorization" in step.get("run", ""))
    candidate = next(i for i, step in enumerate(plan_steps) if step.get("with", {}).get("path") == "candidate")
    credentials = next(i for i, step in enumerate(plan_steps) if "configure-aws-credentials" in step.get("uses", ""))
    assert check < candidate < credentials, names
    assert plan_steps[check]["env"]["MSP_RESTORE_RECEIPT_KEY"] == "${{ secrets.MSP_RESTORE_RECEIPT_KEY }}"
    apply_steps = jobs["apply"]["steps"]
    verify = next(i for i, step in enumerate(apply_steps) if step.get("id") == "authorization")
    assumed = next(i for i, step in enumerate(apply_steps) if "apply_role_arn" in step.get("with", {}).get("role-to-assume", ""))
    assert verify < assumed
    assert apply_steps[verify]["env"]["MSP_RESTORE_RECEIPT_KEY"] == "${{ secrets.MSP_RESTORE_RECEIPT_KEY }}"


def test_the_workflow_takes_the_signed_authorization_as_a_dispatch_input_and_feeds_the_runner():
    document = yaml.safe_load(RESTORE_WORKFLOW.read_text(encoding="utf-8"))
    inputs = (document.get(True) or document["on"])["workflow_dispatch"]["inputs"]
    assert inputs["authorization"]["required"] is False and inputs["authorization"]["default"] == ""
    assert document["env"]["MSP_RESTORE_AUTHORIZATION"] == "${{ inputs.authorization }}"
    for name in ("plan_addresses", "plan_drift_hash", "plan_lineage", "plan_serial"):
        assert name in document["jobs"]["plan-and-gate"]["outputs"]


def test_the_workflow_kill_switch_matches_the_runner_and_a_dispatch_without_authorization_only_plans():
    step = next(s for s in _jobs()["plan-and-gate"]["steps"] if s.get("id") == "restore-mode")
    script = step["run"]
    case = next(line.strip() for line in script.splitlines() if line.strip().endswith(") echo \"apply_enabled=false\" >> \"$GITHUB_OUTPUT\" ;;"))
    assert set(case.split(")")[0].split("|")) == central_runner._RESTORE_OFF
    assert step["env"]["HAS_AUTHORIZATION"] == "${{ inputs.authorization != '' }}"
    assert 'if [[ "$HAS_AUTHORIZATION" == "true" ]]' in script


def test_pulumi_restore_stays_behind_its_engine_maturity_switch(monkeypatch, tmp_path):
    monkeypatch.setenv("MSP_APPROVED_ROLES", "*")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    target = central_runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True, require_revision=True)
    monkeypatch.delenv("MSP_ENABLE_PULUMI_RESTORE", raising=False)
    monkeypatch.setenv("MSP_ENABLE_RESTORE", "true")  # the kill switch being on does not enable Pulumi
    with pytest.raises(ValueError, match="MSP_ENABLE_PULUMI_RESTORE"):
        central_runner.cmd_restore_inputs(target)
    assert "MSP_ENABLE_PULUMI_RESTORE" in RESTORE_WORKFLOW.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The backend: the engineer's session signs the selection. The agent token never can.
# ---------------------------------------------------------------------------

TF_TARGET = {"repo": "acme/infra", "root_dir": ".", "workspace": "default", "account_id": "123456789012",
             "region": "us-east-1", "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
             "state_locator": "s3://state-test/app.tfstate", "terraform_version": "1.10.5",
             "id": "target", "engine": "terraform", "status": "verified", "runner": "central", "revision": REVIEWED, "branch": "main"}
ORIGIN = {"Origin": "https://testserver"}


def settings(tmp_path, **overrides):
    values = dict(_env_file=None, database_url=f"sqlite:///{tmp_path / 'restore.db'}", api_token="engineer-test",
                  agent_token="agent-test", github_repo="acme/worker", github_token="github", github_default_branch="main",
                  dry_run_github=False, restore_receipt_key=KEY)
    values.update(overrides)
    return Settings(**values)


def seed(cfg):
    store = Store(cfg.database_url)
    store.insert_targets([TF_TARGET])
    orch = Orchestrator(store, cfg)
    identity = reviewed_identity(orch._target_payload(TF_TARGET), "lineage", 1, None)
    findings = list(orch._ingest_workflow_report(
        redact_plan(ec2_tag_drift_plan()),
        {"engine": "terraform", "target_id": "target", "repo": "acme/infra", "root_dir": ".", "workspace": "default",
         "account_id": "123456789012", "region": "us-east-1", "state_lineage": "lineage", "state_serial": 1,
         "state_digest": None, "commit_sha": REVIEWED, "workflow": "central-drift-check", "run_id": "17",
         "ref": "refs/heads/main", "reviewed_identity": identity},
        "acme/infra", {"head_branch": "main", "id": 17, "status": "completed", "conclusion": "success"},
    ))
    assert findings
    return store, [f.model_dump() for f in findings], identity


def login(client, cfg):
    response = client.post("/api/auth/login", json={"username": cfg.login_username, "password": "engineer-test"}, headers=ORIGIN)
    assert response.status_code == 200


def select_restore(client, findings, **kwargs):
    return client.post("/api/remediations/restore-workspace", json={
        "selections": [{"finding_id": f["id"], "fingerprint": f["fingerprint"]} for f in findings], **kwargs.pop("body", {}),
    }, **kwargs)


def test_a_signed_in_engineer_selecting_restore_issues_the_authorization_and_starts_the_workflow(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, identity = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN)
        assert response.status_code == 200, response.text
        inputs = dispatch.await_args.kwargs["inputs"]
        payload = auth.verify(KEY, inputs["authorization"])
        assert payload["authorized_by"] == cfg.login_username
        assert payload["finding_fingerprints"] == sorted(f["fingerprint"] for f in findings)
        assert payload["finding_id"] == inputs["finding_id"] and payload["correlation_id"] == inputs["correlation_id"]
        assert payload["allowed_addresses"] == sorted(f["address"] for f in findings)
        assert payload["expected_drift_hash"] == inputs["expected_drift_hash"] and payload["expected_commit"] == REVIEWED
        assert (payload["expected_lineage"], payload["expected_serial"]) == ("lineage", "1")
        dispatched = json.loads(inputs["target"])
        assert dispatched["reviewed_identity"] == identity and payload["target_digest"] == auth.target_digest(dispatched)
        # The runner accepts exactly what the backend dispatched.
        assert auth.binding_mismatches(
            payload, correlation_id=inputs["correlation_id"], finding_id=inputs["finding_id"], engine=inputs["engine"],
            target=dispatched, allowed_addresses=json.loads(inputs["allowed_addresses"]),
            expected_drift_hash=inputs["expected_drift_hash"], expected_commit=inputs["expected_commit"],
            expected_lineage=inputs["expected_lineage"], expected_serial=inputs["expected_serial"], targeted=False,
        ) == []
        # The remediation record names the engineer and never stores the token.
        rem = store.get_remediation(response.json()["remediation"]["id"])
        ci = json.loads(rem.policy_result_json)["restore_ci"]
        assert ci["authorization"]["issued"] is True and ci["authorization"]["authorized_by"] == cfg.login_username
        assert inputs["authorization"] not in rem.policy_result_json
        events = [e for e in store.list_audit(findings[0]["id"]) if e.event_type == "workspace_restore_requested"]
        assert events and json.loads(events[0].details_json)["authorization_issued"] is True
        assert "automatically" in events[0].summary


def test_a_bearer_token_without_a_session_gets_a_plan_but_no_authorization(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg)) as client:
        store, findings, _ = seed(cfg)
        response = select_restore(client, findings, headers={"Authorization": "Bearer engineer-test"})
        assert response.status_code == 200, response.text
        assert dispatch.await_args.kwargs["inputs"]["authorization"] == ""
        ci = json.loads(store.get_remediation(response.json()["remediation"]["id"]).policy_result_json)["restore_ci"]
        assert ci["authorization"] == {"issued": False, "reason": "No signed-in engineer session."}


def test_a_cross_origin_request_with_the_session_cookie_cannot_select_restore(tmp_path, monkeypatch):
    """The cookie alone must not sign an authorization for a page on another origin (CSRF)."""
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers={"Origin": "https://other.example"})
        assert response.status_code == 403
        dispatch.assert_not_awaited()
        assert store.get_finding(findings[0]["id"]).status == "open"

def test_without_a_signing_key_a_selection_still_plans_but_cannot_apply(tmp_path, monkeypatch):
    cfg = settings(tmp_path, restore_receipt_key="")
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        response = select_restore(client, findings, headers=ORIGIN)
        assert response.status_code == 200, response.text
        assert dispatch.await_args.kwargs["inputs"]["authorization"] == ""
        ci = json.loads(store.get_remediation(response.json()["remediation"]["id"]).policy_result_json)["restore_ci"]
        assert ci["authorization"]["issued"] is False and "signing key" in ci["authorization"]["reason"]


def test_the_agent_token_cannot_select_restore_update_or_defer(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    dispatch = AsyncMock(return_value={"workflow_run_id": 42})
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    agent = {"Authorization": "Bearer agent-test"}
    with TestClient(create_app(cfg)) as client:
        store, findings, _ = seed(cfg)
        fid, fingerprint = findings[0]["id"], findings[0]["fingerprint"]
        body = {"rationale": "agent decided", "expected_fingerprint": fingerprint}
        assert select_restore(client, findings, headers=agent).status_code == 401
        for path in ("remediate/restore", "remediate/update-iac", "remediate/update-terraform"):
            assert client.post(f"/api/findings/{fid}/{path}", json=body, headers=agent).status_code == 401, path
        assert client.post(f"/api/findings/{fid}/reconcile", headers=agent, json={
            **body, "selections": [{"item_id": "i", "option_id": "o"}]}).status_code == 401
        for action in ("restore", "update_iac", "update_terraform", "reconcile", "defer", "approve"):
            response = client.post("/invocations", headers=agent, json={"action": action, "finding_id": fid})
            assert response.status_code in (400, 403), (action, response.text)
        dispatch.assert_not_awaited()
        assert store.get_finding(fid).status == "open"


def test_the_approval_endpoints_for_restore_no_longer_exist(tmp_path):
    cfg = settings(tmp_path)
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        login(client, cfg)
        assert client.get("/api/remediations/rem_x/apply-review").status_code in (404, 405)
        assert client.post("/api/remediations/rem_x/approve-apply", json={"reviewed_manifest_sha": "b" * 64},
                           headers=ORIGIN).status_code in (404, 405)
        assert client.post("/api/remediations/rem_x/reapprove", json={}, headers=ORIGIN).status_code in (404, 405)
    import app.main as main_module

    assert not hasattr(main_module, "issue_receipt") and not hasattr(main_module, "load_review")
    assert not (Path(__file__).resolve().parents[1] / "app" / "services" / "restore_approval.py").exists()


@pytest.mark.parametrize("route, method, target", [
    ("/api/findings/{fid}/remediate/restore", "decide_restore", "authorized_by"),
    ("/api/findings/{fid}/reconcile", "execute_decision_plan", "authorized_by"),
])
def test_only_a_session_reaches_the_orchestrator_as_the_authorizing_engineer(tmp_path, monkeypatch, route, method, target):
    cfg = settings(tmp_path)
    captured = AsyncMock(return_value={"finding": None})
    monkeypatch.setattr(Orchestrator, method, captured)
    monkeypatch.setattr("app.main._serialize_finding", lambda *a, **k: {})
    body = {"expected_fingerprint": "f", "rationale": "r", "selections": [{"item_id": "i", "option_id": "o"}]}
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        path = route.format(fid="fnd_x")
        monkeypatch.setattr("app.main._serialize_finding", lambda *a, **k: {})
        client.post(path, json=body, headers={"Authorization": "Bearer engineer-test"})
        assert captured.await_args.kwargs[target] is None
        login(client, cfg)
        client.post(path, json=body, headers=ORIGIN)
        assert captured.await_args.kwargs[target] == cfg.login_username


def _job(name, conclusion, status="completed", steps=()):
    return {"name": name, "conclusion": conclusion, "status": status, "steps": list(steps)}


@pytest.mark.parametrize("jobs, run, expected", [
    # Apply waiting used to mean "awaiting engineer approval". It is now just a run in progress.
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", None, "waiting")],
     {"status": "in_progress"}, "running"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "success"),
      _job("Verify Restored Resources", "success")], {"status": "completed", "conclusion": "success"}, "succeeded"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "skipped"),
      _job("Verify Restored Resources", "skipped")], {"status": "completed", "conclusion": "success"}, "plan_ready"),
    ([_job("Plan & Deterministic Policy Gate", "failure")], {"status": "completed", "conclusion": "failure"}, "blocked"),
    ([_job("Plan & Deterministic Policy Gate", "success"), _job("Apply Approved Restore Plan", "failure")],
     {"status": "completed", "conclusion": "failure"}, "failed"),
])
def test_restore_status_has_no_awaiting_approval_state(tmp_path, monkeypatch, jobs, run, expected):
    cfg = settings(tmp_path)
    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", AsyncMock(return_value={"workflow_run_id": 42}))
    monkeypatch.setattr("app.services.github_client.GitHubClient.get_workflow_run",
                        AsyncMock(return_value={"id": 42, "html_url": "https://example/run/42", "head_sha": REVIEWED, **run}))
    monkeypatch.setattr("app.services.github_client.GitHubClient.list_run_jobs", AsyncMock(return_value=jobs))
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        store, findings, _ = seed(cfg)
        login(client, cfg)
        started = select_restore(client, findings, headers=ORIGIN).json()["remediation"]["id"]
        refreshed = client.get(f"/api/remediations/{started}/refresh", headers=ORIGIN)
        assert refreshed.status_code == 200, refreshed.text
        assert refreshed.json()["status"] == expected
        assert refreshed.json()["status"] != "awaiting_approval"
