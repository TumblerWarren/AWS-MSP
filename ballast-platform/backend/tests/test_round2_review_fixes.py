"""Round 2 safety review fixes for the runner, workflows, backend and bootstrap (H1, M1, M4 to M6, M8, M9, L1, L2)."""
from __future__ import annotations

import fnmatch
import json
from pathlib import Path

import pytest
import yaml
from botocore.exceptions import ClientError, EndpointConnectionError
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def _workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# M6: the central plan role can read reviewed restore plans (and nothing for a receipt: the selection is the authorization)
# ---------------------------------------------------------------------------

def _allowed_resources(statements, action: str, bucket_arn: str) -> list[str]:
    return [
        resource.replace("${local.drift_report_bucket_arn}", bucket_arn).replace("${local.reports_bucket_arn}", bucket_arn)
        for statement in statements
        if statement.get("effect", "Allow") == "Allow" and action in statement["actions"]
        for resource in statement["resources"]
    ]


def test_bootstrap_plan_role_reads_the_reviewed_plan_within_the_session_policy():
    hcl2 = pytest.importorskip("hcl2")
    with (REPO_ROOT / "ballast-platform/infra/ci_plan_role.tf").open(encoding="utf-8") as stream:
        document = hcl2.load(stream)
    identity = next(
        doc["aws_iam_policy_document"]["ci_plan_s3_and_lock"]["statement"]
        for doc in document["data"] if "aws_iam_policy_document" in doc
        and "ci_plan_s3_and_lock" in doc["aws_iam_policy_document"]
    )
    bucket = "arn:aws:s3:::ballast-drift-reports-123456789012-us-east-1"
    granted = _allowed_resources(identity, "s3:GetObject", bucket)

    download = next(
        step for step in _workflow("ballast-restore.yml")["jobs"]["apply"]["steps"]
        if step.get("name") == "Configure central AWS credentials to download reviewed plan"
    )
    session = json.loads(download["with"]["inline-session-policy"])["Statement"][0]
    assert session["Action"] == "s3:GetObject"
    session_resources = list(session["Resource"])

    plan_key = "restore-plans/acme/app/42/1.tfplan"
    arn = f"{bucket}/{plan_key}"
    assert any(fnmatch.fnmatchcase(arn, pattern) for pattern in granted), plan_key
    assert any(fnmatch.fnmatchcase(arn, pattern) for pattern in session_resources), plan_key
    # No post-plan receipt exists, so the apply session may not read the approvals prefix.
    receipt_arn = f"{bucket}/approvals/restore/restore-{'a' * 32}/42/1.json"
    assert not any(fnmatch.fnmatchcase(receipt_arn, pattern) for pattern in session_resources)
    # Exactly the reviewed prefixes: no whole-bucket read and no other prefix.
    assert f"{bucket}/restore-plans/*" in granted
    assert not any(pattern in (f"{bucket}/*", f"{bucket}") for pattern in granted)
    assert not any(fnmatch.fnmatchcase(f"{bucket}/other/object", pattern) for pattern in granted)


def test_ci_roles_read_but_never_write_the_approval_prefixes_and_the_bucket_policy_denies_everyone_but_the_backend():
    hcl2 = pytest.importorskip("hcl2")
    bucket = "arn:aws:s3:::ballast-drift-reports-123456789012-us-east-1"
    protected = [f"{bucket}/approvals/key.json", f"{bucket}/restore-authorizations/restore-{'a' * 32}.json"]

    def statements(path, name):
        with (REPO_ROOT / path).open(encoding="utf-8") as stream:
            document = hcl2.load(stream)
        return next(doc["aws_iam_policy_document"][name]["statement"] for doc in document["data"]
                    if "aws_iam_policy_document" in doc and name in doc["aws_iam_policy_document"])

    for name in ("ci_plan_s3_and_lock", "ci_terraform_permissions"):  # the plan role, and the legacy and apply roles
        if name == "ci_plan_s3_and_lock":
            granted = statements("ballast-platform/infra/ci_plan_role.tf", name)
        else:
            template = json.loads((REPO_ROOT / "ballast-platform/bootstrap/org/roles.json").read_text())
            role = template["Resources"]["CiTerraformRole"]["Properties"]
            policies = [p["PolicyDocument"] for p in role["Policies"]]
            policies.extend(template["Resources"][arn["Ref"]]["Properties"]["PolicyDocument"]
                            for arn in role.get("ManagedPolicyArns", []))
            granted = [
                {"effect": s["Effect"], "actions": s["Action"], "resources": [
                    ((r["Fn::Sub"][0] if isinstance(r["Fn::Sub"], list) else r["Fn::Sub"]) if isinstance(r, dict) else r)
                    .replace("${AWS::AccountId}", "123456789012").replace("${Region}", "us-east-1")
                    for r in s["Resource"]
                ]} for policy in policies for s in policy["Statement"] if s["Effect"] == "Allow"
            ]
        for arn in protected:
            reads = _allowed_resources(granted, "s3:GetObject", bucket)
            assert any(fnmatch.fnmatchcase(arn, pattern) for pattern in reads), (name, arn)
            # No CI role may ever write these records.
            for action in ("s3:PutObject", "s3:PutObjectAcl", "s3:*"):
                writes = _allowed_resources(granted, action, bucket)
                assert not any(fnmatch.fnmatchcase(arn, pattern) for pattern in writes), (name, action, arn)
            # Only the destroy roles (legacy and apply) may delete them, for full teardown; never the plan role.
            for action in ("s3:DeleteObject", "s3:DeleteObjectVersion"):
                deletes = _allowed_resources(granted, action, bucket)
                allowed = any(fnmatch.fnmatchcase(arn, pattern) for pattern in deletes)
                assert allowed == (name == "ci_terraform_permissions"), (name, action, arn)

    policy = statements("ballast-platform/infra/drift-reports.tf", "drift_reports_bucket_policy")
    deny = next(s for s in policy if s["sid"] == "DenyApprovalPrefixWritesExceptBackend")
    assert deny["effect"] == "Deny"
    assert {"s3:PutObject", "s3:PutObjectAcl"} <= set(deny["actions"])
    assert not {"s3:DeleteObject", "s3:DeleteObjectVersion"} & set(deny["actions"])
    assert deny["principals"] == [{"type": "*", "identifiers": ["*"]}]
    condition = deny["condition"][0]
    assert (condition["test"], condition["variable"]) == ("ArnNotLike", "aws:PrincipalArn")
    assert condition["values"] == "${local.approval_writer_arns}"
    delete_deny = next(s for s in policy if s["sid"] == "DenyApprovalPrefixDeletesExceptTeardown")
    assert delete_deny["effect"] == "Deny" and {"s3:DeleteObject", "s3:DeleteObjectVersion"} <= set(delete_deny["actions"])
    assert delete_deny["principals"] == [{"type": "*", "identifiers": ["*"]}]
    assert delete_deny["condition"][0]["values"] == "${local.approval_teardown_arns}"
    # The backend role still can never delete records.
    backend_deny = next(s for s in policy if s["sid"] == "DenyDeleteApprovals")
    assert backend_deny["principals"][0]["identifiers"] == ["${aws_iam_role.platform_task.arn}"]
    infra = (REPO_ROOT / "ballast-platform/infra/drift-reports.tf").read_text(encoding="utf-8")
    teardown = infra.split("approval_teardown_arns = [")[1].split("]")[0]
    assert "role/ballast-ci-apply" not in teardown and "role/ballast-ci-terraform" in teardown and "plan" not in teardown
    assert "aws_iam_role.platform_task.arn" in infra.split("approval_writer_arns = ")[1].split("\n")[0]
    assert '"${aws_s3_bucket.drift_reports.arn}/approvals/*"' in infra and '"${aws_s3_bucket.drift_reports.arn}/restore-authorizations/*"' in infra
    # The backend role may create restore authorizations, write-once.
    with (REPO_ROOT / "ballast-platform/infra/main.tf").open(encoding="utf-8") as stream:
        backend = next(doc["aws_iam_policy_document"]["platform_task_permissions"]["statement"] for doc in hcl2.load(stream)["data"]
                       if "aws_iam_policy_document" in doc and "platform_task_permissions" in doc["aws_iam_policy_document"])
    write = next(s for s in backend if s["sid"] == "WriteImmutableApprovalRecordsAndRestoreAuthorizations")
    assert write["actions"] == ["s3:PutObject"] and "${aws_s3_bucket.drift_reports.arn}/restore-authorizations/*" in write["resources"]
    assert write["condition"][0]["variable"] == "s3:if-none-match"
    variables = (REPO_ROOT / "ballast-platform/infra/variables.tf").read_text(encoding="utf-8")
    assert 'variable "approval_writer_principal_arns"' in variables


def test_the_plan_role_session_for_the_authorization_is_limited_to_the_one_object_the_role_can_read():
    steps = _workflow("ballast-restore.yml")["jobs"]["plan-and-gate"]["steps"]
    read = next(step for step in steps if step.get("id") == "authorization-read")
    assert read["with"]["role-to-assume"] == "${{ vars.AWS_CI_PLAN_ROLE_ARN }}"  # the dedicated plan role, never the legacy one
    assert read["with"]["inline-session-policy"] == "${{ steps.authorization-scope.outputs.policy }}"


# ---------------------------------------------------------------------------
# M8: HCL restore keeps the trusted targeted flag when it evaluates the raw plan
# ---------------------------------------------------------------------------

from types import SimpleNamespace  # noqa: E402
from unittest.mock import patch  # noqa: E402

from ballast_policy import StateSnapshot, drift_hash, redact_plan, terraform_plan_to_changeset  # noqa: E402
from ballast_adapters.base import PreviewResult  # noqa: E402

from test_central_runner import central_runner, reviewed_identity  # noqa: E402

WEB, DB = "aws_instance.web", "aws_instance.db"


def _restore_plan(*, complete: bool) -> dict:
    return {
        "format_version": "1.2", "terraform_version": "1.10.5", "applyable": True, "complete": complete,
        "errored": False, "configuration": {"root_module": {}}, "variables": {},
        "resource_drift": [{"address": WEB, "mode": "managed", "type": "aws_instance", "name": "web",
                            "change": {"actions": ["update"], "before": {"tags": {"A": "1"}}, "after": {"tags": {"A": "2"}}}}],
        "resource_changes": [{"address": WEB, "mode": "managed", "type": "aws_instance", "name": "web",
                              "change": {"actions": ["update"], "before": {"tags": {"A": "2"}}, "after": {"tags": {"A": "1"}}}}],
    }


def _run_restore_plan(monkeypatch, tmp_path, *, complete: bool, targeted: bool, allowed: list[str], engine="terraform"):
    runner = central_runner
    commit = "a" * 40
    target = runner.parse_target({
        "repo": "acme/app", "target_id": "target", "root": ".", "revision": commit, "account_id": "123456789012",
        "region": "us-east-1", "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    }, require_revision=True)
    target["engine"] = engine
    plan = _restore_plan(complete=complete)
    work = tmp_path / "work"
    work.mkdir()
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.chdir(work)
    saved = temp / "restore.tfplan"
    saved.write_bytes(b"plan")
    for key, value in {
        "RUNNER_TEMP": str(temp), "EXPECTED_COMMIT": commit, "EXPECTED_LINEAGE": "lin-1", "EXPECTED_SERIAL": "1",
        "ALLOWED_ADDRESSES": json.dumps(allowed), "TARGETED_RESTORE": "true" if targeted else "false",
        "EXPECTED_DRIFT_HASH": drift_hash(terraform_plan_to_changeset(plan, unit=runner.target_to_bound_unit(target, engine=engine).identity), allowed), "GITHUB_OUTPUT": str(temp / "out.txt"),
        "BALLAST_TARGET": json.dumps({**target, "reviewed_identity": reviewed_identity(target)}),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.delenv("BALLAST_ENGINE", raising=False)
    state = StateSnapshot(lineage="lin-1", serial=1)

    def preview(unit, revision, ctx):
        ctx.metadata["last_raw_plan"] = plan
        changeset = terraform_plan_to_changeset(plan, unit=unit.identity, state=state, mode="restore_plan", targeted=bool(revision.target_addresses))
        artifact = SimpleNamespace(local_path=saved, artifact_digest="b" * 64, metadata={})
        return PreviewResult(changeset=changeset, artifact=artifact)

    monkeypatch.setattr(runner, "get_adapter", lambda engine: SimpleNamespace(preview=preview))
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: commit)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))
    monkeypatch.setattr(runner, "dependency_evidence", lambda *a: {})
    monkeypatch.setattr(runner, "check_saved_plan_encryption", lambda *a: None)
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: "123456789012")
    try:
        runner.cmd_restore_plan(target)
    finally:
        policy = json.loads((work / "out/policy.json").read_text(encoding="utf-8")) if (work / "out/policy.json").exists() else {}
    return policy


def _failed(policy: dict) -> set[str]:
    return {check["id"] for check in policy["checks"] if check["status"] == "fail"}


def test_hcl_restore_accepts_a_complete_plan(monkeypatch, tmp_path):
    policy = _run_restore_plan(monkeypatch, tmp_path, complete=True, targeted=True, allowed=[WEB])
    assert policy["decision"] == "allow"


def test_hcl_restore_accepts_an_eligible_targeted_incomplete_plan(monkeypatch, tmp_path):
    policy = _run_restore_plan(monkeypatch, tmp_path, complete=False, targeted=True, allowed=[WEB])
    assert policy["decision"] == "allow" and not _failed(policy)


def test_hcl_restore_blocks_an_ineligible_targeted_incomplete_plan(monkeypatch, tmp_path):
    with pytest.raises((ValueError, SystemExit)):
        _run_restore_plan(monkeypatch, tmp_path, complete=False, targeted=True, allowed=[WEB, DB])
    policy = json.loads((tmp_path / "work/out/policy.json").read_text(encoding="utf-8"))
    assert "TARGETED_SCOPE_COVERAGE" in _failed(policy) and "PLAN_VALID" not in _failed(policy)


def test_hcl_restore_still_blocks_an_incomplete_plan_that_was_not_targeted(monkeypatch, tmp_path):
    with pytest.raises((ValueError, SystemExit)):
        _run_restore_plan(monkeypatch, tmp_path, complete=False, targeted=False, allowed=[WEB])
    policy = json.loads((tmp_path / "work/out/policy.json").read_text(encoding="utf-8"))
    assert "PLAN_VALID" in _failed(policy)

# ---------------------------------------------------------------------------
# M5: the collateral approval route is gone, for engineers and agents alike
# ---------------------------------------------------------------------------

from unittest.mock import AsyncMock  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Remediation  # noqa: E402
from app.services.orchestrator import Orchestrator  # noqa: E402

HEAD, BASE = "a" * 40, "b" * 40


def _settings(tmp_path, **overrides) -> Settings:
    return Settings(
        _env_file=None, database_url=f"sqlite:///{tmp_path / 'round2.db'}",
        api_token="engineer-test", agent_token="agent-test", **overrides,
    )


def test_the_collateral_approval_route_no_longer_exists_for_a_signed_in_engineer(tmp_path):
    cfg = _settings(tmp_path)
    path = "/api/remediations/rem_x/consumer-approvals"
    body = {"rationale": "reviewed", "expected_head_sha": HEAD, "expected_base_sha": BASE,
            "approvals": [{"unit_key": "k", "approved_plan_digest": "c" * 64, "approved_addresses": ["a.b"]}]}
    assert not hasattr(Orchestrator, "approve_consumers")
    with TestClient(create_app(cfg), base_url="https://testserver") as client:
        headers = {"Origin": "https://testserver"}
        login = client.post("/api/auth/login", json={"username": cfg.login_username, "password": "engineer-test"}, headers=headers)
        assert login.status_code == 200
        assert client.post(path, json=body, headers=headers).status_code in (404, 405)


# ---------------------------------------------------------------------------
# L1: approval record storage errors return a stable code, never SDK detail
# ---------------------------------------------------------------------------

from botocore.exceptions import ClientError, EndpointConnectionError  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from app.store import Store  # noqa: E402


@pytest.mark.parametrize("error", [
    EndpointConnectionError(endpoint_url="https://secret-bucket.s3.internal.example:9000/key"),
    ClientError({"Error": {"Code": "AccessDenied", "Message": "arn:aws:iam::123456789012:role/secret denied"},
                 "ResponseMetadata": {"HTTPStatusCode": 403}}, "PutObject"),
])
def test_approval_record_storage_failures_return_a_stable_code(tmp_path, monkeypatch, error):
    cfg = _settings(tmp_path, drift_report_bucket="approvals-test")
    store = Store(cfg.database_url)
    store.init_db()
    orchestrator = Orchestrator(store, cfg)
    client = type("S3", (), {"put_object": lambda self, **kwargs: (_ for _ in ()).throw(error)})()
    monkeypatch.setattr("app.services.orchestrator.boto3.client", lambda *a, **k: client)
    with pytest.raises(HTTPException) as caught:
        orchestrator._write_s3_approval_record("acme/app", "ballast/drift-fix-1", HEAD, BASE, {"unit_approvals": {}})
    assert caught.value.status_code == 502
    assert caught.value.detail == {"code": "approval_storage_failed", "message": "Could not access approval storage."}
    assert "secret" not in json.dumps(caught.value.detail) and "9000" not in json.dumps(caught.value.detail)

# ---------------------------------------------------------------------------
# M9: publication recovery classifies a merged PR like normal sync
# ---------------------------------------------------------------------------

import asyncio  # noqa: E402
from unittest.mock import Mock  # noqa: E402

from test_operations import registry, remediation  # noqa: E402,F401  (fixture and helper)


def _recover_closed(registry, monkeypatch, *, head_sha: str, base_sha: str):
    store, finding, settings, operations = registry
    orchestrator = Orchestrator(store, settings)
    rem = store.save_remediation(remediation(finding))
    key, op, _ = operations.claim(finding, "request", rem)
    record = {"head_sha": "b" * 40, "base_sha": "c" * 40}
    blob = operations.put_artifact(json.dumps({"approval": record, "branch": "branch"}).encode(), op["id"])
    operations.save(key, op, phase="publishing", publication=blob)
    github = Mock(repo=finding.repo)
    github.find_branch_pull_request = AsyncMock(return_value={
        "state": "closed", "number": 7, "html_url": "https://example/7", "merged_at": "2026-12-10T00:00:00Z",
        "head": {"sha": head_sha}, "base": {"sha": base_sha},
    })
    github.open_pull_request = AsyncMock()
    monkeypatch.setattr(orchestrator, "_gh", lambda *_: github)
    with pytest.raises(HTTPException) as closed:
        asyncio.run(orchestrator._recover_publication(finding, key, op))
    return store, finding, operations, key, rem, closed.value, github


def test_recovery_of_a_pr_merged_at_other_revisions_is_an_unexpected_merge(registry, monkeypatch):
    store, finding, operations, key, rem, error, github = _recover_closed(
        registry, monkeypatch, head_sha="d" * 40, base_sha="c" * 40)
    assert error.status_code == 409 and "Reconcile this merge manually" in error.detail
    assert operations.read(key)[1]["operation"]["phase"] == "publication_review_required"  # open, with its evidence
    saved = store.get_remediation(rem.id)
    assert (saved.status, saved.pr_number) == ("unexpected_merge", 7)
    events = [e for e in store.list_audit(finding.id) if e.event_type == "unexpected_merge"]
    assert events and json.loads(events[0].details_json)["head_sha"] == "d" * 40
    github.open_pull_request.assert_not_awaited()


def test_recovery_of_a_pr_merged_at_the_approved_revisions_is_still_a_merge(registry, monkeypatch):
    store, finding, operations, key, rem, error, _ = _recover_closed(
        registry, monkeypatch, head_sha="b" * 40, base_sha="c" * 40)
    assert error.status_code == 409
    assert operations.read(key)[1]["operation"]["phase"] == "pr_merged"
    assert store.get_remediation(rem.id).status == "pr_merged"
    assert not [e for e in store.list_audit(finding.id) if e.event_type == "unexpected_merge"]

# ---------------------------------------------------------------------------
# L2: a legacy setup is never reported as restore-ready. There is no environment reviewer check.
# ---------------------------------------------------------------------------

import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from app.services import onboarding_prerequisites  # noqa: E402
from app.services.restore_authorization import check_authorization_store  # noqa: E402

FULL_PROTECTION = {
    "required_status_checks": {"strict": True, "contexts": ["Ballast Policy Gate"], "checks": []},
    "required_pull_request_reviews": {"required_approving_review_count": 1},
}


STORE_OK = (True, "The backend can write the restore authorization prefix.")
STORE_DOWN = (False, "No approvals bucket is configured (BALLAST_DRIFT_REPORT_BUCKET).")


def _prerequisites(tmp_path, monkeypatch, *, secrets: dict[str, list[str]], variables: dict[str, str],
                   protection=None, protection_status: int = 200, query: str = "", store_check=STORE_OK, **overrides):
    variables = dict(variables)
    if "AWS_CI_PLAN_ROLE_ARN" in secrets.get("repo", []):
        variables.setdefault("AWS_CI_PLAN_ROLE_ARN", "arn:aws:iam::123456789012:role/repo-plan")
    monkeypatch.setattr(onboarding_prerequisites, "check_authorization_store", lambda settings: store_check)
    cfg = Settings(_env_file=None, api_token="engineer-test", github_repo="example/worker", github_token="gh-token",
                   github_default_branch="main", dry_run_github=False, **overrides)
    store = Store(f"sqlite:///{tmp_path / 'prereq.db'}")
    store.init_db()
    app = FastAPI()
    app.include_router(onboarding_prerequisites.router(cfg, store))
    requested: list[str] = []

    async def github_get(self, route, **kwargs):
        requested.append(route)
        request = httpx.Request("GET", f"https://api.github.com{route}")
        if route.endswith("/actions/workflows"):
            payload = {"workflows": [{"path": f".github/workflows/{name}", "state": "active"}
                                     for name in onboarding_prerequisites._WORKFLOWS]}
        elif "/variables/" in route:
            name = route.rsplit("/", 1)[1]
            scope = "sandbox" if "/environments/sandbox/" in route else "repo"
            if scope == "repo" and name in variables:
                return httpx.Response(200, json={"name": name, "value": variables[name]}, request=request)
            return httpx.Response(404, json={}, request=request)
        elif route.endswith("/actions/variables"):
            payload = {"variables": [{"name": "BALLAST_APPROVED_PLAN_ROLES", "value": "arn"}]}
        elif route.endswith("/secrets"):
            scope = "sandbox" if "/environments/sandbox/" in route else "repo"
            payload = {"secrets": [{"name": name} for name in secrets.get(scope, [])]}
        elif route.endswith("/protection/required_status_checks"):
            payload = {"strict": True, "contexts": ["Ballast Policy Gate"]}
        elif route.endswith("/protection"):
            body = {"message": "Branch not protected"} if protection_status == 404 else (protection if protection is not None else FULL_PROTECTION)
            return httpx.Response(protection_status, json=body, request=request)
        else:
            payload = {}
        return httpx.Response(200, json=payload, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "get", github_get)
    with TestClient(app) as client:
        result = client.get("/api/onboarding/prerequisites" + query).json()
    result["_requested"] = requested
    return result


def _by_id(result: dict) -> dict:
    return {**{check["id"].split(":")[0]: check for check in result["checks"]}, **{check["id"]: check for check in result["checks"]}}


def test_legacy_restore_setup_is_not_restore_ready(tmp_path, monkeypatch):
    # No approvals bucket, no agent token and only the legacy role secret. The kill switch is not engaged.
    result = _prerequisites(tmp_path, monkeypatch, secrets={"repo": ["AWS_CI_ROLE_ARN"]}, variables={}, store_check=STORE_DOWN)
    checks = _by_id(result)
    assert result["restore_apply_ready"] is False
    for capability in ("restore_authorization_store", "restore_agent_token", "restore_plan_role"):
        assert checks[capability]["status"] in {"fail", "warn"}, capability
    assert checks["restore_authorization_store"]["fix_hint"]
    assert checks["restore_apply_opt_in"]["status"] == "pass"  # unset means enabled
    assert not {"restore_receipt_signer", "restore_worker_receipt_key"} & set(checks)  # the shared secret is gone
    assert result["ready"] is True  # onboarding itself is unaffected


def test_there_is_no_environment_reviewer_prerequisite_and_the_sandbox_environment_is_never_inspected(tmp_path, monkeypatch):
    result = _prerequisites(tmp_path, monkeypatch, secrets={"repo": ["AWS_CI_PLAN_ROLE_ARN"]}, variables={}, agent_token="agent-token")
    assert "restore_required_reviewers" not in _by_id(result)
    assert not any("/environments/sandbox" in route for route in result["_requested"])
    assert result["restore_apply_ready"] is True


def test_restore_is_ready_only_when_every_capability_is_confirmed(tmp_path, monkeypatch):
    full = {"secrets": {"repo": ["AWS_CI_PLAN_ROLE_ARN"]}, "variables": {}, "agent_token": "agent-token"}
    ready = _prerequisites(tmp_path, monkeypatch, **full)
    assert ready["restore_apply_ready"] is True
    assert {c["id"] for c in ready["checks"]} >= {"restore_authorization_store", "restore_agent_token", "restore_plan_role:example/worker",
                                                   "restore_apply_opt_in"}
    assert "agent-token" not in json.dumps(ready)
    explicitly_on = _prerequisites(tmp_path, monkeypatch, **{**full, "variables": {"BALLAST_ENABLE_RESTORE": "true"}})
    assert explicitly_on["restore_apply_ready"] is True
    # A leftover BALLAST_RESTORE_RECEIPT_KEY secret is neither required nor checked.
    leftover = _prerequisites(tmp_path, monkeypatch, **{**full, "secrets": {"repo": ["AWS_CI_PLAN_ROLE_ARN", "BALLAST_RESTORE_RECEIPT_KEY"]}})
    assert leftover["restore_apply_ready"] is True
    for removal in ({"store_check": STORE_DOWN}, {"agent_token": ""}, {"agent_token": "engineer-test"},
                    {"secrets": {"repo": ["AWS_CI_ROLE_ARN"]}}, {"secrets": {"repo": []}},
                    {"variables": {"BALLAST_ENABLE_RESTORE": "false"}}):
        result = _prerequisites(tmp_path, monkeypatch, **{**full, **removal})
        assert result["restore_apply_ready"] is False, removal
    engaged = _by_id(_prerequisites(tmp_path, monkeypatch, **{**full, "variables": {"BALLAST_ENABLE_RESTORE": "false"}}))
    assert engaged["restore_apply_opt_in"]["status"] == "warn" and "kill switch" in engaged["restore_apply_opt_in"]["message"]


def test_restore_kill_switch_uses_repository_scope_and_plan_role_uses_onboarding(monkeypatch):
    requested = []

    async def get(self, route):
        requested.append(route)
        return httpx.Response(200, json={"value": "configured"}, request=httpx.Request("GET", "https://api.github.com" + route))

    monkeypatch.setattr(httpx.AsyncClient, "get", get)

    async def inspect():
        async with httpx.AsyncClient() as client:
            await onboarding_prerequisites._worker_variable(client, "acme/app", "BALLAST_ENABLE_RESTORE")
            await onboarding_prerequisites._worker_variable(client, "acme/app", "AWS_CI_PLAN_ROLE_ARN")

    asyncio.run(inspect())
    assert requested == ["/repos/acme/app/actions/variables/BALLAST_ENABLE_RESTORE",
                         "/repos/acme/app/environments/ballast-onboarding/variables/AWS_CI_PLAN_ROLE_ARN"]


def _s3_error(code, status):
    return ClientError({"Error": {"Code": code, "Message": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, "PutObject")


def test_the_authorization_store_check_requires_a_bucket_and_a_permitted_create_only_write():
    s3 = MagicMock()
    assert check_authorization_store(Settings(_env_file=None, drift_report_bucket=""), s3)[0] is False
    s3.put_object.assert_not_called()
    cfg = Settings(_env_file=None, drift_report_bucket="approvals-test")
    assert check_authorization_store(cfg, s3)[0] is True
    kwargs = s3.put_object.call_args.kwargs
    assert kwargs["Bucket"] == "approvals-test" and kwargs["Key"].startswith("restore-authorizations/") and kwargs["IfNoneMatch"] == "*"
    # A repeat check gets 412: S3 evaluates the policies before the precondition, so the write was permitted.
    s3.put_object.side_effect = _s3_error("PreconditionFailed", 412)
    assert check_authorization_store(cfg, s3)[0] is True
    # The bucket policy or IAM refuses the backend role, or S3 is unreachable.
    s3.put_object.side_effect = _s3_error("AccessDenied", 403)
    assert check_authorization_store(cfg, s3) == (False, "The backend cannot write restore-authorizations/ in the approvals bucket.")
    s3.put_object.side_effect = EndpointConnectionError(endpoint_url="https://s3.example")
    assert check_authorization_store(cfg, s3)[0] is False


QUERY = "?target_repo=acme/app&target_branch=main"


def test_merge_review_check_passes_when_the_gate_and_an_approving_review_are_required(tmp_path, monkeypatch):
    result = _prerequisites(tmp_path, monkeypatch, secrets={}, variables={}, query=QUERY)
    check = _by_id(result)["merge_review_required:acme/app:main"]
    assert check["status"] == "pass" and check["fix_hint"] == ""


@pytest.mark.parametrize("protection, missing", [
    ({"required_status_checks": {"strict": True, "contexts": ["Ballast Policy Gate"]}}, "approving pull request review"),
    ({"required_status_checks": {"strict": True, "contexts": ["Ballast Policy Gate"]},
      "required_pull_request_reviews": {"required_approving_review_count": 0}}, "approving pull request review"),
    ({"required_pull_request_reviews": {"required_approving_review_count": 1}}, "Ballast Policy Gate check"),
    ({"required_status_checks": {"contexts": ["other"]}, "required_pull_request_reviews": {"required_approving_review_count": 2}},
     "Ballast Policy Gate check"),
])
def test_merge_review_check_warns_with_a_fix_hint_when_either_requirement_is_missing(tmp_path, monkeypatch, protection, missing):
    result = _prerequisites(tmp_path, monkeypatch, secrets={}, variables={}, protection=protection, query=QUERY)
    check = _by_id(result)["merge_review_required:acme/app:main"]
    assert check["status"] == "warn" and missing in check["message"] and "approving pull request review" in check["fix_hint"]
    assert result["ready"] is True  # a warning never blocks onboarding


def test_merge_review_check_reads_a_check_context_object_as_well_as_a_plain_context(tmp_path, monkeypatch):
    protection = {"required_status_checks": {"strict": True, "contexts": [], "checks": [{"context": "Ballast Policy Gate", "app_id": 1}]},
                  "required_pull_request_reviews": {"required_approving_review_count": 1}}
    result = _prerequisites(tmp_path, monkeypatch, secrets={}, variables={}, protection=protection, query=QUERY)
    assert _by_id(result)["merge_review_required:acme/app:main"]["status"] == "pass"


def test_an_unprotected_branch_is_reported_and_an_unreadable_one_is_unverified(tmp_path, monkeypatch):
    result = _prerequisites(tmp_path, monkeypatch, secrets={}, variables={}, protection_status=404, query=QUERY)
    check = _by_id(result)["merge_review_required:acme/app:main"]
    assert check["status"] == "warn" and "not protected" in check["message"] and check["fix_hint"]
    for status in (403, 500):
        result = _prerequisites(tmp_path, monkeypatch, secrets={}, variables={}, protection_status=status, query=QUERY)
        check = _by_id(result)["merge_review_required:acme/app:main"]
        assert check["status"] == "warn" and check["message"].startswith("Unverified") and check["fix_hint"]


def test_unauthenticated_prerequisites_stay_minimal(tmp_path):
    cfg = Settings(_env_file=None, api_token="", allow_insecure_local=True, drift_report_bucket="approvals-test", agent_token="a")
    store = Store(f"sqlite:///{tmp_path / 'minimal.db'}")
    store.init_db()
    app = FastAPI()
    app.include_router(onboarding_prerequisites.router(cfg, store))
    with TestClient(app) as client:
        result = client.get("/api/onboarding/prerequisites").json()
    assert result["restore_apply_ready"] is False
    assert not {c["id"] for c in result["checks"]} & {"restore_authorization_store", "restore_agent_token", "restore_plan_role"}

# ---------------------------------------------------------------------------
# M1: mixed-engine matrix stages select the unit before parsing, and one serializer feeds every entry point
# ---------------------------------------------------------------------------

import sys  # noqa: E402

from ballast_adapters import get_adapter  # noqa: E402
from ballast_adapters.blast_radius import bound_unit_from_payload  # noqa: E402
from ballast_adapters.review_identity import binding_identity  # noqa: E402
from ballast_adapters.target_payload import serialize_target  # noqa: E402

from app.services import onboarding_verification  # noqa: E402
from test_adapter_contract import _valid_binding  # noqa: E402

APPROVED_TERRAFORM = {
    "repo": "acme/app", "target_id": "approved", "root": ".", "revision": "a" * 40, "account_id": "123456789012",
    "region": "us-east-1", "state_bucket": "acme-tfstate", "state_key": "app.tfstate",
    "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan", "engine": "terraform",
}


@pytest.mark.parametrize("phase", ["pr-prepare", "pr-op-check", "pr-gate"])
def test_mixed_engine_unit_stages_do_not_compare_the_approved_engine_with_the_unit_engine(monkeypatch, tmp_path, phase):
    runner = central_runner
    seen = {}
    for name in ("cmd_pr_prepare", "cmd_pr_op_check", "cmd_pr_gate"):
        monkeypatch.setattr(runner, name, lambda target, name=name: seen.update({name: target}))
    unit_target = runner.parse_target({**_valid_binding("cloudformation"), "target_id": "collateral"})
    (tmp_path / "pr-unit.json").write_text(json.dumps({"key": "k", "unit_id": "0" * 16, "role": "collateral",
                                                       "approved_key": "a", "target": unit_target}), encoding="utf-8")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BALLAST_ENGINE", "cloudformation")  # the matrix job plans the CloudFormation consumer
    monkeypatch.setenv("BALLAST_UNIT_ID", "0" * 16)
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    monkeypatch.setenv("BALLAST_TARGET", json.dumps(APPROVED_TERRAFORM))
    monkeypatch.setattr(sys, "argv", ["central_runner.py", phase])
    runner.main()
    (name, target), = seen.items()
    if phase == "pr-prepare":
        assert target["engine"] == "terraform" and target["target_id"] == "approved"  # approved target, unit chosen later
    else:
        assert target["engine"] == "cloudformation" and target["target_id"] == "collateral"


def _record(engine: str) -> dict:
    """An onboarded target record as the store holds it."""
    binding = _valid_binding(engine)
    base = {"id": f"tgt_{engine}", "engine": engine, "repo": binding["repo"], "branch": "main", "revision": binding["revision"],
            "root_dir": binding["root"], "account_id": binding["account_id"], "region": binding["region"],
            "plan_role_arn": binding["plan_role_arn"], "apply_role_arn": binding["apply_role_arn"], "runner": "central",
            "environment": "prod", "status": "verified"}
    if "engine_config" in binding:
        return {**base, "engine_config": binding["engine_config"]}
    return {**base, "workspace": "default", "state_locator": "s3://acme-tfstate/app.tfstate", "variable_files": [],
            "terraform_version": "1.10.5", "engine_config": {}}


@pytest.mark.parametrize("engine", ["terraform", "opentofu", "terragrunt", "cloudformation", "sam", "cdk", "pulumi"])
def test_one_serializer_round_trips_through_dispatch_matrix_and_runner(engine, tmp_path):
    record = _record(engine)
    payload = serialize_target(record, "1.10.5")
    # The backend dispatch and the verification workflow call the same serializer.
    cfg = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'rt.db'}")
    store = Store(cfg.database_url)
    store.init_db()
    assert Orchestrator(store, cfg)._target_payload(record) == payload
    if engine not in ("terraform", "opentofu"):
        assert onboarding_verification._inputs(record) == {k: v for k, v in payload.items() if k != "target_id"}
    # The PR matrix loader and the runner entry point yield the same unit as the adapter that owns the engine.
    matrix_unit = bound_unit_from_payload(payload)
    parsed = central_runner.parse_target({**payload, "engine": engine} if engine != "terraform" else payload)
    runner_unit = central_runner.target_to_bound_unit(parsed, engine=engine)
    assert matrix_unit.identity.engine == engine == runner_unit.identity.engine
    assert matrix_unit.target_id == runner_unit.target_id == record["id"]
    assert binding_identity(matrix_unit) == binding_identity(runner_unit)
    assert matrix_unit.identity.path == record["root_dir"] and matrix_unit.engine_config == runner_unit.engine_config
    if engine in ("terragrunt", "pulumi", "cloudformation", "sam", "cdk"):
        # Native fields survive. Nothing was serialized through the Terraform shape.
        assert matrix_unit.engine_config == record["engine_config"] or record["engine_config"].items() <= matrix_unit.engine_config.items()
        assert "state_bucket" not in payload and "workspace" not in payload

# ---------------------------------------------------------------------------
# H1: the matrix plans exactly the environments the immutable approval lists
# M4: aggregation requires successful jobs, one current-attempt result per unit, and the approval record
# ---------------------------------------------------------------------------

from ballast_adapters.blast_radius import bound_unit_from_payload as _bound, key_for_unit as _key  # noqa: E402
from test_blast_radius import DEV, PRD, STG  # noqa: E402
import shutil  # noqa: E402

from ballast_policy.blast_radius import unit_id as _unit_id_of  # noqa: E402
from test_blast_radius import CHANGED, CLEAN  # noqa: E402
from test_blast_radius_runner import (  # noqa: E402,F401
    ATTEMPT, RUN_ID, aggregate, gate_unit, pr, rows, run_consumers, v2, write_record, write_report, write_verdict,
)
from test_blast_radius_runner import runner as pr_runner  # noqa: E402


def _three(pr):
    return pr.targets(("roots/net", "dev", DEV), ("roots/app", "staging", STG), ("roots/net", "prod", PRD))


def test_prepare_blocks_a_partial_dispatch_that_omits_an_approved_environment(pr, monkeypatch):
    dev, stg, prd = _three(pr)
    # The approval lists all three environments, but the dispatch inventory supplies only two.
    monkeypatch.setenv("BALLAST_CONSUMER_TARGETS", json.dumps([dev, stg]))
    write_record(pr, monkeypatch, dev, [dev, stg, prd])
    central_runner.cmd_pr_consumers(central_runner.parse_target(dev))
    report = json.loads((pr.work / "out/blast-radius.json").read_text(encoding="utf-8"))
    assert any(e.startswith("INVENTORY_OMITS_APPROVED_UNIT") for e in report["prepare_errors"])
    assert pr.outputs()["blocked"] == "true" and json.loads(pr.outputs()["matrix"]) == {"include": []}


def test_prepare_plans_an_approved_environment_the_resolver_missed(pr, monkeypatch):
    dev, stg, prd = _three(pr)
    real = pr_runner.resolve_blast_radius

    def resolver_that_sees_one_workspace(*args, **kwargs):
        radius = real(*args, **kwargs)
        radius.consumers = [c for c in radius.consumers if c.unit.identity.workspace != "prod"]
        return radius

    monkeypatch.setattr(pr_runner, "resolve_blast_radius", resolver_that_sees_one_workspace)
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd])
    assert report["prepare_errors"] == []
    assert {c["workspace"] for c in report["consumers"]} == {"dev", "staging", "prod"}
    assert {m["unit_id"] for m in json.loads(pr.outputs()["matrix"])["include"]} == {c["unit_id"] for c in report["consumers"]}


def test_prepare_blocks_a_consumer_the_approval_never_listed(pr, monkeypatch):
    dev, stg, prd = _three(pr)
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd], snapshot=[_key(_bound(dev)), _key(_bound(stg))])
    assert any(e.startswith("CONSUMER_INVENTORY_CHANGED") for e in report["prepare_errors"])
    assert pr.outputs()["blocked"] == "true"


@pytest.mark.parametrize("record, expected", [
    ({"record": False}, "APPROVAL_RECORD_MISSING"),
    ({"head_sha": "f" * 40}, "APPROVAL_RECORD_MISMATCH"),
    ({"schema_version": "1.0"}, "LEGACY_APPROVAL_RECORD"),
])
def test_prepare_blocks_without_a_matching_v2_approval_record(pr, monkeypatch, record, expected):
    dev, stg, prd = _three(pr)
    report = run_consumers(pr, monkeypatch, dev, [dev, stg, prd], **record)
    assert any(e.startswith(expected) for e in report["prepare_errors"]), report["prepare_errors"]
    assert pr.outputs()["blocked"] == "true"


def test_prepare_blocks_a_record_that_is_not_the_one_the_approval_job_fetched(pr, monkeypatch):
    dev, stg, prd = _three(pr)
    monkeypatch.setenv("BALLAST_CONSUMER_TARGETS", json.dumps([dev, stg, prd]))
    write_record(pr, monkeypatch, dev, [dev, stg, prd])
    monkeypatch.setenv("BALLAST_APPROVAL_SHA", "0" * 64)
    central_runner.cmd_pr_consumers(central_runner.parse_target(dev))
    report = json.loads((pr.work / "out/blast-radius.json").read_text(encoding="utf-8"))
    assert any(e.startswith("APPROVAL_RECORD_MISMATCH") for e in report["prepare_errors"])


def test_aggregate_blocks_when_the_record_lists_an_environment_with_no_matrix_row(pr, monkeypatch):
    both = rows()
    write_report(pr, both[:1], record={"registered_consumers_snapshot": sorted(r["key"] for r in both)})
    write_verdict(pr, both[0])
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("APPROVED_UNIT_NOT_PLANNED") for r in result["reasons"])


def test_aggregate_blocks_when_the_planned_inventory_differs_from_the_records_snapshot(pr, monkeypatch):
    both = rows()
    write_report(pr, both, record={"registered_consumers_snapshot": [both[0]["key"]], "unit_approvals": {}})
    for row in both:
        write_verdict(pr, row)
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("CONSUMER_INVENTORY_CHANGED") for r in result["reasons"])


@pytest.mark.parametrize("env, expected", [
    ({"BALLAST_APPROVAL_SHA": "0" * 64}, "APPROVAL_RECORD_MISMATCH"),
    ({"BALLAST_APPROVAL_RECORD": "missing.json"}, "APPROVAL_RECORD_MISSING"),
])
def test_aggregate_requires_the_approval_record_the_matrix_was_planned_against(pr, monkeypatch, env, expected):
    write_report(pr, rows())
    for row in rows():
        write_verdict(pr, row)
    code, result = aggregate(pr, monkeypatch, **env)
    assert code == 2 and any(r.startswith(expected) for r in result["reasons"])


def test_aggregate_blocks_a_failed_matrix_even_when_every_result_file_claims_success(pr, monkeypatch):
    write_report(pr, rows())
    for row in rows():
        write_verdict(pr, row)
    for result in ("failure", "cancelled", "skipped", ""):
        code, report = aggregate(pr, monkeypatch, PLAN_RESULT=result)
        assert code == 2 and any(r.startswith("MATRIX_INCOMPLETE") for r in report["reasons"]), result


@pytest.mark.parametrize("outcome, expected", [
    ({"gate_outcome": "failure"}, "UNIT_JOB_FAILED"),
    ({"job_status": "failure"}, "UNIT_JOB_FAILED"),
    ({"run_id": "1"}, "UNIT_OUTCOME_MISSING"),
    ({"unit_id": "f" * 16}, "UNIT_OUTCOME_MISSING"),
    (False, "UNIT_OUTCOME_MISSING"),
])
def test_aggregate_requires_each_unit_job_to_have_succeeded(pr, monkeypatch, outcome, expected):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    write_verdict(pr, rows()[1], outcome=outcome)  # an allow verdict file from a job that did not succeed
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith(expected) for r in result["reasons"])
    assert {u["key"]: u["decision"] for u in result["units"]}[rows()[1]["key"]] == "block"


@pytest.mark.parametrize("extra, expected", [
    ({"run_id": "1"}, "STALE_CONSUMER_RESULT"),
    ({"run_attempt": "0"}, "STALE_CONSUMER_RESULT"),
    ({"schema_version": "1.0"}, "MALFORMED_CONSUMER_RESULT"),
])
def test_aggregate_rejects_results_that_are_not_from_this_run_attempt(pr, monkeypatch, extra, expected):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    write_verdict(pr, rows()[1], **extra)
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith(expected) for r in result["reasons"])


def test_aggregate_rejects_an_earlier_attempts_artifact_and_a_misnamed_artifact(pr, monkeypatch):
    write_report(pr, rows())
    write_verdict(pr, rows()[0])
    write_verdict(pr, rows()[1], attempt="0")  # artifact ballast-unit-<id>-0 from a previous attempt
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("RESULT_NAME_MISMATCH") for r in result["reasons"])
    # A verdict claiming one unit inside another unit's artifact is also rejected.
    write_verdict(pr, rows()[1])
    shutil.rmtree(pr.work / "units" / f"ballast-unit-{rows()[1]['unit_id']}-0")
    folder = pr.work / "units" / f"ballast-unit-{rows()[1]['unit_id']}-{ATTEMPT}"
    stolen = pr.work / "units" / f"ballast-unit-{rows()[0]['unit_id']}-{ATTEMPT}"
    (stolen / "unit-verdict.json").write_bytes((folder / "unit-verdict.json").read_bytes())
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("RESULT_NAME_MISMATCH") for r in result["reasons"])


def test_aggregate_rejects_duplicate_results_for_one_unit(pr, monkeypatch):
    write_report(pr, rows())
    for row in rows():
        write_verdict(pr, row)
    write_verdict(pr, rows()[1], parent="units/extra")  # same artifact name, different location
    code, result = aggregate(pr, monkeypatch)
    assert code == 2 and any(r.startswith("DUPLICATE_CONSUMER_RESULT") for r in result["reasons"])


def test_aggregate_report_carries_the_run_provenance(pr, monkeypatch):
    write_report(pr, rows())
    for row in rows():
        write_verdict(pr, row)
    code, result = aggregate(pr, monkeypatch)
    assert code is None and result["decision"] == "allow"
    assert (result["run_id"], result["run_attempt"], result["approval_sha"]) == (RUN_ID, ATTEMPT, pr.approval_sha)
    assert result["schema_version"] == "2.0"


def test_unit_outcome_phase_records_how_the_job_ended(pr, monkeypatch):
    for key, value in {"BALLAST_UNIT_ID": "a" * 16, "GITHUB_RUN_ID": RUN_ID, "GITHUB_RUN_ATTEMPT": ATTEMPT,
                       "GATE_OUTCOME": "failure", "JOB_STATUS": "success"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["central_runner.py", "pr-unit-outcome"])
    central_runner.main()
    outcome = json.loads((pr.work / "out/unit-outcome.json").read_text(encoding="utf-8"))
    assert (outcome["unit_id"], outcome["run_id"], outcome["run_attempt"]) == ("a" * 16, RUN_ID, ATTEMPT)
    assert (outcome["gate_outcome"], outcome["job_status"]) == ("failure", "success")


def test_unit_verdict_names_its_run_and_attempt(pr, monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", RUN_ID)
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", ATTEMPT)
    stg = pr.targets(("roots/app", "staging", STG))[0]
    code, verdict = gate_unit(pr, monkeypatch, stg, "collateral", v2(pr), CLEAN, CLEAN)
    assert code is None and verdict["schema_version"] == "2.0"
    assert (verdict["run_id"], verdict["run_attempt"], verdict["unit_id"]) == (RUN_ID, ATTEMPT, _unit_id_of("k"))


# ---------------------------------------------------------------------------
# Round 1 M1 wiring: restore-verify uses the shared verification policy for every engine
# ---------------------------------------------------------------------------

from ballast_adapters.review_identity import state_identity  # noqa: E402


@pytest.mark.parametrize("engine", ["terraform", "opentofu", "terragrunt", "cloudformation", "sam", "cdk", "pulumi"])
@pytest.mark.parametrize("case", ["pending_import", "pending_move", "output_only", "clean"])
def test_restore_verify_uses_the_shared_verification_policy_for_every_engine(monkeypatch, tmp_path, engine, case):
    runner = central_runner
    address = "aws_instance.web"
    monkeypatch.setenv("BALLAST_ENGINE", engine)
    target = runner.parse_target({**_valid_binding(engine), "target_id": f"tgt_{engine}"}, require_revision=True)
    unit = runner.target_to_bound_unit(target, engine=engine)
    reviewed = {**binding_identity(unit), "state": state_identity(StateSnapshot(lineage="lin-1", serial=1, state_digest="d" * 64))}
    change = {"address": address, "type": "aws_instance", "mode": "managed"}
    plans = {
        "pending_import": {"resource_changes": [{**change, "change": {"actions": ["no-op"], "importing": {"id": "i-1"}}}]},
        "pending_move": {"resource_changes": [{**change, "previous_address": "aws_instance.old", "change": {"actions": ["no-op"]}}]},
        "output_only": {"resource_changes": [], "output_changes": {"name": {"actions": ["update"]}}},
        "clean": {"resource_changes": [{**change, "change": {"actions": ["no-op"]}}]},
    }
    plan = {"complete": True, "errored": False, **plans[case]}
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps([address]))
    monkeypatch.setenv("EXPECTED_LINEAGE", "lin-1")
    monkeypatch.setenv("EXPECTED_SERIAL", "1")
    monkeypatch.setenv("BALLAST_TARGET", json.dumps({**target, "reviewed_identity": reviewed}))
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"])
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: None)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))

    def fake_verify(unit_, targets, state, ctx):
        ctx.metadata["last_raw_plan"] = plan
        return terraform_plan_to_changeset(plan, state=state)

    real_get_adapter = runner.get_adapter

    class Proxy:
        """The real adapter for binding validation, with a faked live verification."""

        def __init__(self, name):
            self._adapter = real_get_adapter(name)

        def __getattr__(self, attribute):
            return getattr(self._adapter, attribute)

        verify = staticmethod(fake_verify)

    monkeypatch.setattr(runner, "get_adapter", Proxy)
    if case == "clean":
        runner.cmd_restore_verify(target)
    else:
        with pytest.raises(ValueError, match="Verification still sees drift or changes"):
            runner.cmd_restore_verify(target)

# ---------------------------------------------------------------------------
# Lead steering: adapter-driven runner, workflow and backend changes
# ---------------------------------------------------------------------------

from pathlib import Path as _Path  # noqa: E402



class _Overlay:
    """Overrides on top of the real adapter, so binding validation still uses the engine's own adapter."""

    def __init__(self, real, fake):
        self._real, self._fake = real, fake

    def __getattr__(self, name):
        return getattr(self._fake, name) if hasattr(self._fake, name) else getattr(self._real, name)


def _install(monkeypatch, runner, fake):
    real = runner.get_adapter
    monkeypatch.setattr(runner, "get_adapter", lambda engine: _Overlay(real(engine), fake))


class _Calls(list):
    def add(self, name, *args):
        self.append((name, *args))
        return None


def _authorize_env(monkeypatch, tmp_path, engine, review, target):
    runner = central_runner
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BALLAST_ENGINE", engine)
    monkeypatch.setattr(runner, "_verify_restore_authorization", lambda *, reviewed_plan, fetch=False: review)
    monkeypatch.setattr(runner, "_restore_reviewed_state", lambda unit: {"lineage": "l", "serial": 1, "digest": "r" * 64})
    outputs = {}
    monkeypatch.setattr(runner, "_write_github_outputs", outputs.update)
    return runner, outputs


def test_pulumi_authorize_checks_egress_then_authorizes_only_from_the_verified_authorization(monkeypatch, tmp_path):
    from test_adapter_contract import pulumi_binding

    calls = _Calls()
    target = central_runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True)
    (tmp_path / "reviewed.tfplan").write_bytes(b"receipt-bytes")
    review = {"operations": {}, "artifact_sha": "a" * 64}
    runner, outputs = _authorize_env(monkeypatch, tmp_path, "pulumi", review, target)

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def apply_session_policy_from_receipt(self, unit, data, digest):
            calls.add("receipt_policy", unit.identity.engine, data, digest)
            return {"Version": "2012-10-17", "Statement": []}

        def session_policy(self, unit, phase):
            raise ValueError("A receipt-bound reviewed Pulumi plan is required for apply authorization")

    _install(monkeypatch, runner, Adapter())
    runner.cmd_restore_authorize(target)
    assert calls == [("egress",), ("receipt_policy", "pulumi", b"receipt-bytes", "a" * 64)]
    assert json.loads(outputs["policy"]) == {"Version": "2012-10-17", "Statement": []}


def test_terragrunt_authorize_uses_the_reviewed_inner_unit_and_checks_egress_first(monkeypatch, tmp_path):
    calls = _Calls()
    target = central_runner.parse_target({**_valid_binding("terragrunt"), "target_id": "tgt"}, require_apply_role=True)
    inner = {"inner": True, "region": "us-east-1"}
    root = tmp_path / "inner-root"
    root.mkdir()
    review = {"operations": {"ops": 1}, "artifact_sha": "a" * 64}
    runner, outputs = _authorize_env(monkeypatch, tmp_path, "terragrunt", review, target)

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def restore_authorization_context(self, unit, projection):
            calls.add("context", Path(projection).name)
            return root, inner

    _install(monkeypatch, runner, Adapter())
    monkeypatch.setattr(runner, "restore_backend_config", lambda path, binding: calls.add("backend", path, binding) or {"backend": True})
    monkeypatch.setattr(runner, "build_apply_session_policy",
                        lambda tgt, ops, **kw: calls.add("policy", tgt, ops, tuple(sorted(kw))) or {"Statement": []})
    (root / "ballast_provider_session.tf").write_text("provider", encoding="utf-8")
    runner.cmd_restore_authorize(target)
    names = [call[0] for call in calls]
    assert names[:2] == ["egress", "context"]
    assert ("backend", root, inner) in calls
    policies = [call for call in calls if call[0] == "policy"]
    assert [p[1] for p in policies] == [inner, inner] and policies[0][2] == {"ops": 1}  # primary and chained checks
    assert "policy" in outputs


def test_terragrunt_apply_rechecks_the_plan_envelope_against_the_inner_unit(monkeypatch, tmp_path):
    calls = _Calls()
    target = central_runner.parse_target({**_valid_binding("terragrunt"), "target_id": "tgt"}, require_apply_role=True,
                                         require_revision=True)
    runner = central_runner
    inner = {"inner": True}
    review = {"operations": {}, "artifact_sha": "a" * 64}
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BALLAST_ENGINE", "terragrunt")
    monkeypatch.setenv("EXPECTED_COMMIT", "a" * 40)
    monkeypatch.setenv("REVIEWED_SHA", "b" * 64)
    monkeypatch.setenv("REVIEWED_RENDERED_SHA", "r" * 64)
    monkeypatch.setenv("ALLOWED_ADDRESSES", "[]")
    monkeypatch.setattr(runner, "_verify_restore_authorization", lambda *, reviewed_plan, fetch=False: review)
    monkeypatch.setattr(runner, "_restore_reviewed_state", lambda unit: {"lineage": "l", "serial": 1, "digest": "r" * 64})
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"])
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: "a" * 40)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))
    monkeypatch.setattr(runner, "check_saved_plan_encryption", lambda path, tgt: calls.add("encryption", Path(path).name, tgt))

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

        def restore_authorization_context(self, unit, projection):
            return tmp_path, inner

        def apply_reviewed(self, unit, artifact, ctx):
            calls.add("apply")

    _install(monkeypatch, runner, Adapter())
    runner.cmd_restore_apply(target)
    assert [c[0] for c in calls] == ["egress", "encryption", "apply"]
    assert calls[1] == ("encryption", "reviewed.tfplan", inner)


def test_pulumi_apply_checks_egress_and_requires_the_validated_plan_role(monkeypatch, tmp_path):
    from test_adapter_contract import pulumi_binding

    calls = _Calls()
    runner = central_runner
    target = runner.parse_target({**pulumi_binding(), "target_id": "tgt"}, require_apply_role=True, require_revision=True)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BALLAST_ENGINE", "pulumi")
    monkeypatch.setenv("EXPECTED_COMMIT", "a" * 40)
    monkeypatch.setattr(runner, "_verify_restore_authorization", lambda *, reviewed_plan, fetch=False: {"operations": {}})
    monkeypatch.setattr(runner, "_restore_reviewed_state", lambda unit: {"lineage": "l", "serial": 1, "digest": "r" * 64})
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: target["account_id"])
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: "a" * 40)
    monkeypatch.setattr(runner, "_pulumi_restore_apply", lambda *a: calls.add("apply"))

    class Adapter:
        def check_egress_readiness(self):
            calls.add("egress")

    _install(monkeypatch, runner, Adapter())
    monkeypatch.delenv("BALLAST_PLAN_ROLE_ARN", raising=False)
    with pytest.raises(ValueError, match="Reviewed binding or state changed"):
        runner.cmd_restore_apply(target)
    assert calls == [("egress",)]
    monkeypatch.setenv("BALLAST_PLAN_ROLE_ARN", target["plan_role_arn"])
    runner.cmd_restore_apply(target)
    assert calls[-1] == ("apply",)


def test_gated_restore_manifest_binds_the_rendered_sha(monkeypatch, tmp_path):
    env_values = {
        "BALLAST_CORRELATION_ID": "restore-" + "a" * 32, "BALLAST_FINDING_ID": "finding", "BALLAST_ENGINE": "terragrunt",
        "BALLAST_TARGET": "{}", "ALLOWED_ADDRESSES": "[]", "EXPECTED_DRIFT_HASH": "drift", "BALLAST_DISPATCH_COMMIT": "b" * 40,
        "EXPECTED_LINEAGE": "lineage", "EXPECTED_SERIAL": "4", "TARGETED_RESTORE": "false", "GITHUB_RUN_ID": "42",
        "GITHUB_RUN_ATTEMPT": "1", "REVIEWED_COMMIT": "c" * 40, "REVIEWED_SHA": "d" * 64, "REVIEWED_KEY": "restore-plans/k",
    }
    for key, value in env_values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("REVIEWED_RENDERED_SHA", "e" * 64)
    first = central_runner._restore_manifest()
    assert first["rendered_sha"] == "e" * 64
    monkeypatch.setenv("REVIEWED_RENDERED_SHA", "f" * 64)
    second = central_runner._restore_manifest()
    assert second["rendered_sha"] == "f" * 64
    assert first != second  # a different rendered configuration is a different gated plan


def test_cdk_assembly_diff_keys_changed_stacks_by_app(monkeypatch, tmp_path):
    runner = central_runner

    class CdkAdapter:
        def prepare(self, unit, revision, ctx):
            return {}

        def _prepared(self, ctx):
            label = "base" if "-base-" in str(ctx.metadata["projection"]) else "head"
            return {"assembly": {"Shared": label, "Same": "x"} if label else {}}

    monkeypatch.setattr(runner, "get_adapter", lambda engine: CdkAdapter())
    consumers = [SimpleNamespace(unit_id="u1", unit=SimpleNamespace(engine_config={"cdk_app_dir": "apps/a"})),
                 SimpleNamespace(unit_id="u2", unit=SimpleNamespace(engine_config={"cdk_app_dir": "apps/b"}))]
    compare = runner._cdk_assembly_diff(tmp_path, tmp_path, tmp_path, tmp_path, "a" * 40, "b" * 40)
    changed, errors = compare(consumers)
    assert errors == [] and changed == {("apps/a", "Shared"), ("apps/b", "Shared")}


def test_every_workflow_job_that_runs_adapter_credentials_can_mint_the_oidc_token():
    for name in ("ballast-restore.yml", "ballast-pr-check.yml", "ballast-drift.yml", "ballast-verify.yml"):
        document = _workflow(name)
        top = (document.get("permissions") or {}).get("id-token")
        for job_id, job in document["jobs"].items():
            effective = (job.get("permissions") or {}).get("id-token", top)
            assert effective == "write", f"{name}:{job_id} cannot request the OIDC token the adapter needs"
    apply_job = _workflow("ballast-restore.yml")["jobs"]["apply"]
    assert apply_job["permissions"] == {"id-token": "write", "contents": "read"}
    step = next(s for s in apply_job["steps"] if s.get("name") == "Revalidate and apply the reviewed restore")
    assert step["env"]["BALLAST_PLAN_ROLE_ARN"] == "${{ steps.inputs.outputs.plan_role_arn }}"
    assert "REVIEWED_RENDERED_SHA" in apply_job["env"]
    # No review manifest artifact or post-plan receipt exists. The plan job's outputs carry what the apply job checks.
    names = [s.get("name") for s in _workflow("ballast-restore.yml")["jobs"]["plan-and-gate"]["steps"]]
    assert "Record the gated review manifest" not in names
    for name in ("REVIEWED_ADDRESSES", "REVIEWED_DRIFT_HASH", "REVIEWED_LINEAGE", "REVIEWED_SERIAL"):
        assert name in apply_job["env"]


def test_opentofu_restore_preserves_engine_evidence_hash(monkeypatch, tmp_path):
    policy = _run_restore_plan(monkeypatch, tmp_path, complete=True, targeted=True, allowed=[WEB], engine="opentofu")
    assert policy["decision"] == "allow" and not _failed(policy)
