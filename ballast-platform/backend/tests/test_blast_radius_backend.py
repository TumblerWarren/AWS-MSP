"""Phase 4: approval v2 and the read-only consumer view in the backend. Collateral changes need no approval."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import Finding, Remediation
from app.services import blast_radius as blast
from app.services.orchestrator import Orchestrator
from app.store import Store
from ballast_policy.blast_radius import build_approval_v2, unit_id
from test_central_runner import reviewed_identity

HEAD, BASE = "a" * 40, "b" * 40
TARGET_KEY, STAGING_KEY, PROD_KEY = "terraform|dev", "terraform|staging", "terraform|prod"
DIGEST = "c" * 64


def target(tid, workspace, account):
    return {
        "id": tid, "status": "verified", "runner": "central", "engine": "terraform", "repo": "acme/infra",
        "branch": "main", "revision": HEAD, "root_dir": "roots/net", "workspace": workspace, "account_id": account,
        "region": "us-east-1", "state_locator": f"s3://tfstate-{account}/net/terraform.tfstate",
        "plan_role_arn": f"arn:aws:iam::{account}:role/ballast-plan", "variable_files": [], "terraform_version": "1.10.5",
    }


@pytest.fixture
def env(tmp_path, monkeypatch):
    store = Store(f"sqlite:///{tmp_path / 'p4.db'}")
    store.init_db()
    store.insert_targets([target("dev", "dev", "111111111111"), target("stg", "staging", "222222222222"), target("prd", "prod", "333333333333")])
    cfg = Settings(github_repo="acme/infra", github_token="token", github_default_branch="main", dry_run_github=False)
    orch = Orchestrator(store, cfg)
    finding = store.save_finding(Finding(
        address="aws_s3_bucket.logs", resource_type="aws_s3_bucket", root_dir="roots/net", repo="acme/infra",
        fingerprint="fp", drift_hash="dh", commit_sha=BASE, target_id="dev", workspace="dev", account_id="111111111111",
        region="us-east-1",
    ))
    record = build_approval_v2(
        {"repo": "acme/infra", "branch": "ballast/drift-fix-x", "head_sha": HEAD, "base_sha": BASE, "approved_addresses": ["aws_s3_bucket.logs"]},
        target_key=TARGET_KEY,
        consumers=[
            {"key": TARGET_KEY, "identity": {"workspace": "dev", "account_id": "111111111111", "path": "roots/net"}},
            {"key": STAGING_KEY, "identity": {"workspace": "staging", "account_id": "222222222222", "path": "roots/net", "region": "us-east-1"}},
            {"key": PROD_KEY, "identity": {"workspace": "prod", "account_id": "333333333333", "path": "roots/net", "region": "us-east-1"}},
        ],
    )
    rem = store.save_remediation(Remediation(
        finding_id=finding.id, direction="update_iac", status="pr_open", pr_number=7, pr_url="https://example/pr/7",
        bound_fingerprint="fp", bound_drift_hash="dh", head_sha=HEAD, base_sha=BASE, branch_name="ballast/drift-fix-x",
        approval_record_json=json.dumps(record),
    ))

    def unit(key, ws, decision, changes=(), digest=None):
        return {"key": key, "unit_id": unit_id(key), "engine": "terraform", "path": "roots/net", "workspace": ws,
                "account_id": {"dev": "111111111111", "staging": "222222222222", "prod": "333333333333"}[ws], "region": "us-east-1", "role": "collateral", "decision": decision,
                "missing": False, "summary": list(changes), "counts": {"update": len(changes)}, "plan_digest": digest, "checks": [],
                "review": [{"id": "ENVIRONMENT_CHANGES", "status": "review", "message": "This PR changes the plan of an environment you did not select.",
                            "addresses": ["module.vpc.aws_s3_bucket.logs (update: tags.env)"]}] if changes else []}

    change = [{"address": "module.vpc.aws_s3_bucket.logs", "type": "aws_s3_bucket", "actions": ["update"], "paths": ["tags.env"]}]
    report = {"head_sha": HEAD, "base_sha": BASE, "decision": "allow", "reasons": [], "unregistered": [],
              "units": [unit(TARGET_KEY, "dev", "allow"), unit(STAGING_KEY, "staging", "allow", change, DIGEST), unit(PROD_KEY, "prod", "allow")]}
    monkeypatch.setattr(orch, "_gate_report", AsyncMock(return_value=report))

    async def get_pr(self, number):
        info = {"repo": {"full_name": "acme/infra"}}
        return {"state": "open", "head": {**info, "ref": "ballast/drift-fix-x", "sha": HEAD}, "base": {**info, "ref": "main", "sha": BASE}}

    dispatched = []
    monkeypatch.setattr("app.services.github_client.GitHubClient.get_pull_request", get_pr)

    async def dispatch(self, workflow, inputs, ref=None):
        dispatched.append((workflow, inputs))

    monkeypatch.setattr("app.services.github_client.GitHubClient.dispatch_workflow", dispatch)
    return type("Env", (), {"orch": orch, "store": store, "rem": rem, "finding": finding, "report": report, "dispatched": dispatched})


def test_gate_report_lookup_requires_both_reviewed_revisions():
    from unittest.mock import Mock

    gh = Mock()
    gh.list_workflow_runs = AsyncMock(return_value=[
        {"status": "completed", "display_title": "Central PR Policy Gate (#7)", "id": run}
        for run in (2, 1)
    ])
    gh.list_run_artifacts = AsyncMock(side_effect=lambda run: [{"name": "central-pr-plan-7", "id": run}])
    gh.download_artifact_files = AsyncMock(side_effect=lambda run: {
        "aggregate.json": {"head_sha": HEAD, "base_sha": BASE if run == 1 else "d" * 40, "schema_version": "2.0",
                           "run_id": str(run)},
    })
    assert asyncio.run(blast.fetch_gate_report(gh, 7, HEAD, BASE))["base_sha"] == BASE
    assert asyncio.run(blast.fetch_gate_report(gh, 7, HEAD, "e" * 40)) is None
    # A report copied from another run does not name this run.
    gh.download_artifact_files = AsyncMock(return_value={
        "aggregate.json": {"head_sha": HEAD, "base_sha": BASE, "schema_version": "2.0", "run_id": "999"},
    })
    assert asyncio.run(blast.fetch_gate_report(gh, 7, HEAD, BASE)) is None


def test_consumer_view_lists_environment_account_root_change_and_gate_per_consumer(env):
    view = asyncio.run(env.orch.get_remediation_consumers(env.rem.id))
    assert view["applicable"] is True and view["gate"] == "allow"
    by_env = {c["environment"]: c for c in view["consumers"]}
    assert set(by_env) == {"dev", "staging", "prod"}
    staging = by_env["staging"]
    assert (staging["account_id"], staging["path"], staging["gate"]) == ("222222222222", "roots/net", "allow")
    assert staging["planned_changes"][0]["paths"] == ["tags.env"]
    # A change in another environment is shown with its review note. Nothing asks the engineer to approve it.
    assert staging["review"][0]["id"] == "ENVIRONMENT_CHANGES"
    assert by_env["prod"]["review"] == [] and by_env["dev"]["role"] == "approved_target"
    assert not any(key in staging for key in ("approval", "needs_approval", "approved_plan_digest"))
    assert "approvals_digest" not in view


def test_the_consumer_approval_api_and_orchestrator_methods_are_gone(env):
    assert not hasattr(env.orch, "approve_consumers") and not hasattr(env.orch, "_write_s3_consumer_approvals")
    assert not hasattr(blast, "make_amendment") and not hasattr(blast, "AMENDMENT_KEY")


def test_a_stored_amendment_from_an_earlier_release_is_ignored(env):
    record = json.loads(env.rem.approval_record_json)
    env.rem.approval_record_json = json.dumps({**record, "_consumer_approvals": {"unit_approvals": {STAGING_KEY: {"role": "collateral_approved"}}}})
    env.store.save_remediation(env.rem)
    view = asyncio.run(env.orch.get_remediation_consumers(env.rem.id))
    assert {c["environment"] for c in view["consumers"]} == {"dev", "staging", "prod"}
    assert "_consumer_approvals" not in blast.load_record(env.store.get_remediation(env.rem.id).approval_record_json)


def test_the_consumer_approval_endpoint_no_longer_exists(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'api.db'}", github_repo="", github_token="",
                        dry_run_github=True, api_token="engineer-test")
    with TestClient(create_app(settings), base_url="https://testserver") as client:
        headers = {"Origin": "https://testserver"}
        assert client.post("/api/auth/login", json={"username": settings.login_username, "password": "engineer-test"},
                           headers=headers).status_code == 200
        body = {"expected_head_sha": HEAD, "expected_base_sha": BASE,
                "approvals": [{"unit_key": "k", "approved_plan_digest": "d" * 64, "approved_addresses": ["a.b"]}]}
        assert client.post("/api/remediations/rem_x/consumer-approvals", json=body, headers=headers).status_code in (404, 405)
        assert client.get("/api/remediations/rem_x/consumers").status_code == 404  # the read-only view stays


def test_publication_record_lists_every_consumer_as_collateral_without_approvals(tmp_path):
    import subprocess

    from test_blast_radius import DEV, PRD, backend, module, payload

    pytest.importorskip("hcl2")
    repo = tmp_path / "repo"

    def commit(files):
        for path, text in files.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "c"], check=True)
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@l"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    base = commit({"roots/net/backend.tf": backend("net"), "roots/net/main.tf": module("../../modules/vpc"),
                   "envs/x/main.tf": module("../../modules/vpc"), "modules/vpc/main.tf": "# a\n"})
    head = commit({"modules/vpc/main.tf": "# b\n"})
    dev, prod = payload("roots/net", "dev", DEV), payload("roots/net", "prod", PRD)
    radius, key, error = blast.resolve_for_publication(repo, base, head, dev, [dev, prod])
    assert error is None and key
    scans = {prod["target_id"]: reviewed_identity(prod)}
    record = blast.approval_v2({"repo": "acme/infra", "approved_addresses": []}, radius, key, error, scans)
    assert record["schema_version"] == "2.0" and record["target_unit"] == key
    assert len(record["registered_consumers_snapshot"]) == 2
    (collateral,) = record["unit_approvals"].values()
    assert collateral["role"] == "collateral" and collateral["unit_identity"]["workspace"] == "prod"
    assert set(collateral) == {"role", "unit_identity"}
    assert collateral["unit_identity"]["reviewed_identity"] == scans[prod["target_id"]]
    assert record["unregistered_consumers"] == ["terraform:envs/x"]
    assert "Onboard" in record["unregistered_detail"][0]["howto"]


def test_publication_resolution_never_blocks_publishing_when_it_cannot_resolve(tmp_path):
    radius, key, error = blast.resolve_for_publication(tmp_path, BASE, HEAD, {"engine": "terraform"}, [])
    assert radius is None and error
    assert key == ""
