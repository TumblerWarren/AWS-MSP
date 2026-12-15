"""Offline coverage of repository-owned workflows and compatibility routing."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.services import onboarding, onboarding_verification, repo_workflows
from app.services.github_client import GitHubClient
from app.services.orchestrator import Orchestrator
from app.store import Store
from test_onboarding import BINDING, REVISION, STATE, REPO, action, discover

SHA = "c" * 40
ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("workflow", ["ballast-drift.yml", "ballast-restore.yml", "ballast-pr-check.yml"])
def test_candidate_checkouts_preserve_approved_revision_history(workflow):
    document = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text())
    candidates = [step for job in document["jobs"].values() for step in job.get("steps", [])
                  if step.get("with", {}).get("path") == "candidate"]
    assert candidates
    for step in candidates:
        assert step["with"].get("fetch-depth") == 0, "Ancestry validation requires approved revision history"

@pytest.fixture
def repo_console(tmp_path, monkeypatch):
    settings = Settings(_env_file=None, api_token="token", github_repo="example/worker", github_token="fake",
                        github_default_branch="main", workflow_mode="repo", workflows_ref=SHA)
    store = Store(f"sqlite:///{tmp_path / 'repo.db'}")
    store.init_db()
    app = FastAPI()
    app.include_router(onboarding.router(settings, store))
    app.include_router(onboarding_verification.router(settings, store))
    monkeypatch.setattr(onboarding, "inventory_tree", AsyncMock(return_value=(42, REVISION, {"main.tf"}, {"main.tf": STATE})))
    monkeypatch.setattr("app.services.onboarding_ai.interpret_inventory", AsyncMock(return_value={}))
    with TestClient(app) as client:
        yield client, store, settings


def test_render_and_validate():
    files = repo_workflows.render_callers("example/worker", SHA)
    assert len(files) == 4
    for path, text in files.items():
        data = yaml.safe_load(text)
        assert data[True]["workflow_dispatch"]["inputs"]
        assert data["jobs"]["ballast"]["uses"] == f"example/worker/{path}@{SHA}"
        assert data["jobs"]["ballast"]["secrets"] == "inherit"
        reusable = yaml.safe_load((ROOT / path).read_text())[True]["workflow_call"]
        assert set(data["jobs"]["ballast"]["with"]) == set(reusable["inputs"])
        assert repo_workflows.validate_caller(text.replace("\n", "\r\n"), text)
        assert not repo_workflows.validate_caller(None, text)
        assert not repo_workflows.validate_caller(text + "# edited\n", text)
        assert not repo_workflows.validate_caller(text.replace(SHA, "d" * 40), text)
    with pytest.raises(ValueError):
        repo_workflows.render_callers("example/worker", "main")


def test_reusable_workflows_check_out_their_own_commit():
    for name in repo_workflows.CONTRACTS:
        data = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
        assert "workflow_call" in data[True]
        for job in data["jobs"].values():
            for step in job.get("steps", []):
                if step.get("with", {}).get("path") == "trusted":
                    assert step["with"]["repository"] == "${{ steps.ballast-workflow.outputs.repo }}"
                    assert step["with"]["ref"] == "${{ steps.ballast-workflow.outputs.sha }}"
                    identity = next(s for s in job["steps"] if s.get("id") == "ballast-workflow")
                    assert "claims.job_workflow_sha" in identity["with"]["script"]
    restore = yaml.safe_load((ROOT / ".github/workflows/ballast-restore.yml").read_text())
    assert "environment" not in restore["jobs"]["apply"]
    assert restore["jobs"]["plan-and-gate"]["environment"] == "ballast-onboarding"
    assert all(j.get("environment") != "sandbox" for j in restore["jobs"].values())


def approve(client):
    [candidate] = discover(client)
    response = action(client, candidate, "approve", json={**BINDING, "revision": REVISION})
    assert response.status_code == 200, response.text
    return response.json()


def test_approval_installs_pr_and_missing_callers_block_verify(repo_console, monkeypatch):
    client, store, settings = repo_console
    monkeypatch.setattr(GitHubClient, "read_file", AsyncMock(return_value=None))
    monkeypatch.setattr(GitHubClient, "find_branch_pull_request", AsyncMock(return_value=None))
    commit = AsyncMock()
    pr = AsyncMock(return_value={"html_url": "https://github.com/example/infra/pull/3"})
    dispatch = AsyncMock()
    monkeypatch.setattr(GitHubClient, "commit_workflow_files", commit)
    monkeypatch.setattr(GitHubClient, "open_pull_request", pr)
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    target = approve(client)
    assert target["workflow_install_url"].endswith("/3")
    assert commit.await_args.args[0] == f"ballast/install-workflows-{SHA[:12]}"
    assert len(commit.await_args.args[1]) == 4
    result = action(client, target, "verify").json()
    assert result["status"] == "verification_failed"
    assert result["verification_message"] == "Install Ballast workflows: merge PR https://github.com/example/infra/pull/3"
    dispatch.assert_not_awaited()


@pytest.mark.parametrize("edited", [False, True])
def test_verify_dispatches_target_repo_and_warns_on_edits(repo_console, monkeypatch, edited):
    client, store, settings = repo_console
    async def read(self, path, ref):
        assert self.repo == REPO and ref == "main"
        return repo_workflows.render_callers("example/worker", SHA)[path] + ("# maintainer edit\n" if edited else "")
    monkeypatch.setattr(GitHubClient, "read_file", read)
    monkeypatch.setattr(GitHubClient, "find_branch_pull_request", AsyncMock(return_value={"html_url": "https://github.com/example/infra/pull/3"}))
    target = approve(client)
    dispatched = []
    async def dispatch(self, workflow, inputs, ref):
        dispatched.append((self.repo, workflow, ref, inputs))
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    verifying = action(client, target, "verify").json()
    assert verifying["status"] == "verifying"
    assert dispatched[0][:3] == (REPO, "ballast-verify.yml", "main")
    assert bool(verifying.get("workflow_warning")) == edited
    nonce = verifying["verification_id"]
    async def runs(self, workflow, **kwargs):
        assert self.repo == REPO and workflow == "ballast-verify.yml"
        return [{"event": "workflow_dispatch", "display_title": f"Verify Ballast target {nonce}", "head_branch": "main",
                 "id": 15, "html_url": f"https://github.com/{REPO}/actions/runs/15", "status": "completed", "conclusion": "success"}]
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", runs)
    monkeypatch.setattr(GitHubClient, "list_run_artifacts", AsyncMock(return_value=[{"id": 2, "name": f"target-verification-{nonce}"}]))
    monkeypatch.setattr(GitHubClient, "download_artifact_files", AsyncMock(return_value={"verification.json": {
        "verification_id": nonce, "target": json.loads(dispatched[0][3]["target"]), "actual_account_id": BINDING["account_id"], "state_lineage": "lin"}}))
    verified = action(client, target, "refresh").json()
    assert verified["status"] == "verified"
    assert ("differ from the expected" in verified["verification_message"]) == edited


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["repo"])
async def test_client_routes_all_workflows_and_reports_to_run_repo(tmp_path, monkeypatch, mode):
    settings = Settings(_env_file=None, github_repo="example/worker", github_token="fake", workflow_mode=mode, workflows_ref=SHA)
    store = Store(f"sqlite:///{tmp_path / 'routing.db'}")
    store.init_db()
    orch = Orchestrator(store, settings)
    target = {"repo": REPO, "branch": "release"}
    gh = orch._repo_workflow_client(target)
    calls = []
    def handle(request):
        calls.append(request)
        return httpx.Response(204 if request.method == "POST" else 200, json={} if request.method != "POST" else None)
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    for old in repo_workflows.CONTRACTS:
        new = old
        await gh.dispatch_workflow(old, {})
        assert f"/repos/{REPO if mode == 'repo' else 'example/worker'}/actions/workflows/{new if mode == 'repo' else old}/dispatches" == calls[-1].url.path
        if mode == "repo":
            assert json.loads(calls[-1].content)["ref"] == "release"
        await gh.list_workflow_runs(old)
        assert calls[-1].url.path.endswith(f"/{new if mode == 'repo' else old}/runs")
    await gh.list_run_artifacts(123)
    assert f"/repos/{REPO if mode == 'repo' else 'example/worker'}/actions/runs/123/artifacts" == calls[-1].url.path


@pytest.mark.parametrize("account", ["222222222222", "333333333333", "444444444444", "111111111111"])
def test_investigator_target_state_provider_and_hub(account):
    from app.agents.investigator import investigator_role_for
    settings = Settings(_env_file=None, investigator_role_arn="arn:aws:iam::111111111111:role/ballast-investigator-readonly")
    # Every account, hub included, uses the read-only member-investigator and never ballast-investigator-readonly.
    assert investigator_role_for(SimpleNamespace(account_id=account), settings) == f"arn:aws:iam::{account}:role/ballast-member-investigator"


def test_missing_investigator_role_fails_with_setup_guidance(monkeypatch):
    from botocore.exceptions import ClientError
    from app.services import aws_session

    class Sts:
        def assume_role(self, **_):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized secret-needle"}}, "AssumeRole")

    monkeypatch.setattr(aws_session.boto3, "client", lambda *a, **k: Sts())
    with pytest.raises(RuntimeError) as error:
        aws_session.build_readonly_mcp_env("ap-south-1", "arn:aws:iam::222222222222:role/ballast-member-investigator")
    message = str(error.value)
    assert "Account 222222222222 has no ballast-member-investigator role Ballast can assume" in message
    assert "read-only role stack" in message and "secret-needle" not in message


def test_iam_repository_and_environment_trust_preserves_approval_denies():
    hub = json.loads((ROOT / "ballast-platform/bootstrap/org/roles.json").read_text())
    role = hub["Resources"]["CiTerraformRole"]["Properties"]
    trust = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert role["RoleName"] == "ballast-ci-terraform"
    # Only the platform repository, and only from its deploy branch, may use the CI role.
    assert "IacRepositoryPattern" not in hub["Parameters"]
    assert hub["Parameters"]["PlatformBranch"]["Default"] == "master"
    assert trust["Condition"]["StringEquals"] == {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
    subjects = trust["Condition"]["StringLike"]["token.actions.githubusercontent.com:sub"]
    assert subjects == [
        {"Fn::Sub": "repo:${PlatformRepository}:ref:refs/heads/${PlatformBranch}"},
        {"Fn::Sub": ["repo:${Owner}@*/${Repository}@*:ref:refs/heads/${PlatformBranch}", {
            "Owner": {"Fn::Select": [0, {"Fn::Split": ["/", {"Ref": "PlatformRepository"}]}]},
            "Repository": {"Fn::Select": [1, {"Fn::Split": ["/", {"Ref": "PlatformRepository"}]}]},
        }]},
    ]
    assert "ballast-ci-apply" not in json.dumps(hub)
    assert "token.actions.githubusercontent.com:job_workflow_ref" not in json.dumps(hub)
    assert "DenyApprovalPrefixDeletesExceptTeardown" in (ROOT / "ballast-platform/infra/drift-reports.tf").read_text()
    member = json.loads((ROOT / "ballast-platform/bootstrap/org/roles.json").read_text())
    assert "MemberInvestigator" in member["Resources"]

@pytest.mark.parametrize("tamper", [None, "run_id", "ref", "commit_sha", "reviewed_identity", "repo"])
def test_repo_report_validation_uses_target_run_branch_and_identity(tmp_path, tamper):
    from test_stale_scan_refresh import _setup, _ingest
    cfg, store, orch, target = _setup(tmp_path)
    cfg.github_default_branch = "master"  # Ballast's branch must not be required on the target run.
    original = orch._ingest_workflow_report
    def ingest(plan, meta, repo, run):
        if tamper:
            meta[tamper] = {} if tamper == "reviewed_identity" else "wrong"
        return original(plan, meta, repo, run)
    orch._ingest_workflow_report = ingest
    _ingest(orch, orch._target_payload(target), 17)
    saved = store.get_target(target["id"])
    if tamper:
        assert saved.get("scan_review_error")
    else:
        assert saved.get("reviewed_scan_identity")
        assert not saved.get("scan_review_error")

@pytest.mark.asyncio
async def test_repo_prerequisite_accepts_dedicated_plan_role_variable():
    from app.services.onboarding_prerequisites import _restore_worker_checks
    def handle(request):
        name = request.url.path.split("/")[-1]
        return httpx.Response(200, json={"value": "arn:aws:iam::123456789012:role/plan" if name == "AWS_CI_PLAN_ROLE_ARN" else "true"})
    async with httpx.AsyncClient(base_url="https://api.github.com", transport=httpx.MockTransport(handle)) as client:
        checks = await _restore_worker_checks(client, REPO)
    assert all(c["status"] == "pass" for c in checks)


def test_caller_input_contract_matches_published_workflows():
    for path, caller in repo_workflows.render_callers("example/worker", SHA).items():
        called = yaml.safe_load((ROOT / path).read_text())
        assert yaml.safe_load(caller)[True]["workflow_dispatch"]["inputs"] == called[True]["workflow_call"]["inputs"]


@pytest.mark.asyncio
async def test_caller_status_preserves_existing_install_pr_url():
    gh = SimpleNamespace(read_file=AsyncMock(return_value=None), default_branch="main")
    url = "https://github.com/example/infra/pull/32"
    status = await repo_workflows.caller_status(
        Settings(_env_file=None, workflows_ref=SHA),
        {"repo": REPO, "workflow_install_url": url}, gh)
    assert status["workflow_install_url"] == url
    assert url in status["message"]


@pytest.mark.asyncio
async def test_install_retries_with_a_new_branch_after_closed_pr(monkeypatch):
    monkeypatch.setattr(GitHubClient, "read_file", AsyncMock(return_value=None))
    find = AsyncMock(side_effect=[{"state": "closed", "html_url": "old"}, None])
    monkeypatch.setattr(GitHubClient, "find_branch_pull_request", find)
    monkeypatch.setattr(GitHubClient, "get_branch_head", AsyncMock(return_value="a" * 40))
    commit = AsyncMock()
    monkeypatch.setattr(GitHubClient, "commit_workflow_files", commit)
    monkeypatch.setattr(GitHubClient, "open_pull_request", AsyncMock(return_value={"html_url": "new"}))
    result = await repo_workflows.install_callers(Settings(_env_file=None, workflows_ref=SHA), {"repo": REPO})
    assert result["workflow_install_url"] == "new"
    assert commit.await_args.args[0].endswith("-" + "a" * 12)


@pytest.mark.asyncio
async def test_workflow_commit_recovers_branch_left_before_pr_failure(monkeypatch):
    calls = []
    def respond(request):
        calls.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        if request.method == "GET" and "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"tree": []})
        return httpx.Response(200, json={"tree": {"sha": "tree"}, "sha": "commit"})
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(respond), **kw))
    gh = GitHubClient(REPO, "fake", "main")
    monkeypatch.setattr(gh, "get_branch_head", AsyncMock(return_value="a" * 40))
    await gh.commit_workflow_files("ballast/install-workflows-test", {".github/workflows/ballast-verify.yml": "test"})
    assert calls[-1] == ("PATCH", f"/repos/{REPO}/git/refs/heads/ballast/install-workflows-test", {"sha": "commit", "force": True})


@pytest.mark.asyncio
@pytest.mark.parametrize("truncated", [False, True])
async def test_workflow_migration_removes_only_replaced_legacy_callers(monkeypatch, truncated):
    calls = []
    legacy = [f".github/workflows/msp-{name}.yml" for name in ("verify", "drift", "pr-check", "restore")]
    own_ci = [".github/workflows/terraform-deploy.yml", ".github/workflows/msp-custom.yml"]
    def respond(request):
        payload = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, payload))
        if request.method == "GET" and "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"truncated": truncated, "tree": [{"path": p} for p in legacy + own_ci]})
        return httpx.Response(200, json={"tree": {"sha": "tree"}, "sha": "commit"})
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(respond), **kw))
    gh = GitHubClient(REPO, "fake", "main")
    monkeypatch.setattr(gh, "get_branch_head", AsyncMock(return_value="a" * 40))
    callers = repo_workflows.render_callers("example/worker", SHA)
    if truncated:
        from app.services.github_client import GitHubError
        with pytest.raises(GitHubError, match="inspect all legacy"):
            await gh.commit_workflow_files("ballast/install-workflows-test", callers)
        assert all(method == "GET" for method, _, _ in calls)
        return
    await gh.commit_workflow_files("ballast/install-workflows-test", callers)
    changes = next(body["tree"] for method, path, body in calls if method == "POST" and path.endswith("/git/trees"))
    assert {c["path"] for c in changes if c.get("sha", "present") is None} == set(legacy)
    assert {c["path"] for c in changes if "content" in c} == set(callers)
    assert not set(own_ci) & {c["path"] for c in changes}


@pytest.mark.asyncio
async def test_existing_install_pr_is_refreshed_for_legacy_migration(monkeypatch):
    monkeypatch.setattr(GitHubClient, "read_file", AsyncMock(return_value=None))
    monkeypatch.setattr(GitHubClient, "find_branch_pull_request", AsyncMock(return_value={"state": "open", "html_url": "existing"}))
    commit = AsyncMock()
    monkeypatch.setattr(GitHubClient, "commit_workflow_files", commit)
    result = await repo_workflows.install_callers(Settings(_env_file=None, workflows_ref=SHA), {"repo": REPO})
    assert result["workflow_install_url"] == "existing"
    commit.assert_awaited_once()


NEW = "e" * 40


@pytest.mark.parametrize("variant", ["stale", "edited", "current"])
async def test_a_stale_pin_is_told_apart_from_an_edited_caller(variant):
    settings = Settings(_env_file=None, github_repo="example/worker", github_token="fake", workflows_ref=NEW)
    old = repo_workflows.render_callers("example/worker", SHA)
    new = repo_workflows.render_callers("example/worker", NEW)
    files = old if variant == "stale" else new if variant == "current" else {path: text + "# local edit\n" for path, text in new.items()}
    gh = SimpleNamespace(default_branch="main", read_file=AsyncMock(side_effect=lambda path, ref: files[path]))
    status = await repo_workflows.caller_status(settings, {"repo": REPO, "branch": "main"}, gh)
    if variant == "current":
        assert status["status"] == "installed" and status["stale"] == []
    elif variant == "stale":
        assert status["status"] == "changed" and sorted(status["stale"]) == sorted(status["changed"])
        assert status["installed_ref"] == SHA and "changed since these callers were installed" in status["message"]
    else:
        # An edited caller is still only a warning, and it is not mistaken for a stale pin.
        assert status["status"] == "changed" and status["stale"] == []
        assert status["message"].startswith("Ballast workflow files differ from the expected version")


async def test_missing_callers_still_block_even_when_others_are_stale():
    settings = Settings(_env_file=None, github_repo="example/worker", github_token="fake", workflows_ref=NEW)
    old = repo_workflows.render_callers("example/worker", SHA)
    paths = sorted(old)
    gh = SimpleNamespace(default_branch="main", read_file=AsyncMock(side_effect=lambda path, ref: None if path == paths[0] else old[path]))
    status = await repo_workflows.caller_status(settings, {"repo": REPO, "branch": "main"}, gh)
    assert status["status"] == "missing" and status["missing"] == [paths[0]]
    assert status["message"].startswith("Install Ballast workflows")


async def test_a_deploy_that_leaves_the_workflows_alone_keeps_installed_callers_current():
    # The pin is the last workflow change, so the same pin renders the same callers after any number of deploys.
    settings = Settings(_env_file=None, github_repo="example/worker", github_token="fake", workflows_ref=SHA)
    files = repo_workflows.render_callers("example/worker", SHA)
    gh = SimpleNamespace(default_branch="main", read_file=AsyncMock(side_effect=lambda path, ref: files[path]))
    for _ in range(3):
        assert (await repo_workflows.caller_status(settings, {"repo": REPO, "branch": "main"}, gh))["status"] == "installed"
