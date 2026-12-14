"""The per-repository onboarding checklist: what Ballast did, the one action left, and a retry for failed steps."""
import json
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.services import onboarding_checklist, repo_variables
from app.services.github_client import GitHubClient, GitHubError
from app.store import Store

REPO = "acme/infra"
HUB_PLAN = "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly"
PUSH = {"push": True, "admin": False}
INSTALLED = {"status": "installed", "missing": [], "changed": [], "message": "Ballast workflows installed."}
VARIABLE = {"name": "AWS_CI_PLAN_ROLE_ARN", "kind": "role", "status": "set", "value": HUB_PLAN, "existing": None, "message": ""}


def target(**extra):
    return {"id": "t1", "repo": REPO, "branch": "main", "status": "approved", "engine": "terraform", "root_dir": ".",
            "environment": "prod", "repo_variables": [VARIABLE], **extra}


def build(*targets, permissions=PUSH, workflows=INSTALLED, access_error="", workflows_error=""):
    return onboarding_checklist.build_checklist(repo=REPO, targets=list(targets), permissions=permissions,
                                                access_error=access_error, workflows=workflows, workflows_error=workflows_error)


def steps(checklist):
    return {step["id"]: step for step in checklist["steps"]}


def test_a_fully_onboarded_repository_has_every_step_done():
    done = target(status="verified", reviewed_scan_run=[1, 1])
    checklist = build(done)
    assert [step["status"] for step in checklist["steps"]] == ["done"] * 6
    assert checklist["complete"] and checklist["next_action"] == ""
    assert [step["id"] for step in checklist["steps"]] == [
        "repo_access", "workflows_installed", "variables_set", "roles_reachable", "verify", "first_scan"]
    assert steps(checklist)["variables_set"]["automatic"] == [f"AWS_CI_PLAN_ROLE_ARN = {HUB_PLAN}"]


def test_a_new_approval_leaves_the_engineer_one_next_action_with_what_ballast_did_already():
    caller = {"status": "missing", "missing": ["x"], "changed": [], "message": "Install Ballast workflows: merge PR https://github.com/acme/infra/pull/3",
              "workflow_install_url": "https://github.com/acme/infra/pull/3"}
    checklist = build(target(), workflows=caller)
    by = steps(checklist)
    assert by["repo_access"]["status"] == "done" and by["variables_set"]["status"] == "done"
    assert by["workflows_installed"]["status"] == "action_needed"
    assert by["workflows_installed"]["automatic"] == ["Ballast opened the install PR: https://github.com/acme/infra/pull/3"]
    assert "merge the install PR" in by["workflows_installed"]["action"]
    assert by["verify"]["status"] == "pending" and by["first_scan"]["status"] == "pending"
    assert checklist["next_action"] == by["workflows_installed"]["action"] and not checklist["complete"]


def test_missing_callers_without_a_pr_offer_a_retry_that_opens_one():
    caller = {"status": "missing", "missing": ["x"], "changed": [], "message": "Install Ballast workflows"}
    step = steps(build(target(), workflows=caller))["workflows_installed"]
    assert step["retry"] == {"id": "install_workflows", "label": "Open install PR", "target_id": "t1"}


def test_edited_callers_warn_and_do_not_block_verify():
    changed = {"status": "changed", "missing": [], "changed": ["x"], "message": "Ballast workflow files differ"}
    by = steps(build(target(), workflows=changed))
    assert by["workflows_installed"]["status"] == "warning"
    assert by["verify"]["status"] == "action_needed" and by["verify"]["retry"]["id"] == "verify"


def test_unreadable_workflows_fail_with_a_retry():
    step = steps(build(target(), workflows=None, workflows_error="Could not read the repository workflows."))["workflows_installed"]
    assert step["status"] == "failed" and step["retry"]["id"] == "install_workflows"


@pytest.mark.parametrize(("permissions", "error", "status"), [
    (None, "", "failed"), ({"push": False}, "", "action_needed"), ({}, "Live GitHub access is not configured.", "failed"),
    ({"admin": True}, "", "done")])
def test_repository_access_step(permissions, error, status):
    step = steps(build(target(), permissions=permissions, access_error=error))["repo_access"]
    assert step["status"] == status
    assert (step["retry"] is None) == (status == "done")


def test_variable_conflicts_name_the_one_action_and_keep_a_retry():
    conflict = {**VARIABLE, "name": "BALLAST_APPROVED_PLAN_ROLES", "status": "conflict", "existing": "[]", "message": "x"}
    step = steps(build(target(repo_variables=[VARIABLE, conflict])))["variables_set"]
    assert step["status"] == "action_needed" and "BALLAST_APPROVED_PLAN_ROLES" in step["action"]
    assert step["retry"]["id"] == "set_variables"
    assert {item["name"]: item["status"] for item in step["items"]} == {"AWS_CI_PLAN_ROLE_ARN": "set", "BALLAST_APPROVED_PLAN_ROLES": "conflict"}


def test_failed_variable_writes_can_be_retried_and_missing_images_ask_for_one_input():
    failed = steps(build(target(repo_variables=[{**VARIABLE, "status": "failed", "message": "The token cannot write variables."}])))["variables_set"]
    assert failed["status"] == "failed" and failed["retry"]["id"] == "set_variables" and "cannot write" in failed["detail"]
    image = {"name": "BALLAST_PULUMI_IMAGE", "kind": "image", "status": "needs_input", "value": None, "existing": None,
             "message": "Ballast has no pinned BALLAST_PULUMI_IMAGE image for 3.1.0."}
    needs = steps(build(target(repo_variables=[VARIABLE, image])))["variables_set"]
    assert needs["status"] == "action_needed" and "BALLAST_PULUMI_IMAGE" in needs["action"]


def test_variables_are_pending_before_approval_and_before_the_first_attempt():
    assert steps(build(target(status="needs_input")))["variables_set"]["status"] == "pending"
    never = target()
    del never["repo_variables"]
    step = steps(build(never))["variables_set"]
    assert step["status"] == "pending" and step["retry"]["id"] == "set_variables"


def test_role_failures_are_separate_from_verify_failures():
    role = target(status="verification_failed", verification_error_category="aws_auth",
                  verification_message="Account 222 has no ballast-member-plan role Ballast can assume.")
    by = steps(build(role))
    assert by["roles_reachable"]["status"] == "failed" and "ballast-member-plan" in by["roles_reachable"]["detail"]
    assert by["roles_reachable"]["retry"]["id"] == "verify"
    other = steps(build(target(status="verification_failed", verification_error_category="plan", verification_message="The plan failed.")))
    assert other["verify"]["status"] == "failed" and other["verify"]["retry"] == {"id": "verify", "label": "Retry Verify"}
    assert other["roles_reachable"]["status"] == "pending"


def test_verify_in_progress_and_first_scan_states():
    assert steps(build(target(status="verifying")))["verify"]["status"] == "in_progress"
    verified = steps(build(target(status="verified")))["first_scan"]
    assert verified["status"] == "action_needed" and verified["retry"] == {"id": "scan", "label": "Scan now", "target_id": "t1"}
    failed = steps(build(target(status="verified", scan_review_error={"reason": "the plan was incomplete"})))["first_scan"]
    assert failed["status"] == "failed" and "incomplete" in failed["detail"] and failed["retry"]["id"] == "scan"


def test_encrypted_state_engines_show_the_repository_specific_passphrase_path():
    tofu = target(engine="opentofu")
    step = steps(build(tofu))["encryption_secret"]
    assert "/ballast/iac-secrets/acme/infra/<name>" in step["detail"] and step["status"] == "pending"
    bound = target(engine="pulumi", engine_config={"passphrase_secret_ref": "/ballast/iac-secrets/acme/infra/app"})
    assert steps(build(bound))["encryption_secret"]["status"] == "done"
    assert "encryption_secret" not in steps(build(target()))
    # The optional step never keeps a repository from completing.
    done = build(target(engine="opentofu", status="verified", reviewed_scan_run=[1, 1]))
    assert done["complete"]


def test_passphrase_path_is_lowercase_and_scoped_to_the_repository():
    assert onboarding_checklist.passphrase_path("Acme/Infra") == "/ballast/iac-secrets/acme/infra/<name>"


REMOTE: dict[str, str] = {}
writes: list[str] = []


# ---- endpoints ------------------------------------------------------------------------------------------------

@pytest.fixture
def api(tmp_path, monkeypatch):
    settings = Settings(_env_file=None, api_token="t", github_token="gh", github_repo="acme/worker", hub_account_id="111111111111")
    store = Store(f"sqlite:///{tmp_path / 'checklist.db'}")
    store.init_db()
    store.insert_targets([{k: v for k, v in target().items() if k != "repo_variables"}])
    app = FastAPI()
    app.include_router(onboarding_checklist.router(settings, store))
    monkeypatch.setattr(onboarding_checklist, "caller_status", AsyncMock(return_value=INSTALLED))
    monkeypatch.setattr(GitHubClient, "repository_permissions", AsyncMock(return_value=PUSH))
    REMOTE.clear()
    writes.clear()
    monkeypatch.setattr(GitHubClient, "get_actions_variable", AsyncMock(side_effect=lambda name: REMOTE.get(name)))
    monkeypatch.setattr(GitHubClient, "write_actions_variable",
                        AsyncMock(side_effect=lambda name, value, *, exists: writes.append(name)))
    with TestClient(app) as client:
        yield client, store


def test_checklist_endpoint_reports_each_step(api):
    client, _ = api
    body = client.get("/api/onboarding/checklist", params={"repo": REPO}).json()
    assert body["repo"] == REPO and [s["id"] for s in body["steps"]][:3] == ["repo_access", "workflows_installed", "variables_set"]
    assert body["steps"][0]["status"] == "done" and body["steps"][2]["status"] == "pending"


def test_checklist_endpoint_survives_github_failures(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(GitHubClient, "repository_permissions", AsyncMock(side_effect=GitHubError("x", status_code=500)))
    monkeypatch.setattr(onboarding_checklist, "caller_status", AsyncMock(side_effect=GitHubError("x", status_code=500)))
    by = steps(client.get("/api/onboarding/checklist", params={"repo": REPO}).json())
    assert by["repo_access"]["status"] == "failed" and by["workflows_installed"]["status"] == "failed"


@pytest.mark.parametrize(("repo", "code"), [("nope/none", 404), ("not a repo", 422)])
def test_checklist_endpoint_rejects_unknown_and_malformed_repositories(api, repo, code):
    client, _ = api
    assert client.get("/api/onboarding/checklist", params={"repo": repo}).status_code == code


def test_retrying_variables_runs_the_sync_and_updates_the_checklist(api, monkeypatch):
    client, store = api
    calls = []

    class Fake:
        async def get_actions_variable(self, name):
            return REMOTE.get(name)

        async def write_actions_variable(self, name, value, *, exists):
            calls.append((name, value))
            REMOTE[name] = value

    monkeypatch.setattr(GitHubClient, "get_actions_variable", lambda self, name: Fake().get_actions_variable(name))
    monkeypatch.setattr(GitHubClient, "write_actions_variable",
                        lambda self, name, value, *, exists: Fake().write_actions_variable(name, value, exists=exists))
    # Target is a hub account binding: the hub role is derived from the platform's hub account.
    store.transition_target("t1", store.get_target("t1"), {"account_id": "111111111111", "plan_role_arn": HUB_PLAN})
    result = client.post("/api/onboarding/variables", json={"repo": REPO})
    assert result.status_code == 200 and result.json()[0]["status"] == "set"
    assert calls == [("AWS_CI_PLAN_ROLE_ARN", HUB_PLAN)]
    by = steps(client.get("/api/onboarding/checklist", params={"repo": REPO}).json())
    assert by["variables_set"]["status"] == "done"
    # Read live now: the value Ballast wrote is simply correct.
    assert by["variables_set"]["automatic"] == ["Already correct: AWS_CI_PLAN_ROLE_ARN"]


def test_retrying_variables_needs_an_approved_target(api):
    client, store = api
    store.transition_target("t1", store.get_target("t1"), {"status": "needs_input"})
    assert client.post("/api/onboarding/variables", json={"repo": REPO}).status_code == 409
    assert repo_variables.active_targets(store, REPO) == []


# ---- variables are computed live, read-only --------------------------------------------------------------------

MEMBER_PLAN = "arn:aws:iam::222222222222:role/ballast-member-plan"


def two_account_binding(store):
    store.transition_target("t1", store.get_target("t1"), {"account_id": "222222222222", "plan_role_arn": MEMBER_PLAN})


def variables(client):
    body = client.get("/api/onboarding/checklist", params={"repo": REPO}).json()
    return steps(body)["variables_set"]


def test_variables_already_holding_the_right_values_are_done_without_reapproval(api):
    client, _ = api
    REMOTE["AWS_CI_PLAN_ROLE_ARN"] = HUB_PLAN
    step = variables(client)
    assert step["status"] == "done" and step["automatic"] == ["Already correct: AWS_CI_PLAN_ROLE_ARN"]
    assert [(i["name"], i["status"]) for i in step["items"]] == [("AWS_CI_PLAN_ROLE_ARN", "unchanged")]
    assert writes == []


def test_a_variable_that_already_allows_every_role_is_kept_and_a_different_one_is_a_conflict(api):
    client, store = api
    two_account_binding(store)
    REMOTE["AWS_CI_PLAN_ROLE_ARN"] = HUB_PLAN
    REMOTE["BALLAST_APPROVED_PLAN_ROLES"] = json.dumps(sorted([HUB_PLAN, MEMBER_PLAN, "arn:aws:iam::333333333333:role/other"]))
    step = variables(client)
    assert step["status"] == "done"
    assert {i["name"]: i["status"] for i in step["items"]} == {"AWS_CI_PLAN_ROLE_ARN": "unchanged", "BALLAST_APPROVED_PLAN_ROLES": "kept"}
    REMOTE["BALLAST_APPROVED_PLAN_ROLES"] = json.dumps([HUB_PLAN])
    step = variables(client)
    assert step["status"] == "action_needed" and "BALLAST_APPROVED_PLAN_ROLES" in step["action"]
    assert {i["name"]: i["status"] for i in step["items"]}["BALLAST_APPROVED_PLAN_ROLES"] == "conflict"
    assert writes == []


def test_unset_variables_are_pending_and_stored_results_do_not_hide_current_values(api):
    client, store = api
    store.transition_target("t1", store.get_target("t1"), {"repo_variables": [{**VARIABLE, "status": "set"}]})
    step = variables(client)
    assert step["status"] == "pending" and step["retry"]["id"] == "set_variables"
    assert [i["status"] for i in step["items"]] == ["missing"]
    REMOTE["AWS_CI_PLAN_ROLE_ARN"] = "arn:aws:iam::999999999999:role/someone-else"
    step = variables(client)
    assert step["status"] == "action_needed" and step["items"][0]["status"] == "conflict"
    assert writes == []


def test_unreadable_variables_fall_back_to_the_last_recorded_result(api, monkeypatch):
    client, store = api
    store.transition_target("t1", store.get_target("t1"), {"repo_variables": [{**VARIABLE, "status": "set"}]})
    monkeypatch.setattr(GitHubClient, "get_actions_variable", AsyncMock(side_effect=GitHubError("x", status_code=500)))
    assert variables(client)["status"] == "done"
