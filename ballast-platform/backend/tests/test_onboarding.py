"""Onboarding discovery, deployment bindings, and verification receipt contracts."""

import json
import time
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ballast_adapters import DetectedUnit, RepoTree, discover_repo
from ballast_adapters import detection, registry
from ballast_adapters.registry import registered_engines

from app.config import Settings
from app.services import onboarding, onboarding_prerequisites, onboarding_verification
from app.services.github_client import GitHubClient
from app.store import Store

REVISION = "a" * 40
NEXT = "b" * 40
REPO = "example/infra"
STATE = '''
terraform {
  backend "s3" {
    bucket = "example-state"
    key = "infra.tfstate"
    region = "us-east-1"
    workspace_key_prefix = "workspaces"
  }
}
provider "aws" {
  region = "us-west-2"
}
'''
BINDING = {
    "environment": "production",
    "workspace": "prod",
    "account_id": "123456789012",
    "region": "us-east-1",
    "state_locator": "s3://example-state/infra.tfstate",
    "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    "terraform_version": "1.10.5",
    "runner": "central",
}


def tree(files):
    return RepoTree(repo=REPO, branch="main", revision=REVISION, files=frozenset(files), reader=files.__getitem__)


def test_mixed_repo_detection_and_compatibility():
    files = {
        "tf/main.tf": STATE,
        "tf/.terraform-version": "1.11.0",
        "tf/.terraform.lock.hcl": "",
        "provider/main.tf": 'terraform { backend "s3" {} }\nprovider "aws" { region = "eu-west-1" }',
        "tofu/main.tf": STATE,
        "tofu/.opentofu-version": "1.9.0",
        "tg/root.hcl": 'terraform { source = "../module" }',
        "tg/leaf/main.tf": STATE,
        "tg/leaf/terragrunt.hcl": 'include "root" { path = find_in_parent_folders("root.hcl") }',
        "tg/inherited/terragrunt.hcl": 'include "root" { path = find_in_parent_folders("root.hcl") }',
        "tg/shared/terragrunt.hcl": 'remote_state { backend = "s3" }',
        "sam/template.yaml": "Transform: AWS::Serverless-2016-10-31\nResources: {}",
        "sam/samconfig.toml": '[dev.deploy.parameters]\nstack_name = "dev-stack"\n[prod.deploy.parameters]\nstack_name = "prod-stack"',
        "cf/stack.json": '{"Resources":{"Topic":{"Type":"AWS::SNS::Topic"}}}',
        "cf/stack.yaml": 'Resources:\n  Role:\n    Type: AWS::IAM::Role\n    Properties: !Sub example',
        "cf/not-stack.yaml": 'metadata:\n  Resources:\n    Topic:\n      Type: AWS::SNS::Topic',
        "cdk/cdk.json": '{"app":"node bin/app.js"}',
        "cdk/bin/app.js": 'new ServiceStack(app, "web")',
        "cdk/cdk.out/synth.template.json": '{"AWSTemplateFormatVersion":"2010-09-09"}',
        "pulumi/Pulumi.yaml": "runtime: nodejs\nbackend:\n  url: s3://pulumi-state",
        "pulumi/Pulumi.prod.yaml": "config:\n  aws:region: eu-west-1\nsecretsprovider: awskms://alias/infra",
        "vendor/main.tf": STATE,
        ".github/workflows/stack.yml": "AWSTemplateFormatVersion: '2010-09-09'",
    }
    units = {(d.unit.engine, d.unit.path, d.unit.suggested_workspace): d for d in discover_repo(tree(files))}
    # CloudFormation, SAM and CDK have registered adapters, so their own detect() names the units.
    # .github/workflows/stack.yml is never a stack.
    assert set(units) == {
        ("terraform", "tf", "default"), ("terraform", "provider", "default"),
        ("opentofu", "tofu", "default"), ("terragrunt", "tg/leaf", "default"),
        ("terragrunt", "tg/inherited", "default"), ("sam", "sam", "dev"), ("sam", "sam", "prod"),
        ("cloudformation", "cf", "stack-json"), ("cloudformation", "cf", "stack-yaml"),
        ("cdk", "cdk", "cdk"), ("pulumi", "pulumi", "prod"),
    }
    assert units["sam", "sam", "prod"].unit.prefill["stack_name"] == "prod-stack"
    tf = units["terraform", "tf", "default"]
    assert tf.unit.prefill["state_locator"] == "s3://example-state/infra.tfstate"
    assert tf.unit.prefill["workspace_key_prefix"] == "workspaces"
    assert tf.unit.prefill["backend_region"] == "us-east-1"
    assert tf.unit.prefill["provider_region"] == "us-west-2"
    assert tf.unit.prefill["engine_version"] == "1.11.0"
    assert not {"account_id", "plan_role_arn", "apply_role_arn"} & tf.unit.prefill.keys()
    # Provider region (us-west-2) differs from the backend region, so Phase 2 needs allowed_regions in the
    # binding. Before binding this is a warning (needs input), not a repository blocker.
    assert tf.compatibility.overall_status == "compatible_with_warnings"
    assert {r.rule_id for r in tf.compatibility.rules if r.status == "warn"} == {"TF_PROVIDER_IDENTITY", "TF_EXECUTION_POLICY"}
    assert units["terraform", "provider", "default"].unit.prefill["region"] == "eu-west-1"
    assert units["pulumi", "pulumi", "prod"].unit.prefill["region"] == "eu-west-1"
    assert units["opentofu", "tofu", "default"].unit.prefill["engine_version"] == "1.9.0"
    enabled = set(registered_engines())
    for found in units.values():
        if found.unit.engine not in enabled:
            assert not found.supported
            assert found.compatibility.overall_status == "blocked"
            assert found.compatibility.rules[0].rule_id == "ENGINE_NOT_ENABLED"
        else:
            assert found.supported


def test_registered_adapter_takes_precedence_over_fallback(monkeypatch):
    calls = []
    detected = DetectedUnit(engine="cdk", path="adapter-owned", suggested_workspace="stack", evidence_files=("cdk.json",))

    class Adapter:
        def detect(self, repo_tree):
            calls.append(("detect", repo_tree))
            return [detected]

        def compatibility(self, unit, repo_tree):
            calls.append(("compatibility", unit))
            return detection.build_compatibility_report(engine="cdk", unit_path=unit.path, revision=repo_tree.revision, rules=[], base_capabilities={})

    def fallback(_):
        pytest.fail("A registered engine must use its adapter's detector")

    monkeypatch.setitem(registry._ADAPTER_FACTORIES, "cdk", Adapter)
    monkeypatch.setitem(detection._FALLBACK_DETECTORS, "cdk", fallback)
    source = tree({"cdk.json": '{"app":"node bin/app.js"}'})
    [unit] = discover_repo(source)
    assert unit.supported and unit.unit == detected
    assert calls == [("detect", source), ("compatibility", detected)]


@pytest.fixture()
def console(tmp_path, monkeypatch):
    settings = Settings(
        _env_file=None, api_token="token", github_repo="example/worker",
        github_token="gh-token", github_default_branch="main", dry_run_github=False,
    )
    store = Store(f"sqlite:///{tmp_path / 'onboarding.db'}")
    store.init_db()
    app = FastAPI()
    app.include_router(onboarding.router(settings, store))
    app.include_router(onboarding_verification.router(settings, store))
    app.include_router(onboarding_prerequisites.router(settings, store))
    inventory = AsyncMock(return_value=(42, REVISION, {"main.tf"}, {"main.tf": STATE}))
    monkeypatch.setattr(onboarding, "inventory_tree", inventory)
    monkeypatch.setattr("app.services.onboarding_ai.interpret_inventory", AsyncMock(return_value={}))
    with TestClient(app) as client:
        yield client, store, inventory


def discover(client):
    result = client.post("/api/onboarding/discover", json={"repo": REPO, "branch": "main"})
    assert result.status_code == 200, result.text
    return result.json()


def action(client, record, operation, **kwargs):
    return client.request(
        "PUT" if operation == "binding" else "POST",
        f"/api/onboarding/targets/{record['id']}/{operation}",
        **kwargs,
    )


@pytest.mark.parametrize(("update", "field"), [
    ({"terraform_version": "1.4.9"}, "terraform_version"),
    ({"state_locator": "s3://BadBucket/infra.tfstate"}, "state_locator"),
    ({"state_locator": "s3://example-state/../infra.tfstate"}, "state_locator"),
    ({"workspace_key_prefix": "../other"}, "workspace_key_prefix"),
    ({"runner": "existing"}, "runner"),
    ({"plan_role_arn": "arn:aws:iam::000000000000:role/wrong"}, "plan_role_arn"),
])
def test_invalid_binding_is_rejected_at_approval(console, update, field):
    client, _, _ = console
    [candidate] = discover(client)
    result = action(client, candidate, "approve", json={**BINDING, **update, "revision": REVISION})
    assert result.status_code == 422, result.text
    assert result.json()["detail"][0]["loc"] == ["body", field]


def test_blocked_and_unsupported_candidates_are_read_only(console, monkeypatch):
    client, store, inventory = console
    # An engine without a registered adapter is detected but cannot be approved.
    monkeypatch.delitem(registry._ADAPTER_FACTORIES, "pulumi")
    files = {"main.tf": 'resource "aws_s3_bucket" "example" {}', "Pulumi.yaml": "runtime: nodejs"}
    inventory.return_value = (42, REVISION, set(files), files)
    output = {candidate["engine"]: candidate for candidate in discover(client)}
    assert output["terraform"]["status"] == "discovered_blocked"
    assert output["pulumi"]["status"] == "detected_unsupported"
    for kind, status in (("terraform", 409), ("pulumi", 422)):
        candidate = output[kind]
        assert store.get_target(candidate["id"])["compatibility"] == candidate["compatibility"]
        result = action(client, candidate, "approve", json={**BINDING, "revision": REVISION})
        assert result.status_code == status


def test_rebind_approve_edit_archive_and_restore(console):
    client, store, inventory = console
    [old] = discover(client)
    assert old["workspace_key_prefix"] == "workspaces"
    assert not old.get("account_id")

    inventory.return_value = (42, NEXT, {"main.tf"}, {"main.tf": STATE})
    moved = action(client, old, "approve", json={**BINDING, "revision": REVISION})
    assert moved.status_code == 409 and moved.json()["detail"]["code"] == "branch_revision_changed"
    candidate = action(client, old, "rebind").json()
    assert candidate["revision"] == NEXT
    assert store.get_target(old["id"])["status"] == "superseded"

    approved = action(client, candidate, "approve", json={**BINDING, "revision": NEXT})
    assert approved.status_code == 200, approved.text
    target = approved.json()
    assert target["status"] == "approved"
    assert discover(client) == []
    assert client.get("/api/onboarding/targets").json() == [target]

    store.transition_target(target["id"], {"status": "approved"}, {
        "status": "verified", "verification_url": "https://github.com/org/repo/actions/runs/1",
        "verification_message": "old success", "state_lineage": "old-lineage",
    })
    result = action(client, target, "binding", json={**BINDING, "revision": NEXT, "variable_files": ["prod.tfvars"]})
    assert result.status_code == 422
    assert inventory.call_args.kwargs["pinned_revision"] == NEXT

    edited = action(client, target, "binding", json={**BINDING, "revision": NEXT, "workspace": "canary"}).json()
    assert edited["status"] == "approved" and edited["workspace"] == "canary"
    assert edited["state_lineage"] is None
    assert edited["verification_url"] == edited["verification_message"] == ""
    assert action(client, target, "archive").json()["status"] == "archived"
    assert client.get("/api/onboarding/targets").json() == []
    assert action(client, target, "unarchive").json()["status"] == "approved"

    newest = "c" * 40
    inventory.return_value = (42, newest, {"main.tf"}, {"main.tf": STATE})
    [rediscovered] = discover(client)
    assert rediscovered["account_id"] == BINDING["account_id"]
    assert store.get_target(target["id"])["branch_moved"] is True
    rebound = action(client, target, "rebind").json()
    assert rebound["id"] == rediscovered["id"]
    assert store.get_target(target["id"])["revision"] == NEXT
    new_target = action(client, rebound, "approve", json={**BINDING, "revision": newest}).json()
    assert new_target["id"] == target["id"]
    assert new_target["revision"] == newest


def test_branch_push_after_another_discovery_keeps_rebind_available(console):
    client, _, inventory = console
    [old] = discover(client)
    inventory.return_value = (42, NEXT, {"main.tf"}, {"main.tf": STATE})
    [new] = discover(client)
    result = action(client, old, "approve", json={**BINDING, "revision": REVISION})
    assert result.status_code == 409
    assert result.json()["detail"]["code"] == "branch_revision_changed"
    result = action(client, old, "rebind")
    assert result.status_code == 200
    assert result.json()["id"] == new["id"]


def test_candidate_is_not_consumed_if_existing_target_is_verifying(console):
    client, store, inventory = console
    [old] = discover(client)
    first = action(client, old, "approve", json={**BINDING, "revision": REVISION}).json()
    store.transition_target(first["id"], {"status": "approved"}, {"status": "verifying"})
    inventory.return_value = (42, NEXT, {"main.tf"}, {"main.tf": STATE})
    [new] = discover(client)
    result = action(client, new, "approve", json={**BINDING, "revision": NEXT})
    assert result.status_code == 409
    assert store.get_target(new["id"])["status"] == "needs_input"
    assert store.get_target(first["id"])["revision"] == REVISION


def test_success_receipt_matches_exact_binding(console, monkeypatch):
    client, store, _ = console
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    dispatch = AsyncMock()
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    verifying = action(client, target, "verify").json()
    nonce = verifying["verification_id"]
    dispatched_target = json.loads(dispatch.call_args.args[1]["target"])
    assert verifying["status"] == "verifying"
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", AsyncMock(return_value=[{
        "event": "workflow_dispatch", "display_title": f"Verify Ballast target {nonce}",
        "head_branch": "main", "id": 10, "html_url": "https://github.com/example/worker/actions/runs/10",
        "status": "completed", "conclusion": "success",
    }]))
    monkeypatch.setattr(GitHubClient, "list_run_artifacts", AsyncMock(return_value=[{
        "id": 5, "name": f"target-verification-{nonce}",
    }]))
    monkeypatch.setattr(GitHubClient, "download_artifact_files", AsyncMock(return_value={
        "verification.json": {
            "verification_id": nonce, "target": dispatched_target,
            "actual_account_id": BINDING["account_id"], "state_lineage": "test-lineage",
        },
    }))
    verified = action(client, target, "refresh")
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"
    assert store.list_verified_targets()[0]["state_lineage"] == "test-lineage"


@pytest.mark.parametrize(("code", "receipt_nonce", "expected"), [
    ("state_read", "attempt", "state_read"),
    ("state_read", "different-attempt", "workflow"),
    ("SecretAccessKey=nevershow", "attempt", "workflow"),
    (["state_read"], "attempt", "workflow"),
])
def test_failure_artifacts_surface_only_known_reasons(console, monkeypatch, code, receipt_nonce, expected):
    client, store, _ = console
    target = {"id": "test", "repo": REPO, "branch": "main", "status": "verifying", "verification_id": "attempt", "verification_started": time.time()}
    store.insert_targets([target])
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", AsyncMock(return_value=[{
        "event": "workflow_dispatch", "display_title": "Verify Ballast target attempt",
        "head_branch": "main", "id": 10, "html_url": "https://github.com/example/worker/actions/runs/10",
        "status": "completed", "conclusion": "failure",
    }]))
    monkeypatch.setattr(GitHubClient, "list_run_artifacts", AsyncMock(return_value=[{
        "id": 5, "name": "target-verification-attempt",
    }]))
    monkeypatch.setattr(GitHubClient, "download_artifact_files", AsyncMock(return_value={
        "failure.json": {"verification_id": receipt_nonce, "code": code, "message": "SecretAccessKey=nevershow"},
    }))
    result = action(client, target, "refresh")
    assert result.status_code == 200, result.text
    assert result.json()["verification_error_category"] == expected
    assert "nevershow" not in result.text


def test_live_prerequisites_read_only(console, monkeypatch):
    client, _, _ = console

    async def github_get(self, route, **kwargs):
        payload = {"variables": [], "secrets": []}
        if route.endswith("/actions/workflows"):
            payload["workflows"] = [
                {"path": f".github/workflows/{name}", "state": "active"}
                for name in onboarding_prerequisites._WORKFLOWS
            ]
        elif route.endswith("/actions/variables"):
            payload["variables"] = [{"name": "BALLAST_APPROVED_PLAN_ROLES", "value": "private-role-arn"}]
        elif route.endswith("/protection/required_status_checks"):
            payload = {"strict": True, "contexts": ["Ballast Policy Gate"]}
        return httpx.Response(200, json=payload, request=httpx.Request("GET", f"https://api.github.com{route}"))

    monkeypatch.setattr(httpx.AsyncClient, "get", github_get)
    monkeypatch.setattr(onboarding_prerequisites, "check_authorization_store", lambda settings: (False, "No approvals bucket is configured."))
    result = client.get("/api/onboarding/prerequisites")
    assert result.json()["ready"] is True
    assert len(result.json()["checks"]) == 11  # six onboarding checks and four restore capabilities
    assert result.json()["restore_apply_ready"] is False
    assert "private-role-arn" not in result.text


@pytest.mark.parametrize("api_status, strict, context, status, message", [
    (200, True, "Ballast Policy Gate", "pass", "strict status checks"),
    (200, False, "Ballast Policy Gate", "warn", "protection is missing"),
    (200, True, "Other gate", "warn", "protection is missing"),
    (403, False, "", "warn", "Unverified"),
    (404, False, "", "warn", "Unverified"),
])
def test_onboarding_checks_strict_policy_gate_without_blocking(api_status, strict, context, status, message, console, monkeypatch):
    client, _, _ = console
    routes = []

    async def github_get(self, route, **kwargs):
        routes.append(route)
        request = httpx.Request("GET", f"https://api.github.com{route}")
        if route.endswith("/protection/required_status_checks"):
            return httpx.Response(api_status, json={"strict": strict, "checks": [{"context": context}]}, request=request)
        return httpx.Response(200, json={
            "workflows": [{"path": f".github/workflows/{name}", "state": "active"}
                          for name in onboarding_prerequisites._WORKFLOWS],
            "variables": [{"name": "BALLAST_APPROVED_PLAN_ROLES", "value": "test"}],
        }, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "get", github_get)
    result = client.get("/api/onboarding/prerequisites", params={"target_repo": REPO, "target_branch": "release/prod"}).json()
    assert f"/repos/{REPO}/branches/release%2Fprod/protection/required_status_checks" in routes
    check = next(row for row in result["checks"] if row["id"] == f"strict_policy_gate:{REPO}:release/prod")
    assert result["ready"] is True
    assert check["status"] == status and message in check["message"]
    assert status == "pass" or "Require branches to be up to date" in check["fix_hint"]


def test_runner_writes_sanitized_failure_receipt(tmp_path, monkeypatch):
    import sys

    scripts = Path(__file__).resolve().parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    import verify_target

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BALLAST_VERIFICATION_ID", "attempt")
    monkeypatch.setattr(sys, "argv", ["verify_target.py", "verify"])

    def fail(*_):
        raise ValueError("Expected existing managed resources: secret detail")

    monkeypatch.setattr(verify_target, "_run", fail)
    with pytest.raises(ValueError):
        verify_target.main()
    payload = json.loads((tmp_path / "ballast-verification-result" / "failure.json").read_text())
    assert payload == {"verification_id": "attempt", "code": "empty_state"}


def test_registered_non_hcl_binding_and_verification(console, monkeypatch):
    from types import SimpleNamespace

    client, _, _ = console
    calls = []

    class Adapter:
        def detect(self, source):
            return [DetectedUnit(engine="cloudformation", path="stack.yaml", suggested_workspace="default", evidence_files=("main.tf",))]

        def compatibility(self, unit, source):
            return detection.build_compatibility_report(engine="cloudformation", unit_path=unit.path, revision=source.revision, rules=[], base_capabilities={})

        def binding_fields(self):
            return [{"name": "stack_name", "label": "Stack name", "required": True, "type": "string"}]

        def validate_binding(self, raw):
            calls.append(raw)
            assert "state_locator" not in raw
            assert "terraform_version" not in raw
            if raw.get("engine_config", {}).get("stack_name") != "production":
                raise ValueError("Invalid stack_name: secret-token-do-not-show")
            return SimpleNamespace(
                engine_config=raw["engine_config"],
                identity=SimpleNamespace(workspace=raw["engine_config"]["stack_name"]),
            )

    monkeypatch.setitem(registry._ADAPTER_FACTORIES, "cloudformation", Adapter)
    candidate = next(item for item in discover(client) if item["engine"] == "cloudformation")
    assert candidate["binding_fields"][0]["name"] == "stack_name"
    binding = {key: BINDING[key] for key in ("environment", "account_id", "region", "plan_role_arn", "runner")}
    bad = action(client, candidate, "approve", json={**binding, "revision": REVISION, "engine_config": {"stack_name": "bad"}})
    assert bad.status_code == 422
    assert bad.json()["detail"][0]["loc"] == ["body", "stack_name"]
    assert "secret-token" not in bad.text
    good = action(client, candidate, "approve", json={**binding, "revision": REVISION, "engine_config": {"stack_name": "production"}})
    assert good.status_code == 200, good.text
    assert good.json()["workspace"] == "production"
    dispatch = AsyncMock()
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    result = action(client, good.json(), "verify")
    assert result.status_code == 200, result.text
    args = dispatch.await_args.args
    payload = json.loads(args[1]["target"])
    assert args[1]["engine"] == "cloudformation"
    assert payload["engine_config"] == {"stack_name": "production"}
    assert payload["path"] == "stack.yaml"
    assert "state_bucket" not in payload
    assert calls[-1]["engine"] == "cloudformation"


@pytest.mark.parametrize("path", ["..\\bad.tfvars", "C:/bad.tfvars", "bad\nfile.tfvars"])
def test_variable_file_paths_rejected_at_boundary(console, path):
    client, _, _ = console
    [candidate] = discover(client)
    result = action(client, candidate, "approve", json={**BINDING, "revision": REVISION, "variable_files": [path]})
    assert result.status_code == 422
    assert result.json()["detail"][0]["loc"][:2] == ["body", "variable_files"]


def test_unread_configuration_blocks_compatibility():
    source = RepoTree(repo=REPO, branch="main", revision=REVISION, files=frozenset({"main.tf"}), reader=lambda _: (_ for _ in ()).throw(FileNotFoundError()))
    [found] = discover_repo(source)
    assert found.compatibility.overall_status == "blocked"
    rule = next(rule for rule in found.compatibility.rules if rule.rule_id == "DISCOVERY_CONTENT_UNAVAILABLE")
    assert rule.locations[0].path == "main.tf"
    assert not any(found.compatibility.capabilities.values())


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/onboarding/prerequisites"),
    ("GET", "/api/onboarding/targets"),
    ("POST", "/api/onboarding/check-revisions"),
    ("POST", "/api/onboarding/targets/verify-all"),
    ("PUT", "/api/onboarding/targets/missing/binding"),
    ("POST", "/api/onboarding/targets/missing/rebind"),
    ("POST", "/api/onboarding/targets/missing/archive"),
    ("POST", "/api/onboarding/targets/missing/unarchive"),
])
def test_onboarding_endpoints_require_authentication(tmp_path, method, path):
    from app.main import create_app

    settings = Settings(_env_file=None, api_token="required", database_url=f"sqlite:///{tmp_path / 'auth.db'}")
    with TestClient(create_app(settings)) as client:
        response = client.request(method, path, json={})
    assert response.status_code == 401


def test_discovery_fetches_variable_files_and_templates_for_compatibility():
    # Regression: remote discovery skipped .tfvars, so a binding with var_files reported
    # TF_EXECUTION_POLICY on a perfectly valid prod.tfvars because the file could not be read.
    fetch = onboarding._should_fetch_for_discovery
    assert fetch("envs/prod/prod.tfvars")
    assert fetch("envs/prod/prod.tfvars.json")
    assert fetch("envs/prod/templates/user_data.tftpl")
    assert fetch("package-lock.json")
    assert fetch("apps/cdk/package-lock.json")
    assert not fetch(".github/workflows/x.tfvars")


def test_missing_lockfile_with_version_ranges_warns_instead_of_blocking():
    files = {
        "infra/main.tf": STATE.replace("terraform {", 'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws", version = "~> 5.80" }\n  }', 1),
    }
    [found] = [d for d in discover_repo(tree(files)) if d.unit.engine == "terraform"]
    rule = next(r for r in found.compatibility.rules if r.rule_id == "TF_PROVIDERS_PINNED")
    assert rule.status == "warn"
    assert rule.message == "No committed lockfile. Ballast pins providers at Verify access."
    assert found.compatibility.overall_status != "blocked"


def test_onboarding_advisory_accepts_fenced_json():
    from app.services.onboarding_ai import _parse_notes

    assert _parse_notes('{"envs/prod": "note"}') == {"envs/prod": "note"}
    assert _parse_notes('```json\n{"envs/prod": "note"}\n```') == {"envs/prod": "note"}
    assert _parse_notes('```\n{"a": "b"}\n```') == {"a": "b"}


def test_every_job_that_runs_the_runner_installs_its_imports_first():
    # Regression: central_runner imports ballast_adapters.blast_radius -> _cfn_inputs -> yaml for every engine, but the
    # parser requirements were installed only for CloudFormation-family engines, so Terraform verification crashed.
    import yaml as _yaml

    root = Path(__file__).resolve().parents[3] / ".github" / "workflows"
    for path in sorted(root.glob("*.yml")):
        document = _yaml.safe_load(path.read_text(encoding="utf-8"))
        for job_id, job in (document.get("jobs") or {}).items():
            steps = job.get("steps") or []
            install_index = None
            for index, step in enumerate(steps):
                run = str(step.get("run") or "")
                if "cloudformation-ci-requirements.txt" in run:
                    assert "if" not in step, f"{path.name}:{job_id} installs the runner imports conditionally"
                    install_index = index if install_index is None else install_index
                if "central_runner.py" in run or "verify_target.py" in run:
                    assert install_index is not None and install_index < index, (
                        f"{path.name}:{job_id} runs the runner before installing cloudformation-ci-requirements.txt"
                    )


def finished_run(nonce):
    return [{"event": "workflow_dispatch", "display_title": f"Verify Ballast target {nonce}", "head_branch": "main", "id": 10,
             "html_url": "https://github.com/example/worker/actions/runs/10", "status": "completed", "conclusion": "success"}]


def verifying_target(client, monkeypatch):
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    dispatch = AsyncMock()
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    nonce = action(client, target, "verify").json()["verification_id"]
    receipt = {"verification_id": nonce, "target": json.loads(dispatch.call_args.args[1]["target"]),
               "actual_account_id": BINDING["account_id"], "state_lineage": "lineage"}
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", AsyncMock(return_value=finished_run(nonce)))
    monkeypatch.setattr(GitHubClient, "list_run_artifacts", AsyncMock(return_value=[{"id": 5, "name": f"target-verification-{nonce}"}]))
    monkeypatch.setattr(GitHubClient, "download_artifact_files", AsyncMock(return_value={"verification.json": receipt}))
    return target


def test_watcher_binds_a_finished_verify_run_without_any_request(console, monkeypatch):
    import asyncio
    client, store, _ = console
    target = verifying_target(client, monkeypatch)
    assert store.get_target(target["id"])["status"] == "verifying"
    settings = Settings(_env_file=None, api_token="token", github_repo="example/worker", github_token="gh-token",
                        github_default_branch="main", dry_run_github=False)

    async def run():
        task = asyncio.create_task(onboarding_verification.VerificationReconciler(settings, store).watch(interval=0.01))
        for _ in range(200):
            await asyncio.sleep(0.01)
            if store.get_target(target["id"])["status"] == "verified":
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert store.get_target(target["id"])["status"] == "verified"
    assert store.list_verified_targets()[0]["state_lineage"] == "lineage"


def test_watcher_survives_github_failures_and_keeps_polling(console, monkeypatch):
    import asyncio
    client, store, _ = console
    target = verifying_target(client, monkeypatch)
    listing = AsyncMock(side_effect=[httpx.ConnectError("down"), finished_run(store.get_target(target["id"])["verification_id"])])
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", listing)
    settings = Settings(_env_file=None, api_token="token", github_repo="example/worker", github_token="gh-token",
                        github_default_branch="main", dry_run_github=False)

    async def run():
        task = asyncio.create_task(onboarding_verification.VerificationReconciler(settings, store).watch(interval=0.01))
        for _ in range(300):
            await asyncio.sleep(0.01)
            if store.get_target(target["id"])["status"] == "verified":
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert listing.await_count >= 2 and store.get_target(target["id"])["status"] == "verified"


def test_the_app_starts_the_verify_watcher(tmp_path, monkeypatch):
    from app.main import create_app
    started = []

    async def fake_watch(self, interval=15.0):
        started.append(self)

    monkeypatch.setattr(onboarding_verification.VerificationReconciler, "watch", fake_watch)
    with TestClient(create_app(Settings(_env_file=None, api_token="t", database_url=f"sqlite:///{tmp_path / 'app.db'}"))):
        pass
    assert len(started) == 1


def moved_root(inventory, *, changed):
    """Head moves from REVISION to NEXT. Pinned reads return each revision's files."""
    edited = STATE + ("\n# edited\n" if changed else "")

    async def read(settings, repo, branch, *, fetch_contents=True, pinned_revision=None):
        files = {"main.tf": edited if pinned_revision == NEXT else STATE, ".github/workflows/ballast-verify.yml": "x" if pinned_revision == NEXT else "y"}
        return 42, pinned_revision or NEXT, set(files), files

    inventory.side_effect = read


def test_reapproving_a_consumed_candidate_after_the_head_moved_refreshes_discovery_itself(console):
    client, store, inventory = console
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    assert store.get_target(candidate["id"])["status"] == "superseded"
    # Before the fix this was HTTP 409 "Select the current discovery candidate before approving."
    moved_root(inventory, changed=False)
    result = action(client, candidate, "approve", json={**BINDING, "revision": REVISION})
    assert result.status_code == 200, result.text
    assert result.json()["id"] == target["id"] and result.json()["revision"] == NEXT and result.json()["status"] == "approved"
    assert store.get_target(target["id"])["revision"] == NEXT


def test_reapproval_refuses_when_the_deployment_unit_changed_and_says_why(console):
    client, store, inventory = console
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    moved_root(inventory, changed=True)
    result = action(client, candidate, "approve", json={**BINDING, "revision": REVISION})
    assert result.status_code == 409
    assert result.json()["detail"]["code"] == "root_changed" and "changed between" in result.json()["detail"]["message"]
    assert store.get_target(target["id"])["revision"] == REVISION


def test_reapproval_without_a_moved_head_points_to_the_binding_edit(console):
    client, store, _ = console
    [candidate] = discover(client)
    target = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    result = action(client, candidate, "approve", json={**BINDING, "revision": REVISION})
    assert result.status_code == 409
    assert "branch has not moved" in result.json()["detail"] and f"/targets/{target['id']}/binding" in result.json()["detail"]

