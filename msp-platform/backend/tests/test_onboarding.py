"""Onboarding discovery, deployment bindings, and verification receipt contracts."""

import json
import time
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from msp_adapters import DetectedUnit, RepoTree, discover_repo
from msp_adapters import detection, registry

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
    "plan_role_arn": "arn:aws:iam::123456789012:role/msp-plan",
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
    assert set(units) == {
        ("terraform", "tf", "default"), ("terraform", "provider", "default"),
        ("opentofu", "tofu", "default"), ("terragrunt", "tg/leaf", "default"),
        ("terragrunt", "tg/inherited", "default"), ("sam", "sam", "dev"), ("sam", "sam", "prod"),
        ("cloudformation", "cf/stack.json", "default"), ("cloudformation", "cf/stack.yaml", "default"),
        ("cdk", "cdk", "web"), ("pulumi", "pulumi", "prod"),
    }
    tf = units["terraform", "tf", "default"]
    assert tf.unit.prefill["state_locator"] == "s3://example-state/infra.tfstate"
    assert tf.unit.prefill["workspace_key_prefix"] == "workspaces"
    assert tf.unit.prefill["backend_region"] == "us-east-1"
    assert tf.unit.prefill["provider_region"] == "us-west-2"
    assert tf.unit.prefill["engine_version"] == "1.11.0"
    assert not {"account_id", "plan_role_arn", "apply_role_arn"} & tf.unit.prefill.keys()
    assert tf.compatibility.overall_status == "compatible"
    assert units["terraform", "provider", "default"].unit.prefill["region"] == "eu-west-1"
    assert units["pulumi", "pulumi", "prod"].unit.prefill["region"] == "eu-west-1"
    assert units["opentofu", "tofu", "default"].unit.prefill["engine_version"] == "1.9.0"
    for found in units.values():
        if found.unit.engine != "terraform":
            assert not found.supported
            assert found.compatibility.overall_status == "blocked"
            assert found.compatibility.rules[0].rule_id == "ENGINE_NOT_ENABLED"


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
    app.include_router(onboarding_prerequisites.router(settings))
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


def test_blocked_and_unsupported_candidates_are_read_only(console):
    client, store, inventory = console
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
        "event": "workflow_dispatch", "display_title": f"Verify MSP target {nonce}",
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
    target = {"id": "test", "status": "verifying", "verification_id": "attempt", "verification_started": time.time()}
    store.insert_targets([target])
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", AsyncMock(return_value=[{
        "event": "workflow_dispatch", "display_title": "Verify MSP target attempt",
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
            payload["variables"] = [{"name": "MSP_APPROVED_PLAN_ROLES", "value": "private-role-arn"}]
        return httpx.Response(200, json=payload, request=httpx.Request("GET", f"https://api.github.com{route}"))

    monkeypatch.setattr(httpx.AsyncClient, "get", github_get)
    result = client.get("/api/onboarding/prerequisites")
    assert result.json()["ready"] is True
    assert len(result.json()["checks"]) == 4
    assert "private-role-arn" not in result.text


def test_runner_writes_sanitized_failure_receipt(tmp_path, monkeypatch):
    import sys

    scripts = Path(__file__).resolve().parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    import verify_target

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("MSP_VERIFICATION_ID", "attempt")
    monkeypatch.setattr(sys, "argv", ["verify_target.py", "verify"])

    def fail(*_):
        raise ValueError("Expected existing managed resources: secret detail")

    monkeypatch.setattr(verify_target, "_run", fail)
    with pytest.raises(ValueError):
        verify_target.main()
    payload = json.loads((tmp_path / "msp-verification-result" / "failure.json").read_text())
    assert payload == {"verification_id": "attempt", "code": "empty_state"}
