"""Account proposals never adopt repository execution roles or activate bindings."""
import asyncio

import pytest

from ballast_adapters import discover_repo
from ballast_adapters.account_inference import infer_accounts
from ballast_adapters.ci_inference import Hint
from app.services.github_client import GitHubClient
from app.services.onboarding import _derive_candidate_roles
from test_onboarding import BINDING, REVISION, STATE, REPO, action, console, discover, tree

A = "123456789012"
B = "222222222222"
C = "333333333333"


@pytest.mark.parametrize("body,extra", [
    ('provider "aws" { allowed_account_ids = ["123456789012"] }', {}),
    ('provider "aws" { assume_role { role_arn = "arn:aws:iam::123456789012:role/deploy" } }', {}),
    ('provider "aws" { allowed_account_ids = [var.account_id] }', {"terraform.tfvars": 'account_id = "123456789012"'}),
    ('variable "account_id" { default = "123456789012" }', {}),
    ('', {"terraform.tfvars": 'account_id = "123456789012"'}),
])
def test_account_sources(body, extra):
    result = infer_accounts(tree({"main.tf": body, **extra}), ".", {})
    assert result["account_id"].value == A
    assert not result["account_id"].needs_input
    assert "provider_roles" not in result


def test_conflicting_hints_need_input():
    fields = {"ci_role_arn": Hint(f"arn:aws:iam::{A}:role/deploy", "ci.yml")}
    result = infer_accounts(tree({"main.tf": f'provider "aws" {{ allowed_account_ids = ["{B}"] }}'}), ".", fields)
    assert result["account_id"].needs_input
    assert "ci.yml" in result["account_id"].source
    assert "main.tf" in result["account_id"].source


def test_provider_accounts_resolve_variables_and_do_not_copy_roles():
    files = {"main.tf": f'''variable "shared_account_id" {{ default = "{B}" }}
provider "aws" {{ allowed_account_ids = ["{A}"] }}
provider "aws" {{ alias = "shared"
 assume_role {{ role_arn = "arn:aws:iam::${{var.shared_account_id}}:role/repo-admin" }} }}
'''}
    result = infer_accounts(tree(files), ".", {})
    assert result["provider_roles"].value == {"aws": {"account_id": A}, "aws.shared": {"account_id": B}}
    assert 'repo-admin' not in str(result['provider_roles'])
    assert result['provider_apply_roles'].value == {'aws.shared': f'arn:aws:iam::{B}:role/repo-admin'}


@pytest.mark.parametrize("backend,files", [
    (f'role_arn = "arn:aws:iam::{C}:role/state"', {}),
    (f'assume_role = {{role_arn = "arn:aws:iam::{C}:role/state"}}', {}),
    ('', {"state.tfbackend": f'region = "eu-west-1"\nbucket = "state-{C}"'}),
    (f'bucket = "state-{C}"', {}),
])
def test_state_sources(backend, files):
    body = STATE.replace('    bucket = "example-state"', backend).replace('    region = "us-east-1"', '    region = "eu-west-1"')
    [unit] = discover_repo(tree({"main.tf": body, **files}))
    assert unit.unit.prefill["state_account_id"] == C
    assert unit.unit.prefill["state_region"] == "eu-west-1"


@pytest.mark.parametrize("hub,prefix,expected", [(A, "ballast-", "ci-plan-readonly"), (B, "team-", "member-plan")])
def test_derived_roles(monkeypatch, hub, prefix, expected):
    monkeypatch.setenv("BALLAST_HUB_ACCOUNT_ID", hub)
    monkeypatch.setenv("BALLAST_ROLE_PREFIX", prefix)
    record = {"account_id": A, "state_account_id": C, "prefill": {"provider_roles": {"aws": {"account_id": A}, "aws.shared": {"account_id": B}}}}
    _derive_candidate_roles(record)
    assert record["plan_role_arn"] == f"arn:aws:iam::{A}:role/{prefix}{expected}"
    assert record["state_role_arn"] == f"arn:aws:iam::{C}:role/{prefix}state-reader"
    assert "state_apply_role_arn" not in record
    assert "apply_role_arn" not in record
    assert record["engine_config"]["provider_roles"]["aws.shared"]["plan_role_arn"].startswith(f"arn:aws:iam::{B}:")
    assert record["provenance"]["plan_role_arn"]["source"] == "derived from standard role names"


def test_single_account_has_no_additional_roles(monkeypatch):
    monkeypatch.delenv("BALLAST_HUB_ACCOUNT_ID", raising=False)
    record = {"account_id": A, "state_account_id": A, "prefill": {}}
    _derive_candidate_roles(record)
    assert "state_role_arn" not in record
    assert "engine_config" not in record


def test_verify_all_starts_once_in_parallel_and_skips_verifying(console, monkeypatch):
    client, store, _ = console
    [candidate] = discover(client)
    approved = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    second = {**approved, "id": "second", "status": "verification_failed"}
    third = {**approved, "id": "third", "status": "verifying", "verification_id": "existing"}
    foreign = {**approved, "id": "foreign", "repo": "other/repo"}
    store.insert_targets([second, third, foreign])
    starts = []
    async def dispatch(self, *args):
        starts.append(args)
        await asyncio.sleep(0)
        assert len(starts) == 2
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    response = client.post("/api/onboarding/targets/verify-all", json={"repo": REPO})
    assert response.status_code == 200, response.text
    assert len(starts) == 2
    assert {r["id"] for r in response.json()} == {approved["id"], "second", "third"}
    assert all(r["status"] == "verifying" for r in response.json())
    assert store.get_target("third")["verification_id"] == "existing"
    client.post("/api/onboarding/targets/verify-all", json={"repo": REPO})
    assert len(starts) == 2

@pytest.mark.parametrize("option", [
    "-backend-config=role_arn=arn:aws:iam::333333333333:role/repo-state",
    "-backend-config=assume_role.role_arn=arn:aws:iam::333333333333:role/repo-state",
    "-backend-config=state.tfbackend",
])
def test_ci_backend_options(option):
    files = {
        "main.tf": STATE,
        "state.tfbackend": f'role_arn = "arn:aws:iam::{C}:role/repo-state"',
        ".github/workflows/deploy.yml": f'''jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::{A}:role/repo-admin
          aws-region: us-east-1
      - run: terraform init {option} -backend-config=region=eu-west-1
      - run: terraform plan
''',
    }
    if option != "-backend-config=state.tfbackend":
        files.pop("state.tfbackend")
    [unit] = discover_repo(tree(files))
    assert unit.unit.prefill["account_id"] == A
    assert unit.unit.prefill["state_account_id"] == C
    assert unit.unit.prefill["state_region"] == "eu-west-1"


def test_conflicting_bucket_and_state_role_need_input():
    result = infer_accounts(tree({}), ".", {
        "state_bucket": Hint(f"state-{B}", "backend.tf"),
        "state_account_id": Hint(C, "ci.yml"),
    })
    assert result["state_account_id"].needs_input


def test_alias_only_provider_infers_account():
    result = infer_accounts(tree({"main.tf": f'provider "awscc" {{ alias = "only"\n allowed_account_ids = ["{A}"] }}'}), ".", {})
    assert result["account_id"].value == A


def test_bulk_start_errors_are_per_target(console, monkeypatch):
    from app.services.github_client import GitHubError
    client, store, _ = console
    [candidate] = discover(client)
    approved = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    store.insert_targets([{**approved, "id": "second"}])
    async def dispatch(self, workflow, inputs, branch):
        if store.get_target(approved["id"])["verification_id"] == inputs["verification_id"]:
            raise GitHubError("rejected", status_code=403)
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    response = client.post("/api/onboarding/targets/verify-all", json={"repo": REPO})
    assert response.status_code == 200, response.text
    assert {item["status"] for item in response.json()} == {"verification_failed", "verifying"}


def test_json_provider_configurations():
    import json
    doc = {"variable": {"account_id": {"default": A}}, "provider": {"aws": [
        {"allowed_account_ids": ["${var.account_id}"]},
        {"alias": "shared", "assume_role": {"role_arn": f"arn:aws:iam::{B}:role/repo-admin"}},
    ]}}
    result = infer_accounts(tree({"main.tf.json": json.dumps(doc)}), ".", {})
    assert result["account_id"].value == A
    assert set(result["provider_roles"].value) == {"aws", "aws.shared"}


def test_providers_without_role_use_primary_account():
    files = {"main.tf": f'provider "aws" {{}}\nprovider "aws" {{ alias = "shared"\n allowed_account_ids = ["{B}"] }}'}
    fields = {"ci_role_arn": Hint(f"arn:aws:iam::{A}:role/deploy", "ci.yml")}
    result = infer_accounts(tree(files), ".", fields)
    assert result["provider_roles"].value["aws"]["account_id"] == A
    files["main.tf"] = files["main.tf"].replace(B, A)
    assert "provider_roles" not in infer_accounts(tree(files), ".", fields)


def test_bucket_digits_are_unconfirmed_and_propose_no_state_roles(console):
    files = {"main.tf": STATE.replace('example-state', 'acme-tfstate-202401011234') +
             f'\nprovider "aws" {{ allowed_account_ids = ["{A}"] }}'}
    client, _, inventory = console
    inventory.return_value = (42, REVISION, set(files), files)
    [candidate] = discover(client)
    assert candidate["provenance"]["state_account_id"]["needs_input"]
    assert not candidate.get("state_role_arn")
    assert not candidate.get("state_apply_role_arn")
    result = infer_accounts(tree(files), ".", {"state_bucket": Hint("acme-tfstate-202401011234", "main.tf")})
    assert result["state_account_id"].needs_input
    record = {"account_id": A, "state_account_id": result["state_account_id"].value,
              "prefill": {}, "provenance": {"state_account_id": result["state_account_id"].provenance()}}
    _derive_candidate_roles(record)
    assert "state_role_arn" not in record
    assert "state_apply_role_arn" not in record
    assert result["state_account_id"].source == "account in bucket name (main.tf)"


@pytest.mark.parametrize("files,fields,label", [
    ({"versions.tf": f'provider "aws" {{ allowed_account_ids = ["{A}"] }}'}, {}, "provider allowed_account_ids (versions.tf)"),
    ({"prod.tfvars": f'account_id = "{A}"'}, {"var_files": Hint(["prod.tfvars"], "ci")}, "tfvars value (prod.tfvars)"),
    ({}, {"ci_role_arn": Hint(f"arn:aws:iam::{A}:role/deploy", ".github/workflows/deploy.yml")}, "CI role ARN (.github/workflows/deploy.yml)"),
])
def test_account_origin_labels(files, fields, label):
    assert label in infer_accounts(tree(files), ".", fields)["account_id"].source


def test_verify_all_limits_dispatches_and_persists_unexpected_failures(console, monkeypatch):
    client, store, _ = console
    [candidate] = discover(client)
    approved = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    store.insert_targets([{**approved, "id": f"target-{i}"} for i in range(9)])
    active = peak = 0
    async def dispatch(self, workflow, inputs, branch):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(.01)
        active -= 1
        if inputs["verification_id"] == store.get_target(approved["id"])["verification_id"]:
            raise RuntimeError("secret error details")
    monkeypatch.setattr(GitHubClient, "dispatch_workflow", dispatch)
    result = client.post("/api/onboarding/targets/verify-all", json={"repo": REPO})
    assert result.status_code == 200
    assert peak == 4
    failed = next(t for t in result.json() if t["id"] == approved["id"])
    assert failed["status"] == "verification_failed"
    assert "secret" not in failed["verification_message"]
    assert store.get_target(approved["id"])["verification_message"] == failed["verification_message"]
    assert sum(t["status"] == "verifying" for t in result.json()) == 9


def test_repository_refresh_lists_runs_once_and_preserves_other_repositories(console, monkeypatch):
    import time
    from unittest.mock import AsyncMock
    client, store, _ = console
    records = [{"id": str(i), "repo": REPO, "status": "verifying", "verification_id": str(i),
                "verification_started": time.time()} for i in range(6)]
    store.insert_targets(records + [{**records[0], "id": "foreign", "repo": "other/repo"}])
    runs = AsyncMock(return_value=[{"id": i, "event": "workflow_dispatch", "display_title": f"Verify Ballast target {i}",
                                  "head_branch": "main", "html_url": f"https://example/{i}", "status": "completed",
                                  "conclusion": "cancelled"} for i in range(6)])
    monkeypatch.setattr(GitHubClient, "list_workflow_runs", runs)
    result = client.post("/api/onboarding/targets/refresh-repository", json={"repo": REPO})
    assert result.status_code == 200, result.text
    assert len(result.json()) == 6
    assert all(t["status"] == "verification_failed" for t in result.json())
    assert runs.await_count == 1
    assert store.get_target("foreign")["status"] == "verifying"


def test_verify_all_cas_race_reports_already_verifying(console, monkeypatch):
    client, store, _ = console
    [candidate] = discover(client)
    approved = action(client, candidate, "approve", json={**BINDING, "revision": REVISION}).json()
    transition = store.transition_target
    def competing(target_id, expected, changes):
        if changes.get("status") == "verifying":
            transition(target_id, expected, changes)
            return None
        return transition(target_id, expected, changes)
    monkeypatch.setattr(store, "transition_target", competing)
    response = client.post("/api/onboarding/targets/verify-all", json={"repo": REPO})
    assert response.status_code == 200
    assert response.json()[0]["verification_message"] == "Already verifying"


def test_rediscovery_preserves_absent_apply_role(console):
    client, store, inventory = console
    [candidate] = discover(client)
    approved = action(client, candidate, "approve", json={**BINDING, "apply_role_arn": "", "revision": REVISION}).json()
    inventory.return_value = (42, "b" * 40, {"main.tf"}, {"main.tf": STATE})
    [rediscovered] = discover(client)
    assert rediscovered["carried_from"] == approved["id"]
    assert not rediscovered.get("apply_role_arn")
