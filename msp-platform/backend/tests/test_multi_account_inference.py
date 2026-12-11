"""Account proposals never adopt repository execution roles or activate bindings."""
import asyncio

import pytest

from msp_adapters import discover_repo
from msp_adapters.account_inference import infer_accounts
from msp_adapters.ci_inference import Hint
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
    assert "repo-admin" not in str(result)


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


@pytest.mark.parametrize("hub,prefix,expected", [(A, "msp-", "ci-plan-readonly"), (B, "team-", "member-plan")])
def test_derived_roles(monkeypatch, hub, prefix, expected):
    monkeypatch.setenv("MSP_HUB_ACCOUNT_ID", hub)
    monkeypatch.setenv("MSP_ROLE_PREFIX", prefix)
    record = {"account_id": A, "state_account_id": C, "prefill": {"provider_roles": {"aws": {"account_id": A}, "aws.shared": {"account_id": B}}}}
    _derive_candidate_roles(record)
    assert record["plan_role_arn"] == f"arn:aws:iam::{A}:role/{prefix}{expected}"
    assert record["state_role_arn"] == f"arn:aws:iam::{C}:role/{prefix}state-reader"
    assert record["state_apply_role_arn"] == f"arn:aws:iam::{C}:role/{prefix}state-writer"
    assert record["engine_config"]["provider_roles"]["aws.shared"]["plan_role_arn"].startswith(f"arn:aws:iam::{B}:")
    assert record["provenance"]["plan_role_arn"]["source"] == "derived from standard role names"


def test_single_account_has_no_additional_roles(monkeypatch):
    monkeypatch.delenv("MSP_HUB_ACCOUNT_ID", raising=False)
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
