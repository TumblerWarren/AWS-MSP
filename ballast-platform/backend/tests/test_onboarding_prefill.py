"""Prefilled apply roles and provider accounts need confirmation. Passphrases live under the repository's own path."""
import json
from unittest.mock import AsyncMock

import pytest

from app.services import onboarding
from app.services.github_client import GitHubClient
from test_onboarding import BINDING, REPO, REVISION, STATE, action, console, discover  # noqa: F401  (console is a fixture)

DEPLOY = """name: Deploy
on: workflow_dispatch
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: %s
          aws-region: us-east-1
      - run: terraform init
      - run: terraform apply -auto-approve
"""
LITERAL = "arn:aws:iam::123456789012:role/deploy"


def serve(inventory, files):
    inventory.return_value = (42, REVISION, set(files), files)


def approve(client, candidate, **extra):
    return action(client, candidate, "approve", json={**BINDING, **extra, "revision": REVISION})


def test_apply_role_is_found_in_the_deploy_workflow_but_never_bound_silently(console):  # noqa: F811
    client, store, inventory = console
    serve(inventory, {"main.tf": STATE, ".github/workflows/deploy.yml": DEPLOY % LITERAL})
    [candidate] = discover(client)
    suggestion = candidate["apply_role_suggestion"]
    assert suggestion["value"] == LITERAL and "deploy.yml" in suggestion["source"]
    assert not candidate.get("apply_role_arn")
    # Using the suggestion without confirming it is refused.
    refused = approve(client, candidate, apply_role_arn=LITERAL)
    assert refused.status_code == 422
    assert refused.json()["detail"][0]["loc"] == ["body", "apply_role_arn"] and "Confirm" in refused.json()["detail"][0]["msg"]
    assert store.get_target(candidate["id"])["status"] == "needs_input"
    accepted = approve(client, candidate, apply_role_arn=LITERAL, apply_role_confirmed=True)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["apply_role_arn"] == LITERAL
    assert "apply_role_confirmed" not in accepted.json()


def test_a_different_apply_role_needs_no_confirmation(console):  # noqa: F811
    client, _, inventory = console
    serve(inventory, {"main.tf": STATE, ".github/workflows/deploy.yml": DEPLOY % LITERAL})
    [candidate] = discover(client)
    typed = "arn:aws:iam::123456789012:role/my-own-apply"
    assert approve(client, candidate, apply_role_arn=typed).status_code == 200


def test_a_repository_variable_reference_is_resolved_by_reading_the_variable(console, monkeypatch):  # noqa: F811
    client, _, inventory = console
    reads = AsyncMock(return_value=LITERAL)
    monkeypatch.setattr(GitHubClient, "get_actions_variable", reads)
    serve(inventory, {"main.tf": STATE, ".github/workflows/deploy.yml": DEPLOY % "${{ vars.AWS_ROLE_ARN }}"})
    [candidate] = discover(client)
    reads.assert_awaited_once_with("AWS_ROLE_ARN")
    suggestion = candidate["apply_role_suggestion"]
    assert suggestion["value"] == LITERAL and "repository variable AWS_ROLE_ARN" in suggestion["source"]
    assert approve(client, candidate, apply_role_arn=LITERAL).status_code == 422


def test_secrets_are_never_read_and_odd_variable_values_are_ignored(console, monkeypatch):  # noqa: F811
    client, _, inventory = console
    reads = AsyncMock(return_value="not-an-arn")
    monkeypatch.setattr(GitHubClient, "get_actions_variable", reads)
    serve(inventory, {"main.tf": STATE, ".github/workflows/deploy.yml": DEPLOY % "${{ secrets.AWS_ROLE_ARN }}"})
    [candidate] = discover(client)
    reads.assert_not_awaited()
    assert candidate["apply_role_suggestion"]["value"] == ""
    serve(inventory, {"main.tf": STATE, ".github/workflows/deploy.yml": DEPLOY % "${{ vars.AWS_ROLE_ARN }}"})
    [candidate] = discover(client)
    assert candidate["apply_role_suggestion"]["value"] == ""


PROVIDERS = '''
provider "aws" { region = "us-east-1"
  allowed_account_ids = ["123456789012"] }
provider "aws" {
  alias  = "shared"
  region = "us-east-1"
  assume_role { role_arn = "arn:aws:iam::222222222222:role/shared-deploy" }
}
terraform { backend "s3" { bucket = "example-state"
  key = "infra.tfstate"
  region = "us-east-1" } }
'''


def test_provider_alias_accounts_and_apply_roles_come_from_the_hcl(console):  # noqa: F811
    client, _, inventory = console
    serve(inventory, {"main.tf": PROVIDERS, ".terraform-version": "1.10.5"})
    [candidate] = discover(client)
    assert candidate["prefill"]["provider_roles"]["aws.shared"]["account_id"] == "222222222222"
    assert candidate["prefill"]["provider_roles"]["aws.shared"]["plan_role_arn"] == "arn:aws:iam::222222222222:role/ballast-member-plan"
    found = candidate["provider_apply_role_suggestions"]["aws.shared"]
    assert found["value"] == "arn:aws:iam::222222222222:role/shared-deploy" and "main.tf" in found["source"]
    # The role is only a suggestion. It is not in the binding until confirmed.
    assert "apply_role_arn" not in candidate["engine_config"]["provider_roles"]["aws.shared"] or not candidate["engine_config"]["provider_roles"]["aws.shared"]["apply_role_arn"]
    roles = {"aws": {"account_id": "123456789012", "plan_role_arn": BINDING["plan_role_arn"]},
             "aws.shared": {"account_id": "222222222222", "plan_role_arn": "arn:aws:iam::222222222222:role/ballast-member-plan",
                            "apply_role_arn": found["value"]}}
    body = {"engine_config": {"provider_roles": roles}}
    assert approve(client, candidate, **body).status_code == 422
    assert approve(client, candidate, **body, apply_role_confirmed=True).status_code == 200


# ---- encrypted-state passphrase path --------------------------------------------------------------------------

TOFU = {"tofu/main.tf": STATE, "tofu/.opentofu-version": "1.11.0"}


@pytest.fixture
def tofu_candidate(console, monkeypatch):  # noqa: F811
    client, _, inventory = console
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/ballast/iac-secrets/")
    monkeypatch.setenv("BALLAST_OPENTOFU_IMAGE", "ghcr.io/opentofu/opentofu:1.11.0-minimal@sha256:" + "a" * 64)
    serve(inventory, TOFU)
    candidates = discover(client)
    return client, next(c for c in candidates if c["engine"] == "opentofu")


def test_the_candidate_names_the_passphrase_path_for_its_repository(tofu_candidate):
    _, candidate = tofu_candidate
    assert candidate["passphrase_path_prefix"] == "/ballast/iac-secrets/example/infra/"


@pytest.mark.parametrize("ref", [
    "/ballast/iac-secrets/app-passphrase",
    "/ballast/iac-secrets/other/infra/app-passphrase",
    "/ballast/iac-secrets/example/infra/nested/app-passphrase",
    "/ballast/iac-secrets/example/infra-two/app",
])
def test_a_passphrase_outside_the_repository_path_is_refused_with_the_path_to_use(tofu_candidate, ref):
    client, candidate = tofu_candidate
    result = approve(client, candidate, terraform_version="1.11.0", engine_config={"encryption_passphrase_secret_ref": ref})
    assert result.status_code == 422, result.text
    detail = result.json()["detail"][0]
    assert detail["loc"] == ["body", "encryption_passphrase_secret_ref"]
    assert "/ballast/iac-secrets/example/infra/<name>" in detail["msg"]


def test_a_passphrase_under_the_repository_path_is_accepted(tofu_candidate):
    client, candidate = tofu_candidate
    ref = "/ballast/iac-secrets/example/infra/app-passphrase"
    result = approve(client, candidate, terraform_version="1.11.0", engine_config={"encryption_passphrase_secret_ref": ref})
    assert result.status_code == 200, result.text
    assert result.json()["engine_config"]["encryption_passphrase_secret_ref"] == ref


def test_the_repository_path_is_lowercase(console, monkeypatch):  # noqa: F811
    client, _, inventory = console
    inventory.return_value = (42, REVISION, set(TOFU), TOFU)
    monkeypatch.setattr(onboarding, "iac_secret_prefix", onboarding.iac_secret_prefix)
    [candidate] = [c for c in discover(client) if c["engine"] == "opentofu"]
    assert candidate["passphrase_path_prefix"] == candidate["passphrase_path_prefix"].lower()
    assert json.dumps(candidate)  # serialisable for the UI


def test_provider_roles_without_an_apply_role_can_be_approved(console):  # noqa: F811
    """Restore AWS needs the apply roles, but approval and Verify do not. A blank one must not crash validation."""
    client, _, inventory = console
    serve(inventory, {"main.tf": PROVIDERS, ".terraform-version": "1.10.5"})
    [candidate] = discover(client)
    roles = {"aws": {"account_id": "123456789012", "plan_role_arn": BINDING["plan_role_arn"], "apply_role_arn": ""},
             "aws.shared": {"account_id": "222222222222", "plan_role_arn": "arn:aws:iam::222222222222:role/ballast-member-plan",
                            "apply_role_arn": ""}}
    result = approve(client, candidate, engine_config={"provider_roles": roles})
    assert result.status_code == 200, result.text
