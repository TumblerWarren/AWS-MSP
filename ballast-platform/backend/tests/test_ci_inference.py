"""Exercise CI inference and the discovery endpoint against repository-only fixtures."""

import json
from pathlib import Path

import pytest

from ballast_adapters import discover_repo
from ballast_adapters.ci_inference import infer_workflows

from app.services import onboarding
from test_onboarding import BINDING, REVISION, console, discover, tree

WORKFLOW = ".github/workflows/deploy.yml"
PARTIAL = '''
terraform {
  backend "s3" {
    key = "shared.tfstate"
    region = "us-east-1"
  }
}
'''


@pytest.fixture
def matrix_repo():
    return {
        WORKFLOW: (Path(__file__).parent / "fixtures" / "ci_inference" / "deploy.yml").read_text(),
        "envs/shared/main.tf": PARTIAL,
        "envs/shared/common.tfvars": "",
        "envs/shared/test.tfvars": "",
        "envs/shared/production.tfvars": "",
    }


def test_matrix_discovers_two_ordered_bindings_and_secret_refs(console, matrix_repo, monkeypatch):
    client, _, inventory = console
    inventory.return_value = (42, REVISION, set(matrix_repo), matrix_repo)
    records = {item["workspace"]: item for item in discover(client)}
    assert set(records) == {"test", "prod"}
    assert len({item["id"] for item in records.values()}) == 2
    for workspace, expected_file in (("test", "test.tfvars"), ("prod", "production.tfvars")):
        record = records[workspace]
        assert record["variable_files"] == ["common.tfvars", expected_file]
        assert record["environment"] == workspace
        assert record["state_locator"] == "s3://ci-state/shared.tfstate"
        assert record["region"] == "us-east-1"
        assert record["terraform_version"] == "1.10.5"
        assert record["account_id"] == "123456789012"
        assert record["prefill"]["ci_role_arn"].endswith(":role/deploy")
        assert record["provenance"]["plan_role_arn"]["source"] == "derived from standard role names"
        assert record["provenance"]["state_bucket"]["source"] == ".github/workflows/deploy.yml:33"
        assert record["provenance"]["state_key"]["source"] == "envs/shared/main.tf"
        proposals = {entry["name"]: entry for entry in record["proposed_secret_vars"]}
        assert proposals["db_password"]["references"] == ["secrets.DB_PASSWORD"]
        assert proposals["literal_example"]["references"] == []
        assert "discard-this" not in json.dumps(record)

    record = records["prod"]
    rejected = client.post(f"/api/onboarding/targets/{record['id']}/approve", json={
        **BINDING, "revision": REVISION, "variable_files": record["variable_files"],
    })
    assert rejected.status_code == 422
    assert "TF_VAR_db_password" in rejected.text
    assert {item["id"] for item in discover(client)} == {item["id"] for item in records.values()}
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/app/")
    mappings = [{"name": "db_password", "source": "ssm", "ref": "/app/db-password"}]
    accepted = client.post(f"/api/onboarding/targets/{record['id']}/approve", json={
        **BINDING, "revision": REVISION, "state_locator": record["state_locator"],
        "variable_files": record["variable_files"], "engine_config": {"secret_vars": mappings},
    })
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["engine_config"]["secret_vars"] == mappings


def test_reusable_workflow_resolves_inputs_and_backend_file():
    source = tree({
        ".github/workflows/reuse.yml": """
on: push
jobs:
  deploy:
    uses: ./.github/workflows/run.yml
    with:
      root: envs/tofu
      workspace: stage
    secrets:
      token: ${{ secrets.TOFU_TOKEN }}
""",
        ".github/workflows/run.yml": """
on:
  workflow_call:
    inputs:
      root:
        type: string
      workspace:
        type: string
      cli_version:
        default: 1.11.1
        type: string
jobs:
  stage:
    steps:
      - uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: ${{ inputs.cli_version }}
      - run: |
          tofu -chdir="${{ inputs.root }}" init -backend-config=../../configs/stage.tfbackend
          tofu -chdir="${{ inputs.root }}" workspace select "${{ inputs.workspace }}" || tofu -chdir="${{ inputs.root }}" workspace new "${{ inputs.workspace }}"
          tofu -chdir="${{ inputs.root }}" plan -var-file=stage.tfvars
        env:
          TF_VAR_token: ${{ secrets.token }}
          TF_VAR_attempt: ${{ vars.TOFU_ATTEMPT }}
""",
        "configs/stage.tfbackend": '''
bucket = "stage-state"
key = "tofu.tfstate"
region = "eu-west-1"
workspace_key_prefix = "stages"
access_key = "discard-this-backend-credential"
''',
        "envs/tofu/main.tofu": 'terraform { backend "s3" {} }',
        "envs/tofu/stage.tfvars": "",
    })
    [stage] = discover_repo(source)
    assert stage.unit.engine == "opentofu"
    assert stage.unit.path == "envs/tofu"
    assert stage.unit.suggested_workspace == "stage"
    assert stage.unit.prefill["engine_version"] == "1.11.1"
    assert stage.unit.prefill["state_locator"] == "s3://stage-state/tofu.tfstate"
    assert stage.unit.prefill["workspace_key_prefix"] == "stages"
    assert stage.unit.prefill["var_files"] == ["stage.tfvars"]
    assert stage.provenance["state_key"].source == "configs/stage.tfbackend"
    assert stage.tf_vars["token"].references == ("secrets.TOFU_TOKEN",)
    assert stage.tf_vars["attempt"].references == ("vars.TOFU_ATTEMPT",)
    assert all(hint.value is None for hint in stage.tf_vars.values())
    assert "discard-this" not in repr(stage)


def test_atlantis_projects_and_metadata():
    source = tree({
        "atlantis.yaml": """
version: 3
projects:
  - dir: envs/shared
    workspace: staging
    terraform_version: 1.10.4
    workflow: deploy
  - dir: envs/metadata
    workspace: lab
workflows:
  deploy:
    init:
      steps:
        - init:
            extra_args: [-backend-config=bucket=ci-state]
    plan:
      steps:
        - plan:
            extra_args: [-var-file=common.tfvars, -var-file=staging.tfvars]
""",
        "envs/shared/main.tf": PARTIAL,
        "envs/shared/common.tfvars": "",
        "envs/shared/staging.tfvars": "",
        "envs/metadata/main.tf": 'terraform { backend "s3" {} }',
        "envs/metadata/backend.hcl": 'bucket = "metadata-state"\nkey = "lab.tfstate"\nregion = "us-west-2"',
        ".tool-versions": "terraform 1.12.0\n",
    })
    found = {item.unit.suggested_workspace: item for item in discover_repo(source)}
    assert found["staging"].unit.prefill["engine_version"] == "1.10.4"
    assert found["staging"].provenance["workspace"].source == "atlantis.yaml"
    assert found["staging"].unit.prefill["state_locator"] == "s3://ci-state/shared.tfstate"
    assert found["staging"].unit.prefill["var_files"] == ["common.tfvars", "staging.tfvars"]
    assert found["lab"].unit.prefill["state_locator"] == "s3://metadata-state/lab.tfstate"
    assert found["lab"].unit.prefill["engine_version"] == "1.12.0"
    assert found["lab"].provenance["engine_version"].source == ".tool-versions"


def test_unresolved_expressions_are_needs_input_with_safe_references(console, matrix_repo):
    client, _, inventory = console
    matrix_repo[WORKFLOW] = matrix_repo[WORKFLOW].replace(
        "STATE_BUCKET: ci-state", "STATE_BUCKET: ${{ vars.BACKEND_BUCKET }}"
    ).replace(
        "TF_WORKSPACE: ${{ matrix.workspace }}", "TF_WORKSPACE: ${{ inputs.unset }}"
    )
    inventory.return_value = (42, REVISION, set(matrix_repo), matrix_repo)
    records = discover(client)
    assert len(records) == 2
    for record in records:
        assert record["workspace"] == ""
        assert record["provenance"]["workspace"]["needs_input"]
        assert record["provenance"]["state_locator"]["references"] == ["vars.BACKEND_BUCKET"]
        assert record["provenance"]["state_locator"]["needs_input"]
        assert record["prefill"]["state_key"] == "shared.tfstate"
        assert "state_locator" not in record
        assert "inputs.unset" not in json.dumps(record)


def test_same_workspace_different_vars_can_be_approved_and_rebound(console, matrix_repo):
    client, _, inventory = console
    matrix_repo[WORKFLOW] = matrix_repo[WORKFLOW].replace(
        "TF_WORKSPACE: ${{ matrix.workspace }}", "TF_WORKSPACE: shared"
    ).replace("TF_VAR_db_password: ${{ secrets.DB_PASSWORD }}", "TF_VAR_unused: example")
    inventory.return_value = (42, REVISION, set(matrix_repo), matrix_repo)
    candidates = discover(client)
    assert len(candidates) == len({item["environment"] for item in candidates}) == 2
    approvals = []
    for candidate in candidates:
        response = client.post(f"/api/onboarding/targets/{candidate['id']}/approve", json={
            **BINDING, "revision": REVISION,
            **{field: candidate[field] for field in ("environment", "workspace", "state_locator", "variable_files")},
        })
        assert response.status_code == 200, response.text
        approvals.append(response.json())
    assert approvals[0]["id"] != approvals[1]["id"]
    inventory.return_value = (42, "b" * 40, set(matrix_repo), matrix_repo)
    for target in approvals:
        response = client.post(f"/api/onboarding/targets/{target['id']}/rebind")
        assert response.status_code == 200, response.text
        assert response.json()["variable_files"] == target["variable_files"]
        assert response.json()["rebind_target_id"] == target["id"]


def test_compute_security_shape_still_prefills_without_ci():
    source = tree({
        "envs/prod/main.tf": '''
terraform {
  required_version = ">= 1.10"
  backend "s3" {
    key = "msp-iac-compute-security/prod/terraform.tfstate"
    region = "ap-south-1"
    encrypt = true
    use_lockfile = true
  }
}
module "network" { source = "../../modules/network" }
''',
        "envs/prod/prod.tfvars": "",
        "modules/network/main.tf": 'resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }',
        "README.md": "terraform init -backend-config=bucket=example",
    })
    [unit] = discover_repo(source)
    assert unit.unit.path == "envs/prod"
    assert unit.unit.suggested_workspace == "default"
    assert unit.unit.prefill["var_files"] == ["prod.tfvars"]
    assert unit.unit.prefill["region"] == "ap-south-1"
    assert unit.provenance["state_bucket"].needs_input
    assert "engine_version" not in unit.unit.prefill
    assert not unit.inferred_environment


def test_terragrunt_command_and_discovery_inventory_allowlist():
    files = {
        ".github/workflows/tg.yaml": """
jobs:
  deploy:
    steps:
      - run: terragrunt -chdir=live plan -var-file=live.tfvars
        env:
          TF_WORKSPACE: deploy
""",
        "live/live.tfvars": "",
    }
    [hint] = infer_workflows(tree(files))
    assert (hint.engine, hint.root) == ("terragrunt", "live")
    assert hint.fields["workspace"].value == "deploy"
    assert hint.fields["var_files"].value == ["live.tfvars"]
    assert onboarding._should_fetch_for_discovery(".github/workflows/deploy.yml")
    assert onboarding._should_fetch_for_discovery("configs/stage.tfbackend")
    assert not onboarding._should_fetch_for_discovery(".github/actions/build/action.yml")
    assert not onboarding._should_fetch_for_discovery(".github/workflows/archive/deploy.yml")


def test_saved_plan_without_extension_keeps_its_variable_files():
    source = tree({
        WORKFLOW: """
jobs:
  deploy:
    steps:
      - run: |
          terraform plan -var-file=prod.tfvars -out=tfplan
          terraform apply -input=false tfplan
""",
        "main.tf": PARTIAL,
        "prod.tfvars": "",
    })
    plan, apply = list(infer_workflows(source))
    assert plan.fields["var_files"].value == ["prod.tfvars"]
    assert apply.fields["var_files"].value == ["prod.tfvars"]
    assert len(discover_repo(source)) == 1


def test_shell_assignments_are_step_scoped_and_never_expose_tf_vars():
    source = tree({
        WORKFLOW: """
jobs:
  deploy:
    steps:
      - run: |
          export TF_WORKSPACE=prod BUCKET=from-export
          export TF_VAR_password="${{ secrets.DB_PASSWORD }}"
          terraform init -backend-config=bucket=$BUCKET
          terraform plan -var-file=prod.tfvars
      - run: terraform plan
""",
        "main.tf": PARTIAL,
        "prod.tfvars": "",
    })
    prod, default = list(infer_workflows(source))
    assert prod.fields["workspace"].value == "prod"
    assert prod.fields["state_bucket"].value == "from-export"
    assert prod.fields["var_files"].value == ["prod.tfvars"]
    assert prod.tf_vars["password"].value is None
    assert prod.tf_vars["password"].references == ("secrets.DB_PASSWORD",)
    assert default.fields["workspace"].value == "default"
    assert not default.tf_vars


def test_backend_input_file_overrides_hcl_literal():
    [candidate] = discover_repo(tree({
        "main.tf": PARTIAL,
        "prod.tfbackend": 'bucket = "production"\nkey = "actual.tfstate"\nregion = "eu-west-1"',
    }))
    assert candidate.unit.prefill["state_locator"] == "s3://production/actual.tfstate"
    assert candidate.unit.prefill["region"] == "eu-west-1"
    assert candidate.provenance["state_key"].source == "prod.tfbackend"


def test_terragrunt_ci_hints_reach_discovery_and_form(console):
    files = {
        WORKFLOW: """
jobs:
  deploy:
    steps:
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_version: 1.10.5
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
      - run: |
          terragrunt --working-dir live run -- init -backend-config=bucket=ci-state -backend-config=key=live.tfstate
          terragrunt --working-dir live run -- plan
        env:
          TF_VAR_password: ${{ secrets.DB_PASSWORD }}
""",
        "live/terragrunt.hcl": 'terraform { source = "../modules/network" }',
        "modules/network/main.tf": 'resource "aws_vpc" "main" {}',
    }
    candidates = [item for item in discover_repo(tree(files)) if item.unit.engine == "terragrunt"]
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.unit.prefill["state_bucket"] == "ci-state"
    assert candidate.unit.prefill["underlying_version"] == "1.10.5"
    assert candidate.tf_vars["password"].references == ("secrets.DB_PASSWORD",)
    client, _, inventory = console
    inventory.return_value = (42, REVISION, set(files), files)
    record = next(item for item in discover(client) if item["engine"] == "terragrunt")
    assert record["engine_config"]["state_key"] == "live.tfstate"
    assert "ci_role_arn" not in record["engine_config"]
    assert record["provenance"]["terragrunt_version"]["needs_input"]
    assert record["proposed_secret_vars"][0]["references"] == ["secrets.DB_PASSWORD"]


def test_unresolved_tf_var_without_named_reference_requires_mapping(console, matrix_repo):
    client, _, inventory = console
    matrix_repo[WORKFLOW] = matrix_repo[WORKFLOW].replace(
        "${{ secrets.DB_PASSWORD }}", "${{ inputs.password }}"
    )
    inventory.return_value = (42, REVISION, set(matrix_repo), matrix_repo)
    record = discover(client)[0]
    proposal = next(item for item in record["proposed_secret_vars"] if item["name"] == "db_password")
    assert proposal["required"]
    assert proposal["references"] == []
    response = client.post(f"/api/onboarding/targets/{record['id']}/approve", json={
        **BINDING, "revision": REVISION, "variable_files": record["variable_files"],
    })
    assert response.status_code == 422
    assert "TF_VAR_db_password" in response.text


def test_terragrunt_unsupported_ci_inputs_are_not_silently_discarded():
    from fastapi import HTTPException
    for candidate in (
        {"workspace": "prod"},
        {"workspace": "default", "variable_files": ["prod.tfvars"]},
    ):
        with pytest.raises(HTTPException) as raised:
            onboarding._check_proposed_inputs({"engine": "terragrunt", **candidate}, {"engine_config": {}})
        assert raised.value.status_code == 422


@pytest.mark.parametrize("separate", [False, True])
def test_pr_group_requires_separate_ci_unit(separate):
    workflow = """on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
"""
    if separate:
        workflow += """    strategy:
      matrix:
        root: [stacks/orders, stacks/payments]
    steps:
      - run: terraform -chdir=${{ matrix.root }} apply
"""
    else:
        workflow += """    steps:
      - run: |
          terraform -chdir=stacks/orders apply
          terraform -chdir=stacks/payments apply
"""
    candidates = list(infer_workflows(tree({WORKFLOW: workflow})))
    assert len(candidates) == 2
    assert all((c.fields.get("pr_group").value if c.fields.get("pr_group") else "repo") == ("root" if separate else "repo") for c in candidates)



def test_pr_group_default_without_ci_and_dispatch_stack_choices():
    assert not list(infer_workflows(tree({"stacks/orders/main.tf": PARTIAL})))
    workflow = """on:
  workflow_dispatch:
    inputs:
      stack:
        type: choice
        options: [orders, payments]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: terraform -chdir=stacks/${{ inputs.stack }} destroy
"""
    candidates = list(infer_workflows(tree({WORKFLOW: workflow})))
    assert {c.root for c in candidates} == {"stacks/orders", "stacks/payments"}
    assert all(c.fields["pr_group"].value == "root" for c in candidates)
