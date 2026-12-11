import json
import subprocess
from textwrap import dedent

import pytest

from app.agents.patcher_targets import edit_plan_files
from app.agents.patcher_workspace import _File, apply_workspace_changes, prepare_adoption
from app.agents.terraform_inputs import InputResolver


def approval(address, path, intended, live):
    return {"address": address, "path": path, "intended": intended, "live": live}


@pytest.fixture
def files():
    return {name: dedent(content).lstrip().encode() for name, content in {
        "env/prod/compute.tf": """
            variable "size" {
              default = "small"
            }
            variable "sizes" {
              default = { api = "small", worker = "medium" }
            }
            locals {
              shared = "small"
              forwarding = var.size
            }
            resource "terraform_data" "literal" {
              input = 1
            }
            resource "terraform_data" "from_local" {
              input = local.shared
            }
            resource "terraform_data" "sibling" {
              input = local.shared
            }
            resource "terraform_data" "by_key" {
              for_each = toset(["api", "worker"])
              input = lookup(var.sizes, each.key, "small")
            }
            resource "terraform_data" "counted" {
              count = 2
              input = "small"
            }
            resource "aws_instance" "tags" {
              tags = { "app.example.com" = "old", Team = "platform" }
            }
            module "network" {
              source = "../../modules/network"
              size = local.forwarding
            }
        """,
        "env/stage/network.tf": """
            module "network" {
              source = "../../modules/network"
            }
        """,
        "env/prod/prod.tfvars": 'size = "large"\n',
        "env/prod/terraform.tfvars": 'size = "tiny"\n',
        "env/prod/zz.auto.tfvars": 'size = "medium"\n',
        "modules/network/main.tf": """
            variable "size" {
              default = "small"
            }
            resource "terraform_data" "example" {
              input = var.size
            }
            module "leaf" {
              source = "./leaf"
            }
        """,
        "modules/network/leaf/main.tf": """
            resource "aws_vpc" "this" {
              enable_dns_support = true
            }
            resource "aws_security_group" "this" {
              ingress {
                from_port = 443
                cidr_blocks = ["10.0.0.0/24"]
              }
              ingress {
                from_port = 22
                cidr_blocks = ["10.0.1.0/24"]
              }
            }
        """,
        "env/prod/volumes.tf": """
            resource "aws_instance" "volumes" {
              ebs_block_device {
                device_name = "/dev/sdf"
                volume_size = 8
              }
              ebs_block_device {
                device_name = "/dev/sdg"
                volume_size = 16
              }
            }
        """,
    }.items()}


def test_literal_default_tfvars_and_module_input(files):
    targets = [
        approval("terraform_data.literal", ["input"], 1, 2),
        approval("module.network.terraform_data.example", ["input"], "large", "bigger"),
    ]
    literal, override = InputResolver(files, "env/prod", [
        "env/prod/terraform.tfvars", "env/prod/zz.auto.tfvars", "env/prod/prod.tfvars",
    ]).plan(targets)
    assert literal["edits"][0]["label"] == "resource.terraform_data.literal.input"
    assert [site["kind"] for site in override["trace"]] == [
        "resource_attribute", "variable", "module_argument", "local", "tfvars",
    ]
    assert override["edits"][0]["file"] == "env/prod/prod.tfvars"
    assert override["edits"][0]["line"] == 1
    default, = InputResolver(files, "env/prod", []).plan(targets[1:])
    assert default["edits"][0]["kind"] == "variable_default"
    assert any("bindings" in entry for entry in default["shared_effects"])
    files["env/prod/compute.tf"] = files["env/prod/compute.tf"].replace(b"size = local.forwarding", b'size = "large"')
    caller, = InputResolver(files, "env/prod", []).plan(targets[1:])
    assert caller["edits"][0]["kind"] == "module_argument"
    assert edit_plan_files([caller]) == {"env/prod/compute.tf"}


def test_shared_local_and_nested_module_input(files):
    shared, module = InputResolver(files, "env/prod", []).plan([
        approval("terraform_data.from_local", ["input"], "small", "large"),
        approval("module.network.module.leaf.aws_vpc.this", ["enable_dns_support"], True, False),
    ])
    assert shared["trace"][-1]["label"] == "local.shared"
    assert any("resource.terraform_data.sibling" in entry for entry in shared["shared_effects"])
    assert shared["strategy"] == "consumer_override"
    assert module["strategy"] == "module_input"
    assert edit_plan_files([module]) == {
        "env/prod/compute.tf", "modules/network/main.tf", "modules/network/leaf/main.tf",
    }
    assert "env/stage/network.tf (module.network)" in module["shared_effects"]


def test_instances_nested_blocks_and_dotted_tag(files):
    https = {"from_port": 443, "cidr_blocks": ["10.0.0.0/24"], "description": ""}
    ssh = {"from_port": 22, "cidr_blocks": ["10.0.1.0/24"], "description": ""}
    row, counted, ingress, ebs, tag = InputResolver(files, "env/prod", []).plan([
        approval('terraform_data.by_key["api"]', ["input"], "small", "large"),
        approval("terraform_data.counted[1]", ["input"], "small", "large"),
        approval("module.network.module.leaf.aws_security_group.this", ["ingress"],
                 [ssh, https], [ssh, {**https, "cidr_blocks": ["10.0.2.0/24"]}]),
        approval("aws_instance.volumes", ["ebs_block_device", "1", "volume_size"], 16, 24),
        approval("aws_instance.tags", ["tags", "app.example.com"], "old", "new"),
    ])
    assert row["edits"][0]["label"] == 'var.sizes.default["api"]'
    assert counted["strategy"] == "instance_override"
    assert ingress["edits"][0]["label"].endswith(".ingress[0]")
    assert not any(".ingress[1]" in edit["label"] for edit in ingress["edits"])
    assert ebs["edits"][0]["label"].endswith(".ebs_block_device[1].volume_size")
    assert tag["edits"][0]["label"].endswith('["app.example.com"]')


def test_computed_or_hidden_input_falls_back_to_consumer(files):
    files["env/prod/compute.tf"] += b'resource "terraform_data" "computed" { input = upper(var.size) }\n'
    hidden, computed = InputResolver(files, "env/prod", ["env/prod/hidden.tfvars"]).plan([
        approval("module.network.terraform_data.example", ["input"], "small", "large"),
        approval("terraform_data.computed", ["input"], "SMALL", "LARGE"),
    ])
    assert hidden["strategy"] == "caller_override"
    assert all(site["kind"] != "variable_default" for site in hidden["trace"])
    assert computed["strategy"] == "consumer_override"


def test_snapshot_and_diff_allow_only_planned_inputs_and_modules(tmp_path, files):
    files.update({
        "env/prod/credentials.tfvars": b'password = "fixture"\n',
        "env/prod/unbound.tfvars": b'size = "unused"\n',
        "env/prod/opaque.tfvars": b'opaque = "fixture"\n',
        "env/prod/sensitive.tf": b'variable "opaque" { sensitive = true }\n',
        "env/prod/terraform.tfstate": b"STATE",
        "env/prod/.terraform/manifest.json": b"STATE",
        "env/prod/.aws/credentials": b"CREDENTIAL",
        "env/prod/renamed.json": json.dumps({"terraform_version": "1", "serial": 1, "lineage": "x"}).encode(),
    })
    for name, value in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(value)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-f", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=fixture", "-c", "user.email=f@example.test",
                    "commit", "-qm", "fixture"], check=True)
    prepared = prepare_adoption(tmp_path, "env/prod", (
        "opaque.tfvars", "credentials.tfvars", "prod.tfvars",
    ), [
        approval("module.network.terraform_data.example", ["input"], "large", "larger"),
        approval("module.network.module.leaf.aws_vpc.this", ["enable_dns_support"], True, False),
    ])
    before, plan = prepared.files, prepared.plan
    assert prepared.inputs[:2] == ["env/prod/terraform.tfvars", "env/prod/zz.auto.tfvars"]
    assert not {"env/prod/" + name for name in (
        "credentials.tfvars", "unbound.tfvars", "opaque.tfvars", "terraform.tfstate",
        ".terraform/manifest.json", ".aws/credentials", "renamed.json",
    )} & before.keys()
    assert "modules/network/leaf/main.tf" in before
    allowed = edit_plan_files(plan)
    after = {**before, "env/prod/prod.tfvars": _File(0o644, b'size = "larger"\n')}
    with pytest.raises(ValueError, match="outside the approved"):
        apply_workspace_changes(tmp_path, "env/prod", before, {
            **after, "env/stage/network.tf": _File(0o644, b"# unrelated change\n"),
        }, allowed_files=allowed)
    module_file = "modules/network/leaf/main.tf"
    after[module_file] = _File(0o644, before[module_file].content.replace(
        b"enable_dns_support = true", b"enable_dns_support = var.enable_dns_support",
    ) + b'\nvariable "enable_dns_support" { default = true }\n')
    diff, changed = apply_workspace_changes(tmp_path, "env/prod", before, after, allowed_files=allowed)
    assert changed == ["env/prod/prod.tfvars", module_file]
    assert "env/prod/prod.tfvars" in diff and module_file in diff
