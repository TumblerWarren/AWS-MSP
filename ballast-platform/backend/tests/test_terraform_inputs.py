import json
import subprocess
import os
from textwrap import dedent

import pytest

from app.agents.patcher_targets import edit_plan_files
from app.agents.patcher_workspace import _File, apply_workspace_changes, prepare_adoption, validate_edit_paths
from app.agents.terraform_inputs import InputResolver


def approval(address, path, intended, live):
    return {"address": address, "path": path, "intended": intended, "live": live}


def test_exact_json_and_hcl_locations():
    files = {"main.tf": b'variable "tags" {}\nresource "terraform_data" "x" { input = var.tags }\n',
             "prod.tfvars.json": b'{"tags": {"a.b/~": "old"}}'}
    target = approval("terraform_data.x", ["input", "a.b/~"], "old", "new")
    row, = InputResolver(files, ".", ["prod.tfvars.json"]).plan([target])
    assert row["resolution"] == "literal"
    assert row["edits"][0]["json_pointer"] == "/tags/a.b~1~0"
    site = row["trace"][0]
    assert files["main.tf"].decode()[site["start_offset"]:site["end_offset"]] == "input = var.tags"


def test_crlf_locations_and_effective_default_validation():
    from app.agents.patcher_targets import effective_adoption_errors, literal_adoption_errors
    source = b'\r\nvariable "value" { default = "old" }\r\nresource "terraform_data" "x" { input = var.value }\r\n'
    target = approval("terraform_data.x", ["input"], "old", "new")
    before = InputResolver({"main.tf": source}, ".", [])
    row, = before.plan([target])
    site = row["edits"][0]
    assert source.decode()[site["start_offset"]:site["end_offset"]] == 'default = "old"'
    assert effective_adoption_errors(before, before, [target])
    after = InputResolver({"main.tf": source.replace(b'"old"', b'"new"')}, ".", [])
    assert not effective_adoption_errors(before, after, [target])
    literal = source.replace(b'input = var.value', b'input = "old"')
    assert "Configured literal does not match" in literal_adoption_errors({"main.tf": literal}, ".", [target])[0]


@pytest.mark.skipif(not os.environ.get("BALLAST_TEST_TERRAFORM"), reason="Set BALLAST_TEST_TERRAFORM for offline CLI integration")
def test_offline_plan_preserves_instances_and_module_callers(tmp_path):
    """Execute a representative fake agent patch with Terraform's built-in provider only."""
    cli = os.environ["BALLAST_TEST_TERRAFORM"]
    root = tmp_path / "env"
    module = tmp_path / "module"
    root.mkdir()
    module.mkdir()
    (root / "main.tf").write_text('''
variable "sizes" { default = { api = "small", worker = "medium" } }
resource "terraform_data" "keyed" {
  for_each = toset(["api", "worker"])
  input = var.sizes[each.key]
}
resource "terraform_data" "counted" {
  count = 2
  input = "small"
}
module "selected" { source = "../module" }
module "sibling" { source = "../module" }
''')
    (module / "main.tf").write_text('resource "terraform_data" "x" { input = "old" }\n')
    def run(*args):
        result = subprocess.run([cli, f"-chdir={root}", *args], capture_output=True, text=True, timeout=60,
                                env={**os.environ, "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1"})
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout
    run("init", "-backend=false", "-input=false")
    run("apply", "-auto-approve", "-input=false")
    sources = {p.relative_to(tmp_path).as_posix(): p.read_bytes() for p in (root / "main.tf", module / "main.tf")}
    targets = [approval('terraform_data.keyed["api"]', ["input"], "small", "large"),
               approval("terraform_data.counted[1]", ["input"], "small", "large"),
               approval("module.selected.terraform_data.x", ["input"], "old", "new")]
    plan = InputResolver(sources, "env", []).plan(targets)
    assert [row["strategy"] for row in plan] == ["edit_input", "instance_override", "module_input"]
    assert edit_plan_files(plan) == set(sources)
    source = (root / "main.tf").read_text().replace('api = "small"', 'api = "large"')
    source = source.replace('input = "small"', 'input = count.index == 1 ? "large" : "small"')
    source = source.replace('module "selected" { source = "../module" }',
                            'module "selected" {\n source = "../module"\n override = "new"\n}')
    (root / "main.tf").write_text(source)
    (module / "main.tf").write_text('variable "override" { default = "old" }\nresource "terraform_data" "x" { input = var.override }\n')
    run("plan", "-input=false", "-refresh=false", "-out=probe.tfplan")
    changes = json.loads(run("show", "-json", "probe.tfplan"))["resource_changes"]
    changed = {item["address"] for item in changes if item["change"]["actions"] != ["no-op"]}
    assert changed == {target["address"] for target in targets}
    assert {item["change"]["after"]["input"] for item in changes if item["address"] in changed} == {"large", "new"}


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
        "env/prod/defaults.tf": b'variable "database_password" { default = "fixture" }\n',
        "env/prod/registered.tf": b'variable "injected" { default = "fixture" }\n',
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
    ], secret_names=frozenset({"injected"}))
    before, plan = prepared.files, prepared.plan
    assert prepared.inputs[:2] == ["env/prod/terraform.tfvars", "env/prod/zz.auto.tfvars"]
    assert not {"env/prod/" + name for name in (
        "credentials.tfvars", "unbound.tfvars", "opaque.tfvars", "terraform.tfstate",
        "defaults.tf", "registered.tf",
        ".terraform/manifest.json", ".aws/credentials", "renamed.json",
    )} & before.keys()
    assert "modules/network/leaf/main.tf" in before
    allowed = edit_plan_files(plan)
    after = {**before, "env/prod/prod.tfvars": _File(0o644, b'size = "larger"\n')}
    # Out-of-plan edits are a review item under the repository trust model, not a transfer block.
    assert "Changed files outside the Terraform edit plan: env/stage/network.tf" in validate_edit_paths(
        ["env/prod/prod.tfvars", "env/stage/network.tf"], "env/prod", allowed_files=allowed,
    )["errors"]
    module_file = "modules/network/leaf/main.tf"
    after[module_file] = _File(0o644, before[module_file].content.replace(
        b"enable_dns_support = true", b"enable_dns_support = var.enable_dns_support",
    ) + b'\nvariable "enable_dns_support" { default = true }\n')
    diff, changed = apply_workspace_changes(tmp_path, "env/prod", before, after, allowed_files=allowed)
    assert changed == ["env/prod/prod.tfvars", module_file]
    assert "env/prod/prod.tfvars" in diff and module_file in diff
