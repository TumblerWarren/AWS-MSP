import json
import subprocess

import pytest

from ballast_adapters.hcl_base import configuration_warnings, copy_config, parse_target
from ballast_policy.gate import evaluate
from ballast_policy.static_check import run_git_static_check


def test_restore_create_requires_a_selected_resource_observed_deleted():
    address = "aws_instance.app"
    change = {"address": address, "type": "aws_instance", "change": {
        "actions": ["create"], "before": None, "after": {"ami": "ami-reviewed"},
    }}
    drift = {"address": address, "type": "aws_instance", "change": {
        "actions": ["delete"], "before": {"id": "i-deleted"}, "after": None,
    }}
    plan = {"resource_changes": [change], "resource_drift": [drift]}
    allowed = evaluate(plan, "restore", [address])
    assert allowed["decision"] == "allow"
    assert any(c["id"] == "RESTORE_RECREATION" for c in allowed["checks"])
    for candidate, scope, check in (
        ({**plan, "resource_drift": []}, [address], "NO_CREATION"),
        (plan, ["aws_instance.other"], "SCOPE"),
        ({"resource_changes": [drift]}, [address], "NO_DELETION"),
    ):
        result = evaluate(candidate, "restore", scope)
        assert result["decision"] == "block"
        assert any(c["id"] == check and c["status"] == "fail" for c in result["checks"])


@pytest.mark.parametrize(("path", "addition", "block"), [
    ("main.tf", 'resource "aws_instance" "b" { provisioner "file" { source = "a"\n destination = "b" } }', "provisioner"),
    ("main.tf", 'data /* inline */ "http" "status" { url = "https://example.test" }', "data source"),
    ("main.tf.json", '{"check":{"new":{"data":{"external":{"tool":{"program":["test"]}}}}}}', "data source"),
    ("main.tf", 'provider "custom" { alias = "secondary" }', "provider"),
    ("main.tf.json", '{"terraform":{"required_providers":{"custom":{"source":"org/custom"}}}}', "required provider"),
    ("main.tf", 'module "new" { source = "../shared" }', "module source"),
    ("main.tf.json", '{"module":{"new":{"source":"org/new/aws"}}}', "module source"),
])
def test_agent_static_gate_rejects_forbidden_additions_outside_the_bound_root(tmp_path, path, addition, block):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), "-c", "user.name=Test", "-c",
                                        "user.email=test@example.test", *args], text=True).strip()

    git("init", "-q")
    config = tmp_path / "existing.tf"
    config.write_text('data "http" "retained" { url = "https://example.test" }\noutput "a" { value = "one" }')
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    config.write_text(config.read_text().replace('"one"', '"two"'))
    (tmp_path / ".terraform.lock.hcl").write_text("# regenerated")
    git("add", ".")
    git("commit", "-qm", "advisory edits")
    review = run_git_static_check(base, "HEAD", allowed_roots=["envs/prod"], repo_dir=tmp_path)
    assert review["errors"] == []
    assert any("lockfile changed" in notice for notice in review["warnings"])
    assert any("outside approved" in notice for notice in review["warnings"])
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / path).write_text(addition)
    git("add", ".")
    git("commit", "-qm", "restricted addition")
    result = run_git_static_check(base, "HEAD", allowed_roots=["envs/prod"], repo_dir=tmp_path)
    assert len(result["errors"]) == 1 and block in result["errors"][0]


def test_projection_copies_root_and_sibling_module_assets_with_checkout_paths(tmp_path):
    source = tmp_path / "source"
    root = source / "envs/prod"
    root.mkdir(parents=True)
    module = source / "modules/custom"
    (module / "assets").mkdir(parents=True)
    (module / "assets/script.txt").write_text("local asset")
    (module / "main.tf").write_text('output "result" { value = file(var.asset) }')
    (root / "extra.yaml").write_text("enabled: true")
    (root / "main.tf.json").write_text(json.dumps({
        "terraform": {"backend": {"s3": {}}},
        "module": {"custom": {"source": "../../modules/custom"}},
        "provider": {"custom": {"configuration": "present"}},
    }))
    target = parse_target({
        "repo": "acme/infra", "root": "envs/prod", "region": "us-east-1", "account_id": "123456789012",
        "state_bucket": "example-state", "state_key": "prod.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })
    projection = tmp_path / "projection"
    copy_config(source, projection, target)
    assert (projection / "envs/prod/extra.yaml").read_text() == "enabled: true"
    assert (projection / "modules/custom/assets/script.txt").read_text() == "local asset"
    notices = configuration_warnings(projection)
    assert any("Unsupported provider" in row["message"] for row in notices)
    assert any("file reads" in row["message"] for row in notices)
