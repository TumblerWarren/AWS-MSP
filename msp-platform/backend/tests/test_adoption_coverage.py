import subprocess

import pytest

from msp_policy.coverage import adoption_coverage


@pytest.fixture
def repo(tmp_path):
    pytest.importorskip("hcl2")

    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()

    git("init", "--quiet")
    git("config", "user.name", "CI test")
    git("config", "user.email", "ci@example.invalid")

    def commit(files):
        for path, contents in files.items():
            target = tmp_path / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if contents is None:
                target.unlink()
            else:
                target.write_text(contents, encoding="utf-8")
        git("add", "--all")
        git("commit", "--quiet", "-m", "fixture")
        return git("rev-parse", "HEAD")

    return tmp_path, commit


def backend(key):
    return f'terraform {{\n  backend "s3" {{\n    key = "{key}/terraform.tfstate"\n  }}\n}}\n'


def module(source):
    return f'module "example" {{\n  source = "{source}"\n}}\n'


def test_private_caller_change_does_not_require_unrelated_workspace(repo):
    root, commit = repo
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        "roots/network/backend.tf": backend("network"),
        "roots/ec2/main.tf": module("../../modules/shared"),
        "roots/network/main.tf": module("../../modules/shared"),
        "modules/shared/main.tf": 'output "label" { value = "shared" }',
    })
    merged = commit({"roots/ec2/import.tf": 'import {\n to = aws_instance.adopted\n id = "i-example"\n}'})
    matrix, allowed = adoption_coverage(
        root, base, merged, ("roots/ec2", "roots/network"), ["roots/ec2/import.tf"],
    )
    assert matrix == [{
        "root_dir": "roots/ec2",
        "state_key": "ec2/terraform.tfstate",
        "workspace_prefix": "env:",
        "private_edits": True,
    }]
    assert allowed == {"roots/ec2"}


def test_shared_module_finds_transitive_base_and_new_consumers(repo):
    root, commit = repo
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        "roots/network/backend.tf": backend("network"),
        "roots/ec2/main.tf": module("../../modules/wrapper"),
        "modules/wrapper/main.tf": module("../shared"),
        "modules/shared/main.tf": 'output "label" { value = "before" }',
    })
    merged = commit({
        "roots/ec2/main.tf": None,
        "roots/network/main.tf": module("../../modules/wrapper"),
        "modules/shared/main.tf": 'output "label" { value = "after" }',
    })
    matrix, allowed = adoption_coverage(
        root, base, merged, ("roots/ec2", "roots/network"),
        ["roots/ec2/main.tf", "roots/network/main.tf", "modules/shared/main.tf"],
    )
    assert [entry["root_dir"] for entry in matrix] == ["roots/ec2", "roots/network"]
    assert all(not entry["private_edits"] for entry in matrix)
    assert allowed == {"roots/ec2", "roots/network", "modules/shared"}


def test_nested_module_edit_requires_manual_coverage(repo):
    root, commit = repo
    path = "roots/ec2/modules/instance/main.tf"
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        "roots/ec2/main.tf": module("./modules/instance"),
        path: 'output "label" { value = "before" }',
    })
    merged = commit({path: 'output "label" { value = "after" }'})
    matrix, _ = adoption_coverage(root, base, merged, ("roots/ec2",), [path])
    assert matrix[0]["private_edits"] is False


def test_hidden_unregistered_consumer_fails_closed(repo):
    root, commit = repo
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        "roots/ec2/main.tf": module("../../modules/shared"),
        ".environments/prod/main.tf": module("../../modules/shared"),
        "modules/shared/main.tf": 'output "label" { value = "before" }',
    })
    path = "modules/shared/main.tf"
    merged = commit({path: 'output "label" { value = "after" }'})
    with pytest.raises(ValueError, match=r"unregistered root: \.environments/prod"):
        adoption_coverage(root, base, merged, ("roots/ec2",), [path])


def test_opaque_file_lookup_cannot_hide_an_affected_consumer(repo):
    root, commit = repo
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        "roots/network/backend.tf": backend("network"),
        "roots/network/main.tf": 'output "label" { value = file(var.filename) }',
    })
    merged = commit({"roots/ec2/main.tf": 'output "label" { value = "new" }'})
    with pytest.raises(ValueError, match="Cannot verify repository file or module dependencies"):
        adoption_coverage(root, base, merged, ("roots/ec2", "roots/network"), ["roots/ec2/main.tf"])


def test_tracked_platform_template_does_not_block_sandbox_adoption(repo):
    root, commit = repo
    path = "roots/ec2/main.tf"
    base = commit({
        "roots/ec2/backend.tf": backend("ec2"),
        path: 'output "label" { value = "old" }',
        "platform/main.tf": 'output "boot" { value = templatefile("${path.module}/worker-init.sh.tftpl", { region = "test" }) }',
        "platform/worker-init.sh.tftpl": 'echo "${region}"',
    })
    merged = commit({path: 'output "label" { value = "new" }'})
    matrix, allowed = adoption_coverage(root, base, merged, ("roots/ec2",), [path])
    assert [row["root_dir"] for row in matrix] == ["roots/ec2"]
    assert allowed == {"roots/ec2"}

    template_path = "platform/worker-init.sh.tftpl"
    with pytest.raises(ValueError, match="unregistered root: platform"):
        adoption_coverage(root, base, merged, ("roots/ec2",), [template_path])


def test_backend_change_cannot_redirect_the_plan(repo):
    root, commit = repo
    path = "roots/ec2/backend.tf"
    base = commit({path: backend("ec2")})
    merged = commit({path: backend("another-account")})
    with pytest.raises(ValueError, match="backend or provider configuration changed"):
        adoption_coverage(root, base, merged, ("roots/ec2",), [path])
