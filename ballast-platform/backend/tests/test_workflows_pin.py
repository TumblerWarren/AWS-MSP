"""The caller pin moves only when the reusable workflows change, not on every platform deploy."""
import importlib.util
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "ballast-platform" / "scripts" / "workflows_pin.py"
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull}


def load():
    spec = importlib.util.spec_from_file_location("workflows_pin", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=ENV).stdout.strip()


def commit(repo, files, message):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "master")
    return tmp_path


def test_pin_is_the_last_commit_that_changed_a_workflow_input(repo):
    pin = load()
    first = commit(repo, {
        ".github/workflows/ballast-verify.yml": "a", ".github/workflows/deploy-platform-infra.yml": "a",
        "ballast-platform/scripts/central_runner.py": "a", "ballast-platform/packages/ballast_adapters/x.py": "a",
        "ballast-platform/backend/app/services/workflow_contracts.json": "{}", "ballast-platform/backend/app/main.py": "a",
    }, "initial")
    assert pin.resolve(repo) == first
    # A platform deploy that changes the app, the deploy workflow or docs leaves the pin alone.
    commit(repo, {"ballast-platform/backend/app/main.py": "b"}, "app change")
    commit(repo, {".github/workflows/deploy-platform-infra.yml": "b"}, "deploy workflow change")
    commit(repo, {"ballast-platform/docs/x.md": "b", "ballast-platform/frontend/src/a.ts": "b"}, "docs and frontend")
    assert pin.resolve(repo) == first
    for changed in (".github/workflows/ballast-drift.yml", "ballast-platform/scripts/sandbox_setup.py",
                    "ballast-platform/packages/ballast_policy/p.py", "ballast-platform/backend/app/services/workflow_contracts.json"):
        moved = commit(repo, {changed: "changed"}, f"change {changed}")
        assert pin.resolve(repo) == moved, changed
        commit(repo, {"ballast-platform/backend/app/main.py": moved}, "later app change")
        assert pin.resolve(repo) == moved
    assert re.fullmatch(r"[0-9a-f]{40}", pin.resolve(repo))


def test_pin_refuses_a_shallow_checkout(repo, tmp_path_factory):
    pin = load()
    commit(repo, {"ballast-platform/scripts/a.py": "a"}, "one")
    commit(repo, {"ballast-platform/backend/app/main.py": "a"}, "two")
    shallow = tmp_path_factory.mktemp("shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "1", repo.as_uri(), str(shallow)], check=True, capture_output=True, env=ENV)
    with pytest.raises(SystemExit, match="shallow|fetch-depth"):
        pin.resolve(shallow)


def test_pin_fails_when_nothing_matches(repo):
    commit(repo, {"README.md": "a"}, "readme")
    with pytest.raises(SystemExit):
        load().resolve(repo)


def test_every_trusted_checkout_path_is_covered_by_the_pin():
    pin = load()
    covered = {path.split("/", 2)[1] for path in pin.PIN_PATHS if path.startswith("ballast-platform/")}
    used = set()
    for workflow in (ROOT / ".github" / "workflows").glob("ballast-*.yml"):
        used |= set(re.findall(r"trusted/ballast-platform/([A-Za-z_-]+)/", workflow.read_text()))
    assert used and used <= covered, f"{used - covered} run from the trusted checkout but do not move the pin"
    # The scripts import the adapter and policy packages from the same checkout.
    assert "packages" in covered
    assert (ROOT / "ballast-platform" / "backend" / "app" / "services" / "workflow_contracts.json").is_file()


def test_deploy_workflow_pins_callers_to_the_last_workflow_change_not_the_deployed_commit():
    text = (ROOT / ".github" / "workflows" / "deploy-platform-infra.yml").read_text()
    document = yaml.safe_load(text)
    assert "TF_VAR_workflows_ref" not in document["env"], "the pin must not default to the deployed commit"
    assert "TF_VAR_workflows_ref: ${{ github.sha }}" not in text
    steps = document["jobs"]["deploy"]["steps"]
    names = [step.get("name", "") for step in steps]
    checkout = next(step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    resolve = next(step for step in steps if "workflows_pin.py" in step.get("run", ""))
    assert 'TF_VAR_workflows_ref=$sha" >> "$GITHUB_ENV"' in resolve["run"]
    assert names.index(resolve["name"]) < names.index("Terraform Init")
    # The pin stays a full commit SHA: Terraform rejects anything else.
    assert "can(regex(\"^[0-9a-f]{40}$\", var.workflows_ref))" in (ROOT / "ballast-platform/infra/variables.tf").read_text()


def test_the_real_history_resolves_to_a_full_sha():
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True).stdout.strip() != "false":
        pytest.skip("needs full history")
    assert re.fullmatch(r"[0-9a-f]{40}", load().resolve(ROOT))
