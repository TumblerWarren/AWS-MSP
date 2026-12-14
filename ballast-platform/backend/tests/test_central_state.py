"""Central state credentials stay phase-specific, even with immutable saved plans."""
import json
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError
from ballast_adapters import ExecutionContext, get_adapter
from ballast_adapters.hcl_base import init_and_check_state, configuration_warnings, bound_unit_to_target
from ballast_adapters.session_policy import build_session_policy_bundle, build_apply_session_policy
from ballast_adapters.ci_inference import _backend_options, _backend_file
from app.services.onboarding import Approval
from test_hcl_phase2 import target, repo
from test_onboarding import BINDING, REVISION, tree
from ballast_adapters import discover_repo

STATE_ACCOUNT = "999999999999"
READER = f"arn:aws:iam::{STATE_ACCOUNT}:role/ballast-state-reader"
WRITER = f"arn:aws:iam::{STATE_ACCOUNT}:role/ballast-state-writer"


def central(**kwargs):
    return target(state_account_id=STATE_ACCOUNT, state_region="eu-west-1",
                  state_role_arn=READER, **kwargs)


@pytest.mark.parametrize("field,value", [("state_account_id", "123"), ("state_region", "bad"),
    ("state_role_arn", "bad"), ("state_role_arn", "arn:aws:iam::123456789012:role/writer")])
def test_invalid_state_binding(field, value):
    raw = central()
    raw[field] = value
    with pytest.raises(ValueError):
        get_adapter().validate_binding(raw)
    with pytest.raises(ValidationError):
        Approval(**{**BINDING, "revision": REVISION, **{k: raw[k] for k in
            ("state_account_id", "state_region", "state_role_arn")}})


def test_round_trip_and_regional_backend(tmp_path):
    base = repo(tmp_path, "")
    main = base / "main.tf"
    main.write_text(main.read_text().replace("us-east-1", "eu-west-1").replace(
        'key    = "app.tfstate"', 'key = "app.tfstate"\nprofile = "admin"\nassume_role = { role_arn = "arn:aws:iam::999999999999:role/admin" }'))
    adapter = get_adapter()
    raw = central()
    parsed = bound_unit_to_target(adapter.validate_binding(raw))
    assert parsed["state_region"] == "eu-west-1"
    assert parsed["state_role_arn"] == READER
    from ballast_adapters.hcl_base import copy_config
    projection = tmp_path / "projection"
    copy_config(base, projection, parsed)
    override = json.loads((projection / "zz_ballast_backend_override.tf.json").read_text())
    backend = override["terraform"]["backend"]["s3"]
    assert not {"profile", "assume_role", "role_arn"} & set(backend)
    assert any("hint only" in warning["message"] for warning in configuration_warnings(projection))


@pytest.mark.parametrize("bound", [False, True])
def test_init_binding_arguments(tmp_path, bound):
    raw = central() if bound else target()
    calls = []
    def run(projection, target, *args, **kwargs):
        calls.append(args)
        output = b'default' if args[:2] == ("workspace", "show") else b'{"lineage":"abc","serial":1}'
        return subprocess.CompletedProcess(args, 0, output, b"")
    init_and_check_state(tmp_path, raw, runner=run)
    assert f"-backend-config=region={'eu-west-1' if bound else 'us-east-1'}" in calls[0]
    assert ("-backend-config=profile=ballast-state" in calls[0]) == bound
    assert not any("assume_role" in arg or "role_arn" in arg for arg in calls[0])


@pytest.mark.parametrize("command,expected", [("init", READER), ("plan", READER), ("state", READER),
    ("show", READER), ("apply", None)])
def test_state_profile_phase(tmp_path, monkeypatch, command, expected):
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    def run(projection, target, *args, **kwargs):
        content = (projection / ".ballast-state-config").read_text()
        assert (f"role_arn = {expected}" in content) if expected else "role_arn" not in content
        assert ("credential_source = Environment" in content) if expected else "credential_process = /bin/sh" in content
        assert (WRITER if expected == READER else READER) not in content
        return subprocess.CompletedProcess(args, 0, b"{}", b"")
    ctx = ExecutionContext(tmp_path, tmp_path, tmp_path, True, metadata={"tf_runner": run})
    get_adapter()._runner_from_ctx(ctx)(tmp_path, central(), command)
    assert not (tmp_path / ".ballast-state-config").exists()


def test_scoped_policy_can_chain_state_role():
    policy, _ = build_session_policy_bundle(central())
    assert any(s.get("Action") == "sts:AssumeRole" and s["Resource"] == READER for s in policy["Statement"])
    policy = build_apply_session_policy(central(), {"aws_instance": ["update"]})
    assert not any(s.get("Action") == "sts:AssumeRole" and s["Resource"] == WRITER for s in policy["Statement"])


def test_discovery_state_hints():
    files = {"main.tf": '''terraform { backend "s3" { bucket="acme-tfstate" key="app.tfstate" region="eu-west-1" assume_role={role_arn="''' + READER + '''"} } }
provider "aws" { region="us-east-1" }'''}
    discovered = discover_repo(tree(files))[0]
    assert discovered.unit.prefill["state_region"] == "eu-west-1"
    assert discovered.unit.prefill["state_account_id"] == STATE_ACCOUNT
    assert "state_role_arn" not in discovered.unit.prefill


def test_ci_backend_hints():
    hints = dict(_backend_options(tree({}), ".", ["-backend-config=region=eu-west-1",
                  f'-backend-config=assume_role={{role_arn="{READER}"}}'], "ci.yml"))
    assert hints["backend_region"].value == "eu-west-1"
    assert hints["state_account_id"].value == STATE_ACCOUNT
    assert "state_role_arn" not in hints


def test_form_exposes_state_binding():
    form = (Path(__file__).parents[2] / "frontend/src/components/onboarding/BindingForm.tsx").read_text()
    for field in ("state_region", "state_account_id", "state_role_arn"):
        assert f'name="{field}"' in form
        assert f'{field}: value("{field}")' in form


def test_restore_checks_use_plan_source_for_reader(tmp_path, monkeypatch):
    from ballast_adapters import hcl_base
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    monkeypatch.setattr(hcl_base, "assume_plan_session", lambda *args: {"AWS_ACCESS_KEY_ID": "plan"})
    def run(projection, target, *args, **kwargs):
        assert kwargs["runtime_env"]["AWS_ACCESS_KEY_ID"] == "plan"
        assert kwargs["runtime_env"]["AWS_CONFIG_FILE"] == "/source/.ballast-state-config"
        return subprocess.CompletedProcess(args, 0, b"{}", b"")
    ctx = ExecutionContext(tmp_path, tmp_path, tmp_path, True,
                           metadata={"tf_runner": run, "restore_apply": True})
    get_adapter()._runner_from_ctx(ctx)(tmp_path, central(), "init")


def test_remote_state_uses_bound_profile(tmp_path):
    from ballast_adapters.hcl_base import copy_config
    base = repo(tmp_path, '\ndata "terraform_remote_state" "network" { backend="s3" config={bucket="other-state" key="net.tfstate" region="us-east-1" profile="admin" role_arn="' + WRITER + '"} }')
    main = base / "main.tf"
    main.write_text(main.read_text().replace('region = "us-east-1"', 'region = "eu-west-1"'))
    projection = tmp_path / "projection"
    copy_config(base, projection, central(remote_state_keys=["s3://other-state/net.tfstate"]))
    config = json.loads((projection / "zz_ballast_remote_state_override.tf.json").read_text())["data"]["terraform_remote_state"]["network"]["config"]
    assert config["profile"] == "ballast-state"
    assert "role_arn" not in config
    assert config["region"] == "us-east-1"


def test_access_denied_guidance(tmp_path, monkeypatch):
    from ballast_adapters import docker_exec
    def run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, b"", b"Cannot assume role: AccessDenied secret-needle")
    monkeypatch.setattr(docker_exec.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Account 999999999999 has no ballast-state-reader role Ballast can assume") as error:
        docker_exec.run_container("test", "/source", tmp_path, "init", secret_env_vars={"OTHER": "secret-needle"},
            state_access={"account": STATE_ACCOUNT, "bucket": "state", "key": "app.tfstate"})
    assert "secret-needle" not in str(error.value)


def test_terragrunt_preserves_state_binding_and_reports_dependencies(tmp_path):
    from test_terragrunt_adapter import binding, standard_files, write_tree, tree_of
    adapter = get_adapter("terragrunt")
    unit = adapter.validate_binding({**binding(), "state_region": "eu-west-1", "state_account_id": STATE_ACCOUNT,
                                     "state_role_arn": READER})
    inner = bound_unit_to_target(adapter._inner_unit(unit))
    assert inner["state_region"] == "eu-west-1"
    assert inner["state_role_arn"] == READER
    report = adapter.compatibility(unit, tree_of(write_tree(tmp_path / "repo", standard_files())))
    assert any(r.rule_id == "TG_CENTRAL_STATE_DEPENDENCIES" and r.status == "fail"
               and "not supported for this engine yet" in r.title for r in report.rules)


def test_dispatch_and_verification_keep_state_binding():
    from ballast_adapters.target_payload import serialize_target
    record = {**BINDING, "repo": "acme/infra", "branch": "main", "revision": REVISION, "root_dir": ".", "variable_files": [],
              "state_account_id": STATE_ACCOUNT, "state_region": "eu-west-1", "state_role_arn": READER,
}
    for dispatch in (True, False):
        payload = serialize_target(record, dispatch=dispatch)
        assert payload["state_role_arn"] == READER
        assert "state_apply_role_arn" not in payload
        assert payload["state_region"] == "eu-west-1"
        assert payload["state_account_id"] == STATE_ACCOUNT


def test_state_guidance_only_replaces_errors_for_bound_state_roles(tmp_path, monkeypatch):
    from ballast_adapters import docker_exec
    def run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, b"", b"operation: AccessDenied reading s3://other-bucket")
    monkeypatch.setattr(docker_exec.subprocess, "run", run)
    # Without state_access (single-account targets) the real Terraform error reaches the engineer.
    with pytest.raises(RuntimeError, match="other-bucket"):
        docker_exec.run_container("test", "/source", tmp_path, "plan")
    # check=False callers inspect the return code instead of getting a mapped exception.
    result = docker_exec.run_container("test", "/source", tmp_path, "init", check=False,
                                       state_access={"account": STATE_ACCOUNT, "bucket": "state", "key": "app.tfstate"})
    assert result.returncode == 1


def test_apply_profile_reads_current_session_without_persisting_secrets(tmp_path, monkeypatch):
    import configparser
    import os
    import shlex
    import shutil
    shell = shutil.which("sh")
    git = shutil.which("git")
    if not shell and git:
        git_shell = Path(git).resolve().parents[1] / "bin/sh.exe"
        if git_shell.is_file():
            shell = str(git_shell)
    if not shell:
        pytest.skip("A POSIX shell is needed to exercise the Linux runner credential process")
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    credentials = {"AWS_ACCESS_KEY_ID": "fake-key", "AWS_SECRET_ACCESS_KEY": "fake-secret/+==", "AWS_SESSION_TOKEN": "fake-token/+=="}
    def run(projection, target, *args, **kwargs):
        raw = (projection / ".ballast-state-config").read_text()
        assert all(secret not in raw for secret in credentials.values())
        assert "role_arn" not in raw
        config = configparser.RawConfigParser()
        config.read_string(raw)
        command = shlex.split(config["profile ballast-state"]["credential_process"])
        assert command[:2] == ["/bin/sh", "-c"]
        result = subprocess.run([shell, *command[1:]], env={**os.environ, **credentials}, capture_output=True, text=True, check=True)
        assert json.loads(result.stdout) == {"Version": 1, "AccessKeyId": credentials["AWS_ACCESS_KEY_ID"],
                                           "SecretAccessKey": credentials["AWS_SECRET_ACCESS_KEY"], "SessionToken": credentials["AWS_SESSION_TOKEN"]}
        return subprocess.CompletedProcess(args, 0, b"{}", b"")
    ctx = ExecutionContext(tmp_path, tmp_path, tmp_path, True, metadata={"tf_runner": run})
    get_adapter()._runner_from_ctx(ctx)(tmp_path, central(), "apply")
    assert not (tmp_path / ".ballast-state-config").exists()


def test_partial_backend_file_is_sanitized_and_used_before_bound_arguments(tmp_path):
    from ballast_adapters.hcl_base import copy_config
    base = repo(tmp_path, "")
    (base / "backend.hcl").write_text('use_lockfile = true\nencrypt = true\nprofile = "admin"\nendpoint = "http://untrusted"\n')
    projection = tmp_path / "projection"
    raw = target()
    copy_config(base, projection, raw)
    config = (projection / "backend.hcl").read_text()
    assert "use_lockfile = true" in config and "encrypt = true" in config
    assert "admin" not in config and "untrusted" not in config
    from ballast_adapters.hcl_base import restore_backend_config
    assert restore_backend_config(projection, raw)["use_lockfile"] is True
    calls = []
    def run(projection, target, *args, **kwargs):
        calls.append(args)
        output = b'default' if args[:2] == ("workspace", "show") else b'{"lineage":"abc","serial":1}'
        return subprocess.CompletedProcess(args, 0, output, b"")
    init_and_check_state(projection, raw, runner=run)
    assert calls[0].index("-backend-config=backend.hcl") < calls[0].index(f"-backend-config=bucket={raw['state_bucket']}")
