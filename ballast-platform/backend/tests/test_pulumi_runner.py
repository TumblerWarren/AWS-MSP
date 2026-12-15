"""Central runner and workflow wiring for the Pulumi engine. No AWS, Docker or Pulumi service is used."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from ballast_adapters import get_adapter
from ballast_adapters import _pulumi_sandbox as sandbox
from ballast_adapters import pulumi as pulumi_mod
from ballast_adapters import runner_credentials

from test_adapter_contract import pulumi_binding
from test_central_runner import central_runner as runner
from test_pulumi_adapter import DB, REV, SG, FakePulumi, _commit, _git_repo, load

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ("ballast-drift.yml", "ballast-pr-check.yml", "ballast-restore.yml", "ballast-verify.yml")


def target(**config):
    raw = pulumi_binding()
    raw["engine_config"] = {**raw["engine_config"], **config}
    return raw


@pytest.fixture
def outputs(monkeypatch):
    captured = {}
    monkeypatch.setattr(runner, "_write_github_outputs", captured.update)
    return captured


def test_parse_target_validates_with_the_adapter():
    parsed = runner.parse_target(target(), require_revision=True, require_apply_role=True)
    assert (parsed["root"], parsed["workspace"], parsed["terraform_version"]) == ("stacks/app", "dev", "")
    assert runner.target_to_bound_unit(parsed, engine="pulumi").identity.engine == "pulumi"
    bad = target(backend_type="pulumi_cloud")
    with pytest.raises(ValueError, match="Pulumi Cloud"):
        runner.parse_target(bad)
    no_apply = target()
    no_apply.pop("apply_role_arn")
    with pytest.raises(ValueError, match="apply role"):
        runner.parse_target(no_apply, require_apply_role=True)


def test_restore_inputs_fail_closed_while_disabled(monkeypatch, outputs):
    monkeypatch.setenv("BALLAST_ENGINE", "pulumi")
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    parsed = runner.parse_target(target(), require_apply_role=True)
    with pytest.raises(ValueError, match="BALLAST_ENABLE_PULUMI_RESTORE"):
        runner.cmd_restore_inputs(parsed)
    monkeypatch.setenv("BALLAST_ENABLE_PULUMI_RESTORE", "true")
    runner.cmd_restore_inputs(parsed)
    # The apply session policy is no longer issued at plan time; restore-authorize issues it only after
    # a valid engineer receipt (safety review C1). Plan-time outputs carry the preview and verify policies.
    assert {"policy", "verify_policy"} <= outputs.keys() and "apply_policy" not in outputs
    with pytest.raises(ValueError, match="reviewed Pulumi plan"):
        runner.get_adapter("pulumi").session_policy(runner.target_to_bound_unit(parsed, engine="pulumi"), "apply")
    assert outputs["policy"] == outputs["verify_policy"] == ""


def test_passphrase_is_fetched_by_the_runner_only(monkeypatch):
    ref = "arn:aws:secretsmanager:us-east-1:123456789012:secret:pass-abcdef"
    unit = get_adapter("pulumi").validate_binding(target(secrets_provider="passphrase", passphrase_secret_ref=ref))
    adapter = get_adapter("pulumi")
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "secretsmanager:arn:aws:secretsmanager:us-east-1:123456789012:secret:pass-")
    seen = {}

    def fetch(scope, policy):
        seen.update(scope=scope, policy=policy)
        return {"TF_VAR_PULUMI_CONFIG_PASSPHRASE": "s3cret"}, {}

    monkeypatch.setattr(runner_credentials, "fetch_secret_env", fetch)
    assert runner._pulumi_runtime(adapter, unit, {}) == {"secret_env": {"PULUMI_CONFIG_PASSPHRASE": "s3cret"}}
    assert seen["policy"]["Statement"][0]["Resource"] == ref and "kms" not in json.dumps(seen["policy"])
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/other/")
    with pytest.raises(ValueError, match="BALLAST_APPROVED_SECRET_PREFIXES"):
        runner._pulumi_runtime(adapter, unit, {})
    plain = get_adapter("pulumi").validate_binding(target())
    assert runner._pulumi_runtime(adapter, plain, {}) == {}


@pytest.fixture
def restore_env(monkeypatch, tmp_path):
    from test_central_runner import reviewed_identity

    monkeypatch.setenv("BALLAST_ENABLE_PULUMI_RESTORE", "true")
    monkeypatch.chdir(tmp_path)
    fake = FakePulumi()
    fake.tag_restore()
    adapter = get_adapter("pulumi")
    adapter._docker_runner = fake
    for name in ("ballast-restore-projection", "ballast-restore-apply-projection"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "pulumi-input.json").write_text(json.dumps({"executes_program": True}))
    payload = {**target(), "target_id": "target"}
    unit = adapter.validate_binding(payload)
    scan = adapter.drift(unit, SimpleNamespace(
        aws_credentials_active=True, timeout_seconds=60, metadata={"pulumi_runner": fake, "projection": str(tmp_path / "ballast-restore-projection")},
        repo_dir=tmp_path, work_dir=tmp_path, out_dir=tmp_path / "out"))
    for key, value in {
        "ALLOWED_ADDRESSES": json.dumps([SG]), "EXPECTED_LINEAGE": scan.state.lineage,
        "EXPECTED_SERIAL": str(scan.state.serial), "EXPECTED_DRIFT_HASH": scan.drift_hash([SG]),
        "BALLAST_TARGET": json.dumps({**payload, "reviewed_identity": reviewed_identity(
            payload, scan.state.lineage, scan.state.serial, scan.state.state_digest,
        )}),
    }.items():
        monkeypatch.setenv(key, value)
    return adapter, unit, fake, tmp_path


def test_restore_plan_and_apply_round_trip_through_a_receipt(restore_env, outputs, monkeypatch):
    adapter, unit, fake, tmp_path = restore_env
    runner._pulumi_restore_plan(adapter, unit, {}, tmp_path, tmp_path, REV)
    assert json.loads((tmp_path / "out/policy.json").read_text())["decision"] == "allow"
    assert "restore.plan.json" not in (tmp_path / "out/changeset.redacted.json").read_text()
    receipt = Path(outputs["plan_path"])
    # The workflow downloads the receipt to RUNNER_TEMP/reviewed.tfplan and exports no plan path variable.
    (tmp_path / "reviewed.tfplan").write_bytes(receipt.read_bytes())
    monkeypatch.delenv("REVIEWED_PLAN_PATH", raising=False)
    monkeypatch.setenv("REVIEWED_SHA", outputs["sha"])
    runner._pulumi_restore_apply(adapter, unit, {}, tmp_path, tmp_path, REV)
    assert fake.verbs.count("up") == 1


@pytest.mark.parametrize("tamper", ["receipt", "plan", "selection", "serial"])
def test_receipt_tampering_blocks_apply(restore_env, outputs, monkeypatch, tamper):
    import base64

    adapter, unit, fake, tmp_path = restore_env
    runner._pulumi_restore_plan(adapter, unit, {}, tmp_path, tmp_path, REV)
    receipt = Path(outputs["plan_path"])
    sha = outputs["sha"]
    if tamper == "receipt":
        receipt.write_bytes(receipt.read_bytes() + b" ")
    elif tamper == "plan":
        data = json.loads(receipt.read_bytes())
        data["plan_b64"] = base64.b64encode(b'{"resourcePlans":{}}').decode()
        receipt.write_bytes(json.dumps(data).encode())
        sha = __import__("hashlib").sha256(receipt.read_bytes()).hexdigest()
    elif tamper == "selection":
        monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps([DB]))
    else:
        monkeypatch.setenv("EXPECTED_SERIAL", "different")
    (tmp_path / "reviewed.tfplan").write_bytes(receipt.read_bytes())
    monkeypatch.setenv("REVIEWED_SHA", sha)
    with pytest.raises(ValueError):
        runner._pulumi_restore_apply(adapter, unit, {}, tmp_path, tmp_path, REV)
    assert "up" not in fake.verbs


def test_restore_plan_blocks_when_gate_denies(restore_env, outputs):
    adapter, unit, fake, tmp_path = restore_env
    import os

    os.environ["ALLOWED_ADDRESSES"] = json.dumps([DB])
    with pytest.raises(ValueError, match="policy gate blocked"):
        runner._pulumi_restore_plan(adapter, unit, {}, tmp_path, tmp_path, REV)
    assert "plan_path" not in outputs
    assert not list(tmp_path.glob("pulumi-plan-*/restore.plan.json"))


def _pr(tmp_path, monkeypatch, edit):
    for name in pulumi_mod._ENV_CREDENTIALS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BALLAST_SANDBOX_OFFLINE_ONLY", "true")
    monkeypatch.setenv("BALLAST_PULUMI_IMAGE", "pulumi@sha256:" + "a" * 64)
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    repo = _git_repo(tmp_path)
    base = _commit(repo, "base")
    edit(repo / "stacks/app")
    head = _commit(repo, "head")
    changed = subprocess.check_output(["git", "-C", str(repo), "diff", "--name-only", base, head], text=True).split()
    adapter = get_adapter("pulumi")
    unit = adapter.validate_binding(target())
    return adapter, unit, repo, base, head, changed


def test_pr_prepare_installs_both_trees_and_uses_the_plan_role(tmp_path, monkeypatch, outputs):
    adapter, unit, repo, base, head, changed = _pr(
        tmp_path, monkeypatch, lambda p: (p / "index.ts").write_text((p / "index.ts").read_text() + "\nexport const n = 1;\n"))
    work = tmp_path / "runner"
    work.mkdir()
    runner._prepare_pulumi_pr(adapter, unit, repo, work, repo, repo, base, head, head, changed)
    assert (work / "ballast-base-projection/pulumi-input.json").is_file() and (work / "ballast-head-projection/pulumi-input.json").is_file()
    assert json.loads((work / "pr-meta.json").read_text())["allowed_roots"] == ["stacks/app"]
    assert outputs["policy"] == "" and outputs["plan_role_arn"] == unit.plan_role_arn


@pytest.mark.parametrize("edit", [
    lambda p: (p / "index.ts").write_text("new aws.s3.Bucket('x', {}, { ignoreChanges: ['acl'] });\n"),
    lambda p: (p / "package-lock.json").write_text((p / "package-lock.json").read_text() + " "),
    lambda p: (p / "Pulumi.prod.yaml").write_text("config:\n  aws:region: us-east-1\n"),
])
def test_pr_prepare_accepts_review_items_before_credentials(tmp_path, monkeypatch, outputs, edit):
    adapter, unit, repo, base, head, changed = _pr(tmp_path, monkeypatch, edit)
    runner._prepare_pulumi_pr(adapter, unit, repo, tmp_path, repo, repo, base, head, head, changed)
    assert outputs["policy"] == ""
    assert (tmp_path / "pr-meta.json").is_file()


# ------------------------------------------------------------------ workflows
def _workflow(name):
    return yaml.safe_load((REPO_ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", WORKFLOWS)
def test_workflows_wire_pulumi_without_changing_other_engines(name):
    text = (REPO_ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
    document = _workflow(name)
    jobs = document["jobs"].values()
    # No engine allow-list may omit pulumi. The parser/client requirements are installed unconditionally in
    # every job (central_runner imports them for every engine), so a workflow may have no such list at all.
    assert '["cloudformation","sam","cdk"]' not in text
    for var in ("BALLAST_PULUMI_IMAGE", "BALLAST_PULUMI_EGRESS_NETWORK", "BALLAST_PULUMI_EGRESS_PROXY", "BALLAST_PULUMI_REGISTRY_PROXY",
                "BALLAST_PULUMI_PLUGIN_DIR"):
        assert var in text
    for job in jobs:
        runs_on = job["runs-on"]
        assert "BALLAST_PULUMI_RUNNER" in runs_on and runs_on.endswith("'ubuntu-latest' }}")
        if "BALLAST_CDK_RUNNER" in runs_on:
            assert runs_on.index("BALLAST_CDK_RUNNER") < runs_on.index("BALLAST_PULUMI_RUNNER")
        for step in job["steps"]:
            env = step.get("env", {})
            if "AWS_ACCESS_KEY_ID" in json.dumps(env):
                # Only a credentials step, or a step handed the object-scoped authorization read session as step outputs.
                scoped = str(env["AWS_ACCESS_KEY_ID"]) == "${{ steps.authorization-read.outputs.aws-access-key-id }}"
                assert scoped or "configure" in str(step.get("name", "")).lower()


def test_restore_workflow_keeps_the_flag_default_off_and_cdk_runner_scope():
    document = _workflow("ballast-restore.yml")
    assert document["env"]["BALLAST_ENABLE_PULUMI_RESTORE"] == "${{ vars.BALLAST_ENABLE_PULUMI_RESTORE || 'false' }}"
    assert document["jobs"]["plan-and-gate"]["runs-on"].count("BALLAST_CDK_RUNNER") == 1
    for job in ("apply", "verify"):
        assert "BALLAST_CDK_RUNNER" not in document["jobs"][job]["runs-on"]


def test_drift_plan_writes_redacted_report_through_the_shared_path(tmp_path, monkeypatch):
    fake = FakePulumi()
    adapter = get_adapter("pulumi")
    adapter._docker_runner = fake
    projection = tmp_path / "ballast-projection"
    projection.mkdir()
    (projection / "pulumi-input.json").write_text(json.dumps({"executes_program": False}))
    (tmp_path / "region-vars.json").write_text("[]")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner, "get_adapter", lambda engine: adapter)
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: "123456789012\n")
    for key, value in {"BALLAST_ENGINE": "pulumi", "RUNNER_TEMP": str(tmp_path), "BALLAST_COMMIT_SHA": REV, "GITHUB_RUN_ID": "1",
                       "BALLAST_CORRELATION_ID": "c1"}.items():
        monkeypatch.setenv(key, value)
    runner.cmd_drift_plan(runner.parse_target(target()))
    meta = json.loads((tmp_path / "out/meta.json").read_text())
    drift = json.loads((tmp_path / "out/drift.json").read_text())
    assert meta["engine"] == "pulumi" and meta["state_lineage"].startswith("s3://acme-pulumi-state/infra#") and meta["drift_count"] == 2
    assert {d["address"] for d in drift} == {SG, DB} and "password" not in json.dumps(drift)
    assert "up" not in fake.verbs and all(not c.program for c in fake.calls)


def test_apply_reads_only_the_receipt_path_the_restore_workflow_provides():
    workflow = (REPO_ROOT / ".github/workflows/ballast-restore.yml").read_text(encoding="utf-8")
    assert "$RUNNER_TEMP/reviewed.tfplan" in workflow
    assert "REVIEWED_PLAN_PATH" not in workflow
    assert "REVIEWED_PLAN_PATH" not in Path(runner.__file__).read_text(encoding="utf-8")


def test_assume_plan_session_bypasses_ambient_when_scoped_sessions_enabled(monkeypatch):
    monkeypatch.setenv("BALLAST_SCOPED_SESSIONS", "1")
    monkeypatch.setattr(runner_credentials, "_ambient_plan_session", lambda target: {"AWS_SESSION_TOKEN": "ambient"})
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    binding = {"region": "ap-south-1", "account_id": "123456789012", "plan_role_arn": "arn:aws:iam::123456789012:role/p"}
    with pytest.raises(ValueError, match="OIDC"):
        runner_credentials.assume_plan_session(binding, {"Version": "2012-10-17", "Statement": []})


def test_verify_target_inputs_respects_scoped_sessions_flag(monkeypatch, tmp_path):
    import verify_target

    out_file = tmp_path / "gh_output.txt"
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    monkeypatch.setenv("BALLAST_APPROVED_SECRET_PREFIXES", "ssm:/ballast/iac-secrets/")
    monkeypatch.setenv("BALLAST_VERIFICATION_ID", "ver-1")
    monkeypatch.setenv("BALLAST_ENGINE", "pulumi")
    monkeypatch.setenv(
        "BALLAST_TARGET",
        json.dumps(target(secrets_provider="passphrase", passphrase_secret_ref="/ballast/iac-secrets/acme/infra/app-passphrase")),
    )
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    verify_target._run("inputs", tmp_path, tmp_path / "result")
    parsed = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert parsed["policy"] == ""

    out_file.write_text("", encoding="utf-8")
    monkeypatch.setenv("BALLAST_SCOPED_SESSIONS", "1")
    verify_target._run("inputs", tmp_path, tmp_path / "result")
    parsed_scoped = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert "s3:GetObject" in parsed_scoped["policy"]


def test_pulumi_update_iac_is_cleanly_refused(tmp_path):
    import asyncio
    from fastapi import HTTPException
    from app.config import Settings
    from app.models import Finding
    from app.services.orchestrator import Orchestrator
    from app.store import Store

    store = Store(f"sqlite:///{tmp_path / 'p.db'}")
    store.init_db()
    finding = store.save_finding(Finding(
        address="urn:pulumi:dev::app::aws:sqs/queue:Queue::q", resource_type="aws:sqs/queue:Queue",
        resource_name="q", drift_kind="modified", engine="pulumi", repo="acme/infra", root_dir=".", workspace="dev",
        account_id="123456789012", region="ap-south-1", fingerprint="f" * 64, drift_hash="d" * 64,
    ))
    orch = Orchestrator(store, Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'p.db'}"))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(orch.decide_update_iac(finding.id, decided_by="eng", rationale="r", expected_fingerprint=finding.fingerprint))
    assert exc.value.status_code == 409 and "Pulumi" in exc.value.detail


def test_sandbox_setup_builds_and_cleans_up_proxies(tmp_path, monkeypatch):
    import importlib
    import sys

    scripts_dir = str(REPO_ROOT / "ballast-platform/scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    setup_mod = importlib.import_module("sandbox_setup")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "candidate/stacks/app").mkdir(parents=True)
    (tmp_path / "candidate/stacks/app/package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"node_modules/@pulumi/aws": {"version": "7.55.0"}}}),
        encoding="utf-8",
    )
    out_file = tmp_path / "out.txt"
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("BALLAST_ENGINE", "pulumi")
    monkeypatch.setenv("BALLAST_PULUMI_IMAGE", "pulumi@sha256:" + "a" * 64)
    monkeypatch.setenv("BALLAST_TARGET", json.dumps(target()))
    for k in ("BALLAST_PULUMI_PLUGIN_DIR", "BALLAST_PULUMI_REGISTRY_NETWORK", "BALLAST_PULUMI_EGRESS_NETWORK"):
        monkeypatch.delenv(k, raising=False)

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="READY\n", stderr="")

    monkeypatch.setattr(setup_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(setup_mod.subprocess, "check_output", lambda cmd, **k: "172.20.0.2\n")
    setup_mod.cmd_setup(SimpleNamespace(needs_registry=True, needs_egress=True, needs_plugins=True))
    written = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert written["pulumi_registry_proxy"] == "http://172.20.0.2:8080"
    assert written["pulumi_egress_proxy"] == "http://172.20.0.2:8443"
    assert Path(written["pulumi_plugin_dir"]).name == "pulumi-plugins"
    egress_run = next(c for c in calls if any("BALLAST_EGRESS_ALLOWLIST=" in a for a in c))
    assert egress_run.index("-i") < next(i for i, a in enumerate(egress_run) if a.startswith("BALLAST_EGRESS_ALLOWLIST=")) < egress_run.index("node")
    setup_mod.cmd_cleanup(SimpleNamespace())
    assert any(c[:3] == ["docker", "rm", "-f"] for c in calls)
    assert any(c[:3] == ["docker", "network", "rm"] for c in calls)


def test_ci_plan_role_allows_only_iac_secrets_ssm_parameters():
    from stackset_helpers import plan_statements
    stmts = plan_statements()
    by_sid = {s.get("sid"): s for s in stmts}
    assert by_sid["DenySsmParameterOutsideIacSecrets"]["effect"] == "Deny"
    assert by_sid["DenySsmParameterOutsideIacSecrets"]["actions"] == ["ssm:GetParameter"]
    assert by_sid["AllowReadIacSecretPassphrases"]["effect"] == "Allow"
    assert by_sid["AllowReadIacSecretPassphrases"]["actions"] == ["ssm:GetParameter"]
    assert any("/ballast/iac-secrets/*" in r for r in by_sid["AllowReadIacSecretPassphrases"]["resources"])
    # kms:Decrypt is allowed only through SSM (passphrases) and DynamoDB (the encrypted operations table),
    # and denied for every other service.
    allow = by_sid["AllowDecryptPassphrasesAndOperationsTable"]
    assert allow["effect"] == "Allow" and allow["actions"] == ["kms:Decrypt"]
    deny = by_sid["DenyDecryptOutsideSsmAndDynamodb"]
    assert deny["effect"] == "Deny" and deny["actions"] == ["kms:Decrypt"]
    for statement in (allow, deny):
        services = str(statement["condition"])
        assert "ssm." in services and "dynamodb." in services
        assert "s3." not in services and "secretsmanager." not in services
    assert by_sid["AllowDecryptPassphrasesAndOperationsTable"]["actions"] == ["kms:Decrypt"]
