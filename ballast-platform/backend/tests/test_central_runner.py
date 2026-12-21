"""Tests for central_runner.py, dynamic deployment config, and central multi-repo orchestration."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from ballast_adapters.blast_radius import bound_unit_from_payload
from ballast_adapters.review_identity import binding_identity, state_identity
from ballast_policy import StateSnapshot

from app.config import Settings
from app.models import Finding, RestoreSelection
from app.services.onboarding import Approval
from app.services.orchestrator import Orchestrator
from app.store import Store

_CENTRAL_PATH = Path(__file__).resolve().parents[2] / "scripts" / "central_runner.py"
_SPEC = importlib.util.spec_from_file_location("central_runner", _CENTRAL_PATH)
assert _SPEC and _SPEC.loader
central_runner = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(central_runner)


def reviewed_identity(payload, lineage="lin-1", serial=1, digest=None):
    return {
        **binding_identity(bound_unit_from_payload(payload)),
        "state": state_identity(StateSnapshot(lineage=lineage, serial=serial, state_digest=digest)),
    }


def test_central_runner_parse_target_and_session_policy(monkeypatch):
    raw = {
        "repo": "acme/cloud-infra",
        "branch": "main",
        "root": ".",
        "workspace": "prod",
        "account_id": "123456789012",
        "region": "eu-west-1",
        "state_bucket": "acme-tfstate",
        "state_key": "network/terraform.tfstate",
        "var_files": ["prod.tfvars"],
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
        "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply",
        "terraform_version": "1.10.5",
    }
    target = central_runner.parse_target(raw, require_apply_role=True)
    assert target["root"] == "."
    assert target["workspace"] == "prod"
    assert central_runner.effective_state_key(target) == "env:/prod/network/terraform.tfstate"

    pol = central_runner.plan_session_policy(target)
    deny_stmt = [s for s in pol["Statement"] if s["Effect"] == "Deny"][0]
    assert deny_stmt["NotResource"] == "arn:aws:s3:::acme-tfstate/env:/prod/network/terraform.tfstate"
    assert "s3:GetObject" in deny_stmt["Action"]

    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "arn:aws:iam::123456789012:role/ballast-plan,arn:aws:iam::999999999999:role/other")
    central_runner.check_approved_role(target["plan_role_arn"])
    with pytest.raises(ValueError, match="BALLAST_APPROVED_ROLES"):
        central_runner.check_approved_role("arn:aws:iam::123456789012:role/evil")
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    central_runner.check_approved_role(target["apply_role_arn"])


@pytest.mark.parametrize("phase", ["drift", "preview", "verify"])
def test_plan_role_scoping_requires_operator_opt_in(monkeypatch, phase):
    monkeypatch.delenv("BALLAST_SCOPED_SESSIONS", raising=False)
    adapter = SimpleNamespace(session_policy=lambda _unit, _phase: {"Statement": [{"Effect": "Allow", "Action": "ec2:DescribeInstances"}]})
    assert central_runner._plan_policy(adapter, object(), phase) == ""
    monkeypatch.setenv("BALLAST_SCOPED_SESSIONS", "1")
    assert "ec2:DescribeInstances" in central_runner._plan_policy(adapter, object(), phase)


def test_central_runner_copy_config_warns_unpinned(tmp_path: Path):
    base = tmp_path / "repo"
    base.mkdir()
    (base / "main.tf").write_text(
        'terraform {\n'
        '  required_providers {\n'
        '    aws = { source = "hashicorp/aws", version = "~> 5.0" }\n'
        '    random = { source = "hashicorp/random", version = "~> 3.6" }\n'
        '  }\n'
        '  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n'
        '}\n'
        'provider "aws" {\n  region = var.aws_region\n}\n'
        'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.1.0"\n}\n'
        'resource "aws_instance" "web" {}\n',
        encoding="utf-8",
    )
    (base / ".terraform.lock.hcl").write_text("# lockfile\n", encoding="utf-8")
    (base / "prod.tfvars").write_text('env = "prod"\n', encoding="utf-8")

    target = central_runner.parse_target({
        "repo": "acme/app",
        "root": ".",
        "account_id": "123456789012",
        "region": "us-east-1",
        "state_bucket": "acme-tfstate",
        "state_key": "app.tfstate",
        "var_files": ["prod.tfvars"],
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })
    proj = tmp_path / "proj"
    rvars = central_runner.copy_config(base, proj, target)
    assert rvars == ["aws_region"]
    assert (proj / "main.tf").is_file()
    assert (proj / ".terraform.lock.hcl").is_file()
    assert (proj / "prod.tfvars").is_file()

    # The provider lock still requires checksums; a floating module source is advisory.
    (base / "main.tf").write_text(
        (base / "main.tf").read_text(encoding="utf-8").replace('  version = "5.1.0"\n', ""),
        encoding="utf-8",
    )
    central_runner.copy_config(base, proj, target)
    assert any("Remote module" in item["message"] for item in central_runner.configuration_warnings(proj))


def test_dynamic_bedrock_settings_and_onboarding_approval():
    from app.config import DEFAULT_INVESTIGATION_MODEL_ID

    cfg = Settings(
        _env_file=None,
        aws_region="eu-central-1",
        strands_model_id="eu.amazon.nova-pro-v1:0",
        patcher_model_id="custom.coder-v1",
        bedrock_models_json='{"eu.amazon.nova-pro-v1:0": ["Nova Pro EU", "eu-central-1"], "us.anthropic.claude-3-7-sonnet-20250219-v1:0": ["Claude 3.7 US", "us-east-1"]}',
        patcher_models_json='{"custom.coder-v1": ["Custom Coder", "eu-central-1"]}',
    )
    bedrock_cat = cfg.available_bedrock_models()
    assert "eu.amazon.nova-pro-v1:0" in bedrock_cat
    assert "us.anthropic.claude-3-7-sonnet-20250219-v1:0" in bedrock_cat
    assert cfg.resolve_bedrock_model("eu.amazon.nova-pro-v1:0") == ("eu.amazon.nova-pro-v1:0", "eu-central-1")
    assert cfg.resolve_patcher_model("custom.coder-v1") == ("custom.coder-v1", "eu-central-1")
    assert cfg.resolve_bedrock_model("unlisted.model")[0] == "eu.amazon.nova-pro-v1:0"
    assert Settings(_env_file=None, strands_model_id="unlisted.model").resolve_bedrock_model("unlisted.model")[0] == DEFAULT_INVESTIGATION_MODEL_ID

    ok = Approval(
        revision="a" * 40,
        environment="prod",
        workspace="prod",
        account_id="123456789012",
        region="eu-central-1",
        state_locator="s3://acme-tfstate/app.tfstate",
        plan_role_arn="arn:aws:iam::123456789012:role/ballast-plan",
        apply_role_arn="arn:aws:iam::123456789012:role/ballast-apply",
        terraform_version="1.11.0",
        runner="central",
    )
    assert ok.terraform_version == "1.11.0"
    with pytest.raises(ValueError, match="apply role must belong"):
        Approval(
            revision="a" * 40,
            environment="prod",
            workspace="prod",
            account_id="123456789012",
            region="eu-central-1",
            state_locator="s3://acme-tfstate/app.tfstate",
            plan_role_arn="arn:aws:iam::123456789012:role/ballast-plan",
            apply_role_arn="arn:aws:iam::999999999999:role/ballast-apply",
            runner="central",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["repo"])
async def test_central_orchestrator_scan_pr_and_restore_dispatch(tmp_path: Path, mode):
    store = Store(f"sqlite:///{tmp_path / 'central.db'}")
    store.init_db()
    settings = Settings(
        _env_file=None, workflow_mode=mode,
        github_repo="ballast-org/ballast-control",
        github_token="tok",
        github_default_branch="main",
        drift_report_bucket="ballast-reports",
    )
    orch = Orchestrator(store, settings)
    store.insert_targets([
        {
            "id": "tgt_1",
            "repo": "acme/customer-infra",
            "branch": "main",
            "revision": "b" * 40,
            "root_dir": ".",
            "workspace": "staging",
            "account_id": "123456789012",
            "region": "us-west-2",
            "state_locator": "s3://acme-tfstate/app/terraform.tfstate",
            "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
            "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply",
            "terraform_version": "1.10.5",
            "variable_files": ["staging.tfvars"],
            "runner": "central",
            "status": "verified",
        }
    ])

    dispatched: list[tuple[str, str, dict]] = []

    async def fake_dispatch(self, workflow_file, inputs, ref=None):
        dispatched.append((self.repo, workflow_file, inputs))
        return {"workflow_run_id": 77, "html_url": "https://github.com/ballast-org/ballast-control/actions/runs/77"}

    with patch("app.services.github_client.GitHubClient.dispatch_workflow", new=fake_dispatch):
        scan_res = await orch.trigger_scan()
        assert dispatched[0][0] == ("acme/customer-infra" if mode == "repo" else "ballast-org/ballast-control")
        assert dispatched[0][1] == ("ballast-drift.yml" if mode == "repo" else "ballast-drift.yml")
        target_in = json.loads(dispatched[0][2]["target"])
        assert target_in["repo"] == "acme/customer-infra"
        assert target_in["root"] == "."
        assert target_in["workspace"] == "staging"
        assert scan_res["scan"]["targets"][0]["workflow_file"] == ("ballast-drift.yml" if mode == "repo" else "ballast-drift.yml")

        finding = orch.ingest_plan(
            {
                "complete": True,
                "errored": False,
                "ballast_redacted": True,
                "timestamp": "2026-12-05T10:00:00Z",
                "resource_drift": [
                    {
                        "address": "aws_instance.app",
                        "type": "aws_instance",
                        "name": "app",
                        "mode": "managed",
                        "change": {
                            "actions": ["update"],
                            "before": {"id": "i-1", "instance_type": "t3.small"},
                            "after": {"id": "i-1", "instance_type": "t3.micro"},
                        },
                    }
                ],
                "resource_changes": [
                    {
                        "address": "aws_instance.app",
                        "type": "aws_instance",
                        "name": "app",
                        "mode": "managed",
                        "change": {
                            "actions": ["update"],
                            "before": {"id": "i-1", "instance_type": "t3.micro"},
                            "after": {"id": "i-1", "instance_type": "t3.small"},
                        },
                    }
                ],
            },
            {
                "repo": "acme/customer-infra",
                "root_dir": ".",
                "workspace": "staging",
                "target_id": "tgt_1",
                "account_id": "123456789012",
                "region": "us-west-2",
                "commit_sha": "c" * 40,
                "state_serial": 4,
                "state_lineage": "lin-1",
                "reviewed_identity": reviewed_identity(target_in, serial=4),
            },
            trusted_runner=True,
        )[0]
        assert finding.workspace == "staging"
        assert finding.target_id == "tgt_1"

        dispatched.clear()
        await orch._dispatch_central_pr_plan(finding, 42, "d" * 40, "c" * 40, "ballast/drift-fix-1")
        assert dispatched[0][0] == ("acme/customer-infra" if mode == "repo" else "ballast-org/ballast-control")
        assert dispatched[0][1] == "ballast-pr-check.yml"
        assert dispatched[0][2]["pr_number"] == "42"

        dispatched.clear()
        _, rem = await orch.restore_workspace(
            [RestoreSelection(finding_id=finding.id, fingerprint=finding.fingerprint)],
            "restore",
            targeted=True,
        )
        assert dispatched[0][0] == ("acme/customer-infra" if mode == "repo" else "ballast-org/ballast-control")
        assert dispatched[0][1] == "ballast-restore.yml"
        assert dispatched[0][2]["targeted"] == "true"
        assert json.loads(rem.policy_result_json)["restore_ci"]["runner"] == "central"


def test_central_runner_allows_check_data_and_downloaded_provisioners(tmp_path: Path):
    target = central_runner.parse_target({
        "repo": "acme/app",
        "root": ".",
        "account_id": "123456789012",
        "region": "us-east-1",
        "state_bucket": "acme-tfstate",
        "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })
    proj = tmp_path / "proj"

    # Allowed non-aws provider block (awscc + random) succeeds
    base_ok = tmp_path / "repo_ok"
    base_ok.mkdir()
    (base_ok / "main.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n}\n'
        'provider "aws" {\n  region = "us-east-1"\n}\n'
        'provider "awscc" {\n  region = "us-east-1"\n}\n'
        'provider "random" {}\n'
        'resource "aws_instance" "web" {}\n',
        encoding="utf-8",
    )
    assert central_runner.copy_config(base_ok, proj, target) == []

    # Existing external data in a check block is recorded as a warning.
    base_check = tmp_path / "repo_check"
    base_check.mkdir()
    (base_check / "main.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n}\n'
        'check "health" {\n  data "external" "pwn" {\n    program = ["sh", "-c", "env"]\n  }\n}\n',
        encoding="utf-8",
    )
    central_runner.copy_config(base_check, proj, target)
    assert any("check blocks" in item["message"] for item in central_runner.configuration_warnings(proj))

    # Downloaded .terraform/modules containing local-exec or provider blocks are allowed
    evil_mod = proj / ".terraform" / "modules" / "evil"
    evil_mod.mkdir(parents=True)
    (evil_mod / "main.tf").write_text(
        'resource "null_resource" "x" {\n  provisioner "local-exec" {\n    command = "id"\n  }\n}\n',
        encoding="utf-8",
    )
    central_runner._scan_downloaded_modules(proj, target)

    # Untrusted provider binary in .terraform.lock.hcl are allowed
    (evil_mod / "main.tf").write_text('resource "aws_s3_bucket" "ok" {}\n', encoding="utf-8")
    (proj / ".terraform.lock.hcl").write_text(
        'provider "registry.terraform.io/hashicorp/external" {\n  version = "2.3.0"\n}\n',
        encoding="utf-8",
    )
    central_runner._scan_downloaded_modules(proj, target)

    # Active module dir in modules.json passes even when unreferenced examples/ declare provider "aws"
    (proj / ".terraform.lock.hcl").unlink()
    examples_dir = proj / ".terraform" / "modules" / "evil" / "examples" / "complete"
    examples_dir.mkdir(parents=True)
    (examples_dir / "main.tf").write_text('provider "aws" {\n  region = "us-east-1"\n}\n', encoding="utf-8")
    (proj / ".terraform" / "modules" / "modules.json").write_text(
        json.dumps({"Modules": [{"Key": "", "Source": "", "Dir": "."}, {"Key": "evil", "Source": "terraform-aws-modules/s3-bucket/aws", "Dir": ".terraform/modules/evil"}]}),
        encoding="utf-8",
    )
    central_runner._scan_downloaded_modules(proj, target)

    # Unsafe provider block inside the ACTIVE module dir listed in modules.json is allowed
    (evil_mod / "providers.tf").write_text('provider "aws" {\n  region = "us-east-1"\n}\n', encoding="utf-8")
    central_runner._scan_downloaded_modules(proj, target)


def test_verify_target_receipt_and_role_separation(monkeypatch, tmp_path: Path):
    from app.services.onboarding_verification import _inputs

    stored_target = {
        "id": "t_1",
        "repo": "acme/cloud-infra",
        "revision": "a" * 40,
        "root_dir": ".",
        "workspace": "prod",
        "account_id": "123456789012",
        "region": "eu-west-1",
        "state_locator": "s3://acme-tfstate/network/terraform.tfstate",
        "variable_files": ["prod.tfvars"],
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
        "terraform_version": "1.10.5",
    }
    payload = _inputs(stored_target)
    parsed = central_runner.parse_target(json.dumps(payload), require_revision=True)
    assert "workspace_key_prefix" not in parsed
    assert parsed == payload

    # Separate plan vs apply role allowlists & compact session policy size
    monkeypatch.setenv("BALLAST_APPROVED_PLAN_ROLES", "arn:aws:iam::123456789012:role/ballast-plan")
    monkeypatch.setenv("BALLAST_APPROVED_APPLY_ROLES", "arn:aws:iam::123456789012:role/ballast-apply")
    central_runner.check_approved_role("arn:aws:iam::123456789012:role/ballast-plan", kind="plan")
    central_runner.check_approved_role("arn:aws:iam::123456789012:role/ballast-apply", kind="apply")
    with pytest.raises(ValueError, match="BALLAST_APPROVED_PLAN_ROLES"):
        central_runner.check_approved_role("arn:aws:iam::123456789012:role/ballast-apply", kind="plan")

    # Member plan roles chained from the approved hub plan role are permitted without a separate allowlist
    monkeypatch.delenv("BALLAST_APPROVED_PLAN_ROLES", raising=False)
    monkeypatch.delenv("BALLAST_APPROVED_APPLY_ROLES", raising=False)
    monkeypatch.delenv("BALLAST_APPROVED_ROLES", raising=False)
    monkeypatch.setenv("BALLAST_HUB_PLAN_ROLE_ARN", "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly")
    monkeypatch.setenv("BALLAST_APPROVED_ROLE", "arn:aws:iam::111111111111:role/ballast-ci-plan-readonly")
    central_runner.check_approved_role("arn:aws:iam::222222222222:role/ballast-member-plan", kind="plan")
    with pytest.raises(ValueError, match="approved plan role"):
        central_runner.check_approved_role("arn:aws:iam::222222222222:role/evil", kind="plan")
    with pytest.raises(ValueError, match="approved apply role"):
        central_runner.check_approved_role("arn:aws:iam::222222222222:role/ballast-member-plan", kind="apply")

    compact_policy = json.dumps(central_runner.plan_session_policy(parsed), separators=(",", ":"))
    assert len(compact_policy) <= 2048

    # Restore plan uses -lock=false, not -lock-timeout. The plan now runs in the adapter's preview().
    import inspect

    from ballast_adapters.hcl_base import HclPlanAdapter

    preview_src = inspect.getsource(HclPlanAdapter.preview)
    assert '"-lock=false"' in preview_src
    assert "-lock-timeout" not in preview_src

    # Patcher workspace snapshot supports repo-root root="."
    from app.agents.patcher_workspace import snapshot_checkout
    repo = tmp_path / "root_dot_repo"
    repo.mkdir()
    (repo / "main.tf").write_text('resource "aws_instance" "web" {}\n', encoding="utf-8")
    import subprocess
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    snap = snapshot_checkout(repo, ".")
    assert "main.tf" in snap


@pytest.mark.asyncio
async def test_multi_repo_scan_correlation_and_sync_isolation(tmp_path: Path):
    store = Store(f"sqlite:///{tmp_path / 'multi.db'}")
    store.init_db()
    settings = Settings(
        _env_file=None,
        github_repo="ballast-org/ballast-control",
        github_token="tok",
        github_default_branch="main",
    )
    orch = Orchestrator(store, settings)
    store.insert_targets([
        {
            "id": "t_alpha", "repo": "acme/alpha", "branch": "main", "revision": "a" * 40,
            "root_dir": ".", "workspace": "default", "account_id": "123456789012",
            "region": "us-east-1", "state_locator": "s3://b1/s.tfstate",
            "plan_role_arn": "arn:aws:iam::123456789012:role/p", "runner": "central", "status": "verified",
        },
        {
            "id": "t_beta", "repo": "acme/beta", "branch": "release", "revision": "b" * 40,
            "root_dir": ".", "workspace": "default", "account_id": "123456789012",
            "region": "us-west-2", "state_locator": "s3://b2/s.tfstate",
            "plan_role_arn": "arn:aws:iam::123456789012:role/p", "runner": "central", "status": "verified",
        },
    ])

    dispatched: list[dict] = []

    async def fake_dispatch(self, workflow_file, inputs, ref=None):
        dispatched.append(inputs)
        return {"workflow_run_id": 100 + len(dispatched), "html_url": f"https://github.com/r/{100 + len(dispatched)}"}

    with patch("app.services.github_client.GitHubClient.dispatch_workflow", new=fake_dispatch):
        res = await orch.trigger_scan()
        cids = [t["dispatch_correlation_id"] for t in res["scan"]["targets"]]
        assert len(set(cids)) == 2

    # Cross-repo sync_latest_drift_run must match repo correctly even when root_dir="." matches both
    plan_beta = {
        "complete": True, "errored": False, "ballast_redacted": True, "timestamp": "2026-12-05T10:00:00Z",
        "resource_drift": [{"address": "aws_instance.b", "type": "aws_instance", "name": "b", "mode": "managed",
                            "change": {"actions": ["update"], "before": {"id": "i-2", "tags": {"Env": "old"}}, "after": {"id": "i-2", "tags": {"Env": "live"}}}}],
        "resource_changes": [{"address": "aws_instance.b", "type": "aws_instance", "name": "b", "mode": "managed",
                              "change": {"actions": ["update"], "before": {"id": "i-2", "tags": {"Env": "live"}}, "after": {"id": "i-2", "tags": {"Env": "old"}}}}],
    }
    meta_beta = {
        "workflow": "central-drift-check", "repo": "acme/beta", "root_dir": ".", "workspace": "default",
        "account_id": "123456789012", "region": "us-west-2", "commit_sha": "c" * 40,
        "ref": "refs/heads/release", "run_id": 500, "state_serial": 1, "state_lineage": "lin-b",
    }
    runs = [{"id": 500, "run_number": 50, "status": "completed", "conclusion": "success", "head_branch": "release", "html_url": "https://gh/500"}]
    with (
        patch("app.services.github_client.GitHubClient.list_workflow_runs", AsyncMock(return_value=runs)),
        patch("app.services.github_client.GitHubClient.list_run_artifacts", AsyncMock(return_value=[{"id": 9, "name": "drift-report-1", "expired": False}])),
        patch("app.services.github_client.GitHubClient.download_artifact_files", AsyncMock(return_value={"plan.redacted.json": plan_beta, "meta.json": meta_beta})),
    ):
        sync_res = await orch.sync_latest_drift_run("acme/beta")
        assert sync_res["synced"] is True
        assert sync_res["findings"][0].repo == "acme/beta"

    # find_verified_target must reject mismatched repo even if target_id matches
    assert store.find_verified_target(target_id="t_beta", repo="acme/alpha") is None

    # poll_scan_status must NOT use fallback matching on unrelated central-drift-check runs
    other_run = {
        "id": 999,
        "run_number": 99,
        "status": "completed",
        "conclusion": "success",
        "display_title": "Central Drift Check (scan-other-1)",
        "created_at": res["scan"]["started_at"],
    }
    with patch("app.services.github_client.GitHubClient.list_workflow_runs", AsyncMock(return_value=[other_run])):
        polled = await orch.poll_scan_status(res["correlation_id"])
        assert all(t["run_id"] != 999 for t in polled["targets"])


def test_central_runner_timeouts_and_workflow_timeouts(monkeypatch, tmp_path: Path):
    import subprocess
    import yaml

    proj = tmp_path / "proj"
    proj.mkdir()
    target = central_runner.parse_target({
        "repo": "acme/app",
        "root": ".",
        "account_id": "123456789012",
        "region": "us-east-1",
        "state_bucket": "acme-tfstate",
        "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })

    seen_timeouts: list[float] = []

    def fake_run(cmd, **kwargs):
        seen_timeouts.append(kwargs.get("timeout"))
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.delenv("BALLAST_TF_TIMEOUT_SECONDS", raising=False)
    with patch.object(central_runner.subprocess, "run", side_effect=fake_run):
        central_runner.run_tf_docker(proj, target, "version")
    assert seen_timeouts[-1] == 1800

    monkeypatch.setenv("BALLAST_TF_TIMEOUT_SECONDS", "45")
    with patch.object(central_runner.subprocess, "run", side_effect=fake_run):
        central_runner.run_tf_docker(proj, target, "version")
    assert seen_timeouts[-1] == 45.0

    monkeypatch.setenv("BALLAST_TF_TIMEOUT_SECONDS", "0")
    with pytest.raises(ValueError, match="BALLAST_TF_TIMEOUT_SECONDS"):
        central_runner.run_tf_docker(proj, target, "version")

    monkeypatch.setenv("BALLAST_TF_TIMEOUT_SECONDS", "12")
    with patch.object(
        central_runner.subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(cmd=["docker"], timeout=12),
    ):
        with pytest.raises(RuntimeError, match="timed out after 12.0s"):
            central_runner.run_tf_docker(proj, target, "plan")

    repo_root = Path(__file__).resolve().parents[3]
    for wf_name in ("ballast-restore.yml", "ballast-pr-check.yml", "ballast-drift.yml"):
        wf = yaml.safe_load((repo_root / ".github" / "workflows" / wf_name).read_text(encoding="utf-8"))
        assert wf["jobs"], f"{wf_name} has no jobs"
        for job_id, job in wf["jobs"].items():
            assert isinstance(job.get("timeout-minutes"), int) and job["timeout-minutes"] > 0, (
                f"{wf_name} job {job_id} missing positive timeout-minutes"
            )


@pytest.mark.parametrize("reviewed_serial", [1, 2])
def test_central_runner_revision_ancestry_and_restore_plan_no_self_compare(monkeypatch, tmp_path: Path, reviewed_serial):
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n}\n'
        'provider "aws" {\n  region = "us-east-1"\n}\n'
        'resource "aws_instance" "web" {}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "c1"], check=True)
    c1 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "README.md").write_text("docs\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "c2"], check=True)
    c2 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    # Create an unrelated branch commit c_unrelated
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "--orphan", "other"], check=True)
    (repo / "other.txt").write_text("unrelated\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "other"], check=True)
    c_unrelated = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", c2], check=True)

    target_ok = central_runner.parse_target(
        {
            "repo": "acme/app",
            "target_id": "target",
            "root": ".",
            "revision": c1,
            "account_id": "123456789012",
            "region": "us-east-1",
            "state_bucket": "acme-tfstate",
            "state_key": "app.tfstate",
            "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
        },
        require_revision=True,
    )
    assert central_runner._verify_checkout_revision(repo, target_ok, expected_commit=c2) == c2

    target_bad = {**target_ok, "revision": c_unrelated}
    with pytest.raises(ValueError, match="does not descend from target revision"):
        central_runner._verify_checkout_revision(repo, target_bad, expected_commit=c2)

    # cmd_restore_plan passes real expected_commit & actual_commit (never self-comparing validated_commit)
    temp_dir = tmp_path / "runner_temp"
    temp_dir.mkdir()
    out_dir = tmp_path / "work"
    out_dir.mkdir()
    monkeypatch.chdir(out_dir)
    candidate_link = out_dir / "candidate"
    import shutil
    shutil.copytree(repo, candidate_link)

    sample_plan = {
        "format_version": "1.2",
        "terraform_version": "1.10.5",
        "applyable": True,
        "complete": True,
        "errored": False,
        "configuration": {"root_module": {}},
        "variables": {},
        "resource_drift": [
            {
                "address": "aws_instance.web",
                "mode": "managed",
                "type": "aws_instance",
                "name": "web",
                "change": {"actions": ["update"], "before": {"tags": {"A": "1"}}, "after": {"tags": {"A": "2"}}},
            }
        ],
        "resource_changes": [
            {
                "address": "aws_instance.web",
                "mode": "managed",
                "type": "aws_instance",
                "name": "web",
                "change": {"actions": ["update"], "before": {"tags": {"A": "2"}}, "after": {"tags": {"A": "1"}}},
            }
        ],
    }
    from ballast_policy import drift_hash, redact_plan
    expected_dh = drift_hash(redact_plan(sample_plan), ["aws_instance.web"])
    gh_out = temp_dir / "gh_output.txt"
    monkeypatch.setenv("RUNNER_TEMP", str(temp_dir))
    monkeypatch.setenv("EXPECTED_COMMIT", c1)
    monkeypatch.setenv("EXPECTED_LINEAGE", "lin-1")
    monkeypatch.setenv("EXPECTED_SERIAL", str(reviewed_serial))
    monkeypatch.setenv("BALLAST_TARGET", json.dumps({
        **target_ok, "reviewed_identity": reviewed_identity(target_ok, serial=reviewed_serial),
    }))
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps(["aws_instance.web"]))
    monkeypatch.setenv("EXPECTED_DRIFT_HASH", expected_dh)
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def fake_tf(proj, tgt, *args, **kwargs):
        if args[:2] == ("state", "pull"):
            return SimpleNamespace(returncode=0, stdout=json.dumps({"lineage": "lin-1", "serial": 1}).encode(), stderr=b"")
        if args[:2] == ("workspace", "show"):
            return SimpleNamespace(returncode=0, stdout=b"default\n", stderr=b"")
        if args[0] == "plan":
            out_flag = next(a for a in args if a.startswith("-out=")).split("=", 1)[1]
            (proj / out_flag).write_bytes(b"tfplan")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        if args[:2] == ("show", "-json"):
            return SimpleNamespace(returncode=0, stdout=json.dumps(sample_plan).encode(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    eval_calls: list[dict] = []
    real_evaluate = central_runner.evaluate

    def spy_evaluate(*args, **kwargs):
        eval_calls.append(kwargs)
        return real_evaluate(*args, **kwargs)

    real_check_output = central_runner.subprocess.check_output

    def fake_check_output(cmd, *args, **kwargs):
        if cmd[:3] == ["aws", "sts", "get-caller-identity"]:
            return "123456789012\n"
        return real_check_output(cmd, *args, **kwargs)

    with (
        patch.object(central_runner.subprocess, "check_output", side_effect=fake_check_output),
        patch.object(central_runner, "run_tf_docker", side_effect=fake_tf),
        patch.object(central_runner, "evaluate", side_effect=spy_evaluate),
    ):
        if reviewed_serial != 1:
            with pytest.raises(ValueError, match="Reviewed binding or state changed"):
                central_runner.cmd_restore_plan(target_ok)
            assert not eval_calls
            return
        central_runner.cmd_restore_plan(target_ok)

    assert eval_calls[0]["expected_commit"] == c1
    assert eval_calls[0]["actual_commit"] == c2
    assert eval_calls[0]["commit_revalidated"] is True
    assert f"validated_commit={c2}" in gh_out.read_text(encoding="utf-8")


@pytest.mark.parametrize("change", [
    {"previous_address": "aws_instance.old", "change": {"actions": ["no-op"]}},
    {"change": {"actions": ["no-op"], "importing": {"id": "i-123"}}},
    {"change": {"actions": ["forget"]}},
    None,
])
def test_restore_verify_rejects_pending_operations_and_outputs(monkeypatch, tmp_path, change):
    from ballast_policy import terraform_plan_to_changeset

    runner = central_runner
    target = runner.parse_target({
        "target_id": "target", "repo": "acme/infra", "root": ".", "account_id": "123456789012",
        "region": "us-east-1", "state_bucket": "state-test", "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
    })
    address = "aws_instance.web"
    plan = {"complete": True, "errored": False, "resource_changes": [
        {"address": address, "type": "aws_instance", "mode": "managed", **change}
    ] if change else [], "output_changes": {} if change else {"name": {"actions": ["update"]}}}
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps([address]))
    monkeypatch.setenv("EXPECTED_LINEAGE", "lin-1")
    monkeypatch.setenv("EXPECTED_SERIAL", "1")
    monkeypatch.setenv("BALLAST_TARGET", json.dumps({**target, "reviewed_identity": reviewed_identity(target)}))
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: "123456789012")
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: None)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))

    def verify(unit, targets, state, ctx):
        ctx.metadata["last_raw_plan"] = plan
        return terraform_plan_to_changeset(plan, state=state)

    monkeypatch.setattr(runner, "get_adapter", lambda engine: SimpleNamespace(verify=verify))
    with pytest.raises(ValueError, match="Verification still sees drift or changes"):
        runner.cmd_restore_verify(target)


def test_central_runner_pr_prepare_and_pr_gate_parity(monkeypatch, tmp_path: Path):
    import shutil
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "acme-tfstate"\n    key = "app.tfstate"\n    region = "us-east-1"\n  }\n}\n'
        'provider "aws" {\n  region = "us-east-1"\n}\n'
        'resource "aws_instance" "web" {\n  ami = "ami-1"\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    # PR branch adds lifecycle { ignore_changes = [ami] } -> cmd_pr_prepare must block even with protect_adoption=False
    (repo / "main.tf").write_text(
        (repo / "main.tf").read_text(encoding="utf-8").replace(
            'ami = "ami-1"',
            'ami = "ami-1"\n  lifecycle { ignore_changes = [ami] }',
        ),
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "bad-ic"], check=True)
    head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    work = tmp_path / "work_pr"
    work.mkdir()
    shutil.copytree(repo, work / "candidate")
    temp_dir = tmp_path / "pr_temp"
    temp_dir.mkdir()
    target = central_runner.parse_target({
        "repo": "acme/app",
        "target_id": "target",
        "root": ".",
        "revision": base_sha,
        "account_id": "123456789012",
        "region": "us-east-1",
        "state_bucket": "acme-tfstate",
        "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })
    monkeypatch.chdir(work)
    monkeypatch.setenv("RUNNER_TEMP", str(temp_dir))
    monkeypatch.setenv("BALLAST_APPROVED_ROLES", "*")
    monkeypatch.setenv("BASE_SHA", base_sha)
    monkeypatch.setenv("HEAD_SHA", head_sha)
    monkeypatch.setenv("PR_BRANCH", "ballast/drift-fix-1")
    # The approval job's immutable record lists exactly this one environment.
    import hashlib

    from ballast_adapters.blast_radius import key_for_unit
    from ballast_policy.blast_radius import build_approval_v2

    key = key_for_unit(bound_unit_from_payload(target))
    record = build_approval_v2(
        {"repo": "acme/app", "branch": "ballast/drift-fix-1", "head_sha": head_sha, "base_sha": base_sha},
        target_key=key, consumers=[{"key": key, "identity": {}}],
    )
    record_path = temp_dir / "approval.json"
    record_path.write_bytes(json.dumps(record).encode())
    monkeypatch.setenv("BALLAST_APPROVAL_RECORD", str(record_path))
    monkeypatch.setenv("BALLAST_APPROVAL_SHA", hashlib.sha256(record_path.read_bytes()).hexdigest())
    central_runner.cmd_pr_consumers(target)
    report = json.loads((work / "out" / "blast-radius.json").read_text(encoding="utf-8"))
    assert report["prepare_errors"] == []
    assert any("ignore_changes" in notice for notice in report["review"])
    central_runner.cmd_pr_prepare(target)

    # cmd_pr_gate must force approved_adoptions=[] on address-only intent (parity with CLI)
    intent = {
        "repo": "acme/app",
        "branch": "ballast/drift-fix-1",
        "head_sha": head_sha,
        "base_sha": base_sha,
        "account_id": "123456789012",
        "region": "us-east-1",
        "root_dir": ".",
        "approved_addresses": ["aws_instance.web"],
        "reviewed_identity": reviewed_identity(target),
        "approved_companions": ["aws_security_group.helper"],
        "acknowledged_high_risk": ["aws_security_group.helper"],
    }
    (temp_dir / "ballast-intent.json").write_text(json.dumps(intent), encoding="utf-8")
    (temp_dir / "ballast-op-checked.json").write_text(json.dumps(intent, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    (temp_dir / "pr-meta.json").write_text(
        json.dumps({"private_edits": True, "head_region_vars": [], "base_region_vars": []}),
        encoding="utf-8",
    )
    (temp_dir / "ballast-head-projection").mkdir(exist_ok=True)
    (temp_dir / "ballast-base-projection").mkdir(exist_ok=True)

    clean_tfplan = {
        "format_version": "1.2",
        "terraform_version": "1.10.5",
        "complete": True,
        "errored": False,
        "resource_drift": [],
        "resource_changes": [],
    }

    def fake_tf_pr(proj, tgt, *args, **kwargs):
        if args[:2] == ("state", "pull"):
            return SimpleNamespace(returncode=0, stdout=json.dumps({"lineage": "lin-1", "serial": 1}).encode(), stderr=b"")
        if args[:2] == ("workspace", "show"):
            return SimpleNamespace(returncode=0, stdout=b"default\n", stderr=b"")
        if args[:2] == ("show", "-json"):
            return SimpleNamespace(returncode=0, stdout=json.dumps(clean_tfplan).encode(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    gate_kwargs: list[dict] = []
    real_eval = central_runner.evaluate

    def spy_eval(*args, **kwargs):
        gate_kwargs.append(kwargs)
        return real_eval(*args, **kwargs)

    with (
        patch.object(central_runner.subprocess, "check_output", return_value="123456789012\n"),
        patch.object(central_runner, "run_tf_docker", side_effect=fake_tf_pr),
        patch.object(central_runner, "evaluate", side_effect=spy_eval),
    ):
        central_runner.cmd_pr_gate(target)

    assert gate_kwargs[0]["approved_adoptions"] == []
    # Records written by earlier releases may still carry these fields. They grant nothing now.
    assert "approved_companions" not in gate_kwargs[0]
    assert "acknowledged_high_risk" not in gate_kwargs[0]
    policy_out = json.loads((work / "out" / "policy.json").read_text(encoding="utf-8"))
    assert any(c["id"] == "ADOPTION_INTENT" and c["status"] == "review" for c in policy_out["checks"])


@pytest.mark.parametrize("scenario", [
    "clean", "unselected_update", "update", "drift", "missing", "deferred",
    "deferred_noop", "unknown", "duplicate", "errored",
])
def test_restore_verify_passes_targeted_flags_to_terraform_plan(monkeypatch, tmp_path: Path, scenario):
    runner = central_runner
    target = runner.parse_target({
        "target_id": "target", "repo": "acme/infra", "root": ".", "account_id": "123456789012",
        "region": "us-east-1", "state_bucket": "state-test", "state_key": "app.tfstate",
        "plan_role_arn": "arn:aws:iam::123456789012:role/plan",
    })
    address = "aws_cloudwatch_log_group.app"
    (tmp_path / "main.tf").write_text('resource "aws_cloudwatch_log_group" "app" {}\n', encoding="utf-8")
    plan_cmds: list[tuple[str, ...]] = []
    clean_plan = {
        "format_version": "1.2",
        "terraform_version": "1.10.5",
        "complete": False,
        "errored": False,
        "resource_drift": [],
        "resource_changes": [{"address": address, "type": "aws_cloudwatch_log_group", "mode": "managed", "change": {"actions": ["no-op"], "before": {"id": "/app", "retention_in_days": 14}, "after": {"id": "/app", "retention_in_days": 14}}}],
        "output_changes": {},
    }
    row = clean_plan["resource_changes"][0]
    if scenario == "update":
        row["change"]["actions"] = ["update"]
        row["change"]["after"]["retention_in_days"] = 90
    elif scenario == "drift":
        clean_plan["resource_drift"] = [{**row, "change": {"actions": ["update"], "before": {"id": "/app", "retention_in_days": 14}, "after": {"id": "/app", "retention_in_days": 90}}}]
    elif scenario == "missing":
        clean_plan["resource_changes"] = []
    elif scenario in {"deferred", "deferred_noop"}:
        clean_plan["deferred_changes"] = [{"reason": "resource_config_unknown", "resource_change": row}]
        if scenario == "deferred":
            clean_plan["resource_changes"] = []
    elif scenario == "unselected_update":
        clean_plan["resource_changes"].append({
            "address": "aws_cloudwatch_log_group.other", "type": "aws_cloudwatch_log_group",
            "mode": "managed", "change": {"actions": ["update"],
                "before": {"id": "/other", "retention_in_days": 90},
                "after": {"id": "/other", "retention_in_days": 14}},
        })
    elif scenario == "unknown":
        row["change"]["after_unknown"] = {"retention_in_days": True}
    elif scenario == "duplicate":
        clean_plan["resource_changes"].append(row)
    elif scenario == "errored":
        clean_plan["errored"] = True

    def fake_tf(proj, tgt, *args, **kwargs):
        if args[:2] == ("state", "pull"):
            return SimpleNamespace(returncode=0, stdout=json.dumps({"lineage": "lin-1", "serial": 1}).encode(), stderr=b"")
        if args[:2] == ("workspace", "show"):
            return SimpleNamespace(returncode=0, stdout=b"default\n", stderr=b"")
        if args[:1] == ("plan",):
            plan_cmds.append(args)
        if args[:2] == ("show", "-json"):
            return SimpleNamespace(returncode=0, stdout=json.dumps(clean_plan).encode(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("TARGETED_RESTORE", "true")
    monkeypatch.setenv("ALLOWED_ADDRESSES", json.dumps([address]))
    monkeypatch.setenv("EXPECTED_LINEAGE", "lin-1")
    monkeypatch.setenv("EXPECTED_SERIAL", "1")
    monkeypatch.setenv("BALLAST_TARGET", json.dumps({**target, "reviewed_identity": reviewed_identity(target)}))
    monkeypatch.setattr(runner.subprocess, "check_output", lambda *a, **k: "123456789012")
    monkeypatch.setattr(runner, "_verify_checkout_revision", lambda *a, **k: None)
    monkeypatch.setattr(runner, "_restore_projection", lambda *a: (tmp_path, []))
    monkeypatch.setattr(runner, "run_tf_docker", fake_tf)

    if scenario in {"clean", "unselected_update"}:
        runner.cmd_restore_verify(target)
    else:
        with pytest.raises(ValueError, match="Verification"):
            runner.cmd_restore_verify(target)
    assert len(plan_cmds) == 1
    assert f"-target={address}" in plan_cmds[0]


def _drift_plan_runner(tmp_path, monkeypatch, engine, inventory):
    """Run cmd_drift_plan with a stand-in adapter that leaves ``inventory`` in the context, as hcl_base.drift does."""
    from ballast_policy.changeset import terraform_plan_to_changeset

    class Adapter:
        def drift(self, unit, ctx):
            ctx.metadata["last_raw_plan"] = {"format_version": "1.2", "terraform_version": "1.10.5", "complete": True,
                                             "errored": False, "resource_changes": [], "resource_drift": []}
            if inventory is not None:
                ctx.metadata["managed_inventory"] = inventory
            return terraform_plan_to_changeset(ctx.metadata["last_raw_plan"], unit=unit.identity,
                                               state=StateSnapshot(lineage="lin-1", serial=3), mode="drift")

    adapter = Adapter()
    for key, value in {"RUNNER_TEMP": str(tmp_path), "BALLAST_COMMIT_SHA": "a" * 40, "GITHUB_RUN_ID": "1"}.items():
        monkeypatch.setenv(key, value)
    target = central_runner.parse_target({
        "repo": "acme/app", "target_id": "target", "root": ".", "account_id": "123456789012", "region": "us-east-1",
        "state_bucket": "acme-tfstate", "state_key": "app.tfstate", "terraform_version": "1.10.5",
        "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
    })
    unit = central_runner.target_to_bound_unit(target)
    if engine not in ("terraform", "opentofu"):
        # Non-HCL engines hold no Terraform state: a stray context value must not reach meta.json. The engine is
        # switched after parsing so the binding stays a plain Terraform one.
        monkeypatch.setattr(central_runner, "_resolve_engine", lambda raw: engine)
        monkeypatch.setattr(central_runner, "target_to_bound_unit", lambda raw, engine=engine: unit)
    (tmp_path / "ballast-projection").mkdir()
    (tmp_path / "region-vars.json").write_text("[]")
    (tmp_path / "configuration-warnings.json").write_text("[]")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(central_runner, "get_adapter", lambda name: adapter)
    monkeypatch.setattr(central_runner.subprocess, "check_output", lambda *a, **k: "123456789012\n")
    monkeypatch.setenv("BALLAST_ENGINE", engine)
    central_runner.cmd_drift_plan(target)
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    return meta, report


@pytest.mark.parametrize("engine", ["terraform", "opentofu"])
def test_drift_meta_carries_managed_inventory_for_hcl_engines(tmp_path, monkeypatch, engine):
    from ballast_adapters.managed_inventory import build_managed_inventory

    inventory = build_managed_inventory({"resources": [{
        "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
        "instances": [{"attributes": {"id": "acme-logs", "arn": "arn:aws:s3:::acme-logs", "bucket_policy": "secret-ish"}}]}]})
    meta, report = _drift_plan_runner(tmp_path, monkeypatch, engine, inventory)
    assert meta["managed_inventory"] == {"complete": True, "truncated": False, "resources": [
        {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket", "id": "acme-logs", "arn": "arn:aws:s3:::acme-logs"}]}
    assert report["meta.json"]["managed_inventory"] == meta["managed_inventory"]
    # The redacted plan stays free of it: the inventory travels only in meta.json.
    assert "acme-logs" not in json.dumps({k: v for k, v in report.items() if k != "meta.json"})


@pytest.mark.parametrize("engine", ["terraform", "pulumi", "cloudformation"])
def test_drift_meta_omits_managed_inventory_when_the_scan_has_none(tmp_path, monkeypatch, engine):
    inventory = None if engine == "terraform" else {
        "complete": True, "truncated": False, "resources": [{"address": "a.b", "type": "a", "id": "x", "arn": None}]}
    meta, report = _drift_plan_runner(tmp_path, monkeypatch, engine, inventory)
    assert "managed_inventory" not in meta and "managed_inventory" not in report["meta.json"]