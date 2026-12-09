"""Tests for engineer-supplied approved_companions and acknowledged_high_risk."""

from __future__ import annotations

import json
import shutil
import subprocess as real_subproc
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi.testclient import TestClient
from msp_policy.gate import evaluate

from app.agents.patcher import PATCHER_ENGINE, PatchResult
from app.config import Settings
from app.demo_fixtures import sg_ssh_drift_plan
from app.main import create_app
from app.models import normalize_terraform_addresses


@pytest.fixture(autouse=True)
def offline_publication(monkeypatch):
    monkeypatch.setattr("app.services.github_client.GitHubClient.find_branch_pull_request", AsyncMock(return_value=None))
    monkeypatch.setattr("app.services.github_client.GitHubClient.get_branch_head", AsyncMock(return_value=None))


def _make_git_repo(tmp_path: Path) -> tuple[Path, str]:
    repo_origin = tmp_path / "origin_repo"
    tf_dir = repo_origin / "msp-sandbox-infra" / "stacks" / "networking"
    tf_dir.mkdir(parents=True)
    (tf_dir / "sg.tf").write_text(
        'resource "aws_security_group" "app" {\n  name = "app-sg"\n}\n',
        encoding="utf-8",
    )
    real_subproc.run(["git", "init", "-q", str(repo_origin)], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.email", "t@local"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.name", "Test"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "add", "-A"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "commit", "-q", "-m", "base"], check=True)
    base_sha = real_subproc.check_output(["git", "-C", str(repo_origin), "rev-parse", "HEAD"], text=True).strip()
    return repo_origin, base_sha


@pytest.mark.parametrize(
    "valid",
    [
        ["aws_security_group.app"],
        ["module.network.aws_security_group.app"],
        ['module.net["prod"].module.sg[0].aws_vpc_security_group_ingress_rule.ssh["tcp"]'],
        ["aws_db_instance.primary[0]", "aws_db_instance.primary[0]"],
    ],
)
def test_normalize_terraform_addresses_accepts_valid_and_deduplicates(valid: list[str]):
    result = normalize_terraform_addresses(valid)
    assert len(result) == len(set(valid))
    assert result[0] == valid[0]


@pytest.mark.parametrize(
    "invalid",
    [
        [""],
        ["   "],
        ["not-an-address"],
        ["module.net"],
        ["aws_security_group.app.ingress"],
        ["aws_security_group.app; rm -rf /"],
        ["0.0.0.0/0"],
        ["../etc/passwd"],
        ["aws_security_group.app\nevil"],
    ],
)
def test_normalize_terraform_addresses_rejects_invalid(invalid: list[str]):
    with pytest.raises(ValueError, match="Invalid Terraform resource address"):
        normalize_terraform_addresses(invalid, field_name="acknowledged_high_risk")


def test_update_and_reconcile_reject_invalid_addresses_and_missing_rationale(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'val.db'}",
        github_repo="",
        github_token="",
        dry_run_github=True,
        allow_insecure_local=True,
    )
    with TestClient(create_app(settings)) as client:
        ingested = client.post(
            "/api/scans/ingest",
            json={"plan": sg_ssh_drift_plan(), "meta": {"account_id": "111122223333"}},
        )
        assert ingested.status_code == 200
        finding = ingested.json()["findings"][0]
        detail = client.get(f"/api/findings/{finding['id']}").json()
        surface = detail["decision_surface"]
        first_item = surface["compiledItems"][0]
        pr_opt = next(o for o in first_item["options"] if o["execution_kind"] == "terraform_pr")

        # 1. Invalid companion address rejected on update-terraform
        r1 = client.post(
            f"/api/findings/{finding['id']}/remediate/update-terraform",
            json={
                "rationale": "approved",
                "expected_fingerprint": detail["fingerprint"],
                "approved_companions": ["not a valid address"],
            },
        )
        assert r1.status_code == 422

        # 2. acknowledged_high_risk without rationale rejected on update-terraform
        r2 = client.post(
            f"/api/findings/{finding['id']}/remediate/update-terraform",
            json={
                "rationale": "   ",
                "expected_fingerprint": detail["fingerprint"],
                "acknowledged_high_risk": ["aws_security_group.app"],
            },
        )
        assert r2.status_code == 422
        assert "rationale" in r2.text.lower()

        # 3. Invalid high-risk address rejected on reconcile
        r3 = client.post(
            f"/api/findings/{finding['id']}/reconcile",
            json={
                "rationale": "intentional public SSH",
                "expected_fingerprint": detail["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "acknowledged_high_risk": ["module.only"],
                "selections": [{"item_id": first_item["item_id"], "option_id": pr_opt["option_id"], "inputs": {}, "note": ""}],
            },
        )
        assert r3.status_code == 422

        # 4. acknowledged_high_risk without rationale rejected on reconcile
        r4 = client.post(
            f"/api/findings/{finding['id']}/reconcile",
            json={
                "rationale": "",
                "expected_fingerprint": detail["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "acknowledged_high_risk": ["aws_security_group.app"],
                "selections": [{"item_id": first_item["item_id"], "option_id": pr_opt["option_id"], "inputs": {}, "note": ""}],
            },
        )
        assert r4.status_code == 422
        assert "rationale" in r4.text.lower()


def test_reconcile_persists_companions_and_high_risk_into_approval_record_audit_and_reapprove(tmp_path: Path):
    repo_origin, base_sha = _make_git_repo(tmp_path)
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'ack.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="msp-drift-reports-test",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )

    s3_records: list[dict] = []
    fake_s3 = Mock()

    def record_put(**kwargs):
        s3_records.append(json.loads(kwargs["Body"].decode("utf-8")))
        return {}

    fake_s3.put_object.side_effect = record_put

    async def fake_open_pr(*_args, **_kwargs):
        return {"number": 91, "html_url": "https://github.com/TumblerWarren/AWS-MSP/pull/91"}

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None):
        p = Path(repo_dir) / finding.root_dir / "sg.tf"
        p.write_text(
            'resource "aws_security_group" "app" {\n  name = "app-sg"\n  description = "ssh-ack"\n}\n',
            encoding="utf-8",
        )
        return PatchResult(
            summary="Adopted ingress rule with risk ack",
            diff='--- a/sg.tf\n+++ b/sg.tf\n+  description = "ssh-ack"\n',
            modified_files=[f"{finding.root_dir}/sg.tf"],
            engine=PATCHER_ENGINE,
        )

    def copy_ws(_self, work_dir, branch_name, _finding):
        shutil.copytree(repo_origin, work_dir)
        real_subproc.run(["git", "-C", str(work_dir), "checkout", "-q", "-b", branch_name], check=True)

    orig_run = real_subproc.run

    def run_no_push(cmd, *args, **kwargs):
        if isinstance(cmd, list) and len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "push":
            return real_subproc.CompletedProcess(cmd, 0, stdout="", stderr="")
        return orig_run(cmd, *args, **kwargs)

    new_head = "a" * 40
    new_base = "b" * 40
    live_pr = AsyncMock(
        return_value={
            "number": 91,
            "state": "open",
            "head": {"sha": new_head, "ref": "msp/drift-fix-branch", "repo": {"full_name": "TumblerWarren/AWS-MSP"}},
            "base": {"sha": new_base},
        }
    )
    dispatch_wf = AsyncMock(return_value={"workflow_run_id": 777})

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.orchestrator.boto3.client", return_value=fake_s3),
        patch("app.services.github_client.GitHubClient.open_pull_request", new=fake_open_pr),
        patch("app.services.github_client.GitHubClient.get_pull_request", new=live_pr),
        patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch_wf),
        patch("app.services.orchestrator.Orchestrator._prepare_repo_workspace", new=copy_ws),
        patch("app.services.orchestrator.subprocess.run", side_effect=run_no_push),
        patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=fake_patch)),
    ):
        ing = client.post(
            "/api/scans/ingest",
            json={
                "plan": sg_ssh_drift_plan(),
                "meta": {
                    "root_dir": "msp-sandbox-infra/stacks/networking",
                    "commit_sha": base_sha,
                    "state_lineage": "lin-ack-1",
                    "state_serial": 4,
                    "account_id": "111122223333",
                    "region": "us-east-1",
                },
            },
        )
        assert ing.status_code == 200
        finding = ing.json()["findings"][0]
        detail = client.get(f"/api/findings/{finding['id']}").json()
        surface = detail["decision_surface"]

        # Select Update IaC for all items under ingress (full-field approval)
        pr_selections = []
        for item in surface["compiledItems"]:
            opt = next(o for o in item["options"] if o["execution_kind"] == "terraform_pr" and not o["inputs"] and not o.get("creates"))
            pr_selections.append({"item_id": item["item_id"], "option_id": opt["option_id"], "inputs": {}, "note": ""})

        rec = client.post(
            f"/api/findings/{finding['id']}/reconcile",
            json={
                "decided_by": "sec-eng",
                "rationale": "Bastion SSH temporarily required per INC-42",
                "expected_fingerprint": detail["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "approved_full_fields": ["ingress"],
                "approved_companions": ["aws_security_group_rule.companion", "aws_security_group_rule.companion"],
                "acknowledged_high_risk": ["aws_security_group.app"],
                "selections": pr_selections,
            },
        )
        assert rec.status_code == 200, rec.text
        assert len(s3_records) == 1
        approval_record = s3_records[0]
        assert approval_record["approved_companions"] == ["aws_security_group_rule.companion"]
        assert approval_record["acknowledged_high_risk"] == ["aws_security_group.app"]

        # Verify audit events recorded both fields
        audits = client.get(f"/api/findings/{finding['id']}/audit").json()
        started = next(a for a in audits if a["event_type"] == "update_terraform_started")
        prepared = next(a for a in audits if a["event_type"] == "terraform_patch_prepared")
        assert started["details"]["approved_companions"] == ["aws_security_group_rule.companion"]
        assert started["details"]["acknowledged_high_risk"] == ["aws_security_group.app"]
        assert prepared["details"]["approved_companions"] == ["aws_security_group_rule.companion"]
        assert prepared["details"]["acknowledged_high_risk"] == ["aws_security_group.app"]

        # Verify reapprove preserves approved_companions and acknowledged_high_risk
        rem_id = rec.json()["finding"]["latest_remediation"]["id"]
        reapp = client.post(
            f"/api/remediations/{rem_id}/reapprove",
            json={
                "decided_by": "sec-eng",
                "rationale": "Rebased on main",
                "expected_head_sha": new_head,
                "expected_base_sha": new_base,
            },
        )
        assert reapp.status_code == 200, reapp.text
        assert len(s3_records) == 2
        assert s3_records[1]["approved_companions"] == ["aws_security_group_rule.companion"]
        assert s3_records[1]["acknowledged_high_risk"] == ["aws_security_group.app"]

    # End-to-end check with real msp_policy.gate.evaluate():
    # Plan introduces a high-risk open ingress update on aws_security_group.app and a companion update on aws_security_group_rule.companion
    pr_plan = {
        "format_version": "1.2",
        "complete": True,
        "errored": False,
        "msp_redacted": True,
        "resource_changes": [
            {
                "address": "aws_security_group.app",
                "mode": "managed",
                "type": "aws_security_group",
                "name": "app",
                "change": {
                    "actions": ["update"],
                    "before": {"ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]}]},
                    "after": {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]},
                },
            },
            {
                "address": "aws_security_group_rule.companion",
                "mode": "managed",
                "type": "aws_security_group_rule",
                "name": "companion",
                "change": {
                    "actions": ["update"],
                    "before": {"description": "old"},
                    "after": {"description": "linked"},
                },
            },
        ],
    }
    base_plan = {"format_version": "1.2", "complete": True, "errored": False, "msp_redacted": True, "resource_changes": []}

    blocked = evaluate(
        pr_plan,
        "update",
        allowed=["aws_security_group.app"],
        baseline_plan=base_plan,
        allow_scoped_changes=True,
        scoped_custom_addresses=["aws_security_group.app"],
    )
    assert blocked["decision"] == "block"
    failed_ids = {c["id"] for c in blocked["checks"] if c["status"] == "fail"}
    assert {"HIGH_RISK_CHANGE", "COMPANION_UPDATES"} <= failed_ids

    allowed = evaluate(
        pr_plan,
        "update",
        allowed=["aws_security_group.app"],
        baseline_plan=base_plan,
        allow_scoped_changes=True,
        scoped_custom_addresses=["aws_security_group.app"],
        approved_companions=approval_record["approved_companions"],
        acknowledged_high_risk=approval_record["acknowledged_high_risk"],
    )
    assert allowed["decision"] == "allow"
    warned_ids = {c["id"] for c in allowed["checks"] if c["status"] == "warn"}
    assert {"HIGH_RISK_CHANGE", "COMPANION_UPDATES"} <= warned_ids


def test_update_terraform_endpoint_persists_companions_and_high_risk(tmp_path: Path):
    repo_origin, base_sha = _make_git_repo(tmp_path)
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'upd_ack.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="msp-drift-reports-test",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )

    s3_records: list[dict] = []
    fake_s3 = Mock()
    fake_s3.put_object.side_effect = lambda **kwargs: (s3_records.append(json.loads(kwargs["Body"].decode("utf-8"))), {})[1]

    async def fake_open_pr(*_args, **_kwargs):
        return {"number": 92, "html_url": "https://github.com/TumblerWarren/AWS-MSP/pull/92"}

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None):
        p = Path(repo_dir) / finding.root_dir / "sg.tf"
        p.write_text('resource "aws_security_group" "app" {\n  name = "app-sg"\n  description = "direct"\n}\n', encoding="utf-8")
        return PatchResult(
            summary="Adopted ingress rule directly",
            diff='--- a/sg.tf\n+++ b/sg.tf\n+  description = "direct"\n',
            modified_files=[f"{finding.root_dir}/sg.tf"],
            engine=PATCHER_ENGINE,
        )

    def copy_ws(_self, work_dir, branch_name, _finding):
        shutil.copytree(repo_origin, work_dir)
        real_subproc.run(["git", "-C", str(work_dir), "checkout", "-q", "-b", branch_name], check=True)

    orig_run = real_subproc.run

    def run_no_push(cmd, *args, **kwargs):
        if isinstance(cmd, list) and len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "push":
            return real_subproc.CompletedProcess(cmd, 0, stdout="", stderr="")
        return orig_run(cmd, *args, **kwargs)

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.orchestrator.boto3.client", return_value=fake_s3),
        patch("app.services.github_client.GitHubClient.open_pull_request", new=fake_open_pr),
        patch("app.services.orchestrator.Orchestrator._prepare_repo_workspace", new=copy_ws),
        patch("app.services.orchestrator.subprocess.run", side_effect=run_no_push),
        patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=fake_patch)),
    ):
        ing = client.post(
            "/api/scans/ingest",
            json={
                "plan": sg_ssh_drift_plan(),
                "meta": {
                    "root_dir": "msp-sandbox-infra/stacks/networking",
                    "commit_sha": base_sha,
                    "state_lineage": "lin-ack-2",
                    "state_serial": 5,
                    "account_id": "111122223333",
                    "region": "us-east-1",
                },
            },
        )
        finding = ing.json()["findings"][0]
        res = client.post(
            f"/api/findings/{finding['id']}/remediate/update-terraform",
            json={
                "decided_by": "sec-eng",
                "rationale": "Approved open SSH window",
                "expected_fingerprint": finding["fingerprint"],
                "adoption_paths": ["ingress"],
                "approved_companions": ["aws_security_group_rule.extra"],
                "acknowledged_high_risk": ["aws_security_group.app"],
            },
        )
        assert res.status_code == 200, res.text
        assert len(s3_records) == 1
        assert s3_records[0]["approved_companions"] == ["aws_security_group_rule.extra"]
        assert s3_records[0]["acknowledged_high_risk"] == ["aws_security_group.app"]



def test_agent_invocation_cannot_self_approve_companion_or_high_risk(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'agent.db'}",
        github_repo="",
        github_token="",
        dry_run_github=True,
        allow_insecure_local=True,
    )
    with TestClient(create_app(settings)) as client:
        ingested = client.post(
            "/api/scans/ingest",
            json={"plan": sg_ssh_drift_plan(), "meta": {"account_id": "111122223333"}},
        )
        finding = ingested.json()["findings"][0]
        for field in ("acknowledged_high_risk", "approved_companions"):
            resp = client.post(
                "/invocations",
                json={
                    "action": "update_terraform",
                    "finding_id": finding["id"],
                    "rationale": "agent decided",
                    "expected_fingerprint": finding["fingerprint"],
                    field: [finding["address"]],
                },
            )
            assert resp.status_code == 403, resp.text


@pytest.mark.asyncio
async def test_update_iac_alias_forwards_engineer_risk_approvals(tmp_path: Path):
    from app.services.orchestrator import Orchestrator
    from app.store import Store

    settings = Settings(database_url=f"sqlite:///{tmp_path / 'alias.db'}", allow_insecure_local=True)
    store = Store(settings.database_url)
    store.init_db()
    orch = Orchestrator(store, settings)
    with patch.object(orch, "decide_update_terraform", new=AsyncMock(return_value="ok")) as inner:
        await orch.decide_update_iac(
            "fnd_x",
            decided_by="admin",
            rationale="intentional",
            approved_companions=["aws_instance.a"],
            acknowledged_high_risk=["aws_security_group.b"],
        )
    kwargs = inner.await_args.kwargs
    assert kwargs["approved_companions"] == ["aws_instance.a"]
    assert kwargs["acknowledged_high_risk"] == ["aws_security_group.b"]
    assert kwargs["direction"] == "update_iac"
