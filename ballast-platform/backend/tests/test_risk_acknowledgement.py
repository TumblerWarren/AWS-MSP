"""Companion updates and high-risk changes are review items. No approval field exists for them any more."""

from __future__ import annotations

import json
import shutil
import subprocess as real_subproc
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi.testclient import TestClient
from ballast_policy.gate import evaluate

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
    tf_dir = repo_origin / "ballast-sandbox-infra" / "stacks" / "networking"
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


def test_the_decision_requests_no_longer_carry_approval_fields():
    from app.models import DecisionRequest, ExecuteDecisionSurfaceRequest

    for model in (DecisionRequest, ExecuteDecisionSurfaceRequest):
        assert "approved_companions" not in model.model_fields and "acknowledged_high_risk" not in model.model_fields
    # A high-risk selection needs no rationale any more.
    ExecuteDecisionSurfaceRequest(expected_fingerprint="f", rationale="", selections=[{"item_id": "i", "option_id": "o"}])


def test_stale_clients_that_still_send_risk_approvals_are_ignored_not_honoured(tmp_path: Path):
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
        finding = ingested.json()["findings"][0]
        detail = client.get(f"/api/findings/{finding['id']}").json()
        surface = detail["decision_surface"]
        first_item = surface["compiledItems"][0]
        pr_opt = next(o for o in first_item["options"] if o["execution_kind"] == "terraform_pr")
        # The old rejections (invalid address, high risk without rationale) no longer exist.
        response = client.post(
            f"/api/findings/{finding['id']}/reconcile",
            json={
                "rationale": "",
                "expected_fingerprint": detail["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "acknowledged_high_risk": ["module.only"],
                "approved_companions": ["not a valid address"],
                "selections": [{"item_id": first_item["item_id"], "option_id": pr_opt["option_id"], "inputs": {}, "note": ""}],
            },
        )
        # Whatever else this request is rejected for, it is not rejected for the removed fields.
        assert "acknowledged_high_risk" not in response.text and "approved_companions" not in response.text
        assert "Invalid Terraform resource address" not in response.text and "rationale" not in response.text.lower()


def test_reconcile_records_no_risk_approvals_and_the_gate_reruns_without_a_review_step(tmp_path: Path):
    repo_origin, base_sha = _make_git_repo(tmp_path)
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'ack.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="ballast-drift-reports-test",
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

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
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
            "head": {"sha": new_head, "ref": "ballast/drift-fix-branch", "repo": {"full_name": "TumblerWarren/AWS-MSP"}},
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
                    "root_dir": "ballast-sandbox-infra/stacks/networking",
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
                "selections": pr_selections,
            },
        )
        assert rec.status_code == 200, rec.text
        assert len(s3_records) == 1
        approval_record = s3_records[0]
        # The record still binds what the engineer selected. It holds no human-approval fields for risk or companions.
        assert "approved_companions" not in approval_record and "acknowledged_high_risk" not in approval_record
        assert approval_record["approved_addresses"]

        audits = client.get(f"/api/findings/{finding['id']}/audit").json()
        started = next(a for a in audits if a["event_type"] == "update_terraform_started")
        prepared = next(a for a in audits if a["event_type"] == "terraform_patch_prepared")
        assert "approved_companions" not in started["details"] and "acknowledged_high_risk" not in prepared["details"]

        # The gate re-runs against the live head and base with no reviewed SHAs and no rationale. It is not an approval.
        rem_id = rec.json()["finding"]["latest_remediation"]["id"]
        rerun = client.post(f"/api/remediations/{rem_id}/rerun-gate")
        assert rerun.status_code == 200, rerun.text
        assert len(s3_records) == 2
        assert (s3_records[1]["head_sha"], s3_records[1]["base_sha"]) == (new_head, new_base)
        assert s3_records[1]["approved_addresses"] == approval_record["approved_addresses"]
        assert "approved_companions" not in s3_records[1] and "acknowledged_high_risk" not in s3_records[1]
        assert s3_records[1]["gate_rerun_by"] and "reapproved_by" not in s3_records[1]
        assert dispatch_wf.await_count >= 1
        assert client.post(f"/api/remediations/{rem_id}/reapprove", json={}).status_code in (404, 405)

    # End-to-end check with real ballast_policy.gate.evaluate():
    # Plan introduces a high-risk open ingress update on aws_security_group.app and a companion update on aws_security_group_rule.companion
    pr_plan = {
        "format_version": "1.2",
        "complete": True,
        "errored": False,
        "ballast_redacted": True,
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
    base_plan = {"format_version": "1.2", "complete": True, "errored": False, "ballast_redacted": True, "resource_changes": []}

    allowed = evaluate(
        pr_plan,
        "update",
        allowed=["aws_security_group.app"],
        baseline_plan=base_plan,
        allow_scoped_changes=True,
        scoped_custom_addresses=["aws_security_group.app"],
    )
    # Nothing was approved, and nothing needs to be: both are listed first for the merge review.
    assert allowed["decision"] == "allow"
    review_ids = {c["id"] for c in allowed["needs_review"]}
    assert {"HIGH_RISK_CHANGE", "COMPANION_UPDATES"} <= review_ids


def test_update_terraform_endpoint_persists_no_risk_approval_fields(tmp_path: Path):
    repo_origin, base_sha = _make_git_repo(tmp_path)
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'upd_ack.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="ballast-drift-reports-test",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )

    s3_records: list[dict] = []
    fake_s3 = Mock()
    fake_s3.put_object.side_effect = lambda **kwargs: (s3_records.append(json.loads(kwargs["Body"].decode("utf-8"))), {})[1]

    async def fake_open_pr(*_args, **_kwargs):
        return {"number": 92, "html_url": "https://github.com/TumblerWarren/AWS-MSP/pull/92"}

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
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
                    "root_dir": "ballast-sandbox-infra/stacks/networking",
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
            },
        )
        assert res.status_code == 200, res.text
        assert len(s3_records) == 1
        assert "approved_companions" not in s3_records[0] and "acknowledged_high_risk" not in s3_records[0]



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
        for action in ("update_terraform", "update_iac", "restore", "reconcile", "approve"):
            resp = client.post(
                "/invocations",
                json={
                    "action": action,
                    "finding_id": finding["id"],
                    "rationale": "agent decided",
                    "expected_fingerprint": finding["fingerprint"],
                },
            )
            assert resp.status_code == 403, (action, resp.text)


def test_update_iac_alias_takes_no_risk_approvals():
    import inspect

    from app.services.orchestrator import Orchestrator

    for name in ("decide_update_iac", "decide_update_terraform"):
        params = inspect.signature(getattr(Orchestrator, name)).parameters
        assert "approved_companions" not in params and "acknowledged_high_risk" not in params
