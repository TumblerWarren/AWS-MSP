"""End-to-end API & negative-safety tests (offline/mocked agent calls + real policy gate)."""

from __future__ import annotations

import json
import os
import subprocess
from io import BytesIO
from pathlib import Path
from uuid import uuid4
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from app.agents import investigator
from app.agents.patcher import PATCHER_ENGINE, PatchResult
from app.config import DEFAULT_INVESTIGATION_MODEL_ID, Settings
from app.demo_fixtures import clean_plan, combined_demo_plan, rds_retention_drift_plan, sg_ssh_drift_plan
from app.main import create_app
from app.models import (
    DecisionItem,
    DecisionOption,
    DecisionOptionInput,
    EvidenceItem,
    Finding,
    ImpactedResource,
    InvestigationReport,
)
from app.services.orchestrator import Orchestrator, _approved_adoptions
from app.store import Store


@pytest.fixture(autouse=True)
def publication_reads_are_offline(monkeypatch):
    monkeypatch.setattr("app.services.github_client.GitHubClient.find_branch_pull_request", AsyncMock(return_value=None))
    monkeypatch.setattr("app.services.github_client.GitHubClient.get_branch_head", AsyncMock(return_value=None))


def _verified_restore_target(settings: Settings, finding: dict, *, include_workspace: bool = True) -> str:
    from test_central_runner import reviewed_identity

    target_id = "target-" + uuid4().hex
    account = finding["account_id"]
    store = Store(settings.database_url)
    target = {
        "id": target_id, "engine": "terraform", "runner": "central", "status": "verified",
        "repo": finding["repo"], "root_dir": finding["root_dir"], "workspace": finding["workspace"],
        "account_id": account, "region": finding["region"], "revision": finding["commit_sha"],
        "branch": settings.registered_repositories.get(finding["repo"], settings.github_default_branch),
        "plan_role_arn": f"arn:aws:iam::{account}:role/test-plan",
        "apply_role_arn": f"arn:aws:iam::{account}:role/test-apply",
        "state_locator": f"s3://test-state/{target_id}.tfstate",
    }
    store.insert_targets([target])
    payload = Orchestrator(store, settings)._target_payload(target)
    for item in store.list_findings():
        matches = all(getattr(item, field) == finding[field] for field in (
            "repo", "root_dir", "workspace", "account_id", "region", "state_lineage", "state_serial",
        ))
        if item.id == finding["id"] or include_workspace and matches:
            item.target_id = target_id
            item.reviewed_identity_json = json.dumps(reviewed_identity(
                payload, item.state_lineage, item.state_serial, item.state_digest,
            ))
            store.save_finding(item)
    return target_id


def _make_client(tmp_path: Path, *, demo_mode: bool = False) -> TestClient:
    db_path = tmp_path / "test.db"
    settings = Settings(
        database_url=f"sqlite:///{db_path}",
        github_repo="",
        github_token="",
        dry_run_github=True,
        allow_insecure_local=True,
        demo_mode=demo_mode,
    )
    app = create_app(settings)
    return TestClient(app)


def _mock_sg_report() -> InvestigationReport:
    return InvestigationReport(
        headline="Port 22 (SSH) opened to 0.0.0.0/0 on app security group",
        severity="critical",
        summary="aws_security_group.app has an out-of-band ingress rule allowing TCP/22 from anywhere.",
        root_cause="Manual console or CLI AuthorizeSecurityGroupIngress outside CI/CD.",
        actor="arn:aws:iam::111122223333:role/sandbox-admin",
        event_time="2026-11-22T12:00:00Z",
        event_name="AuthorizeSecurityGroupIngress",
        blast_radius_summary="Exposes attached EC2 app server and increases lateral risk to RDS via rds-sg.",
        impacted_resources=[
            ImpactedResource(
                resource_id="i-0f9e8d7c6b5a43210",
                resource_type="EC2 Instance",
                relationship="Attached to aws_security_group.app",
                risk="critical",
            ),
            ImpactedResource(
                resource_id="ballast-sandbox-postgres",
                resource_type="RDS DB Instance",
                relationship="rds-sg accepts TCP/5432 from app-sg",
                risk="high",
            ),
        ],
        recommended_action="restore",
        recommendation_rationale="SSH 0.0.0.0/0 violates baseline; revert AWS to Terraform immediately.",
        confidence=0.94,
        evidence_timeline=[
            EvidenceItem(
                source="CloudTrail",
                timestamp="2026-11-22T12:00:00Z",
                summary="AuthorizeSecurityGroupIngress added 0.0.0.0/0:22",
            )
        ],
    )


@pytest.mark.parametrize("github_status, api_status", [(204, 200), (403, 502)])
def test_trigger_scan_reports_github_dispatch_result(tmp_path: Path, github_status: int, api_status: int):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="example/infrastructure",
        github_token="example-token",
        dry_run_github=False,
        allow_insecure_local=True,
    )
    upstream_body = "Upstream response body"
    upstream_response = httpx.Response(github_status, text=upstream_body if github_status == 403 else "")
    with TestClient(create_app(settings)) as client, patch.object(
        httpx.AsyncClient, "post", new=AsyncMock(return_value=upstream_response)
    ) as dispatch:
        response = client.post("/api/scans/trigger", json={})

    assert response.status_code == api_status
    assert dispatch.await_args.args == (
        "https://api.github.com/repos/example/infrastructure/actions/workflows/drift-check.yml/dispatches",
    )
    if github_status == 204:
        assert response.json()["correlation_id"] == dispatch.await_args.kwargs["json"]["inputs"]["correlation_id"]
    else:
        assert "HTTP 403" in response.json()["detail"]
        assert "Actions: Read and write" in response.json()["detail"]
        assert upstream_body not in response.text
        assert settings.github_token not in response.text


@pytest.mark.parametrize("s3_error", [None, "NoSuchKey", "AccessDenied"])
def test_sync_drift_report_reads_s3_and_legacy_artifacts(tmp_path: Path, s3_error: str | None):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="Example/Infrastructure",
        github_token="example-token",
        dry_run_github=False,
        drift_report_bucket="ballast-drift-reports-test",
        allow_insecure_local=True,
    )
    run = {"id": 42, "run_attempt": 2, "run_number": 7, "status": "completed", "conclusion": "success"}
    report = {"plan.redacted.json": combined_demo_plan(), "meta.json": {"account_id": "111122223333"}}
    body = BytesIO(json.dumps(report).encode())
    s3 = Mock()
    s3.get_object.return_value = {"Body": body}
    if s3_error:
        s3.get_object.side_effect = ClientError({"Error": {"Code": s3_error}}, "GetObject")

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.orchestrator.boto3.client", return_value=s3),
        patch("app.services.github_client.GitHubClient.list_workflow_runs", return_value=[run]),
        patch("app.services.github_client.GitHubClient.list_run_artifacts", return_value=[{"name": "drift-report-42", "id": 5}]) as list_artifacts,
        patch("app.services.github_client.GitHubClient.download_artifact_files", return_value=report) as download,
    ):
        response = client.post("/api/scans/sync")

    s3.get_object.assert_called_once_with(Bucket=settings.drift_report_bucket, Key="drift-reports/example/infrastructure/42/2.json")
    if s3_error == "AccessDenied":
        assert response.status_code == 502
        assert "AWS permissions" in response.json()["detail"]
    else:
        assert response.status_code == 200
        assert response.json()["synced"] is True
        assert len(response.json()["findings"]) == 3

    if s3_error == "NoSuchKey":
        list_artifacts.assert_awaited_once_with(42)
        download.assert_awaited_once_with(5)
    else:
        list_artifacts.assert_not_awaited()
        download.assert_not_awaited()
    if s3_error is None:
        assert body.closed
    body.close()


def test_full_restore_and_verify_lifecycle(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # 1. Ingest drift plan (SG, EC2, RDS)
        r = client.post(
            "/api/scans/ingest",
            json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}},
        )
        assert r.status_code == 200
        findings = r.json()["findings"]
        assert len(findings) == 3

        sg = next(f for f in findings if f["address"] == "aws_security_group.app")
        assert sg["severity"] == "critical"

        # 2. Run investigation (mocking live Strands/Bedrock call)
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock-mcp", ["aws-api", "cloudtrail"])),
        ):
            inv_r = client.post(f"/api/findings/{sg['id']}/investigate")
            assert inv_r.status_code == 200
            detail = inv_r.json()
            assert detail["status"] == "investigated"
            assert detail["latest_investigation"]["report"]["recommended_action"] == "restore"

        # 3. Negative test: stale fingerprint MUST be rejected with 409
        stale_r = client.post(
            f"/api/findings/{sg['id']}/remediate/restore",
            json={"decided_by": "alice", "rationale": "revert", "expected_fingerprint": "deadbeef"},
        )
        assert stale_r.status_code == 409

        # 4. Valid fingerprint -> Restore succeeds through pre-flight policy gate
        ok_r = client.post(
            f"/api/findings/{sg['id']}/remediate/restore",
            json={"decided_by": "alice", "rationale": "revert unauthorized SSH", "expected_fingerprint": detail["fingerprint"]},
        )
        assert ok_r.status_code == 200
        rem = ok_r.json()["latest_remediation"]
        assert rem["direction"] == "restore"
        assert rem["policy_result"]["decision"] == "allow"
        assert rem["status"] == "plan_ready"  # local preview: gated, nothing dispatched, no approval state

        # 5. Client-supplied clean plan is rejected unless demo_mode=True
        rejected_ver = client.post(f"/api/findings/{sg['id']}/verify", json={"plan": clean_plan()})
        assert rejected_ver.status_code == 403

    with _make_client(tmp_path, demo_mode=True) as demo_client:
        ing_demo = demo_client.post(
            "/api/scans/ingest",
            json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}},
        ).json()["findings"]
        sg_demo = next(f for f in ing_demo if f["address"] == "aws_security_group.app")
        ver_r = demo_client.post(f"/api/findings/{sg_demo['id']}/verify", json={"plan": clean_plan()})
        assert ver_r.status_code == 200
        assert ver_r.json()["status"] == "resolved"
        assert len(ver_r.json()["audit_events"]) >= 2


def test_model_preferences_persist_and_apply_to_investigations(tmp_path: Path):
    nova_lite = "apac.amazon.nova-lite-v1:0"
    minimax = "minimax.minimax-m2.5"
    preferences = {"investigation": nova_lite, "patcher": minimax}
    with _make_client(tmp_path) as client:
        config = client.get("/api/config").json()
        assert config["model_preferences"] == {"investigation": None, "patcher": None}
        assert {model["id"] for model in config["bedrock_models"]} == {"apac.amazon.nova-pro-v1:0", nova_lite}
        patcher_models = {model["id"] for model in config["patcher_models"]}
        assert minimax in patcher_models
        assert "global.zai.glm-5.3" not in patcher_models
        saved = client.put("/api/config/models", json=preferences)
        assert saved.status_code == 200
        assert saved.json()["strands_model_id"] == nova_lite
        assert saved.json()["patcher_model_id"] == minimax
        rejected = client.put("/api/config/models", json={**preferences, "patcher": "global.zai.glm-5.3"})
        assert rejected.status_code == 422

    with _make_client(tmp_path) as client:
        assert client.get("/api/config").json()["model_preferences"] == preferences
        findings = client.post("/api/scans/ingest", json={"plan": combined_demo_plan()}).json()["findings"]
        finding = next(f for f in findings if f["address"] == "aws_security_group.app")
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock", [])),
        ) as investigate:
            response = client.post(f"/api/findings/{finding['id']}/investigate")
        assert response.status_code == 200
        assert response.json()["latest_investigation"]["model_id"] == nova_lite
        agent_settings = investigate.await_args.args[1]
        assert agent_settings.strands_model_id == nova_lite
        assert agent_settings.bedrock_region == "ap-south-1"

        reset = client.put("/api/config/models", json={"investigation": None, "patcher": None})
        assert reset.status_code == 200
        assert reset.json()["strands_model_id"] == config["strands_model_id"]


def test_direct_investigation_uses_allowed_bedrock_model(monkeypatch):
    finding = Finding(
        address="aws_security_group.app",
        resource_type="aws_security_group",
        drift_hash="drift",
        fingerprint="reviewed",
    )
    settings = Settings(
        strands_model_id="au.anthropic.claude-sonnet-4-6",
        bedrock_region="us-east-1",
        aws_mcp_enabled=False,
        _env_file=None,
    )
    bedrock = Mock()
    agent = Mock(return_value=Mock(structured_output=_mock_sg_report()))
    monkeypatch.setattr(investigator, "BedrockModel", bedrock)
    monkeypatch.setattr(investigator, "Agent", Mock(return_value=agent))

    investigator._run_strands_sync(finding, settings, "")

    bedrock.assert_called_once_with(model_id=DEFAULT_INVESTIGATION_MODEL_ID, region_name="ap-south-1")


def test_workspace_restores_group_five_findings_into_two_plans(tmp_path: Path):
    primary = "example/networking"
    secondary = "example/compute"
    settings = Settings(database_url=f"sqlite:///{tmp_path / 'test.db'}", github_repo=primary,
                        github_token="example-token", dry_run_github=False, terraform_repositories={secondary: "main"},
                        allow_insecure_local=True)
    baseline = {"root_dir": "infra", "commit_sha": "1" * 40, "state_serial": 4, "account_id": "111122223333"}
    full = combined_demo_plan()
    short = {**full, "resource_drift": full["resource_drift"][:2], "resource_changes": full["resource_changes"][:2]}
    dispatch = AsyncMock(side_effect=[{"workflow_run_id": 17}, {"workflow_run_id": 18}])
    with TestClient(create_app(settings)) as client, patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch):
        a = client.post("/api/scans/ingest", json={"plan": short, "meta": {**baseline, "repo": primary, "state_lineage": "network-state"}}).json()["findings"]
        b = client.post("/api/scans/ingest", json={"plan": full, "meta": {**baseline, "repo": secondary, "state_lineage": "compute-state"}}).json()["findings"]
        assert len(client.get("/api/findings").json()) == 5

        def prepare(items):
            return client.post("/api/remediations/restore-workspace", json={"selections": [
                {"finding_id": f["id"], "fingerprint": f["fingerprint"]} for f in items
            ]})

        assert prepare(a + b).status_code == 409
        blocked = prepare(a[:1])
        assert blocked.status_code == 409
        assert a[1]["address"] in blocked.json()["detail"]
        dispatch.assert_not_awaited()

        unavailable = prepare(b)
        assert unavailable.status_code == 409 and "central runner" in unavailable.text
        dispatch.assert_not_awaited()
        _verified_restore_target(settings, a[0])
        _verified_restore_target(settings, b[0])
        other = prepare(b)
        assert other.status_code == 200
        prepared = prepare(a)
        assert prepared.status_code == 200
        for finding in a:
            url = f"/api/findings/{finding['id']}"
            surface = client.get(url).json()["decision_surface"]
            item = surface["compiledItems"][0]
            defer = next(option for option in item["options"] if option["execution_kind"] == "defer")
            response = client.post(f"{url}/reconcile", json={
                "expected_fingerprint": finding["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "selections": [{"item_id": item["item_id"], "option_id": defer["option_id"]}],
            })
            assert response.status_code == 200
            assert client.get(url).json()["latest_remediation"]["direction"] == "defer"
        assert prepare(a).status_code == 409
        assert [(call.args[0].repo, call.args[0].default_branch) for call in dispatch.await_args_list] == [("example/compute", "main"), (primary, "master")]
        assert [len(json.loads(call.kwargs["inputs"]["allowed_addresses"])) for call in dispatch.await_args_list] == [3, 2]

        remediation = prepared.json()["remediation"]
        with (
            patch("app.services.github_client.GitHubClient.get_workflow_run", return_value={"id": 18, "status": "completed", "conclusion": "success"}),
            patch("app.services.github_client.GitHubClient.list_run_jobs", return_value=[
                {"name": "Apply Approved Restore Plan", "conclusion": "success"},
                {"name": "Verify Restored Resources", "conclusion": "success"},
            ]),
        ):
            refreshed = client.get(f"/api/remediations/{remediation['id']}/refresh")
        assert refreshed.json()["status"] == "succeeded"
        assert [client.get(f"/api/findings/{f['id']}").json()["status"] for f in a] == ["resolved", "resolved"]
        assert client.get(f"/api/findings/{b[0]['id']}").json()["status"] == "remediating"

        failed_id = other.json()["remediation"]["id"]
        step = "Revalidate approved restore on newer commit"
        with (
            patch("app.services.github_client.GitHubClient.get_workflow_run", return_value={
                "id": 17, "status": "completed", "conclusion": "failure", "head_sha": "2" * 40,
                "html_url": "https://github.com/example/compute/actions/runs/17",
            }),
            patch("app.services.github_client.GitHubClient.list_run_jobs", return_value=[{
                "name": "Plan & Deterministic Policy Gate", "conclusion": "failure",
                "steps": [{"name": step, "conclusion": "failure"}],
            }]),
        ):
            result = client.get(f"/api/remediations/{failed_id}/refresh").json()
        assert result["status"] == "blocked"
        assert result["github_run_url"].endswith("/17")
        history = client.get("/api/remediations/history")
        assert history.status_code == 200
        attempts = {row["id"]: row for row in history.json()}
        assert attempts[failed_id]["status"] == "blocked"
        assert attempts[remediation["id"]]["status"] == "succeeded"
        assert attempts[failed_id]["repo"] == secondary
        ci = result["policy_result"]["restore_ci"]
        assert ci["step"] == step and ci["revision_check"]["status"] == "failure"
        assert client.get(f"/api/findings/{b[0]['id']}").json()["status"] == "open"


def test_patch_preview_excludes_linked_directories(tmp_path: Path):
    source = tmp_path / "source"
    root = source / "infra"
    root.mkdir(parents=True)
    (root / "main.tf").write_text("terraform {}\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.tf").write_text('locals { source = "outside" }\n', encoding="utf-8")
    link = root / "linked"
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    else:
        link.symlink_to(outside, target_is_directory=True)

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'preview.db'}",
        local_infra_repo_path=str(source),
        dry_run_github=True,
    )
    work = tmp_path / "work"
    orchestrator = Orchestrator(Store(settings.database_url), settings)
    orchestrator._prepare_repo_workspace(work, "preview", Finding(root_dir="infra"))
    assert (work / "infra" / "main.tf").is_file()
    assert not (work / "infra" / "linked").exists()


def test_update_terraform_flow_opens_patch(tmp_path: Path):
    origin = tmp_path / "origin_repo"
    tf_dir = origin / "ballast-sandbox-infra" / "infra"
    tf_dir.mkdir(parents=True)
    (tf_dir / "compute_and_rds.tf").write_text(
        'resource "aws_instance" "app" {\n  tags = {\n    Owner = "platform-team"\n  }\n}\n',
        encoding="utf-8",
    )
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="",
        github_token="",
        dry_run_github=True,
        local_infra_repo_path=str(origin),
        allow_insecure_local=True,
    )
    with TestClient(create_app(settings)) as client:
        plan = combined_demo_plan()
        ec2_drift = next(entry for entry in plan["resource_drift"] if entry["address"] == "aws_instance.app")
        for side, team in (("before", "old-team"), ("after", "new-team")):
            ec2_drift["change"][side]["tags"]["Cost.Center/Team"] = team
        r = client.post(
            "/api/scans/ingest",
            json={"plan": plan, "meta": {"account_id": "111122223333", "root_dir": "ballast-sandbox-infra/infra"}},
        )
        ec2 = next(f for f in r.json()["findings"] if f["address"] == "aws_instance.app")
        model = "in.moonshotai.kimi-k3"
        assert client.put("/api/config/models", json={"investigation": None, "patcher": model}).status_code == 200

        async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
            tf_file = Path(repo_dir) / finding.root_dir / "compute_and_rds.tf"
            tf_file.write_text(
                'resource "aws_instance" "app" {\n  tags = {\n    Owner = "payments-oncall"\n  }\n}\n',
                encoding="utf-8",
            )
            return PatchResult(
                summary="Updated Owner tag on aws_instance.app to payments-oncall.",
                diff='--- a/compute_and_rds.tf\n+++ b/compute_and_rds.tf\n-    Owner = "platform-team"\n+    Owner = "payments-oncall"\n',
                modified_files=[f"{finding.root_dir}/compute_and_rds.tf"],
                engine=PATCHER_ENGINE,
            )

        with patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=fake_patch)) as patcher:
            invalid = client.post(
                f"/api/findings/{ec2['id']}/remediate/update-terraform",
                json={"expected_fingerprint": ec2["fingerprint"], "adoption_paths": ["tags.Unseen"]},
            )
            assert invalid.status_code == 422
            patcher.assert_not_awaited()
            with patch(
                "app.services.orchestrator.patch_terraform_workspace",
                new=AsyncMock(return_value=PatchResult("Could not locate the tag input.", "", [])),
            ), patch.object(Orchestrator, "_commit_push_and_open_pr", new=AsyncMock()) as publish:
                empty = client.post(
                    f"/api/findings/{ec2['id']}/remediate/update-terraform",
                    json={"expected_fingerprint": ec2["fingerprint"], "adoption_paths": ["tags.Owner"]},
                )
                assert empty.status_code == 500
                assert "Model Traces" in empty.json()["detail"]
                publish.assert_not_awaited()
            traces = client.get(f"/api/traces?finding_id={ec2['id']}").json()
            assert traces[0]["status"] == "failed"
            assert "Could not locate the tag input." in traces[0]["reply_text"]
            upd_r = client.post(
                f"/api/findings/{ec2['id']}/remediate/update-terraform",
                json={
                    "decided_by": "bob",
                    "rationale": "Ownership moved to payments-oncall",
                    "expected_fingerprint": ec2["fingerprint"],
                    "adoption_paths": ["tags.Owner"],
                },
            )
            assert upd_r.status_code == 200
            rem = upd_r.json()["latest_remediation"]
            assert rem["direction"] == "update_terraform"
            assert rem["status"] == "pr_open"
            assert "payments-oncall" in rem["patch_diff"]
            assert any(row["edits"][0]["file"].endswith("/compute_and_rds.tf") for row in rem["edit_plan"] if row["edits"])
            agent_settings = patcher.await_args.kwargs["settings"]
            approval_prompt = client.get(f"/api/traces?finding_id={ec2['id']}").json()[0]["user_prompt"]
            assert '"Owner"' in approval_prompt
            approved_targets = json.loads(approval_prompt.split("```json\n")[1].split("\n```")[0])
            assert all(target["path"] in (["tags", "Owner"], ["tags_all", "Owner"]) for target in approved_targets)
            assert all(target["live_value"] == target["approved_target_value"] for target in approved_targets)
            duplicate = client.post(f"/api/findings/{ec2['id']}/remediate/update-terraform", json={
                "decided_by": "bob", "rationale": "Ownership moved to payments-oncall",
                "expected_fingerprint": ec2["fingerprint"], "adoption_paths": ["tags.Owner"],
                "request_id": "transport-retry",
            })
            assert duplicate.status_code == 200, duplicate.text
            assert duplicate.json()["latest_remediation"]["id"] == rem["id"]
            assert patcher.await_count == 1
            assert agent_settings.patcher_model_id == model
            assert agent_settings.patcher_bedrock_region == "ap-south-1"


def test_negative_safety_rds_replace_is_blocked(tmp_path: Path):
    with _make_client(tmp_path) as client:
        plan = rds_retention_drift_plan()
        # Simulate a dangerous plan that would replace RDS
        plan["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
        ing = client.post("/api/scans/ingest", json={"plan": plan, "meta": {"account_id": "111122223333"}})
        assert ing.status_code == 200
        rds = ing.json()["findings"][0]

        res = client.post(
            f"/api/findings/{rds['id']}/remediate/restore",
            json={"decided_by": "alice", "rationale": "try restore", "expected_fingerprint": rds["fingerprint"]},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "blocked"
        assert body["latest_remediation"]["status"] == "blocked"
        assert body["latest_remediation"]["policy_result"]["decision"] == "block"


def test_agentcore_ping_and_invocations_endpoint(tmp_path: Path):
    with _make_client(tmp_path) as client:
        assert client.get("/ping").json() == {"status": "Healthy"}
        seed = client.post(
            "/api/scans/ingest",
            json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}},
        ).json()["findings"]
        sg_id = next(f["id"] for f in seed if f["address"] == "aws_security_group.app")

        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock-mcp", ["aws-api", "cloudtrail"])),
        ):
            inv = client.post("/invocations", json={"action": "investigate", "finding_id": sg_id})
            assert inv.status_code == 200
            assert inv.json()["status"] == "investigated"


def test_update_credentials_supports_static_key_and_temporary_session(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # 1. Static IAM Access Key + Secret Key (no session token)
        r1 = client.post(
            "/api/config/credentials",
            json={
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "aws_session_token": "",
                "aws_region": "ap-south-1",
            },
        )
        assert r1.status_code == 200
        assert r1.json()["aws_credentials_detected"] is True
        assert r1.json()["aws_credential_mode"] == "access_key"

        # 2. Temporary STS Credentials (Access Key + Secret Key + Session Token)
        r2 = client.post(
            "/api/config/credentials",
            json={
                "aws_access_key_id": "ASIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "aws_session_token": "FwoGZXIvYXdzEBYaDH...",
                "aws_region": "ap-south-1",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["aws_credentials_detected"] is True
        assert r2.json()["aws_credential_mode"] == "temporary_session"


def test_multi_folder_scan_sync_and_restore_in_single_repo(tmp_path: Path):
    roots = [
        "ballast-sandbox-infra/stacks/networking",
        "ballast-sandbox-infra/stacks/ec2",
        "ballast-sandbox-infra/stacks/database",
    ]
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        dry_run_github=False,
        drift_report_bucket="ballast-drift-reports-test",
        terraform_roots=roots,
        allow_insecure_local=True,
    )
    full = combined_demo_plan()
    sg_plan = {**full, "resource_drift": [full["resource_drift"][0]], "resource_changes": [full["resource_changes"][0]]}
    ec2_plan = {**full, "resource_drift": [full["resource_drift"][1]], "resource_changes": [full["resource_changes"][1]]}

    runs = [
        {"id": 102, "run_attempt": 1, "run_number": 12, "status": "completed", "conclusion": "success"},
        {"id": 101, "run_attempt": 1, "run_number": 11, "status": "completed", "conclusion": "success"},
    ]
    reports = {
        "drift-reports/tumblerwarren/aws-msp/102/1.json": {
            "plan.redacted.json": ec2_plan,
            "meta.json": {
                "account_id": "135443845882",
                "region": "ap-south-1",
                "root_dir": "ballast-sandbox-infra/stacks/ec2",
                "commit_sha": "a" * 40,
                "state_serial": 3,
                "state_lineage": "ec2-lineage",
            },
        },
        "drift-reports/tumblerwarren/aws-msp/101/1.json": {
            "plan.redacted.json": sg_plan,
            "meta.json": {
                "account_id": "135443845882",
                "region": "ap-south-1",
                "root_dir": "ballast-sandbox-infra/stacks/networking",
                "commit_sha": "a" * 40,
                "state_serial": 2,
                "state_lineage": "net-lineage",
            },
        },
    }
    s3 = Mock()
    s3.get_object.side_effect = lambda Bucket, Key: {"Body": BytesIO(json.dumps(reports[Key]).encode())}

    dispatch = AsyncMock(return_value={"workflow_run_id": 500})
    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch),
        patch("app.services.github_client.GitHubClient.list_workflow_runs", return_value=runs),
        patch("app.services.orchestrator.boto3.client", return_value=s3),
    ):
        # 1. Trigger scan dispatches drift-check.yml once per configured folder inside AWS-MSP
        scan = client.post("/api/scans/trigger", json={})
        assert scan.status_code == 200
        dispatched_roots = [c.kwargs["inputs"]["root_dir"] for c in dispatch.await_args_list]
        assert dispatched_roots == roots

        # 2. Sync GitHub ingests latest report per folder into distinct workspace findings
        synced = client.post("/api/scans/sync")
        assert synced.status_code == 200
        findings = synced.json()["findings"]
        assert {f["root_dir"] for f in findings} == {
            "ballast-sandbox-infra/stacks/networking",
            "ballast-sandbox-infra/stacks/ec2",
        }

        # 3. Restore preserves the EC2 root in the verified central binding.
        dispatch.reset_mock()
        ec2_f = next(f for f in findings if f["root_dir"] == "ballast-sandbox-infra/stacks/ec2")
        _verified_restore_target(settings, ec2_f)
        rem = client.post(
            "/api/remediations/restore-workspace",
            json={"selections": [{"finding_id": ec2_f["id"], "fingerprint": ec2_f["fingerprint"]}], "rationale": "revert ec2"},
        )
        assert rem.status_code == 200
        assert json.loads(dispatch.await_args.kwargs["inputs"]["target"])["root"] == "ballast-sandbox-infra/stacks/ec2"


def test_auto_poll_scan_progress_and_model_traces(tmp_path: Path):
    roots = ["ballast-sandbox-infra/stacks/networking", "ballast-sandbox-infra/stacks/ec2"]
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        dry_run_github=False,
        drift_report_bucket="ballast-drift-reports-test",
        terraform_roots=roots,
        allow_insecure_local=True,
    )
    full = combined_demo_plan()
    sg_plan = {**full, "resource_drift": [full["resource_drift"][0]], "resource_changes": [full["resource_changes"][0]]}
    ec2_plan = {**full, "resource_drift": [full["resource_drift"][1]], "resource_changes": [full["resource_changes"][1]]}

    dispatch = AsyncMock(return_value=None)
    s3 = Mock()

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch),
        patch("app.services.orchestrator.boto3.client", return_value=s3),
    ):
        trig = client.post("/api/scans/trigger", json={})
        assert trig.status_code == 200
        cid = trig.json()["correlation_id"]
        assert trig.json()["scan"]["status"] == "running"
        assert trig.json()["scan"]["total_count"] == 2

        # Poll 1: networking in_progress, ec2 queued
        poll1_runs = [
            {"id": 201, "run_number": 21, "display_title": f"Drift Check ({roots[0]}) [{cid}]", "status": "in_progress", "conclusion": None, "html_url": "https://github.com/run/201"},
            {"id": 202, "run_number": 22, "display_title": f"Drift Check ({roots[1]}) [{cid}]", "status": "queued", "conclusion": None, "html_url": "https://github.com/run/202"},
        ]
        with patch("app.services.github_client.GitHubClient.list_workflow_runs", return_value=poll1_runs):
            p1 = client.get(f"/api/scans/{cid}").json()
            assert p1["status"] == "running"
            assert p1["progress_pct"] == 35  # (55 + 15) / 2

        # Poll 2: both completed -> auto-ingests from S3 with zero manual Sync call
        reports = {
            "drift-reports/tumblerwarren/aws-msp/201/1.json": {
                "plan.redacted.json": sg_plan,
                "meta.json": {"account_id": "135443845882", "region": "ap-south-1", "root_dir": roots[0], "commit_sha": "b" * 40, "state_serial": 1, "state_lineage": "net"},
            },
            "drift-reports/tumblerwarren/aws-msp/202/1.json": {
                "plan.redacted.json": ec2_plan,
                "meta.json": {"account_id": "135443845882", "region": "ap-south-1", "root_dir": roots[1], "commit_sha": "b" * 40, "state_serial": 1, "state_lineage": "ec2"},
            },
        }
        s3.get_object.side_effect = lambda Bucket, Key: {"Body": BytesIO(json.dumps(reports[Key]).encode())}
        poll2_runs = [
            {**poll1_runs[0], "status": "completed", "conclusion": "success", "run_attempt": 1},
            {**poll1_runs[1], "status": "completed", "conclusion": "success", "run_attempt": 1},
        ]
        with patch("app.services.github_client.GitHubClient.list_workflow_runs", return_value=poll2_runs):
            p2 = client.get(f"/api/scans/{cid}").json()
            assert p2["status"] == "completed"
            assert p2["progress_pct"] == 100
            assert p2["findings_ingested"] == 2
            assert len(p2["steps"]) >= 3

        # Verify findings were automatically saved in Drift Inbox
        findings = client.get("/api/findings").json()
        assert len(findings) == 2

        # Verify AI Investigation records full prompt sent & reply received in /api/traces
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock-mcp", ["awslabs.aws-api-mcp-server"])),
        ):
            inv = client.post(f"/api/findings/{findings[0]['id']}/investigate")
            assert inv.status_code == 200

        traces = client.get(f"/api/traces?finding_id={findings[0]['id']}").json()
        assert len(traces) == 1
        assert traces[0]["status"] == "completed"
        assert "senior AWS cloud" in traces[0]["system_prompt"]
        assert findings[0]["address"] in traces[0]["user_prompt"]
        assert "Port 22" in traces[0]["reply_text"]






def _mock_extensible_sg_report() -> InvestigationReport:
    base = _mock_sg_report()
    base.decision_items = [
        DecisionItem(
            item_id="sg_rule_ssh",
            title="Ingress TCP/22 (0.0.0.0/0)",
            scope_kind="sub_attribute",
            category="Managed Drift",
            terraform_address="aws_security_group.app",
            attribute_path="ingress",
            aws_resource_id="sg-0123456789abcdef0",
            aws_resource_type="aws_security_group",
            summary="Out-of-band SSH ingress rule open to the internet.",
            after_preview="tcp/22 from 0.0.0.0/0",
            risk="critical",
            options=[
                DecisionOption(
                    option_id="revert_ssh",
                    label="Revert SSH rule in AWS",
                    description="Remove out-of-band SSH rule via targeted restore.",
                    execution_kind="restore_aws",
                    recommended=True,
                ),
                DecisionOption(
                    option_id="narrow_ssh",
                    label="Narrow CIDR in Terraform",
                    description="Keep SSH access in Terraform restricted to an approved CIDR.",
                    execution_kind="terraform_pr",
                    inputs=[
                        DecisionOptionInput(
                            name="allowed_cidr",
                            label="Allowed CIDR",
                            input_type="text",
                            required=True,
                        )
                    ],
                ),
            ],
        ),
        DecisionItem(
            item_id="sg_rule_8443",
            title="Ingress TCP/8443 (10.0.0.0/16)",
            scope_kind="sub_attribute",
            category="Managed Drift",
            terraform_address="aws_security_group.app",
            attribute_path="ingress",
            aws_resource_id="sg-0123456789abcdef0",
            aws_resource_type="aws_security_group",
            summary="Internal webhook listener port added to SG.",
            after_preview="tcp/8443 from 10.0.0.0/16",
            risk="low",
            options=[
                DecisionOption(
                    option_id="keep_8443",
                    label="Keep in Terraform",
                    description="Adopt port 8443 rule in Terraform HCL.",
                    execution_kind="terraform_pr",
                    recommended=True,
                )
            ],
        ),
        DecisionItem(
            item_id="unmanaged_ebs",
            title="Unmanaged EBS Volume vol-0abc123",
            scope_kind="unmanaged_component",
            category="New Unmanaged Components",
            terraform_address="aws_ebs_volume.extra",
            aws_resource_id="vol-0abc123",
            aws_resource_type="aws_ebs_volume",
            summary="Extra GP3 volume attached to EC2 outside Terraform state.",
            risk="medium",
            options=[
                DecisionOption(
                    option_id="import_ebs",
                    label="Import into Terraform",
                    description="Import vol-0abc123 via Terraform import block.",
                    execution_kind="terraform_pr",
                    inputs=[
                        DecisionOptionInput(
                            name="volume_tier",
                            label="Throughput MB/s",
                            input_type="slider_xyz",
                            required=False,
                        )
                    ],
                ),
                DecisionOption(
                    option_id="delete_aws_resource",
                    label="Delete unmanaged EBS",
                    description="Remove extra volume.",
                    execution_kind="delete_aws_resource",
                ),
            ],
        ),
    ]
    return base


def test_a2ui_surface_compilation_fallback_and_safe_degradation(tmp_path: Path):
    with _make_client(tmp_path) as client:
        ing = client.post("/api/scans/ingest", json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}})
        sg = next(f for f in ing.json()["findings"] if f["address"] == "aws_security_group.app")

        # 1. Deterministic fallback A2UI 1.0 surface before investigation
        detail_pre = client.get(f"/api/findings/{sg['id']}").json()
        surface_pre = detail_pre["decision_surface"]
        assert surface_pre["protocolVersion"] == "1.0"
        assert surface_pre["source"] == "deterministic_fallback"
        assert [next(k for k in m if k != "version") for m in surface_pre["messages"]] == [
            "createSurface",
            "updateComponents",
            "updateDataModel",
        ]
        # SSH 0.0.0.0/0 triggers narrow_cidr extensible input
        all_opts = {o["option_id"]: o for it in surface_pre["compiledItems"] for o in it["options"]}
        assert "narrow_cidr" in all_opts
        assert all_opts["narrow_cidr"]["inputs"][0]["name"] == "allowed_cidr"

        # 2. Investigate with AI extensible items -> Tabs + safe degradation of unknown lane & widget
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_extensible_sg_report(), "strands-bedrock-mcp", ["aws-api"])),
        ):
            inv = client.post(f"/api/findings/{sg['id']}/investigate")
            assert inv.status_code == 200

        surface_ai = inv.json()["decision_surface"]
        assert surface_ai["source"] == "ai_investigation"
        comps = {c["id"]: c for c in surface_ai["messages"][1]["updateComponents"]["components"]}
        assert any(c["component"] == "Tabs" for c in comps.values())

        compiled = {it["item_id"]: it for it in surface_ai["compiledItems"]}
        ebs_opts = {o["option_id"]: o for o in compiled["unmanaged_ebs"]["options"]}
        # Unknown execution_kind downgraded safely to manual_handoff
        assert ebs_opts["delete_aws_resource"]["execution_kind"] == "manual_handoff"
        assert ebs_opts["delete_aws_resource"]["downgraded_from"] == "delete_aws_resource"
        # Unknown input_type downgraded safely to text
        assert ebs_opts["import_ebs"]["inputs"][0]["input_type"] == "text"
        assert ebs_opts["import_ebs"]["inputs"][0]["degraded_from"] == "slider_xyz"
        # Auto-appended defer option ensures safe fallback exists
        assert any(o["execution_kind"] == "defer" for o in ebs_opts.values())


def test_reconcile_endpoints_split_targeted_and_inputs(tmp_path: Path):
    import subprocess as real_subproc

    # Create a real local git repository containing ballast-sandbox-infra/stacks/networking/sg.tf
    repo_origin = tmp_path / "origin_repo"
    tf_dir = repo_origin / "ballast-sandbox-infra" / "stacks" / "networking"
    tf_dir.mkdir(parents=True)
    (tf_dir / "sg.tf").write_text('resource "aws_security_group" "app" {\n  name = "app-sg"\n}\n', encoding="utf-8")
    real_subproc.run(["git", "init", "-q", str(repo_origin)], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.email", "test@local"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.name", "Test"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "add", "-A"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "commit", "-q", "-m", "init"], check=True)
    commit_sha = real_subproc.check_output(["git", "-C", str(repo_origin), "rev-parse", "HEAD"], text=True).strip()

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="ballast-drift-reports-135443845882-ap-south-1",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )
    fake_s3 = Mock()
    fake_s3.put_object.return_value = {}

    dispatch = AsyncMock(return_value={"workflow_run_id": 901})
    open_pr = AsyncMock(return_value={"number": 77, "html_url": "https://github.com/TumblerWarren/AWS-MSP/pull/77"})

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
        target_tf = Path(repo_dir) / finding.root_dir / "sg.tf"
        target_tf.write_text('resource "aws_security_group" "app" {\n  name = "app-sg"\n  # patched\n}\n', encoding="utf-8")
        return PatchResult(
            summary=f"Scoped patch for {finding.address}",
            diff="--- a/sg.tf\n+++ b/sg.tf\n+# patched\n",
            modified_files=[f"{finding.root_dir}/sg.tf"],
            engine=PATCHER_ENGINE,
        )

    def copy_workspace(_self, work_dir, branch_name, _finding):
        import shutil
        shutil.copytree(repo_origin, work_dir)
        real_subproc.run(["git", "-C", str(work_dir), "checkout", "-q", "-b", branch_name], check=True)

    orig_run = real_subproc.run

    def run_no_push(cmd, *args, **kwargs):
        if isinstance(cmd, list) and len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "push":
            return real_subproc.CompletedProcess(cmd, 0, stdout="", stderr="")
        return orig_run(cmd, *args, **kwargs)

    meta = {
        "account_id": "135443845882",
        "region": "ap-south-1",
        "root_dir": "ballast-sandbox-infra/stacks/networking",
        "commit_sha": commit_sha,
        "state_serial": 4,
        "state_lineage": "net-lin",
    }

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.orchestrator.boto3.client", return_value=fake_s3),
        patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch),
        patch("app.services.github_client.GitHubClient.open_pull_request", autospec=True, side_effect=open_pr),
        patch("app.services.orchestrator.Orchestrator._prepare_repo_workspace", new=copy_workspace),
        patch("app.services.orchestrator.subprocess.run", side_effect=run_no_push),
        patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=fake_patch)) as patch_mock,
    ):
        findings = client.post("/api/scans/ingest", json={"plan": combined_demo_plan(), "meta": meta}).json()["findings"]
        sg = next(f for f in findings if f["address"] == "aws_security_group.app")
        ec2 = next(f for f in findings if f["address"] == "aws_instance.app")
        rds = next(f for f in findings if f["address"] == "aws_db_instance.main")

        target_id = _verified_restore_target(settings, ec2, include_workspace=False)
        # 1. Targeted workspace restore passes targeted="true" when sibling drift exists
        tr = client.post(
            "/api/remediations/restore-workspace",
            json={"selections": [{"finding_id": ec2["id"], "fingerprint": ec2["fingerprint"]}], "targeted": True},
        )
        assert tr.status_code == 200
        assert dispatch.await_args.kwargs["inputs"]["targeted"] == "true"
        Store(settings.database_url).transition_target(target_id, {"status": "verified"}, {"status": "archived"})

        # 2. Pure defer sets finding status to deferred
        rds_detail = client.get(f"/api/findings/{rds['id']}").json()
        rds_item_id = rds_detail["decision_surface"]["compiledItems"][0]["item_id"]
        df = client.post(
            f"/api/findings/{rds['id']}/reconcile",
            json={
                "decided_by": "alice",
                "rationale": "keep backup window for now",
                "expected_fingerprint": rds["fingerprint"],
                "decision_version": rds_detail["decision_surface"]["decisionVersion"],
                "selections": [{"item_id": rds_item_id, "option_id": "defer", "inputs": {}, "note": "Friday review"}],
            },
        )
        assert df.status_code == 200
        assert df.json()["finding"]["status"] == "deferred"

        # 3. Investigate SG with extensible options (SSH rule + 8443 rule + unmanaged EBS)
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_extensible_sg_report(), "strands-bedrock-mcp", ["aws-api"])),
        ):
            sg = client.post(f"/api/findings/{sg['id']}/investigate").json()

        ingress = next(i for i in sg["decision_surface"]["compiledItems"] if i["attribute_path"] == "ingress")
        sg_ver = sg["decision_surface"]["decisionVersion"]

        # 4. Missing required input returns 422; missing decision_version returns 422
        assert client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": sg["fingerprint"],
                "selections": [{"item_id": ingress["item_id"], "option_id": "defer", "inputs": {}, "note": ""}],
            },
        ).status_code == 422

        missing = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": sg["fingerprint"],
                "decision_version": sg_ver,
                "selections": [
                    {"item_id": ingress["item_id"], "option_id": "narrow_cidr", "inputs": {}, "note": ""},
                ],
            },
        )
        assert missing.status_code == 422

        conflicting = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={"expected_fingerprint": sg["fingerprint"], "decision_version": sg_ver, "decided_by": "alice",
                  "selections": [{"item_id": ingress["item_id"], "option_id": option}
                                 for option in ("restore_aws", "keep_in_terraform")]},
        )
        assert conflicting.status_code == 422
        assert "Duplicate decision" in conflicting.json()["detail"]
        patch_mock.assert_not_awaited()

        # 5. Mixed ordinary adoption and import require separate decisions.
        dispatch.reset_mock()
        rec = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "rationale": "Split SG & import EBS",
                "expected_fingerprint": sg["fingerprint"],
                "decision_version": sg_ver,
                "selections": [
                    {"item_id": ingress["item_id"], "option_id": "keep_in_terraform", "inputs": {}, "note": "team webhook"},
                    {"item_id": "unmanaged_ebs", "option_id": "import_ebs", "inputs": {"volume_tier": "250"}, "note": ""},
                ],
            },
        )
        assert rec.status_code == 422
        assert "separately" in rec.json()["detail"]
        dispatch.assert_not_awaited()
        patch_mock.assert_not_awaited()

        # Dedicated import still forwards its exact ID and engineer-provided options.
        import_only = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": sg["fingerprint"],
                "decision_version": sg_ver,
                "engineer_prompt": "Use the naming convention from the adjacent volume.",
                "selections": [
                    {"item_id": "unmanaged_ebs", "option_id": "import_ebs", "inputs": {"volume_tier": "250"}, "note": ""},
                ],
            },
        )
        assert import_only.status_code == 200
        assert "terraform_pr" in import_only.json()["executed_lanes"]
        dispatch.assert_not_awaited()
        extra_instr = patch_mock.await_args.kwargs["extra_instructions"]
        assert "Use the naming convention from the adjacent volume." in extra_instr
        assert "vol-0abc123" in extra_instr
        assert "250" in extra_instr
        pr_body = open_pr.await_args.kwargs["body"]
        assert "<!-- ballast-scope:" not in pr_body
        assert "Decision Version:" in pr_body
        assert "Base / Head Revision:" in pr_body


def test_mixed_scalar_decisions_hold_restore_until_selected_adoptions_are_merged(tmp_path: Path):
    plan = rds_retention_drift_plan()
    drift = plan["resource_drift"][0]["change"]
    planned = plan["resource_changes"][0]["change"]
    for field, original, live in (("instance_class", "db.t3.micro", "db.t3.small"),
                                   ("allocated_storage", 20, 50)):
        drift["before"][field] = planned["after"][field] = original
        drift["after"][field] = planned["before"][field] = live
    with _make_client(tmp_path) as client:
        finding = client.post("/api/scans/ingest", json={"plan": plan, "meta": {}}).json()["findings"][0]
        detail = client.get(f"/api/findings/{finding['id']}").json()
        surface = detail["decision_surface"]
        items = {item["attribute_path"]: item for item in surface["compiledItems"]}
        with (
            patch.object(Orchestrator, "decide_update_terraform", new=AsyncMock()) as adopt,
            patch.object(Orchestrator, "decide_restore", new=AsyncMock()) as restore,
            patch.object(Orchestrator, "restore_workspace", new=AsyncMock()) as workspace_restore,
        ):
            response = client.post(f"/api/findings/{finding['id']}/reconcile", json={
                "expected_fingerprint": finding["fingerprint"], "decision_version": surface["decisionVersion"],
                "selections": [
                    {"item_id": items[path]["item_id"], "option_id": option}
                    for path, option in (("instance_class", "keep_in_terraform"),
                                         ("allocated_storage", "keep_in_terraform"),
                                         ("backup_retention_period", "restore_aws"))
                ],
            })
            assert response.status_code == 200, response.text
            assert response.json()["executed_lanes"] == ["terraform_pr"]
            assert "sync a fresh drift scan" in " ".join(response.json()["next_steps"])
            assert adopt.await_args.kwargs["adoption_paths"] == ["allocated_storage", "instance_class"]
            assert "Explicitly Excluded" in adopt.await_args.kwargs["extra_instructions"]
            restore.assert_not_awaited()
            workspace_restore.assert_not_awaited()


def test_ecs_github_tf_context_fallback_during_investigation(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        dry_run_github=False,
        local_infra_repo_path=str(tmp_path / "does-not-exist-in-ecs"),
        allow_insecure_local=True,
    )
    fake_hcl = '### File: ballast-sandbox-infra/stacks/networking/main.tf\n```hcl\nresource "aws_security_group" "app" {}\n```\n'
    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.github_client.GitHubClient.read_tf_files", new=AsyncMock(return_value=fake_hcl)) as gh_tf,
        patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock-mcp", ["aws-api"])),
        ) as inv_mock,
    ):
        findings = client.post(
            "/api/scans/ingest",
            json={"plan": sg_ssh_drift_plan(), "meta": {"root_dir": "ballast-sandbox-infra/stacks/networking", "commit_sha": "d" * 40}},
        ).json()["findings"]
        r = client.post(f"/api/findings/{findings[0]['id']}/investigate")
        assert r.status_code == 200
        gh_tf.assert_awaited_once_with("ballast-sandbox-infra/stacks/networking", ref="d" * 40)
        assert "resource \"aws_security_group\" \"app\"" in inv_mock.await_args.args[2]


def test_a2ui_opt_in_default_and_universal_custom_value_and_version_conflict(tmp_path: Path):
    with _make_client(tmp_path) as client:
        ing = client.post(
            "/api/scans/ingest",
            json={"plan": rds_retention_drift_plan(), "meta": {"account_id": "111122223333"}},
        )
        rds = ing.json()["findings"][0]
        detail = client.get(f"/api/findings/{rds['id']}").json()
        surface = detail["decision_surface"]

        assert surface["decisionVersion"]
        items_state = surface["messages"][2]["updateDataModel"]["value"]["items"]
        first_item = surface["compiledItems"][0]
        # Default selection must be opt-in no_action (not auto-restoring or mutating)
        assert items_state[first_item["item_id"]]["selectedOptionId"] == "no_action"

        # Universal customize_value option works with typed numeric input on RDS backup_retention_period
        opts = {o["option_id"]: o for o in first_item["options"]}
        assert "customize_value" in opts
        assert opts["customize_value"]["inputs"][0]["name"] == "desired_value"
        assert opts["customize_value"]["inputs"][0]["input_type"] == "number"

        # Wrong decision_version returns 409 Conflict
        stale_ver = client.post(
            f"/api/findings/{rds['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": rds["fingerprint"],
                "decision_version": "000000000000",
                "selections": [
                    {"item_id": first_item["item_id"], "option_id": "defer", "inputs": {}, "note": ""},
                ],
            },
        )
        assert stale_ver.status_code == 409

        # Invalid non-numeric desired_value rejected with 422
        bad_num = client.post(
            f"/api/findings/{rds['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": rds["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "selections": [
                    {
                        "item_id": first_item["item_id"],
                        "option_id": "customize_value",
                        "inputs": {"desired_value": "not-a-number"},
                        "note": "",
                    },
                ],
            },
        )
        assert bad_num.status_code == 422


def test_reconcile_requires_explicit_approval_for_whole_collection(tmp_path: Path):
    with _make_client(tmp_path) as client:
        scan = client.post(
            "/api/scans/ingest",
            json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}},
        )
        finding = next(f for f in scan.json()["findings"] if f["address"] == "aws_security_group.app")
        url = f"/api/findings/{finding['id']}"
        surface = client.get(url).json()["decision_surface"]
        ingress = next(item for item in surface["compiledItems"] if item["attribute_path"] == "ingress")
        with patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock()) as patcher:
            response = client.post(f"{url}/reconcile", json={
                "expected_fingerprint": finding["fingerprint"],
                "decision_version": surface["decisionVersion"],
                "selections": [{"item_id": ingress["item_id"], "option_id": "keep_in_terraform"}],
            })
        assert response.status_code == 422
        assert "full structured value" in response.json()["detail"]
        patcher.assert_not_awaited()


def test_mixed_collection_adoption_keeps_scalar_restore_held(tmp_path: Path):
    plan = rds_retention_drift_plan()
    drift = plan["resource_drift"][0]["change"]
    planned = plan["resource_changes"][0]["change"]
    for field, original, live in (("publicly_accessible", False, True),
                                   ("vpc_security_group_ids", ["sg-original"], ["sg-original", "sg-extra-a", "sg-extra-b"])):
        drift["before"][field] = planned["after"][field] = original
        drift["after"][field] = planned["before"][field] = live
    with _make_client(tmp_path) as client:
        finding = client.post("/api/scans/ingest", json={"plan": plan, "meta": {}}).json()["findings"][0]
        url = f"/api/findings/{finding['id']}"
        surface = client.get(url).json()["decision_surface"]
        groups = [it for it in surface["compiledItems"] if it["attribute_path"] == "vpc_security_group_ids"]
        assert len(groups) == 1  # Multiple deltas share one independently approvable field.
        payload = {
            "expected_fingerprint": finding["fingerprint"], "decision_version": surface["decisionVersion"],
            "approved_full_fields": ["vpc_security_group_ids"],
            "selections": [{"item_id": it["item_id"], "option_id": "restore_aws" if it["attribute_path"] == "backup_retention_period" else "keep_in_terraform"}
                           for it in surface["compiledItems"]],
        }
        with (patch.object(Orchestrator, "decide_update_terraform", new=AsyncMock()) as adopt,
              patch.object(Orchestrator, "decide_restore", new=AsyncMock()) as restore,
              patch.object(Orchestrator, "restore_workspace", new=AsyncMock()) as workspace):
            # Missing confirmation, skipped siblings, conflicting outcomes and forged fields fail before dispatch.
            for variant in (
                {**payload, "approved_full_fields": []},
                {**payload, "approved_full_fields": ["not_reviewed"]},
                {**payload, "approved_full_fields": ["backup_retention_period"]},
                {**payload, "approved_full_fields": ["vpc_security_group_ids"] * 2},
                {**payload, "selections": [sel for sel in payload["selections"] if sel["item_id"] != groups[-1]["item_id"]]},
                {**payload, "selections": [{**sel, "option_id": "restore_aws"} if sel["item_id"] == groups[-1]["item_id"] else sel for sel in payload["selections"]]},
            ):
                rejected = client.post(f"{url}/reconcile", json=variant)
                assert rejected.status_code == 422, rejected.text
                adopt.assert_not_awaited()
            response = client.post(f"{url}/reconcile", json=payload)
            assert response.status_code == 200, response.text
            assert response.json()["executed_lanes"] == ["terraform_pr"]
            assert adopt.await_args.kwargs["adoption_paths"] == ["publicly_accessible", "vpc_security_group_ids"]
            reviewed = Store(f"sqlite:///{tmp_path / 'test.db'}").get_finding(finding["id"])
            approvals = _approved_adoptions(reviewed, adopt.await_args.kwargs["adoption_paths"])
            groups_approval = next(item for item in approvals if item["path"] == ["vpc_security_group_ids"])
            assert groups_approval["intended"] == ["sg-original"]
            assert groups_approval["live"] == ["sg-original", "sg-extra-a", "sg-extra-b"]
            assert all(item["path"] != ["backup_retention_period"] for item in approvals)
            assert "backup_retention_period" in adopt.await_args.kwargs["extra_instructions"]
            restore.assert_not_awaited()
            workspace.assert_not_awaited()
            adopt.reset_mock()
            collection_only = client.post(f"{url}/reconcile", json={**payload,
                "selections": [sel for sel in payload["selections"] if sel["item_id"] == groups[0]["item_id"]]})
            assert collection_only.status_code == 200, collection_only.text
            assert adopt.await_args.kwargs["adoption_paths"] == ["vpc_security_group_ids"]


def test_restore_sibling_attribute_guard_requires_confirmation(tmp_path: Path):
    with _make_client(tmp_path) as client:
        ing = client.post("/api/scans/ingest", json={"plan": combined_demo_plan(), "meta": {"account_id": "111122223333"}})
        sg = next(f for f in ing.json()["findings"] if f["address"] == "aws_security_group.app")
        report = _mock_extensible_sg_report()
        report.decision_items[1].attribute_path = "egress"
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(report, "strands-bedrock-mcp", ["aws-api"])),
        ):
            sg = client.post(f"/api/findings/{sg['id']}/investigate").json()

        ver = sg["decision_surface"]["decisionVersion"]
        # Selecting restore on sg_rule_ssh while leaving sibling sg_rule_8443 unselected -> 409 without confirmation
        blocked = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": sg["fingerprint"],
                "decision_version": ver,
                "selections": [{"item_id": "sg_rule_ssh", "option_id": "revert_ssh", "inputs": {}, "note": ""}],
            },
        )
        assert blocked.status_code == 409
        assert "sibling" in blocked.json()["detail"].lower() or "unselected" in blocked.json()["detail"].lower()

        # Explicit confirm_full_resource_restore=True proceeds
        ok = client.post(
            f"/api/findings/{sg['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": sg["fingerprint"],
                "decision_version": ver,
                "confirm_full_resource_restore": True,
                "selections": [{"item_id": "sg_rule_ssh", "option_id": "revert_ssh", "inputs": {}, "note": ""}],
            },
        )
        assert ok.status_code == 200
        assert "restore_aws" in ok.json()["executed_lanes"]


def test_stale_investigation_hidden_after_fingerprint_changes(tmp_path: Path):
    import copy

    with _make_client(tmp_path) as client:
        p1 = rds_retention_drift_plan()
        ing1 = client.post("/api/scans/ingest", json={"plan": p1, "meta": {"account_id": "111122223333"}})
        rds = ing1.json()["findings"][0]

        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(_mock_sg_report(), "strands-bedrock-mcp", ["aws-api"])),
        ):
            client.post(f"/api/findings/{rds['id']}/investigate")

        assert client.get(f"/api/findings/{rds['id']}").json()["latest_investigation"] is not None

        # New scan changes drifted attribute -> finding fingerprint changes -> old investigation excluded
        p2 = copy.deepcopy(p1)
        p2["resource_drift"][0]["change"]["before"]["backup_retention_period"] = 3
        p2["resource_changes"][0]["change"]["before"]["backup_retention_period"] = 3
        client.post("/api/scans/ingest", json={"plan": p2, "meta": {"account_id": "111122223333"}})

        refreshed = client.get(f"/api/findings/{rds['id']}").json()
        assert refreshed["fingerprint"] != rds["fingerprint"]
        assert refreshed["latest_investigation"] is None


def test_api_token_bearer_auth(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'auth.db'}",
        github_repo="",
        github_token="",
        dry_run_github=True,
        api_token="top-secret-token",
    )
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/config").status_code == 401
        sess = client.get("/api/auth/session")
        assert sess.status_code == 200
        assert sess.json() == {"required": True, "authenticated": False}

        assert client.post("/api/scans/ingest", json={"plan": rds_retention_drift_plan(), "meta": {}}).status_code == 401
        assert client.post("/api/config/credentials", json={"aws_region": "ap-south-1"}).status_code == 401
        assert client.post("/invocations", json={"action": "status"}).status_code == 403
        assert client.get("/api/findings").status_code == 401
        assert client.get("/api/traces").status_code == 401
        assert client.get("/api/scans").status_code == 401
        assert client.get("/api/scans/active").status_code == 401

        auth_hdr = {"Authorization": "Bearer top-secret-token"}
        cfg = client.get("/api/config", headers=auth_hdr)
        assert cfg.status_code == 200
        assert cfg.json()["auth_required"] is True
        ing_res = client.post("/api/scans/ingest", json={"plan": rds_retention_drift_plan(), "meta": {}}, headers=auth_hdr)
        assert ing_res.status_code == 200
        fid = ing_res.json()["findings"][0]["id"]
        assert client.get(f"/api/findings/{fid}", headers=auth_hdr).status_code == 200
        assert client.get(f"/api/findings/{fid}/audit", headers=auth_hdr).status_code == 200
        assert client.get("/api/traces", headers=auth_hdr).status_code == 200
        assert client.get("/api/scans", headers=auth_hdr).status_code == 200
        assert client.post("/invocations", json={"action": "ingest_and_investigate", "plan": {}, "meta": {}}, headers=auth_hdr).status_code == 403

def test_github_push_reports_denied_access_without_leaking_git_output():
    command = ["git", "push", "origin", "ballast/drift-fix"]
    result = subprocess.CompletedProcess(command, 128, stderr="remote: Write access not granted. private-debug-data")
    with patch("app.services.orchestrator.subprocess.run", return_value=result) as git:
        with pytest.raises(RuntimeError, match="Contents: Read and write") as error:
            Orchestrator._run_authenticated_git(command, "push", "token-value")
    assert "private-debug-data" not in str(error.value)
    assert "token-value" not in str(error.value)
    assert git.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_browser_sign_in_allows_drift_scan_and_sign_out(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'browser.db'}",
        api_token="operator-password",
        login_username="operator",
        _env_file=None,
    )
    base_url = "https://ballast.example"
    browser = {"Origin": base_url}
    scan = AsyncMock(return_value={"correlation_id": "scan-example"})
    with patch.object(Orchestrator, "trigger_scan", scan), TestClient(create_app(settings), base_url=base_url) as client:
        assert client.get("/api/auth/session").json() == {"required": True, "authenticated": False}
        assert client.post("/api/scans/trigger", json={}, headers=browser).status_code == 401
        assert client.post("/api/auth/login", json={"username": "admin", "password": "operator-password"}).status_code == 401
        assert client.post("/api/auth/login", json={"username": "operator", "password": "wrong"}).status_code == 401

        response = client.post("/api/auth/login", json={"username": "operator", "password": "operator-password"}, headers=browser)
        assert response.status_code == 200
        cookie = response.headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Secure" in cookie
        assert "operator-password" not in cookie and "operator-password" not in response.text
        assert client.get("/api/auth/session").json() == {"required": True, "authenticated": True}
        assert client.post("/api/scans/trigger", json={}, headers={"Origin": "https://other.example"}).status_code == 403
        assert client.post("/api/scans/trigger", json={}, headers=browser).json() == {"correlation_id": "scan-example"}
        scan.assert_awaited_once()
        assert client.post("/api/auth/logout", headers=browser).status_code == 200
        assert client.post("/api/scans/trigger", json={}, headers=browser).status_code == 401


def test_s3_approval_record_conditional_write_and_gate_rerun(tmp_path: Path):
    import shutil
    import subprocess as real_subproc

    repo_origin = tmp_path / "origin_repo"
    tf_dir = repo_origin / "ballast-sandbox-infra" / "stacks" / "networking"
    tf_dir.mkdir(parents=True)
    (tf_dir / "sg.tf").write_text('resource "aws_security_group" "app" {\n  name = "app-sg"\n}\n', encoding="utf-8")
    real_subproc.run(["git", "init", "-q", str(repo_origin)], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.email", "t@local"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.name", "Test"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "add", "-A"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "commit", "-q", "-m", "base"], check=True)
    base_sha = real_subproc.check_output(["git", "-C", str(repo_origin), "rev-parse", "HEAD"], text=True).strip()

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'reapprove.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="ballast-drift-reports-135443845882-ap-south-1",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )

    fake_s3 = Mock()
    fake_s3.put_object.return_value = {}
    call_order: list[str] = []

    def rec_put_object(**kwargs):
        call_order.append("s3_put")
        assert kwargs["IfNoneMatch"] == "*"
        assert kwargs["Key"].startswith("approvals/tumblerwarren/aws-msp/")
        return {}

    fake_s3.put_object.side_effect = rec_put_object

    async def fake_open_pr(*_args, **_kwargs):
        call_order.append("open_pr")
        assert "Terraform edit plan" in _kwargs["body"]
        assert "sg.tf" in _kwargs["body"]
        return {"number": 88, "html_url": "https://github.com/TumblerWarren/AWS-MSP/pull/88"}

    async def fake_patch(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
        p = Path(repo_dir) / finding.root_dir / "sg.tf"
        p.write_text('resource "aws_security_group" "app" {\n  name = "app-sg"\n  description = "updated"\n}\n', encoding="utf-8")
        return PatchResult(
            summary="Patched sg.tf",
            diff="--- a/sg.tf\n+++ b/sg.tf\n+  description = \"updated\"\n",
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

    new_head = "e" * 40
    new_base = "f" * 40
    live_pr = AsyncMock(
        return_value={
            "number": 88,
            "state": "open",
            "head": {"sha": new_head, "ref": "ballast/drift-fix-branch", "repo": {"full_name": "TumblerWarren/AWS-MSP"}},
            "base": {"sha": new_base},
        }
    )
    live_pr_files = AsyncMock(
        return_value=[{"filename": "ballast-sandbox-infra/stacks/networking/sg.tf", "status": "modified", "additions": 2, "deletions": 0}]
    )
    dispatch_wf = AsyncMock(return_value={"workflow_run_id": 505})

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.orchestrator.boto3.client", return_value=fake_s3),
        patch("app.services.github_client.GitHubClient.open_pull_request", new=fake_open_pr),
        patch("app.services.github_client.GitHubClient.get_pull_request", new=live_pr),
        patch("app.services.github_client.GitHubClient.get_pull_request_files", new=live_pr_files),
        patch("app.services.github_client.GitHubClient.dispatch_workflow", autospec=True, side_effect=dispatch_wf),
        patch("app.services.orchestrator.Orchestrator._prepare_repo_workspace", new=copy_ws),
        patch("app.services.orchestrator.subprocess.run", side_effect=run_no_push),
        patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=fake_patch)),
    ):
        findings = client.post(
            "/api/scans/ingest",
            json={
                "plan": sg_ssh_drift_plan(),
                "meta": {
                    "root_dir": "ballast-sandbox-infra/stacks/networking", "commit_sha": base_sha,
                    "account_id": "135443845882", "state_lineage": "lineage-1", "state_serial": 7,
                },
            },
        ).json()["findings"]
        sg = findings[0]

        upd = client.post(
            f"/api/findings/{sg['id']}/remediate/update-terraform",
            json={"decided_by": "alice", "rationale": "adopt rule", "expected_fingerprint": sg["fingerprint"]},
        )
        assert upd.status_code == 200
        assert call_order == ["s3_put", "open_pr"]
        rem = upd.json()["latest_remediation"]
        assert rem["pr_number"] == 88
        assert rem["base_sha"] == base_sha
        assert rem["head_sha"]
        initial_record = json.loads(fake_s3.put_object.call_args.kwargs["Body"])
        assert initial_record["approved_adoptions"][0]["path"] == ["ingress"]
        assert initial_record["workspace"] == "default"
        assert initial_record["state_lineage"] == "lineage-1"
        assert initial_record["state_serial"] == 7

        # Inspect live PR status: the live head/base moved, so the gate has to run again
        st = client.get(f"/api/remediations/{rem['id']}/pr-status")
        assert st.status_code == 200
        assert st.json()["head_sha"] == new_head
        assert st.json()["base_sha"] == new_base
        assert st.json()["needs_gate_rerun"] is True
        assert "needs_reapproval" not in st.json()
        assert st.json()["changed_files"][0]["filename"].endswith("sg.tf")

        # The reapprove endpoint is gone: re-running the gate is not an approval
        assert client.post(f"/api/remediations/{rem['id']}/reapprove", json={}).status_code in (404, 405)

        # Re-running the gate binds the live head/base to the same engineer selection and dispatches the gate
        rerun = client.post(f"/api/remediations/{rem['id']}/rerun-gate")
        assert rerun.status_code == 200
        assert rerun.json()["remediation"]["head_sha"] == new_head
        assert rerun.json()["remediation"]["base_sha"] == new_base
        rebound_record = json.loads(fake_s3.put_object.call_args.kwargs["Body"])
        assert rebound_record["approved_adoptions"] == initial_record["approved_adoptions"]
        assert "reapproved_by" not in rebound_record and "reapprove_rationale" not in rebound_record
        assert "approved_companions" not in rebound_record and "acknowledged_high_risk" not in rebound_record
        dispatch_wf.assert_awaited_once()
        assert dispatch_wf.await_args.args[1] == "pr-plan.yml"
        assert dispatch_wf.await_args.kwargs["inputs"]["head_sha"] == new_head
        assert dispatch_wf.await_args.kwargs["inputs"]["base_sha"] == new_base

        # Closed or cross-fork PRs cannot be gated again
        live_pr.return_value["state"] = "closed"
        assert client.post(f"/api/remediations/{rem['id']}/rerun-gate").status_code == 409
        live_pr.return_value["state"] = "open"
        live_pr.return_value["head"]["repo"]["full_name"] = "evil-fork/AWS-MSP"
        assert client.post(f"/api/remediations/{rem['id']}/rerun-gate").status_code == 409

def test_unmanaged_missing_import_id_and_fail_closed_s3_bucket(tmp_path: Path):
    import subprocess as real_subproc

    # 1. Missing import_id on unmanaged_component returns 422 and never sets allow_create
    no_id_report = InvestigationReport(
        headline="Unmanaged volume detected without auto-detected ID",
        severity="medium",
        summary="Extra volume found",
        root_cause="Manual console EBS volume outside Terraform state.",
        blast_radius_summary="Isolated unattached EBS volume.",
        recommended_action="needs_review",
        recommendation_rationale="Verify volume ID",
        confidence=0.8,
        decision_items=[
            DecisionItem(
                item_id="unmanaged_unknown",
                title="Unknown Unmanaged Volume",
                scope_kind="unmanaged_component",
                category="New Unmanaged Components",
                terraform_address="aws_ebs_volume.mystery",
                aws_resource_type="aws_ebs_volume",
                summary="Needs exact import ID before adopting.",
                options=[
                    DecisionOption(
                        option_id="adopt",
                        label="Adopt into Terraform",
                        description="Import once verified.",
                        execution_kind="terraform_pr",
                    )
                ],
            )
        ],
    )
    with _make_client(tmp_path) as client:
        ing = client.post("/api/scans/ingest", json={"plan": rds_retention_drift_plan(), "meta": {}})
        rds = ing.json()["findings"][0]
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(no_id_report, "strands-bedrock-mcp", ["aws-api"])),
        ):
            rds = client.post(f"/api/findings/{rds['id']}/investigate").json()
        ver = rds["decision_surface"]["decisionVersion"]
        bad = client.post(
            f"/api/findings/{rds['id']}/reconcile",
            json={
                "decided_by": "alice",
                "expected_fingerprint": rds["fingerprint"],
                "decision_version": ver,
                "selections": [{"item_id": "unmanaged_unknown", "option_id": "adopt", "inputs": {}, "note": ""}],
            },
        )
        assert bad.status_code == 422

    # 2. Missing drift_report_bucket with github_configured=True fails closed (500) BEFORE open_pull_request
    repo_origin = tmp_path / "origin_failclosed"
    tf_dir = repo_origin / "ballast-sandbox-infra" / "stacks" / "networking"
    tf_dir.mkdir(parents=True)
    (tf_dir / "sg.tf").write_text('resource "aws_security_group" "app" {}\n', encoding="utf-8")
    real_subproc.run(["git", "init", "-q", str(repo_origin)], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.email", "t@local"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "config", "user.name", "Test"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "add", "-A"], check=True)
    real_subproc.run(["git", "-C", str(repo_origin), "commit", "-q", "-m", "base"], check=True)
    bsha = real_subproc.check_output(["git", "-C", str(repo_origin), "rev-parse", "HEAD"], text=True).strip()

    s_nobucket = Settings(
        database_url=f"sqlite:///{tmp_path / 'nobucket.db'}",
        github_repo="TumblerWarren/AWS-MSP",
        github_token="example-token",
        drift_report_bucket="",
        dry_run_github=False,
        local_infra_repo_path=str(repo_origin),
        allow_insecure_local=True,
    )
    open_pr = AsyncMock(return_value={"number": 99, "html_url": "https://example.invalid/99"})

    async def patch_sg(*, repo_dir, finding, settings, extra_instructions="", approved_adoptions=None, prepared_adoption=None):
        (Path(repo_dir) / finding.root_dir / "sg.tf").write_text(
            'resource "aws_security_group" "app" {\n  name = "x"\n}\n', encoding="utf-8"
        )
        return PatchResult("p", "d", [f"{finding.root_dir}/sg.tf"])

    import shutil
    orig_run = real_subproc.run
    with (
        TestClient(create_app(s_nobucket)) as client,
        patch("app.services.github_client.GitHubClient.open_pull_request", new=open_pr),
        patch("app.services.orchestrator.Orchestrator._prepare_repo_workspace", new=lambda _s, wd, br, _f: (shutil.copytree(repo_origin, wd), orig_run(["git", "-C", str(wd), "checkout", "-q", "-b", br], check=True))),
        patch("app.services.orchestrator.patch_terraform_workspace", new=AsyncMock(side_effect=patch_sg)),
    ):
        fs = client.post(
            "/api/scans/ingest",
            json={"plan": sg_ssh_drift_plan(), "meta": {
                "root_dir": "ballast-sandbox-infra/stacks/networking", "commit_sha": bsha,
                "state_lineage": "lineage-2", "state_serial": 1,
            }},
        ).json()["findings"]
        res = client.post(
            f"/api/findings/{fs[0]['id']}/remediate/update-terraform",
            json={"decided_by": "alice", "expected_fingerprint": fs[0]["fingerprint"]},
        )
        assert res.status_code == 500
        open_pr.assert_not_awaited()

def test_live_verification_tracks_exact_finding_root(tmp_path):
    import asyncio

    store = Store(f"sqlite:///{tmp_path / 'verify.db'}")
    store.init_db()
    orch = Orchestrator(store, Settings(github_repo="example/infra", github_token="test", dry_run_github=False))
    finding = orch.ingest_plan(combined_demo_plan(), {"repo": "example/infra", "root_dir": "stacks/ec2"})[0]
    with patch.object(orch, "_dispatch_scan", new_callable=AsyncMock, return_value=None) as dispatch:
        asyncio.run(orch.verify_finding(finding.id))
    scan = orch.get_latest_scan()
    assert scan["targets"][0]["root_dir"] == "stacks/ec2"
    dispatch.assert_awaited_once_with("example/infra", None, scan["correlation_id"], root_dir="stacks/ec2")

@pytest.mark.parametrize("different_source,expected_count", [(False, 1), (True, 2)])
def test_rule_description_pairing(different_source, expected_count):
    from app.services.a2ui_compiler import synthesize_fallback_items

    old = dict(protocol="tcp", from_port=443, to_port=443, cidr_blocks=["10.42.0.0/16"], description="Internal HTTPS traffic")
    live = {**old, "description": "drift test"}
    if different_source:
        live["cidr_blocks"] = ["10.43.0.0/16"]
    finding = Finding(address="aws_security_group.app", resource_type="aws_security_group",
                      changes_json=json.dumps([{"path": "ingress", "added": [live], "removed": [old]}]))
    items = synthesize_fallback_items(finding)
    assert len(items) == expected_count
    if not different_source:
        assert json.loads(items[0]["before_preview"]) == old["description"]
        assert json.loads(items[0]["after_preview"]) == live["description"]

def test_collection_decision_is_resource_independent():
    from app.services.a2ui_compiler import compile_decision_surface

    previous = [{"name": "web", "cpu": 256}]
    current = [{"name": "web", "cpu": 512}]
    finding = Finding(address="example_service.app", resource_type="example_service",
                      changes_json=json.dumps([{"path": "containers", "before": previous, "after": current,
                                                "added": current, "removed": previous}]))
    items = compile_decision_surface(finding)["compiledItems"]
    assert len(items) == 1
    assert items[0]["attribute_path"] == "containers"
    assert json.loads(items[0]["before_preview"]) == previous
    assert json.loads(items[0]["after_preview"]) == current


def test_credentials_blank_secrets_unchanged_and_explicit_clear(tmp_path: Path, monkeypatch):
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'creds.db'}",
        _env_file=None,
        allow_insecure_local=True,
    )
    with TestClient(create_app(settings)) as client:
        r1 = client.post(
            "/api/config/credentials",
            json={
                "aws_access_key_id": "ASIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "secret-key",
                "aws_session_token": "session-tok",
                "aws_region": "ap-south-1",
                "github_token": "ghp_secret",
            },
        )
        assert r1.status_code == 200
        assert r1.json()["github_configured"] is True
        assert r1.json()["aws_credential_mode"] == "temporary_session"

        # Saving blank strings must NOT wipe existing secrets; region-only change takes effect
        r2 = client.post(
            "/api/config/credentials",
            json={
                "aws_access_key_id": "",
                "aws_secret_access_key": "",
                "aws_session_token": "",
                "aws_region": "us-west-2",
                "github_token": "",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["aws_region"] == "us-west-2"
        assert r2.json()["github_configured"] is True
        assert r2.json()["aws_credential_mode"] == "temporary_session"

        # Explicit clear clears only the requested fields
        r3 = client.post(
            "/api/config/credentials",
            json={"clear": ["aws_session_token", "github_token"]},
        )
        assert r3.status_code == 200
        assert r3.json()["aws_credential_mode"] == "access_key"
        assert r3.json()["github_configured"] is False

        r4 = client.post(
            "/api/config/credentials",
            json={"clear": ["aws_access_key_id", "aws_secret_access_key"]},
        )
        assert r4.status_code == 200
        assert "AWS_ACCESS_KEY_ID" not in os.environ
        assert "AWS_SECRET_ACCESS_KEY" not in os.environ


def test_startup_requires_api_token_or_allow_insecure_local(tmp_path: Path):
    settings = Settings(database_url=f"sqlite:///{tmp_path / 'noauth.db'}", _env_file=None)
    app = create_app(settings)
    with pytest.raises(RuntimeError, match="BALLAST_API_TOKEN"):
        with TestClient(app):
            pass
    # Even without lifespan, protected routes fail closed
    client = TestClient(app)
    assert client.get("/api/config").status_code == 503
    assert client.post("/api/scans/ingest", json={"plan": {}, "meta": {}}).status_code == 503


def test_credentials_blocks_github_repo_change_without_central_runner_repo(tmp_path: Path):
    s_unset = Settings(
        database_url=f"sqlite:///{tmp_path / 'repo_guard.db'}",
        _env_file=None,
        github_repo="org/original",
        central_runner_repo="",
        allow_insecure_local=True,
    )
    with TestClient(create_app(s_unset)) as client:
        denied = client.post("/api/config/credentials", json={"github_repo": "attacker/evil"})
        assert denied.status_code == 403
        assert client.get("/api/config").json()["github_repo"] == "org/original"

    s_central = Settings(
        database_url=f"sqlite:///{tmp_path / 'repo_ok.db'}",
        _env_file=None,
        github_repo="org/original",
        central_runner_repo="org/central",
        allow_insecure_local=True,
    )
    with TestClient(create_app(s_central)) as client:
        ok = client.post("/api/config/credentials", json={"github_repo": "org/target"})
        assert ok.status_code == 200
        assert ok.json()["github_repo"] == "org/target"


def test_restore_persists_dispatching_before_dispatch_paginates_and_expires_to_lost(tmp_path: Path):
    from datetime import timedelta
    from app.services import orchestrator as orch_mod

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'restore.db'}",
        github_repo="example/infra",
        github_token="tok",
        dry_run_github=False,
        allow_insecure_local=True,
        _env_file=None,
    )
    app = create_app(settings)
    baseline = {
        "repo": "example/infra", "root_dir": "infra", "commit_sha": "1" * 40,
        "state_serial": 1, "state_lineage": "lin-1", "account_id": "111122223333",
    }
    plan = combined_demo_plan()
    short = {**plan, "resource_drift": plan["resource_drift"][:1], "resource_changes": plan["resource_changes"][:1]}

    with TestClient(app) as client:
        f = client.post("/api/scans/ingest", json={"plan": short, "meta": baseline}).json()["findings"][0]
        _verified_restore_target(settings, f)
        store = Store(settings.database_url)

        async def fake_dispatch(self, workflow_file, inputs, ref=None):
            # Dispatching row must already exist in DB before HTTP dispatch runs
            rems = store.list_remediations(f["id"])
            assert len(rems) == 1
            assert rems[0].status == "dispatching"
            assert store.has_active_restore(f["id"]) is True
            raise httpx.ConnectTimeout("network dropped")

        with patch("app.services.github_client.GitHubClient.dispatch_workflow", new=fake_dispatch):
            res = client.post(
                "/api/remediations/restore-workspace",
                json={"selections": [{"finding_id": f["id"], "fingerprint": f["fingerprint"]}]},
            )
            assert res.status_code == 502

        rem = store.list_remediations(f["id"])[0]
        assert rem.status == "dispatching"
        assert store.has_active_restore(f["id"]) is True

        # Paginated fallback finds run on page 2
        page1 = [{"id": 1000 + i, "display_title": "other"} for i in range(100)]
        page2 = [{"id": 9999, "display_title": f"Central Restore {rem.correlation_id}", "status": "in_progress", "html_url": "https://gh/9999"}]

        async def list_runs(self, wf, per_page=10, page=1):
            return page1 if page == 1 else page2

        with (
            patch("app.services.github_client.GitHubClient.list_workflow_runs", new=list_runs),
            patch("app.services.github_client.GitHubClient.list_run_jobs", new=AsyncMock(return_value=[])),
        ):
            refreshed = client.get(f"/api/remediations/{rem.id}/refresh")
            assert refreshed.status_code == 200
            assert refreshed.json()["github_run_id"] == 9999
            assert refreshed.json()["status"] == "running"

        # Test lost transition past deadline when no run exists
        f2 = client.post("/api/scans/ingest", json={
            "plan": short,
            "meta": {**baseline, "root_dir": "infra2", "state_lineage": "lin-2"},
        }).json()["findings"][0]
        _verified_restore_target(settings, f2)
        with patch("app.services.github_client.GitHubClient.dispatch_workflow", new=AsyncMock(return_value=None)):
            r2 = client.post(
                "/api/remediations/restore-workspace",
                json={"selections": [{"finding_id": f2["id"], "fingerprint": f2["fingerprint"]}]},
            ).json()["remediation"]
        rem2 = store.get_remediation(r2["id"])
        rem2.created_at = rem2.created_at - timedelta(seconds=orch_mod.RESTORE_RUN_LOOKUP_DEADLINE_SECONDS + 60)
        store.save_remediation(rem2)
        with patch("app.services.github_client.GitHubClient.list_workflow_runs", new=AsyncMock(return_value=[])):
            lost = client.get(f"/api/remediations/{rem2.id}/refresh").json()
        assert lost["status"] == "lost"
        assert store.has_active_restore(f2["id"]) is False
        assert client.get(f"/api/findings/{f2['id']}").json()["status"] == "open"


def test_dispatch_workflow_sends_return_run_details_and_error_handler_sanitizes(tmp_path: Path):
    from app.services.github_client import GitHubClient

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'err.db'}",
        github_repo="example/infra",
        github_token="ghp_topsecret",
        dry_run_github=False,
        allow_insecure_local=True,
        _env_file=None,
    )
    store = Store(settings.database_url)
    store.init_db()
    finding = store.save_finding(Finding(
        address="aws_instance.app", resource_type="aws_instance",
        repo="example/infra", fingerprint="fp", drift_hash="dh",
    ))
    from app.models import Remediation
    rem = store.save_remediation(Remediation(
        finding_id=finding.id, direction="update_terraform", status="pr_open",
        pr_number=5, bound_fingerprint="fp", bound_drift_hash="dh",
    ))

    with TestClient(create_app(settings)) as client:
        # App-level GitHubError handler sanitizes upstream resp.text
        upstream = httpx.Response(500, text="SECRET_GITHUB_BODY_LEAK")
        with patch.object(httpx.AsyncClient, "get", new=AsyncMock(return_value=upstream)):
            res = client.get(f"/api/remediations/{rem.id}/pr-status")
        assert res.status_code == 502
        assert res.json()["code"] == "github_http_500"
        assert "SECRET_GITHUB_BODY_LEAK" not in res.text
        assert "ghp_topsecret" not in res.text

        # App-level httpx.RequestError handler sanitizes upstream URL/connection details
        with patch.object(httpx.AsyncClient, "get", new=AsyncMock(side_effect=httpx.ConnectError("secret-internal-url"))):
            res2 = client.get(f"/api/remediations/{rem.id}/pr-status")
        assert res2.status_code == 502
        assert res2.json()["code"] == "upstream_unreachable"
        assert "secret-internal-url" not in res2.text

        # dispatch_workflow sends return_run_details=True
        ok_resp = httpx.Response(200, json={"workflow_run_id": 321, "html_url": "https://github.com/r/321"})
        with patch.object(httpx.AsyncClient, "post", new=AsyncMock(return_value=ok_resp)) as post:
            import asyncio
            out = asyncio.run(GitHubClient("example/infra", "ghp_topsecret").dispatch_workflow("restore.yml", {"k": "v"}))
        assert out["workflow_run_id"] == 321
        assert post.await_args.kwargs["json"]["return_run_details"] is True


def test_restore_workspace_records_actor_from_session_or_token(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'actor.db'}",
        github_repo="example/infra",
        github_token="tok",
        dry_run_github=False,
        api_token="operator-secret",
        login_username="operator-jane",
        _env_file=None,
    )
    baseline = {
        "repo": "example/infra", "root_dir": "infra", "commit_sha": "1" * 40,
        "state_serial": 1, "state_lineage": "lin-1", "account_id": "111122223333",
    }
    plan = combined_demo_plan()
    short = {**plan, "resource_drift": plan["resource_drift"][:1], "resource_changes": plan["resource_changes"][:1]}
    base_url = "https://ballast.example"
    headers = {"Origin": base_url}

    with (
        TestClient(create_app(settings), base_url=base_url) as client,
        patch("app.services.github_client.GitHubClient.dispatch_workflow", new=AsyncMock(return_value={"workflow_run_id": 77})),
    ):
        assert client.post("/api/auth/login", json={"username": "operator-jane", "password": "operator-secret"}, headers=headers).status_code == 200
        f = client.post("/api/scans/ingest", json={"plan": short, "meta": baseline}, headers=headers).json()["findings"][0]
        _verified_restore_target(settings, f)
        res = client.post(
            "/api/remediations/restore-workspace",
            json={"selections": [{"finding_id": f["id"], "fingerprint": f["fingerprint"]}], "decided_by": "spoofed"},
            headers=headers,
        )
        assert res.status_code == 200
        assert res.json()["remediation"]["decided_by"] == "operator-jane"
        audits = client.get(f"/api/findings/{f['id']}/audit").json()
        assert audits[0]["actor"] == "operator-jane"

        # The engineer bearer is audited as its authenticated principal.
        f2 = client.post("/api/scans/ingest", json={
            "plan": short,
            "meta": {**baseline, "root_dir": "infra2", "state_lineage": "lin-2"},
        }, headers={"Authorization": "Bearer operator-secret"}).json()["findings"][0]
        _verified_restore_target(settings, f2)
        res2 = client.post(
            "/api/remediations/restore-workspace",
            json={"selections": [{"finding_id": f2["id"], "fingerprint": f2["fingerprint"]}], "decided_by": "alice"},
            headers={"Authorization": "Bearer operator-secret"},
        )
        assert res2.status_code == 200
        assert res2.json()["remediation"]["decided_by"] == "api-token"


@pytest.mark.parametrize("with_pending_resource,expected_status", [(False, "open"), (True, "resolved")])
def test_sync_drift_report_resolves_clean_resource_when_unrelated_resource_drives_output(
    tmp_path: Path, with_pending_resource: bool, expected_status: str,
):
    from datetime import datetime, timedelta, timezone

    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'resolve.db'}",
        github_repo="example/infra",
        github_default_branch="main",
        github_token="tok",
        dry_run_github=False,
        allow_insecure_local=True,
        _env_file=None,
    )
    meta_base = {
        "repo": "example/infra", "root_dir": "envs/prod", "workspace": "default",
        "commit_sha": "1" * 40, "state_serial": 1, "state_lineage": "lin-1",
        "account_id": "111122223333", "region": "ap-south-1",
    }
    drift_plan = {
        "ballast_redacted": True, "complete": True, "errored": False,
        "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        "resource_drift": [{
            "address": "aws_cloudwatch_log_group.app", "type": "aws_cloudwatch_log_group", "mode": "managed",
            "change": {"actions": ["update"], "before": {"id": "/app", "retention_in_days": 14}, "after": {"id": "/app", "retention_in_days": 90}},
        }],
        "resource_changes": [{
            "address": "aws_cloudwatch_log_group.app", "type": "aws_cloudwatch_log_group", "mode": "managed",
            "change": {"actions": ["update"], "before": {"id": "/app", "retention_in_days": 90}, "after": {"id": "/app", "retention_in_days": 14}},
        }],
        "output_changes": {},
    }
    clean_changes = [{
        "address": "aws_cloudwatch_log_group.app", "type": "aws_cloudwatch_log_group", "mode": "managed",
        "change": {"actions": ["no-op"], "before": {"id": "/app", "retention_in_days": 14}, "after": {"id": "/app", "retention_in_days": 14}},
    }]
    if with_pending_resource:
        clean_changes.append({
            "address": "aws_instance.app", "type": "aws_instance", "mode": "managed",
            "change": {"actions": ["delete", "create"], "before": {"id": "i-1"}, "after": None},
        })
    run = {"id": 99, "run_attempt": 1, "run_number": 2, "head_branch": "main", "head_sha": "1" * 40, "status": "completed", "conclusion": "success"}
    sync_meta = {**meta_base, "run_id": 99, "ref": "refs/heads/main", "workflow": "drift-check"}

    with (
        TestClient(create_app(settings)) as client,
        patch("app.services.github_client.GitHubClient.list_workflow_runs", return_value=[run]),
        patch("app.services.github_client.GitHubClient.list_run_artifacts", return_value=[{"name": "drift-report-99", "id": 5}]),
    ):
        f = client.post("/api/scans/ingest", json={"plan": drift_plan, "meta": meta_base}).json()["findings"][0]
        import time
        time.sleep(0.02)
        sync_plan = {
            "ballast_redacted": True, "complete": True, "errored": False,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "resource_drift": [],
            "resource_changes": clean_changes,
            "output_changes": {"instance_id": {"actions": ["update"], "before": "i-1", "after": None, "after_unknown": True}},
        }
        with patch("app.services.github_client.GitHubClient.download_artifact_files", return_value={"plan.redacted.json": sync_plan, "meta.json": sync_meta}):
            assert client.post("/api/scans/sync").status_code == 200
        assert client.get(f"/api/findings/{f['id']}").json()["status"] == expected_status


def test_ai_investigation_preserves_restore_and_keep_options_on_managed_items(tmp_path: Path):
    report = InvestigationReport(
        headline="Retention policy changed",
        severity="medium",
        summary="Retention changed from 14 to 30.",
        root_cause="Manual PutRetentionPolicy call.",
        blast_radius_summary="Single log group.",
        recommended_action="update_terraform",
        recommendation_rationale="Looks intentional.",
        confidence=0.9,
        decision_items=[
            DecisionItem(
                item_id="retention_policy_change",
                title="Retention Policy Change",
                scope_kind="managed_resource",
                category="Managed Drift",
                attribute_path="retention_in_days",
                aws_resource_id="/msp/app",
                aws_resource_type="aws_cloudwatch_log_group",
                summary="Retention changed from 14 to 30.",
                before_preview="14",
                after_preview="30",
                risk="medium",
                options=[
                    DecisionOption(
                        option_id="update_terraform",
                        label="Update Terraform",
                        description="Adopt live value.",
                        execution_kind="terraform_pr",
                        recommended=True,
                    )
                ],
            )
        ],
    )
    with _make_client(tmp_path) as client:
        ing = client.post("/api/scans/ingest", json={"plan": rds_retention_drift_plan(), "meta": {}})
        rds = ing.json()["findings"][0]
        with patch(
            "app.services.orchestrator.investigate_finding",
            new=AsyncMock(return_value=(report, "strands-bedrock-mcp", ["aws-api"])),
        ):
            inv = client.post(f"/api/findings/{rds['id']}/investigate").json()
        kinds = {o["execution_kind"] for o in inv["decision_surface"]["compiledItems"][0]["options"]}
        assert {"no_action", "restore_aws", "terraform_pr", "defer"} <= kinds
        assert inv["decision_surface"]["compiledItems"][0]["options"][1]["option_id"] == "restore_aws"

