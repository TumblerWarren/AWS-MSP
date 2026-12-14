"""Phase 1C tests: DB migration, operations key stability, workflow engine input, and update_iac alias."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import yaml
from fastapi.testclient import TestClient

from app.config import Settings
from app.demo_fixtures import ec2_tag_drift_plan
from app.main import create_app
from app.models import Finding, Remediation
from app.services.a2ui_compiler import compile_decision_surface
from app.services.operations import digest, revision, scope
from app.services.orchestrator import Orchestrator
from app.services.pr_sync import sync_pr_statuses
from app.store import Store


def test_sqlite_additive_migration_preserves_existing_findings(tmp_path: Path):
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        """
        CREATE TABLE finding (
            id TEXT PRIMARY KEY,
            address TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_name TEXT NOT NULL DEFAULT '',
            resource_id TEXT,
            aws_identity_key TEXT NOT NULL DEFAULT '',
            drift_kind TEXT NOT NULL DEFAULT 'modified',
            severity TEXT NOT NULL DEFAULT 'medium',
            status TEXT NOT NULL DEFAULT 'open',
            account_id TEXT NOT NULL DEFAULT 'sandbox',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            repo TEXT NOT NULL DEFAULT 'ballast-sandbox-infra',
            root_dir TEXT NOT NULL DEFAULT 'infra',
            workspace TEXT NOT NULL DEFAULT 'default',
            target_id TEXT,
            commit_sha TEXT,
            state_serial INTEGER,
            state_lineage TEXT,
            drift_hash TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            changes_json TEXT NOT NULL DEFAULT '[]',
            restore_actions_json TEXT NOT NULL DEFAULT '[]',
            redacted_plan_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO finding (id, address, resource_type, drift_hash, fingerprint, created_at, updated_at)
        VALUES ('fnd_legacy', 'aws_instance.app', 'aws_instance', 'dh1', 'fp1', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')
        """
    )
    conn.commit()
    conn.close()

    store = Store(f"sqlite:///{db_file}")
    store.init_db()
    migrated = store.get_finding("fnd_legacy")
    assert migrated is not None
    assert migrated.engine == "terraform"
    assert migrated.state_digest is None
    assert migrated.changeset_json == "{}"


def test_operations_scope_and_revision_preserve_legacy_terraform_keys():
    tf_finding = Finding(
        address="aws_instance.app",
        resource_type="aws_instance",
        account_id="123456789012",
        region="us-east-1",
        repo="Acme/Infra",
        root_dir="stacks/app",
        workspace="prod",
        commit_sha="a" * 40,
        state_lineage="lin-1",
        state_serial=7,
        drift_hash="dh",
        fingerprint="fp",
    )
    legacy_scope = digest(["acme/infra", "123456789012", "us-east-1", "stacks/app", "prod", "aws_instance.app"])
    legacy_rev = digest(["fp", "dh", "a" * 40, "lin-1", 7])
    assert scope(tf_finding) == legacy_scope
    assert revision(tf_finding) == legacy_rev

    tofu_finding = tf_finding.model_copy(update={"engine": "opentofu", "state_digest": "sha256:xyz"})
    assert scope(tofu_finding) != legacy_scope
    assert revision(tofu_finding) != legacy_rev


def test_central_workflows_have_engine_dispatch_input_and_allowlist():
    repo_root = Path(__file__).resolve().parents[3]
    for wf_name in ("ballast-verify.yml", "ballast-drift.yml", "ballast-pr-check.yml", "ballast-restore.yml"):
        wf = yaml.safe_load((repo_root / ".github" / "workflows" / wf_name).read_text(encoding="utf-8"))
        # PyYAML parses `on:` as boolean True key in YAML 1.1
        on_section = wf.get("on") or wf.get(True)
        inputs = on_section["workflow_call"]["inputs"]
        assert "engine" in inputs, f"{wf_name} missing engine input"
        assert inputs["engine"]["required"] is False
        assert inputs["engine"]["default"] == "terraform"
        for job_id, job in wf["jobs"].items():
            steps_text = "\n".join(str(s.get("run") or "") for s in job.get("steps") or [])
            assert "BALLAST_ENGINE" in steps_text, f"{wf_name} job {job_id} missing engine allow-list check"


@pytest.mark.asyncio
async def test_ingest_plan_and_update_iac_alias_compatibility(tmp_path: Path):
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'api.db'}",
        allow_insecure_local=True,
        github_repo="acme/infra",
        github_token="tok",
        github_default_branch="main",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        store = Store(settings.database_url)
        orch = Orchestrator(store, settings)
        findings = orch.ingest_plan(
            ec2_tag_drift_plan(),
            {
                "repo": "acme/infra",
                "root_dir": "stacks/ec2",
                "workspace": "default",
                "account_id": "123456789012",
                "region": "us-east-1",
                "commit_sha": "a" * 40,
                "state_serial": 1,
                "state_lineage": "lin-1",
            },
        )
        f = findings[0]
        assert f.engine == "terraform"
        cs_data = json.loads(f.changeset_json)
        assert cs_data["unit"]["engine"] == "terraform"
        assert cs_data["redacted"] is True

        resp = client.get(f"/api/findings/{f.id}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["engine"] == "terraform"
        assert body["changeset"]["unit"]["engine"] == "terraform"

        with patch.object(Orchestrator, "decide_update_iac", new=AsyncMock(return_value=f)) as mock_iac:
            r_iac = client.post(
                f"/api/findings/{f.id}/remediate/update-iac",
                json={"rationale": "adopt via update_iac", "expected_fingerprint": f.fingerprint},
            )
            assert r_iac.status_code == 200
            assert mock_iac.await_count == 1

        # A2UI compiler treats update_iac equivalently to update_terraform
        surf = compile_decision_surface(
            f,
            {
                "recommended_action": "update_iac",
                "decision_items": [],
            },
        )
        assert surf["compiledItems"]

        # pr_sync and get_remediation_pr_status accept direction="update_iac"
        rem_iac = store.save_remediation(
            Remediation(
                finding_id=f.id,
                direction="update_iac",
                status="pr_open",
                bound_fingerprint=f.fingerprint,
                bound_drift_hash=f.drift_hash,
                pr_number=12,
                branch_name=f"ballast/drift-fix-{f.id}-rem_1",
            )
        )
        with patch("app.services.github_client.GitHubClient.get_pull_request", AsyncMock(return_value={"state": "open", "head": {"sha": "b" * 40, "ref": rem_iac.branch_name}, "base": {"sha": "a" * 40}})), patch("app.services.github_client.GitHubClient.get_pull_request_files", AsyncMock(return_value=[])):
            status = await orch.get_remediation_pr_status(rem_iac.id)
            assert status["pr_number"] == 12

        with patch(
            "app.services.github_client.GitHubClient.get_pull_request",
            AsyncMock(
                return_value={
                    "state": "closed",
                    "merged": False,
                    "number": 12,
                    "base": {"repo": {"full_name": "acme/infra"}},
                    "head": {"ref": rem_iac.branch_name},
                }
            ),
        ):
            await sync_pr_statuses(settings, store)
        updated_rem = store.get_remediation(rem_iac.id)
        assert updated_rem is not None and updated_rem.status == "pr_closed"


@pytest.mark.asyncio
async def test_orchestrator_and_verification_pass_engine_dispatch_input(tmp_path: Path):
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'disp.db'}",
        api_token="test-token",
        github_repo="ballast-org/ballast-control",
        github_token="tok",
        github_default_branch="main",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        store = Store(settings.database_url)
        orch = Orchestrator(store, settings)
        store.insert_targets([
            {
                "id": "tgt_eng",
                "engine": "terraform",
                "repo": "acme/customer",
                "branch": "main",
                "revision": "b" * 40,
                "root_dir": ".",
                "workspace": "default",
                "account_id": "123456789012",
                "region": "us-east-1",
                "state_locator": "s3://acme-tfstate/app.tfstate",
                "plan_role_arn": "arn:aws:iam::123456789012:role/ballast-plan",
                "apply_role_arn": "arn:aws:iam::123456789012:role/ballast-apply",
                "terraform_version": "1.10.5",
                "variable_files": [],
                "runner": "central",
                "status": "approved",
            }
        ])

        dispatched: list[tuple[str, dict]] = []

        async def fake_dispatch(self, workflow_file, inputs, ref=None):
            dispatched.append((workflow_file, inputs))
            return {"workflow_run_id": 88, "html_url": "https://gh/runs/88"}

        with patch("app.services.github_client.GitHubClient.dispatch_workflow", new=fake_dispatch):
            v_resp = client.post(
                "/api/onboarding/targets/tgt_eng/verify",
                headers={"Authorization": "Bearer test-token"},
            )
            assert v_resp.status_code == 200
            assert dispatched[-1][0] == "ballast-verify.yml"
            assert dispatched[-1][1]["engine"] == "terraform"

            store.transition_target("tgt_eng", {"status": "verifying"}, {"status": "verified"})
            dispatched.clear()
            await orch.trigger_scan()
            assert dispatched[0][0] == "ballast-drift.yml"
            assert dispatched[0][1]["engine"] == "terraform"

            from test_central_runner import reviewed_identity

            finding = orch.ingest_plan(
                ec2_tag_drift_plan(),
                {
                    "repo": "acme/customer",
                    "root_dir": ".",
                    "workspace": "default",
                    "target_id": "tgt_eng",
                    "account_id": "123456789012",
                    "region": "us-east-1",
                    "commit_sha": "c" * 40,
                    "state_serial": 2,
                    "state_lineage": "lin-eng",
                    "reviewed_identity": reviewed_identity(json.loads(dispatched[0][1]["target"]), "lin-eng", 2),
                },
                trusted_runner=True,
            )[0]

            dispatched.clear()
            await orch._dispatch_central_pr_plan(finding, 7, "d" * 40, "c" * 40, "ballast/drift-fix-1")
            assert dispatched[0][0] == "ballast-pr-check.yml"
            assert dispatched[0][1]["engine"] == "terraform"

            dispatched.clear()
            from app.models import RestoreSelection

            await orch.restore_workspace(
                [RestoreSelection(finding_id=finding.id, fingerprint=finding.fingerprint)],
                "restore",
                targeted=True,
            )
            assert dispatched[0][0] == "ballast-restore.yml"
            assert dispatched[0][1]["engine"] == "terraform"
