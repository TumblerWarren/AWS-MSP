import asyncio
import json
from unittest.mock import AsyncMock

import pytest

from app.config import Settings
from app.models import Finding, Remediation
from app.services.github_client import GitHubClient
from app.services.pr_sync import sync_pr_statuses
from app.services.operations import Operations, scope
from app.store import Store


def test_open_pr_with_a_new_base_requires_another_review(tmp_path, monkeypatch):
    store = Store(f"sqlite:///{tmp_path / 'sync.db'}")
    store.init_db()
    cfg = Settings(_env_file=None, github_repo="acme/infra", github_token="test", dry_run_github=False)
    finding = store.save_finding(Finding(address="aws_instance.app", resource_type="aws_instance", repo="acme/infra",
                                         fingerprint="fp", drift_hash="dh"))
    record = json.dumps({"head_sha": "head", "base_sha": "reviewed"})
    rem = store.save_remediation(Remediation(
        finding_id=finding.id, direction="update_iac", status="pr_open", branch_name="fix",
        pr_number=2, approval_record_json=record, bound_fingerprint="fp", bound_drift_hash="dh",
    ))
    pr = {"number": 2, "state": "open", "head": {"ref": "fix", "sha": "head"},
          "base": {"sha": "advanced", "repo": {"full_name": "acme/infra"}}}
    monkeypatch.setattr(GitHubClient, "get_pull_request", AsyncMock(return_value=pr))

    assert asyncio.run(sync_pr_statuses(cfg, store))
    saved = store.get_remediation(rem.id)
    assert saved.status == "pr_open" and "re-run" in saved.error
    assert saved.approval_record_json == record
    assert asyncio.run(sync_pr_statuses(cfg, store)) == []


@pytest.mark.parametrize(("merged", "branch", "head", "base", "expected"), [
    (True, "fix", "a", "b", "pr_merged"),
    (False, "fix", "a", "b", "pr_closed"),
    (True, "different", "a", "b", "pr_open"),
    (True, "fix", "c", "b", "unexpected_merge"),
    (True, "fix", "a", "c", "unexpected_merge"),
    (True, "fix", None, "b", "unexpected_merge"),
])
def test_sync_records_pr_lifecycle_separately_from_verification(tmp_path, monkeypatch, merged, branch, head, base, expected):
    store = Store(f"sqlite:///{tmp_path / 'test.db'}")
    store.init_db()
    cfg = Settings(_env_file=None, github_repo="acme/infra", github_token="test", dry_run_github=False)
    finding = store.save_finding(Finding(address="aws_instance.app", resource_type="aws_instance",
                                         fingerprint="123", drift_hash="123", repo="acme/infra", status="remediating"))
    rem = store.save_remediation(Remediation(finding_id=finding.id, direction="update_terraform",
                                             status="pr_open", bound_fingerprint="123", bound_drift_hash="123",
                                             branch_name="fix", pr_number=2,
                                             approval_record_json=json.dumps({"head_sha": "a", "base_sha": "b"})))
    operations = Operations(store, cfg)
    key, operation, _ = operations.claim(finding, "restore-sync", rem)
    operations.save(key, operation, phase="pr_open")

    async def get_pr(self, number):
        return {"number": number, "state": "closed", "merged": merged, "head": {"ref": branch, "sha": head},
                "base": {"sha": base, "repo": {"full_name": "acme/infra"}}}

    monkeypatch.setattr(GitHubClient, "get_pull_request", get_pr)
    verify = AsyncMock()
    asyncio.run(sync_pr_statuses(cfg, store, verify))
    asyncio.run(sync_pr_statuses(cfg, store, verify))
    if expected == "pr_merged":
        verify.assert_awaited_once_with(finding.id)
    else:
        verify.assert_not_awaited()
    assert store.get_remediation(rem.id).status == expected
    if expected == "unexpected_merge":
        assert operations.read(scope(finding))[1]["operation"]["phase"] == "pr_open"
        assert store.list_audit(finding.id)[0].event_type == "unexpected_merge"
    assert store.get_finding(finding.id).status == "remediating"


def test_pr_sync_isolates_errors_calls_closed_in_finally_and_syncs_blocked(tmp_path, monkeypatch):
    from app.services.github_client import GitHubError

    store = Store(f"sqlite:///{tmp_path / 'sync.db'}")
    store.init_db()
    cfg = Settings(_env_file=None, github_repo="acme/infra", github_token="test", dry_run_github=False)
    ops = Operations(store, cfg)

    f1 = store.save_finding(Finding(
        address="aws_instance.one", resource_type="aws_instance",
        fingerprint="fp1", drift_hash="dh1", repo="acme/infra", status="remediating",
    ))
    r1 = store.save_remediation(Remediation(
        finding_id=f1.id, direction="update_terraform", status="pr_open",
        bound_fingerprint="fp1", bound_drift_hash="dh1", branch_name="fix-1", pr_number=10,
        approval_record_json=json.dumps({"head_sha": "a", "base_sha": "b"}),
    ))
    k1, op1, _ = ops.claim(f1, "req1", r1)
    ops.save(k1, op1, phase="pr_open")

    f2 = store.save_finding(Finding(
        address="aws_instance.two", resource_type="aws_instance",
        fingerprint="fp2", drift_hash="dh2", repo="acme/infra", status="blocked",
    ))
    r2 = store.save_remediation(Remediation(
        finding_id=f2.id, direction="update_terraform", status="blocked",
        bound_fingerprint="fp2", bound_drift_hash="dh2", branch_name="fix-2", pr_number=11,
        approval_record_json=json.dumps({"head_sha": "a", "base_sha": "b"}),
    ))

    async def get_pr(self, number):
        branch = "fix-1" if number == 10 else "fix-2"
        return {
            "number": number,
            "state": "closed",
            "merged": True,
            "head": {"ref": branch, "sha": "a"},
            "base": {"sha": "b", "repo": {"full_name": "acme/infra"}},
        }

    monkeypatch.setattr(GitHubClient, "get_pull_request", get_pr)
    verify = AsyncMock(side_effect=[GitHubError("verify dispatch failed", status_code=502), f2])

    notices = asyncio.run(sync_pr_statuses(cfg, store, verify))

    assert verify.await_count == 2
    assert store.get_remediation(r1.id).status == "pr_merged"
    assert store.get_remediation(r2.id).status == "pr_merged"
    assert ops.read(scope(f1))[1]["operation"]["phase"] == "pr_merged"
    assert any("Verification dispatch failed" in n for n in notices)
    assert any("PR #11 merged" in n for n in notices)
