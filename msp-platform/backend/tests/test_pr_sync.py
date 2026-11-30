import asyncio
from unittest.mock import AsyncMock

import pytest

from app.config import Settings
from app.models import Finding, Remediation
from app.services.github_client import GitHubClient
from app.services.pr_sync import sync_pr_statuses
from app.store import Store


@pytest.mark.parametrize(("merged", "branch", "expected"), [
    (True, "fix", "pr_merged"), (False, "fix", "pr_closed"), (True, "different", "pr_open")
])
def test_sync_records_pr_lifecycle_separately_from_verification(tmp_path, monkeypatch, merged, branch, expected):
    store = Store(f"sqlite:///{tmp_path / 'test.db'}")
    store.init_db()
    cfg = Settings(_env_file=None, github_repo="acme/infra", github_token="test", dry_run_github=False)
    finding = store.save_finding(Finding(address="aws_instance.app", resource_type="aws_instance",
                                         fingerprint="123", drift_hash="123", repo="acme/infra", status="remediating"))
    rem = store.save_remediation(Remediation(finding_id=finding.id, direction="update_terraform",
                                             status="pr_open", bound_fingerprint="123", bound_drift_hash="123",
                                             branch_name="fix", pr_number=2))

    async def get_pr(self, number):
        return {"number": number, "state": "closed", "merged": merged, "head": {"ref": branch},
                "base": {"repo": {"full_name": "acme/infra"}}}

    monkeypatch.setattr(GitHubClient, "get_pull_request", get_pr)
    verify = AsyncMock()
    asyncio.run(sync_pr_statuses(cfg, store, verify))
    asyncio.run(sync_pr_statuses(cfg, store, verify))
    if expected == "pr_merged":
        verify.assert_awaited_once_with(finding.id)
    else:
        verify.assert_not_awaited()
    assert store.get_remediation(rem.id).status == expected
    assert store.get_finding(finding.id).status == "remediating"
