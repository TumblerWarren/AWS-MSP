"""Refresh GitHub PR lifecycle independently of live infrastructure verification."""
from datetime import datetime, timezone

import httpx
from collections.abc import Awaitable, Callable
from fastapi import HTTPException
from sqlalchemy import update
from sqlmodel import Session, select

from ..config import Settings
from ..models import Finding, Remediation
from ..store import Store
from .github_client import GitHubClient, GitHubError
from .operations import Operations


async def sync_pr_statuses(settings: Settings, store: Store,
                           verify: Callable[[str], Awaitable[Finding]] | None = None) -> list[str]:
    if not settings.github_configured:
        return []
    with Session(store.engine) as session:
        pending = session.exec(select(Remediation, Finding.repo).join(
            Finding, Finding.id == Remediation.finding_id
        ).where(Remediation.direction == "update_terraform", Remediation.status == "pr_open",
                Remediation.pr_number.is_not(None))).all()
    notices = []
    repos = {
        **{
            str(target.get("repo") or "").strip().lower(): str(target.get("branch") or "main")
            for target in store.list_verified_targets()
            if target.get("repo")
        },
        **settings.registered_repositories,
    }
    for rem, repo in pending:
        repo = repo.lower()
        if repo not in repos:
            continue
        try:
            pr = await GitHubClient(repo, settings.github_token, repos[repo]).get_pull_request(rem.pr_number)
        except (GitHubError, httpx.RequestError):
            notices.append(f"Could not refresh {repo} PR #{rem.pr_number}.")
            continue
        if pr.get("state") != "closed":
            continue
        base_repo = (pr.get("base", {}).get("repo") or {}).get("full_name", "")
        head = pr.get("head", {})
        if (pr.get("number") != rem.pr_number or base_repo.lower() != repo
                or not rem.branch_name or head.get("ref") != rem.branch_name):
            notices.append(f"PR #{rem.pr_number} did not match the recorded remediation.")
            continue
        status = "pr_merged" if pr.get("merged") is True else "pr_closed"
        with Session(store.engine) as session:
            changed = session.execute(update(Remediation).where(
                Remediation.id == rem.id, Remediation.status == "pr_open",
                Remediation.pr_number == rem.pr_number, Remediation.branch_name == rem.branch_name
            ).values(status=status, updated_at=datetime.now(timezone.utc)))
            session.commit()
        if changed.rowcount and status == "pr_merged" and verify:
            finding = store.get_finding(rem.finding_id)
            if finding and finding.status != "resolved":
                try:
                    await verify(finding.id)
                    notices.append(f"PR #{rem.pr_number} merged. Verifying {finding.root_dir}.")
                except HTTPException as exc:
                    notices.append(f"PR #{rem.pr_number} merged. Verification requires a retry: {exc.detail}")
        if changed.rowcount:
            finding = store.get_finding(rem.finding_id)
            if finding:
                Operations(store, settings).closed(finding, rem, status)
    return notices
