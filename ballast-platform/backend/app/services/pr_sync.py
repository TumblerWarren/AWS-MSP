"""Refresh GitHub PR lifecycle independently of live infrastructure verification."""
from datetime import datetime, timezone

import httpx
import json
from collections.abc import Awaitable, Callable
from fastapi import HTTPException
from sqlalchemy import update
from sqlmodel import Session, select

from ..config import Settings
from ..models import Finding, Remediation
from ..store import Store
from .github_client import GitHubClient, GitHubError
from .operations import Operations


STALE_BASE = "PR base moved. Review the live revisions and re-run the Ballast Policy Gate."
UNEXPECTED_MERGE = "Merged PR revisions differ from the recorded approval. Reconcile this merge manually."


def classify_closed_pr(pr: dict, approval: object) -> tuple[str, str | None]:
    """Classify a closed PR. Sync and publication recovery both use this, so a merge at other revisions never reads as success."""
    if pr.get("merged") is not True and not pr.get("merged_at"):
        return "pr_closed", None
    head, base = pr.get("head") or {}, pr.get("base") or {}
    if (isinstance(approval, dict) and approval.get("head_sha") and approval.get("base_sha")
            and head.get("sha") == approval["head_sha"] and base.get("sha") == approval["base_sha"]):
        return "pr_merged", None
    return "unexpected_merge", UNEXPECTED_MERGE


async def sync_pr_statuses(settings: Settings, store: Store,
                           verify: Callable[[str], Awaitable[Finding]] | None = None) -> list[str]:
    if not settings.github_configured:
        return []
    with Session(store.engine) as session:
        pending = session.exec(select(Remediation, Finding.repo).join(
            Finding, Finding.id == Remediation.finding_id
        ).where(Remediation.direction.in_(("update_terraform", "update_iac")), Remediation.status.in_(("pr_open", "blocked")),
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
        changed_rowcount = 0
        status = ""
        finding: Finding | None = None
        try:
            try:
                pr = await GitHubClient(repo, settings.github_token, repos[repo]).get_pull_request(rem.pr_number)
            except (GitHubError, httpx.RequestError):
                notices.append(f"Could not refresh {repo} PR #{rem.pr_number}.")
                continue
            base_repo = (pr.get("base", {}).get("repo") or {}).get("full_name", "")
            head = pr.get("head", {})
            if (pr.get("number") != rem.pr_number or base_repo.lower() != repo
                    or not rem.branch_name or head.get("ref") != rem.branch_name):
                notices.append(f"PR #{rem.pr_number} did not match the recorded remediation.")
                continue
            try:
                approval = json.loads(rem.approval_record_json or "{}")
            except ValueError:
                approval = {}
            base = pr.get("base") or {}
            if pr.get("state") == "open":
                reviewed_base = (approval.get("base_sha") if isinstance(approval, dict) else None) or rem.base_sha
                if not reviewed_base or reviewed_base == base.get("sha") or rem.error == STALE_BASE:
                    continue
                status, error = rem.status, STALE_BASE
            elif pr.get("state") == "closed":
                status, error = classify_closed_pr(pr, approval)
            else:
                continue
            with Session(store.engine) as session:
                changed = session.execute(update(Remediation).where(
                    Remediation.id == rem.id, Remediation.status == rem.status, Remediation.error == rem.error,
                    Remediation.pr_number == rem.pr_number, Remediation.branch_name == rem.branch_name,
                    Remediation.approval_record_json == rem.approval_record_json,
                ).values(status=status, error=error, updated_at=datetime.now(timezone.utc)))
                session.commit()
                changed_rowcount = changed.rowcount or 0
            if changed_rowcount and error == STALE_BASE:
                notices.append(f"PR #{rem.pr_number}: {error}")
            if changed_rowcount and status == "unexpected_merge":
                notices.append(f"PR #{rem.pr_number}: {error}")
                store.record_audit(rem.finding_id, "unexpected_merge", error,
                                   details={"pr_number": rem.pr_number, "head_sha": head.get("sha"),
                                            "base_sha": pr.get("base", {}).get("sha")})
            if changed_rowcount and status == "pr_merged" and verify:
                finding = store.get_finding(rem.finding_id)
                if finding and finding.status != "resolved":
                    try:
                        await verify(finding.id)
                        notices.append(f"PR #{rem.pr_number} merged. Verifying {finding.root_dir}.")
                    except HTTPException as exc:
                        notices.append(f"PR #{rem.pr_number} merged. Verification requires a retry: {exc.detail}")
                    except (GitHubError, httpx.RequestError):
                        notices.append(f"PR #{rem.pr_number} merged. Verification dispatch failed; retry verification.")
        except (GitHubError, httpx.RequestError, HTTPException) as exc:
            detail = exc.detail if isinstance(exc, HTTPException) else "GitHub request failed"
            notices.append(f"Could not finish syncing {repo} PR #{rem.pr_number}: {detail}.")
        finally:
            if changed_rowcount and status in ("pr_closed", "pr_merged"):
                finding = finding or store.get_finding(rem.finding_id)
                if finding:
                    try:
                        Operations(store, settings).closed(finding, rem, status)
                    except HTTPException:
                        pass
    return notices
