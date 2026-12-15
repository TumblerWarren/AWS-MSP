"""One onboarding checklist per repository: what Ballast did, and the one action left for the engineer."""
from __future__ import annotations

import re
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException

from ..config import Settings
from ..store import Store
from ballast_adapters.session_policy import iac_secret_prefix
from .github_client import GitHubClient, GitHubError
from .repo_variables import active_targets, evaluate_repo_variables, sync_repo_variables
from .repo_workflows import caller_status

_ROLE_FAILURES = frozenset({"aws_auth", "aws_identity", "plan_role"})
_PASSPHRASE_ENGINES = frozenset({"opentofu", "pulumi", "terragrunt"})
_REPO = re.compile(r"[\w.-]+/[\w.-]+", re.ASCII)


def _step(key: str, title: str, status: str, *, automatic: list[str] | None = None, action: str = "",
          detail: str = "", retry: dict[str, str] | None = None, items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """status is one of done, warning, in_progress, pending, action_needed, failed."""
    return {"id": key, "title": title, "status": status, "automatic": automatic or [], "action": action,
            "detail": detail, "retry": retry, "items": items or []}


def passphrase_path(repo: str) -> str:
    return iac_secret_prefix(repo) + "<name>"


def _repo_access(permissions: dict[str, Any] | None, error: str, found: int) -> dict[str, Any]:
    title = "Repository access"
    retry = {"id": "refresh", "label": "Check again"}
    if error:
        return _step("repo_access", title, "failed", detail=error, retry=retry,
                     action="Configure live GitHub access for Ballast, then check again.")
    if permissions is None:
        return _step("repo_access", title, "failed", retry=retry, detail="The Ballast GitHub token cannot see this repository.",
                     action="Give the Ballast GitHub token access to this repository (contents, pull requests, variables, actions).")
    if permissions and not (permissions.get("push") or permissions.get("admin")):
        return _step("repo_access", title, "action_needed", retry=retry, detail="The token can read the repository but not write to it.",
                     action="Give the Ballast GitHub token write access: Ballast opens the install PR and sets Actions variables.")
    return _step("repo_access", title, "done", automatic=[f"Ballast read the repository and found {found} deployment unit(s)."])


def _workflows(status: dict[str, Any] | None, error: str, target: dict[str, Any]) -> dict[str, Any]:
    title = "Ballast workflows installed"
    url = (status or {}).get("workflow_install_url") or target.get("workflow_install_url") or ""
    opened = [f"Ballast opened the install PR: {url}"] if url else []
    retry = {"id": "install_workflows", "label": "Open install PR", "target_id": target["id"]}
    if status is None:
        return _step("workflows_installed", title, "failed", detail=error or "Could not read the repository workflows.", retry=retry,
                     action="Check the Ballast GitHub token and BALLAST_WORKFLOWS_REF, then retry.")
    if status["status"] == "installed":
        return _step("workflows_installed", title, "done", automatic=opened or ["The four Ballast caller workflows are present."])
    if status["status"] == "changed":
        return _step("workflows_installed", title, "warning", automatic=opened, detail=status["message"], retry=retry,
                     action="Review the update PR, or keep your edited callers. Verify still runs.")
    if url:
        return _step("workflows_installed", title, "action_needed", automatic=opened, detail=status["message"],
                     action="Review and merge the install PR in the repository. This is the one change Ballast cannot make for you.")
    return _step("workflows_installed", title, "action_needed", detail=status["message"], retry=retry,
                 action="Open the install PR, then review and merge it.")


def _variables(targets: list[dict[str, Any]], live: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """``live`` is the read-only comparison of the repository's current variables with the approved bindings.

    Without it (GitHub unreachable) the step falls back to what Ballast recorded at the last attempt.
    """
    title = "Repository variables"
    retry = {"id": "set_variables", "label": "Set variables"}
    approved = [t for t in targets if t.get("status") != "needs_input"]
    if not approved:
        return _step("variables_set", title, "pending", detail="Ballast sets the variables after you approve a binding.")
    results = live if live else next((t["repo_variables"] for t in approved if t.get("repo_variables")), None)
    if results is None:
        return _step("variables_set", title, "pending", retry=retry, detail="Ballast has not set the variables yet.")
    items = [{key: entry.get(key) for key in ("name", "status", "value", "existing", "message")} for entry in results]
    automatic = [f"{entry['name']} = {entry['value']}" + (" (updated)" if entry["status"] == "updated" else "")
                 for entry in results if entry["status"] in {"set", "updated"}]
    cleanup = next((t["repo_variables_legacy_cleanup"] for t in approved if t.get("repo_variables_legacy_cleanup")), [])
    removed = [entry["name"] for entry in cleanup if entry["status"] == "removed"]
    if removed:
        automatic.append("Removed legacy variables: " + ", ".join(removed))
    items.extend(cleanup)
    cleanup_failed = [entry for entry in cleanup if entry["status"] == "failed"]
    if cleanup_failed:
        return _step("variables_set", title, "failed", automatic=automatic, items=items, retry=retry,
                     detail=cleanup_failed[0]["message"], action="Fix the cause, then retry.")
    unchanged = [entry["name"] for entry in results if entry["status"] in {"unchanged", "kept"}]
    if unchanged:
        automatic.append("Already correct: " + ", ".join(unchanged))
    waiting = [entry for entry in results if entry["status"] in {"missing", "outdated"}]
    if live and waiting and not any(entry["status"] in {"failed", "conflict", "needs_input"} for entry in results):
        names = ", ".join(entry["name"] for entry in waiting)
        return _step("variables_set", title, "pending", automatic=automatic, items=items, retry=retry,
                     detail=f"{names} not set to the approved value yet. Ballast sets it when you retry.")
    failed = [entry for entry in results if entry["status"] == "failed"]
    conflicts = [entry for entry in results if entry["status"] == "conflict"]
    missing = [entry for entry in results if entry["status"] == "needs_input"]
    if failed:
        return _step("variables_set", title, "failed", automatic=automatic, items=items, retry=retry,
                     detail=failed[0]["message"], action="Fix the cause, then retry.")
    if conflicts:
        names = ", ".join(entry["name"] for entry in conflicts)
        return _step("variables_set", title, "action_needed", automatic=automatic, items=items, retry=retry,
                     detail=f"{names} already holds a different value. Ballast never overwrites a value it did not set.",
                     action=f"Make {names} match the value Ballast needs, or delete it, then retry.")
    if missing:
        return _step("variables_set", title, "action_needed", automatic=automatic, items=items, retry=retry,
                     detail=missing[0]["message"], action="Set " + ", ".join(entry["name"] for entry in missing) + " in the repository's Actions variables.")
    return _step("variables_set", title, "done", automatic=automatic, items=items)


def _verified_state(targets: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {"verified": [], "verifying": [], "failed": [], "roles": [], "approved": []}
    for target in targets:
        status = target.get("status")
        if status == "verified":
            groups["verified"].append(target)
        elif status == "verifying":
            groups["verifying"].append(target)
        elif status == "verification_failed":
            groups["roles" if target.get("verification_error_category") in _ROLE_FAILURES else "failed"].append(target)
        elif status == "approved":
            groups["approved"].append(target)
    return groups


def _roles(groups: dict[str, list[dict[str, Any]]], active: int) -> dict[str, Any]:
    title = "AWS roles reachable"
    retry = {"id": "verify", "label": "Run Verify again"}
    if groups["roles"]:
        target = groups["roles"][0]
        return _step("roles_reachable", title, "failed", retry=retry, detail=target.get("verification_message") or "",
                     action="Create or fix the read-only role in AWS as the message says, then run Verify again.",
                     items=[{"name": f"{t.get('root_dir')} ({t.get('environment')})", "message": t.get("verification_message") or ""}
                            for t in groups["roles"]])
    if active and len(groups["verified"]) == active:
        return _step("roles_reachable", title, "done", automatic=["The Ballast worker assumed every bound read-only role."])
    return _step("roles_reachable", title, "pending", detail="Verify assumes each bound role. Ballast only reads AWS.")


def _verify(groups: dict[str, list[dict[str, Any]]], active: int, workflows_ready: bool) -> dict[str, Any]:
    title = "Verify"
    retry = {"id": "verify", "label": "Run Verify"}
    if not active:
        return _step("verify", title, "pending", detail="Approve a binding first.")
    if groups["failed"]:
        target = groups["failed"][0]
        return _step("verify", title, "failed", retry={"id": "verify", "label": "Retry Verify"}, detail=target.get("verification_message") or "",
                     action="Fix the cause in the message, then retry.",
                     items=[{"name": f"{t.get('root_dir')} ({t.get('environment')})", "message": t.get("verification_message") or ""}
                            for t in groups["failed"]])
    if groups["verifying"]:
        return _step("verify", title, "in_progress", detail=f"{len(groups['verifying'])} deployment unit(s) are verifying.")
    if active and len(groups["verified"]) == active:
        return _step("verify", title, "done", automatic=["The read-only plan matched the approved binding for every unit."])
    if not workflows_ready:
        return _step("verify", title, "pending", detail="Verify runs in the repository's own Ballast workflows. Merge the install PR first.")
    return _step("verify", title, "action_needed", retry=retry, action="Run Verify. It is read-only and takes a few minutes.")


def _scan(groups: dict[str, list[dict[str, Any]]], active: int) -> dict[str, Any]:
    title = "First scan"
    verified = groups["verified"]
    if not verified:
        return _step("first_scan", title, "pending", detail="Scans start after Verify passes.")
    errors = [t for t in verified if t.get("scan_review_error")]
    scanned = [t for t in verified if t.get("reviewed_scan_run")]
    if errors:
        reason = (errors[0]["scan_review_error"] or {}).get("reason", "")
        return _step("first_scan", title, "failed", detail=f"The last scan could not be accepted: {reason}",
                     retry={"id": "scan", "label": "Scan again", "target_id": errors[0]["id"]}, action="Scan again.")
    if len(scanned) == len(verified):
        return _step("first_scan", title, "done", automatic=[f"{len(scanned)} deployment unit(s) scanned. Findings appear in the Drift Inbox."])
    pending = next(t for t in verified if not t.get("reviewed_scan_run"))
    return _step("first_scan", title, "action_needed", retry={"id": "scan", "label": "Scan now", "target_id": pending["id"]},
                 action="Run the first scan. Later scans run on the schedule you set up in the repository.")


def _encryption(repo: str, targets: list[dict[str, Any]]) -> dict[str, Any] | None:
    relevant = [t for t in targets if (t.get("engine") or "terraform") in _PASSPHRASE_ENGINES]
    if not relevant:
        return None
    title = "Encrypted-state passphrase"
    path = passphrase_path(repo)
    refs = []
    for target in relevant:
        config = target.get("engine_config") or {}
        ref = config.get("passphrase_secret_ref") or config.get("encryption_passphrase_secret_ref")
        if ref:
            refs.append(ref)
    detail = (f"If this repository encrypts state with a passphrase, store it as an SSM SecureString at {path}. "
              "Ballast reads only parameters under your repository's own path, and its worker never shows the value.")
    if refs:
        return _step("encryption_secret", title, "done", detail=detail, items=[{"name": ref, "message": "Bound passphrase parameter."} for ref in refs])
    return _step("encryption_secret", title, "pending", detail=detail,
                 action="Only if state is encrypted with a passphrase: create the parameter, then bind its path in the binding form.")


def build_checklist(*, repo: str, targets: list[dict[str, Any]], permissions: dict[str, Any] | None, access_error: str,
                    workflows: dict[str, Any] | None, workflows_error: str,
                    variables: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    active = [t for t in targets if t.get("status") in {"approved", "verified", "verification_failed", "verifying"}]
    groups = _verified_state(active)
    anchor = active[0] if active else targets[0]
    workflow_step = _workflows(workflows, workflows_error, anchor)
    steps = [
        _repo_access(permissions, access_error, len(targets)),
        workflow_step,
        _variables(targets, variables),
        _roles(groups, len(active)),
        _verify(groups, len(active), workflow_step["status"] in {"done", "warning"}),
        _scan(groups, len(active)),
    ]
    encryption = _encryption(repo, targets)
    if encryption:
        steps.insert(3, encryption)
    next_step = next((s for s in steps if s["status"] in {"failed", "action_needed"}), None)
    return {"repo": repo, "branch": anchor.get("branch"), "steps": steps,
            "complete": all(s["status"] in {"done", "warning"} or s["id"] == "encryption_secret" for s in steps),
            "next_action": next_step["action"] if next_step else ""}


def router(settings: Settings, store: Store) -> APIRouter:
    routes = APIRouter(prefix="/api/onboarding")

    def repo_targets(repo: str) -> list[dict[str, Any]]:
        if not _REPO.fullmatch(repo or ""):
            raise HTTPException(422, "Expected a repository in owner/repo form.")
        found = [t for t in store.list_targets() if str(t.get("repo", "")).lower() == repo.lower()
                 and t.get("status") not in {"archived", "superseded"}]
        if not found:
            raise HTTPException(404, "No deployment targets for this repository.")
        return found

    @routes.get("/checklist")
    async def checklist(repo: str) -> dict:
        targets = repo_targets(repo)
        permissions: dict[str, Any] | None = {}
        access_error = ""
        workflows = None
        workflows_error = ""
        variables = None
        anchor = next((t for t in targets if t.get("status") != "needs_input"), targets[0])
        if not settings.github_token.strip() or settings.dry_run_github:
            access_error = "Live GitHub access is not configured."
            workflows_error = access_error
        else:
            gh = GitHubClient(anchor["repo"], settings.github_token, anchor.get("branch") or "main")
            try:
                permissions = await gh.repository_permissions()
            except (GitHubError, httpx.HTTPError):
                permissions, access_error = {}, "GitHub could not be reached."
            try:
                workflows = await caller_status(settings, anchor, gh)
            except (GitHubError, httpx.HTTPError, ValueError) as exc:
                workflows_error = str(exc) if isinstance(exc, ValueError) else "Could not read the repository workflows."
            try:
                # Read-only on every read: the repository's variables as they are now, not as Ballast last left them.
                variables = await evaluate_repo_variables(settings, store, anchor['repo'], gh) or None
            except (GitHubError, httpx.HTTPError):
                variables = None
        return build_checklist(repo=anchor["repo"], targets=targets, permissions=permissions, access_error=access_error,
                               workflows=workflows, workflows_error=workflows_error, variables=variables)

    @routes.post("/variables")
    async def set_variables(body: dict[str, str]) -> list[dict]:
        """Retry setting the repository's Actions variables. Existing values that differ are never overwritten."""
        repo = body.get("repo", "")
        targets = repo_targets(repo)
        if not active_targets(store, repo):
            raise HTTPException(409, "Approve a deployment target before Ballast sets repository variables.")
        return await sync_repo_variables(settings, store, targets[0]["repo"], targets[0].get("branch"))

    return routes
