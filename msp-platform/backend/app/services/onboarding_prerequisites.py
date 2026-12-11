"""Check onboarding prerequisites without exposing credentials or workflow variable values."""

import asyncio
import re
from collections.abc import AsyncIterator
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse

from ..config import Settings
from ..store import Store
from .account_setup import account_checks, quick_create_url
from .onboarding import _github_headers
from .github_client import GitHubClient, GitHubError
from .repo_workflows import caller_status, install_callers
from .restore_authorization import check_authorization_store

_WORKFLOWS = ("verify-target.yml", "central-drift-check.yml", "central-pr-plan.yml", "central-restore.yml")
_ROLE_VARIABLES = {"MSP_APPROVED_PLAN_ROLES", "MSP_APPROVED_ROLES"}
_ROLE_SECRETS = {"AWS_CI_PLAN_ROLE_ARN", "AWS_CI_ROLE_ARN"}


def _check(key: str, title: str, status: str, message: str, fix: str = "") -> dict[str, str]:
    return {"id": key, "title": title, "status": status, "message": message, "fix_hint": fix}


async def _pages(client: httpx.AsyncClient, route: str, key: str) -> AsyncIterator[dict]:
    for page in range(1, 11):
        response = await client.get(route, params={"per_page": 100, "page": page})
        response.raise_for_status()
        for item in response.json().get(key, []):
            yield item
        if "next" not in response.links:
            return
    raise ValueError("GitHub inspection exceeded its page limit.")


async def _workflow_check(client: httpx.AsyncClient, repo: str) -> dict[str, str]:
    title = "MSP worker repository and workflows"
    try:
        active = {
            item.get("path") async for item in _pages(client, f"/repos/{repo}/actions/workflows", "workflows")
            if item.get("state") == "active"
        }
        missing = [name for name in _WORKFLOWS if f".github/workflows/{name}" not in active]
        if not missing:
            return _check("central_runner_workflows", title, "pass", f"All required workflows are active in {repo}.")
        message = f"Missing or disabled workflows in {repo} ({', '.join(missing)})."
    except (httpx.HTTPError, ValueError):
        return _check("central_runner_workflows", title, "warn", f"Could not inspect workflows in {repo}.",
                      "Confirm the worker repository and grant the GitHub token Actions read access.")
    return _check("central_runner_workflows", title, "fail", message,
                  "Commit the missing workflows on the worker default branch and enable them in GitHub Actions.")


async def _roles_check(client: httpx.AsyncClient, repo: str) -> dict[str, str]:
    title = "Plan role allow-list"
    base = f"/repos/{repo}"
    routes = (
        (f"{base}/actions/variables", "variables"),
        (f"{base}/environments/msp-onboarding/variables", "variables"),
        (f"{base}/actions/secrets", "secrets"),
        (f"{base}/environments/msp-onboarding/secrets", "secrets"),
    )

    async def configured(route: str, kind: str) -> bool:
        async for item in _pages(client, route, kind):
            if kind == "variables" and item.get("name") in _ROLE_VARIABLES and str(item.get("value") or "").strip():
                return True
            if kind == "secrets" and item.get("name") in _ROLE_SECRETS:
                return True
        return False

    results = await asyncio.gather(*(configured(*route) for route in routes), return_exceptions=True)
    if True in results:
        return _check("plan_role_allowlist", title, "pass", f"Plan role configuration found in {repo}.")
    fix = "Set MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES in the worker repository's GitHub Actions variables."
    if any(isinstance(result, (httpx.HTTPError, ValueError)) for result in results):
        return _check("plan_role_allowlist", title, "warn", f"Could not confirm the plan role allow-list in {repo}.", fix)
    return _check("plan_role_allowlist", title, "fail", f"No approved plan roles are configured in {repo}.", fix)


_RESTORE_PLAN_ROLE_SECRET = "AWS_CI_PLAN_ROLE_ARN"
_RESTORE_OPT_IN = "MSP_ENABLE_RESTORE"
#: Values of MSP_ENABLE_RESTORE that engage the operator kill switch. Unset means restore apply is enabled.
_KILL_SWITCH_ON = {"false", "0", "no", "off", "disabled"}


def _restore_local_checks(settings: Settings, store_check: tuple[bool, str]) -> list[dict[str, str]]:
    """Backend-side restore capabilities. Only booleans and fixed messages leave this function, never a configured value."""
    writable, detail = store_check
    agent = bool(settings.agent_token.strip()) and settings.agent_token.strip() != settings.api_token.strip()
    return [
        _check("restore_authorization_store", "Restore authorization store", "pass" if writable else "fail",
               detail,
               "" if writable else "Set MSP_DRIFT_REPORT_BUCKET to the approvals bucket and allow the backend role "
                                   "s3:PutObject on restore-authorizations/* (see docs/restore-apply.md)."),
        _check("restore_agent_token", "Separate agent credential", "pass" if agent else "fail",
               "A distinct agent token limits automation to preparation." if agent
               else "No distinct agent token is configured.",
               "" if agent else "Set MSP_AGENT_TOKEN to a value different from MSP_API_TOKEN."),
    ]


async def _worker_secret_names(client: httpx.AsyncClient, route: str) -> set[str]:
    return {item.get("name") async for item in _pages(client, route, "secrets")}


async def _worker_variable(client: httpx.AsyncClient, repo: str, name: str) -> str | None:
    """The value the worker jobs see: sandbox environment, then msp-onboarding environment, then the repository."""
    for route in (f"/repos/{repo}/environments/sandbox/variables/{name}",
                  f"/repos/{repo}/environments/msp-onboarding/variables/{name}",
                  f"/repos/{repo}/actions/variables/{name}"):
        response = await client.get(route)
        if response.status_code == 404:
            continue
        response.raise_for_status()
        value = response.json().get("value")
        return value if isinstance(value, str) else ""
    return None


async def _restore_worker_checks(client: httpx.AsyncClient, repo: str, *, repo_mode: bool = False) -> list[dict[str, str]]:
    async def plan_role() -> dict[str, str]:
        title = "Dedicated restore plan role"
        fix = "Set the dedicated AWS_CI_PLAN_ROLE_ARN secret. The legacy AWS_CI_ROLE_ARN secret does not qualify."
        if repo_mode:
            fix = "Set the dedicated AWS_CI_PLAN_ROLE_ARN Actions variable in this IaC repository."
            try:
                role = await _worker_variable(client, repo, "AWS_CI_PLAN_ROLE_ARN")
                if role and re.fullmatch(r"arn:aws:iam::\d{12}:role/.+", role):
                    return _check("restore_plan_role:" + repo, title, "pass", "A dedicated restore plan role variable is configured.")
            except (httpx.HTTPError, ValueError):
                return _check("restore_plan_role:" + repo, title, "warn", "Could not confirm the dedicated plan role variable.", fix)
            return _check("restore_plan_role:" + repo, title, "warn", "Dedicated plan role variable is not configured; check environment secrets if using those instead.", fix)
        # The plan job has no environment, so only a repository secret reaches both the plan and the apply job.
        results = await asyncio.gather(_worker_secret_names(client, f"/repos/{repo}/actions/secrets"), return_exceptions=True)
        if any(isinstance(r, set) and _RESTORE_PLAN_ROLE_SECRET in r for r in results):
            return _check("restore_plan_role", title, "pass", "A dedicated restore plan role secret is configured.")
        if any(isinstance(r, (httpx.HTTPError, ValueError)) for r in results):
            return _check("restore_plan_role", title, "warn", "Could not confirm the dedicated plan role secret.", fix)
        return _check("restore_plan_role", title, "fail", "No dedicated restore plan role secret is configured.", fix)

    async def kill_switch() -> dict[str, str]:
        title = "Restore apply kill switch"
        fix = "Remove the worker Actions variable MSP_ENABLE_RESTORE or set it to true to let restore apply run."
        try:
            value = await _worker_variable(client, repo, _RESTORE_OPT_IN)
        except (httpx.HTTPError, ValueError):
            return _check("restore_apply_opt_in", title, "warn", "Could not inspect the restore kill switch variable.", fix)
        if (value or "").strip().lower() in _KILL_SWITCH_ON:
            return _check("restore_apply_opt_in", title, "warn",
                          "The operator kill switch is engaged. Restore stops after the plan.", fix)
        return _check("restore_apply_opt_in", title, "pass", "Restore apply is enabled on the worker.")

    return list(await asyncio.gather(plan_role(), kill_switch()))


async def _strict_gate_check(client: httpx.AsyncClient | None, repo: str, branch: str) -> dict[str, str]:
    key = f"strict_policy_gate:{repo}:{branch}"
    title = f"MSP Policy Gate branch protection for {repo}:{branch}"
    fix = ("In GitHub, require the MSP Policy Gate status check and enable Require branches to be up to date "
           "before merging. A merge queue must evaluate the queued merge tree with the required gate.")
    unverified = _check(key, title, "warn", "Unverified. GitHub branch protection could not be read.", fix)
    if client is None:
        return unverified
    try:
        response = await client.get(f"/repos/{repo}/branches/{quote(branch, safe='')}/protection/required_status_checks")
        response.raise_for_status()
        checks = response.json()
        if not isinstance(checks, dict):
            raise ValueError("Invalid branch protection response")
        names = set(checks.get("contexts") or [])
        names.update(item.get("context") for item in checks.get("checks") or [])
        if checks.get("strict") is True and "MSP Policy Gate" in names:
            return _check(key, title, "pass", "The MSP Policy Gate is required with strict status checks.")
        return _check(key, title, "warn", "Strict MSP Policy Gate protection is missing.", fix)
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return unverified


async def _merge_review_check(client: httpx.AsyncClient | None, repo: str, branch: str) -> dict[str, str]:
    """The PR review before merging is the engineer's second checkpoint. Branch protection must enforce it."""
    key = f"merge_review_required:{repo}:{branch}"
    title = f"Merge review required for {repo}:{branch}"
    fix = ("In GitHub, protect the branch: require the MSP Policy Gate check and at least one approving pull request "
           "review before merging. That review is where an engineer approves an Update IaC change.")
    unverified = _check(key, title, "warn", "Unverified. GitHub branch protection could not be read.", fix)
    if client is None:
        return unverified
    try:
        response = await client.get(f"/repos/{repo}/branches/{quote(branch, safe='')}/protection")
        if response.status_code == 404 and "not protected" in str(response.json().get("message", "")).lower():
            return _check(key, title, "warn", "The branch is not protected. Merges need neither the gate nor a review.", fix)
        response.raise_for_status()
        protection = response.json()
        if not isinstance(protection, dict):
            raise ValueError("Invalid branch protection response")
        status = protection.get("required_status_checks")
        status = status if isinstance(status, dict) else {}
        names = set(status.get("contexts") or [])
        names.update(item.get("context") for item in status.get("checks") or [] if isinstance(item, dict))
        reviews = protection.get("required_pull_request_reviews")
        reviews = reviews if isinstance(reviews, dict) else {}
        count = reviews.get("required_approving_review_count")
        missing = []
        if "MSP Policy Gate" not in names:
            missing.append("the MSP Policy Gate check")
        if not isinstance(count, int) or count < 1:
            missing.append("an approving pull request review")
        if missing:
            return _check(key, title, "warn", "Branch protection does not require " + " and ".join(missing) + ".", fix)
        return _check(key, title, "pass", "Merging requires the MSP Policy Gate and an approving pull request review.")
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return unverified


def router(settings: Settings, store: Store) -> APIRouter:
    routes = APIRouter(prefix="/api/onboarding")

    @routes.get("/account-setup")
    def account_setup(account_id: str, region: str, is_state_account: bool = False, redirect: bool = False):
        # This uploads the template and presigns a link, so it needs an authenticated engineer even though the
        # rest of the prerequisites page stays readable before authentication is configured.
        if not settings.api_token.strip():
            raise HTTPException(403, "Configure MSP authentication before creating account setup links.")
        url = quick_create_url(settings, account_id, region, is_state_account)
        return RedirectResponse(url, status_code=303) if redirect else {"url": url, "account_id": account_id, "expires_in": 3600}

    @routes.post("/workflow-install/{target_id}")
    async def workflow_install(target_id: str) -> dict:
        target = store.get_target(target_id)
        if not target:
            raise HTTPException(404, "Unknown target.")
        if not settings.api_token.strip() or settings.workflow_mode != "repo" or not settings.github_token or settings.dry_run_github:
            raise HTTPException(400, "Configure repository workflow mode and GitHub access first.")
        try:
            fields = await install_callers(settings, target)
        except (GitHubError, httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, "Could not open workflow install PR; check MSP_WORKFLOWS_REF and GitHub permissions.") from exc
        return store.transition_target(target_id, target, fields) or target

    @routes.get("/prerequisites")
    async def prerequisites(target_repo: str | None = None, target_branch: str | None = None) -> dict:
        auth = bool(settings.api_token.strip())
        repo = settings.resolved_central_runner_repo if auth else ""
        token = bool(settings.github_token.strip())
        github = token and not settings.dry_run_github
        checks = [
            _check("auth_enabled", "MSP authentication", "pass" if auth else "fail",
                   "Operator authentication is enabled." if auth else "Authentication is required for onboarding.",
                   "" if auth else "Set MSP_API_TOKEN and restart MSP."),
            _check("github_access", "GitHub access", "pass" if github else "fail",
                   "GitHub token configured and dry run is off." if github else "Live GitHub access is unavailable.",
                   "" if github else "Configure MSP_GITHUB_TOKEN and turn off MSP_DRY_RUN_GITHUB."),
        ]
        targets = set(settings.registered_repositories.items())
        if auth:
            targets.update((target["repo"], target.get("branch") or "main") for target in store.list_targets()
                           if target.get("repo") and target.get("status") not in {"archived", "superseded"})
        if target_repo:
            if not re.fullmatch(r"[\w.-]+/[\w.-]+", target_repo, re.ASCII):
                raise HTTPException(422, "Expected target repository in owner/repo form.")
            name = target_repo.lower()
            targets = {(name, target_branch or settings.registered_repositories.get(name, "main"))}
        if auth and settings.workflow_mode == "repo" and github:
            target_checks = []
            worker_checks = []
            async with httpx.AsyncClient(base_url="https://api.github.com", timeout=8, headers=_github_headers(settings.github_token)) as client:
                for name, branch in sorted(targets):
                    target = next((t for t in store.list_targets() if t.get("repo") == name and t.get("branch") == branch), {"repo": name, "branch": branch})
                    status = {}
                    try:
                        status = await caller_status(settings, target, GitHubClient(name, settings.github_token, branch))
                        checks.append(_check(f"repo-workflows:{name}:{branch}", f"{name}: MSP workflows", "fail" if status["missing"] else "warn" if status["changed"] else "pass", status["message"], f"POST /api/onboarding/workflow-install/{target.get('id', '<target-id>')} to open an install or update PR."))
                    except (GitHubError, httpx.HTTPError, ValueError):
                        checks.append(_check(f"repo-workflows:{name}:{branch}", f"{name}: MSP workflows", "warn", "Workflow access is unknown. Configure MSP_WORKFLOWS_REF and repository permissions."))
                    if target.get("id") and status.get("status") != "installed":
                        checks[-1]["install_target_id"] = target["id"]
                    guidance = "MSP needs contents, pull requests, actions, workflows and checks write access. Commit status publishing also needs statuses write (GitHub App) or repo scope (classic PAT)."
                    try:
                        response = await client.get(f"/repos/{name}")
                        permissions = response.json().get("permissions", {}) if response.status_code == 200 else {}
                    except (httpx.HTTPError, ValueError):
                        permissions = {}
                    missing = [key for key in ("contents", "pull_requests", "actions", "workflows", "checks") if key in permissions and permissions[key] not in (True, "write", "admin")]
                    checks.append(_check(f"repo-permissions:{name}", f"{name}: GitHub token permissions", "warn", guidance + (" Missing: " + ", ".join(missing) if missing else " API does not confirm all token scopes; check the token settings manually.")))
                    target_checks.extend([await _strict_gate_check(client, name, branch), await _merge_review_check(client, name, branch)])
                    checks.append(await _roles_check(client, name))
                    worker_checks.extend(await _restore_worker_checks(client, name, repo_mode=True))
        elif auth and repo and github:
            async with httpx.AsyncClient(
                base_url="https://api.github.com", timeout=8, headers=_github_headers(settings.github_token),
            ) as client:
                workflows, roles, worker_checks, *target_checks = await asyncio.gather(
                    _workflow_check(client, repo), _roles_check(client, repo),
                    _restore_worker_checks(client, repo),
                    *(check(client, name, branch) for name, branch in sorted(targets)
                      for check in (_strict_gate_check, _merge_review_check)),
                )
                checks.extend((workflows, roles))
        else:
            worker_checks = []
            target_checks = [
                await check(None, name, branch) for name, branch in sorted(targets)
                for check in (_strict_gate_check, _merge_review_check)
            ] if auth else []
            checks.extend([
                _check("central_runner_workflows", "MSP worker repository and workflows", "warn" if repo or not auth else "fail",
                       "Workflow check is pending." if repo or not auth else "No MSP worker repository is configured.",
                       "Set MSP_CENTRAL_RUNNER_REPO and enable authenticated GitHub access."),
                _check("plan_role_allowlist", "Plan role allow-list", "warn", "Plan role check is pending.",
                       "Set MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES in the worker repository's GitHub Actions variables."),
            ])
        # The first response stays minimal. Restore capabilities appear only for an authenticated caller.
        store_check = await asyncio.to_thread(check_authorization_store, settings) if auth else (False, "")
        if auth:
            # Evidence is informational: Verify follows approval and never tests apply access.
            target_checks.extend(account_checks(settings, store.list_targets()))
        capabilities = [*_restore_local_checks(settings, store_check), *worker_checks] if auth else []
        return {
            "ready": all(check["status"] != "fail" if settings.workflow_mode == "repo" else check["status"] == "pass" for check in checks),
            "checks": [*checks, *target_checks, *capabilities],
            # Restore apply needs the authorization store, agent separation, a dedicated plan role and a kill switch
            # that is not engaged. No shared secret and no GitHub environment reviewers are involved.
            "restore_apply_ready": auth and (len(capabilities) >= 4 if settings.workflow_mode == "repo" else len(capabilities) == 4) and all(c["status"] == "pass" for c in capabilities),
        }

    return routes
