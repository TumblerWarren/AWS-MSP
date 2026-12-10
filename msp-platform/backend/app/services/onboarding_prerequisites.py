"""Check onboarding prerequisites without exposing credentials or workflow variable values."""

import asyncio
import re
from collections.abc import AsyncIterator
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException

from ..config import Settings
from ..store import Store
from .onboarding import _github_headers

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


async def _restore_check(client: httpx.AsyncClient, repo: str) -> dict[str, str]:
    title = "Sandbox environment required reviewers"
    fix = "Configure required reviewers in the worker repository's sandbox environment before enabling restore apply."
    try:
        response = await client.get(f"/repos/{repo}/environments/sandbox")
        if response.status_code != 404:
            response.raise_for_status()
            rules = response.json().get("protection_rules") or []
            if any(rule.get("type") == "required_reviewers" and rule.get("reviewers") for rule in rules):
                return _check("restore_required_reviewers", title, "pass", "The sandbox environment requires reviewers.")
        return _check("restore_required_reviewers", title, "fail", "The sandbox environment has no confirmed required reviewers.", fix)
    except (httpx.HTTPError, ValueError):
        return _check("restore_required_reviewers", title, "warn", "Could not inspect sandbox environment protection.", fix)


async def restore_environment_check(repo: str, token: str) -> dict[str, str]:
    async with httpx.AsyncClient(base_url="https://api.github.com", timeout=8, headers=_github_headers(token)) as client:
        return await _restore_check(client, repo)


_RESTORE_RECEIPT_SECRET = "MSP_RESTORE_RECEIPT_KEY"
_RESTORE_PLAN_ROLE_SECRET = "AWS_CI_PLAN_ROLE_ARN"
_RESTORE_OPT_IN = "MSP_ENABLE_RESTORE"


def _restore_local_checks(settings: Settings) -> list[dict[str, str]]:
    """Backend-side restore capabilities. Only booleans leave this function, never a configured value."""
    signer = len(settings.restore_receipt_key.strip()) >= 32
    agent = bool(settings.agent_token.strip()) and settings.agent_token.strip() != settings.api_token.strip()
    return [
        _check("restore_receipt_signer", "Restore receipt signing key", "pass" if signer else "fail",
               "The backend can sign restore approval receipts." if signer
               else "No restore receipt signing key of at least 32 characters is configured.",
               "" if signer else "Set MSP_RESTORE_RECEIPT_KEY on the backend and in the worker's sandbox environment secrets."),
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


async def _restore_worker_checks(client: httpx.AsyncClient, repo: str) -> list[dict[str, str]]:
    async def receipt_secret() -> dict[str, str]:
        title, fix = "Worker restore receipt key", "Add MSP_RESTORE_RECEIPT_KEY to the worker's sandbox environment secrets."
        try:
            found = _RESTORE_RECEIPT_SECRET in await _worker_secret_names(client, f"/repos/{repo}/environments/sandbox/secrets")
        except (httpx.HTTPError, ValueError):
            return _check("restore_worker_receipt_key", title, "warn", "Could not inspect the sandbox environment secrets.", fix)
        return _check("restore_worker_receipt_key", title, "pass" if found else "fail",
                      "The sandbox environment has a receipt verification key." if found
                      else "The sandbox environment has no receipt verification key.", "" if found else fix)

    async def plan_role() -> dict[str, str]:
        title = "Dedicated restore plan role"
        fix = "Set the dedicated AWS_CI_PLAN_ROLE_ARN secret. The legacy AWS_CI_ROLE_ARN secret does not qualify."
        results = await asyncio.gather(
            *(_worker_secret_names(client, route) for route in (
                f"/repos/{repo}/actions/secrets", f"/repos/{repo}/environments/msp-onboarding/secrets",
                f"/repos/{repo}/environments/sandbox/secrets")),
            return_exceptions=True,
        )
        if any(isinstance(r, set) and _RESTORE_PLAN_ROLE_SECRET in r for r in results):
            return _check("restore_plan_role", title, "pass", "A dedicated restore plan role secret is configured.")
        if any(isinstance(r, (httpx.HTTPError, ValueError)) for r in results):
            return _check("restore_plan_role", title, "warn", "Could not confirm the dedicated plan role secret.", fix)
        return _check("restore_plan_role", title, "fail", "No dedicated restore plan role secret is configured.", fix)

    async def opt_in() -> dict[str, str]:
        title = "Restore apply opt-in"
        fix = "Set the worker Actions variable MSP_ENABLE_RESTORE to true when restore apply is ready."
        try:
            value = await _worker_variable(client, repo, _RESTORE_OPT_IN)
        except (httpx.HTTPError, ValueError):
            return _check("restore_apply_opt_in", title, "warn", "Could not inspect the restore opt-in variable.", fix)
        if value == "true":
            return _check("restore_apply_opt_in", title, "pass", "Restore apply is enabled on the worker.")
        return _check("restore_apply_opt_in", title, "warn", "Restore runs in plan-only mode.", fix)

    return list(await asyncio.gather(receipt_secret(), plan_role(), opt_in()))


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


def router(settings: Settings, store: Store) -> APIRouter:
    routes = APIRouter(prefix="/api/onboarding")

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
        restore = _check("restore_required_reviewers", "Sandbox environment required reviewers", "warn",
                         "Sandbox environment protection could not be verified.")
        targets = set(settings.registered_repositories.items())
        if auth:
            targets.update((target["repo"], target.get("branch") or "main") for target in store.list_targets()
                           if target.get("repo") and target.get("status") not in {"archived", "superseded"})
        if target_repo:
            if not re.fullmatch(r"[\w.-]+/[\w.-]+", target_repo, re.ASCII):
                raise HTTPException(422, "Expected target repository in owner/repo form.")
            name = target_repo.lower()
            targets = {(name, target_branch or settings.registered_repositories.get(name, "main"))}
        if auth and repo and github:
            async with httpx.AsyncClient(
                base_url="https://api.github.com", timeout=8, headers=_github_headers(settings.github_token),
            ) as client:
                workflows, roles, restore, worker_checks, *target_checks = await asyncio.gather(
                    _workflow_check(client, repo), _roles_check(client, repo), _restore_check(client, repo),
                    _restore_worker_checks(client, repo),
                    *(_strict_gate_check(client, name, branch) for name, branch in sorted(targets)),
                )
                checks.extend((workflows, roles))
        else:
            worker_checks = []
            target_checks = [await _strict_gate_check(None, name, branch) for name, branch in sorted(targets)] if auth else []
            checks.extend([
                _check("central_runner_workflows", "MSP worker repository and workflows", "warn" if repo or not auth else "fail",
                       "Workflow check is pending." if repo or not auth else "No MSP worker repository is configured.",
                       "Set MSP_CENTRAL_RUNNER_REPO and enable authenticated GitHub access."),
                _check("plan_role_allowlist", "Plan role allow-list", "warn", "Plan role check is pending.",
                       "Set MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES in the worker repository's GitHub Actions variables."),
            ])
        # The first response stays minimal. Restore capabilities appear only for an authenticated caller.
        capabilities = [*_restore_local_checks(settings), *worker_checks] if auth else []
        restore_checks = [restore, *capabilities]
        return {
            "ready": all(check["status"] == "pass" for check in checks),
            "checks": [*checks, *target_checks, *restore_checks],
            # Reviewers alone are not enough: signer, agent separation, dedicated role and opt-in must all be confirmed.
            "restore_apply_ready": auth and len(capabilities) == 5 and all(c["status"] == "pass" for c in restore_checks),
        }

    return routes
