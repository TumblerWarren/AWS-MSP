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
                workflows, roles, restore, *target_checks = await asyncio.gather(
                    _workflow_check(client, repo), _roles_check(client, repo), _restore_check(client, repo),
                    *(_strict_gate_check(client, name, branch) for name, branch in sorted(targets)),
                )
                checks.extend((workflows, roles))
        else:
            target_checks = [await _strict_gate_check(None, name, branch) for name, branch in sorted(targets)] if auth else []
            checks.extend([
                _check("central_runner_workflows", "MSP worker repository and workflows", "warn" if repo or not auth else "fail",
                       "Workflow check is pending." if repo or not auth else "No MSP worker repository is configured.",
                       "Set MSP_CENTRAL_RUNNER_REPO and enable authenticated GitHub access."),
                _check("plan_role_allowlist", "Plan role allow-list", "warn", "Plan role check is pending.",
                       "Set MSP_APPROVED_PLAN_ROLES or MSP_APPROVED_ROLES in the worker repository's GitHub Actions variables."),
            ])
        return {
            "ready": all(check["status"] == "pass" for check in checks),
            "checks": [*checks, *target_checks, restore],
            "restore_apply_ready": restore["status"] == "pass",
        }

    return routes
