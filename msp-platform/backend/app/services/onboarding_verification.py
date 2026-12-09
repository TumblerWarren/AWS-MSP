"""Bind a central read-only verification result to the exact approved target."""

import json
import time
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException

from ..config import Settings
from ..store import Store
from .github_client import GitHubClient, GitHubError

WORKFLOW = "verify-target.yml"


def _inputs(target: dict, default_tf_version: str = "1.10.5") -> dict:
    bucket, _, key = target["state_locator"].removeprefix("s3://").partition("/")
    payload = {
        "repo": target["repo"], "revision": target["revision"], "root": target["root_dir"],
        "workspace": target["workspace"], "account_id": target["account_id"],
        "region": target["region"], "state_bucket": bucket, "state_key": key,
        "var_files": target["variable_files"], "plan_role_arn": target["plan_role_arn"],
        "terraform_version": target.get("terraform_version") or default_tf_version,
    }
    prefix = (target.get("workspace_key_prefix") or "").strip()
    if prefix and prefix != "env:":
        payload["workspace_key_prefix"] = prefix
    return payload


def router(settings: Settings, store: Store) -> APIRouter:
    routes = APIRouter(prefix="/api/onboarding/targets")

    def current(target_id: str) -> dict:
        target = store.get_target(target_id)
        if not target:
            raise HTTPException(404, "Unknown onboarding target.")
        return target

    def update(target: dict, changes: dict) -> dict:
        expect = {key: target[key] for key in ("revision", "status", "verification_id") if key in target}
        result = store.transition_target(target["id"], expect, changes)
        if result is None:
            raise HTTPException(409, "Target changed. Reload its current review.")
        return result

    def client() -> GitHubClient:
        if not settings.github_configured:
            raise HTTPException(400, "Configure the central GitHub repository and credentials first.")
        central_repo = settings.resolved_central_runner_repo
        branch = settings.registered_repositories.get(central_repo, settings.github_default_branch)
        return GitHubClient(central_repo, settings.github_token, branch)

    @routes.post("/{target_id}/verify")
    async def verify(target_id: str) -> dict:
        target = current(target_id)
        if target["status"] == "verifying":
            return target
        if target["status"] not in {"approved", "verification_failed", "verified"}:
            raise HTTPException(409, "Approve this target before verification.")
        if target.get("runner") != "central":
            raise HTTPException(409, "This verifier requires the central runner.")
        gh = client()
        nonce = uuid4().hex
        inputs = _inputs(target, settings.default_terraform_version)
        target = update(target, {"status": "verifying", "verification_id": nonce,
                                 "verification_started": time.time(), "verification_url": "",
                                 "verification_message": "Waiting for the central verification workflow."})
        try:
            await gh.dispatch_workflow(
                WORKFLOW,
                {
                    "verification_id": nonce,
                    "target": json.dumps(inputs),
                    "engine": str(target.get("engine") or "terraform"),
                },
                gh.default_branch,
            )
        except GitHubError as exc:
            return update(target, {"status": "verification_failed",
                                  "verification_message": f"GitHub rejected the verification dispatch (HTTP {exc.status_code})."})
        except httpx.RequestError:
            # A timed out POST may already have queued a run. The nonce
            # identifies it without retrying a possibly successful dispatch.
            pass
        return target

    @routes.post("/{target_id}/refresh")
    async def refresh(target_id: str) -> dict:
        target = current(target_id)
        if target["status"] != "verifying":
            return target
        gh = client()
        nonce = target["verification_id"]
        try:
            runs = await gh.list_workflow_runs(WORKFLOW, per_page=100)
            run = next((r for r in runs if r.get("event") == "workflow_dispatch"
                        and r.get("display_title") == f"Verify MSP target {nonce}"
                        and r.get("head_branch") == gh.default_branch), None)
            if run is None:
                if time.time() - target["verification_started"] > 3600:
                    return update(target, {"status": "verification_failed",
                                          "verification_message": "Could not locate the matching verification run."})
                return target
            changes = {"verification_url": run["html_url"]}
            if run["status"] != "completed":
                return update(target, changes)
            changes.update(status="verification_failed", verification_message="Verification failed. See the workflow run.")
            if run.get("conclusion") == "success":
                artifacts = await gh.list_run_artifacts(run["id"])
                artifact = next((a for a in artifacts if a["name"] == f"target-verification-{nonce}"
                                 and not a.get("expired")), None)
                files = await gh.download_artifact_files(artifact["id"]) if artifact else {}
                receipt = files.get("verification.json")
                if (isinstance(receipt, dict) and receipt.get("verification_id") == nonce
                        and receipt.get("target") == _inputs(target, settings.default_terraform_version)
                        and receipt.get("actual_account_id") == target["account_id"]
                        and isinstance(receipt.get("state_lineage"), str) and receipt["state_lineage"].strip()):
                    changes.update(status="verified", verification_message="Read-only plan verified.",
                                   state_lineage=receipt["state_lineage"])
                else:
                    changes["verification_message"] = "The workflow receipt did not match the approved target."
            return update(target, changes)
        except (GitHubError, httpx.RequestError) as exc:
            raise HTTPException(502, "GitHub verification status is temporarily unavailable.") from exc

    return routes
