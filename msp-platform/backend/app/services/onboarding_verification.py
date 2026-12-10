"""Bind a central read-only verification result to the exact approved target."""

import json
import time
from uuid import uuid4
from zipfile import BadZipFile

import httpx
from fastapi import APIRouter, HTTPException

from ..config import Settings
from ..store import Store
from .onboarding import _CLEARED_VERIFICATION_FIELDS
from .github_client import GitHubClient, GitHubError
from msp_adapters import is_registered

WORKFLOW = "verify-target.yml"


# Codes are produced by the trusted workflow. Never publish raw runner logs,
# exception text, state contents, or arbitrary strings from an artifact.
_FAILURE_MESSAGES = {
    "plan_role": "The plan role is not approved. Add its ARN to MSP_APPROVED_PLAN_ROLES in the worker repository.",
    "binding": "The worker rejected the binding. Review the deployment target settings before retrying.",
    "checkout": "The worker could not check out the pinned revision. Check its repository read token and revision access.",
    "revision": "The worker checkout differs from the approved revision. Rebind to the current revision.",
    "aws_auth": "The worker could not assume the plan role. Check the AWS OIDC trust policy and the GitHub environment.",
    "aws_identity": "AWS STS could not confirm the approved account. Check the plan role and AWS account ID.",
    "dependencies": "Terraform could not install pinned providers or modules. Check the lockfile and module sources.",
    "backend_init": "Terraform initialization failed. Check S3 backend access and pinned provider or module dependencies.",
    "backend_mismatch": "The repository backend differs from the binding. Check the bucket, key, region and workspace prefix.",
    "workspace": "Terraform could not select the approved workspace. Check that it exists and the state key is correct.",
    "state_read": "The worker could not read remote state. Check the effective S3 state key and the plan role's access.",
    "state_metadata": "The remote state metadata is invalid. Check that the state key points to a valid state file.",
    "empty_state": "The remote state contains no managed resources. Check the bucket, workspace and effective state key.",
    "target_identity": "The plan has no matching existing resources. Check the workspace and deployment target binding.",
    "lockfile": "The provider lockfile includes an unsupported provider. Review and commit a supported lockfile.",
    "provisioner": "The repository uses a Terraform provisioner. Remove it from this deployment unit.",
    "referenced_file": "The Terraform configuration references a missing file. Check that it is committed at the pinned revision.",
    "prepare": "The worker could not prepare the pinned configuration. Check the compatibility report and workflow step.",
    "plan": "The read-only Terraform plan failed. Check the variable files and plan role read permissions.",
    "workflow": "The worker failed before verification finished. Open the workflow run to inspect the failed step.",
}


def _inputs(target: dict, default_tf_version: str = "1.10.5") -> dict:
    engine = target.get("engine") or "terraform"
    if engine not in {"terraform", "opentofu"}:
        return {
            "engine": engine, "engine_config": target.get("engine_config") or {},
            "repo": target["repo"], "branch": target["branch"],
            "revision": target["revision"], "path": target["root_dir"],
            "environment": target["environment"], "account_id": target["account_id"],
            "region": target["region"], "plan_role_arn": target["plan_role_arn"],
            "runner": "central",
            **({"apply_role_arn": target["apply_role_arn"]} if target.get("apply_role_arn") else {}),
        }
    bucket, _, key = target["state_locator"].removeprefix("s3://").partition("/")
    payload = {
        "repo": target["repo"], "revision": target["revision"], "root": target["root_dir"],
        "workspace": target["workspace"], "account_id": target["account_id"],
        "region": target["region"], "state_bucket": bucket, "state_key": key,
        "var_files": target["variable_files"], "plan_role_arn": target["plan_role_arn"],
        "terraform_version": target.get("terraform_version") or default_tf_version,
    }
    # Keep the legacy receipt shape for Terraform runs already in flight.
    if target.get("engine") and (target["engine"] != "terraform" or target.get("engine_config")):
        payload["engine"] = target["engine"]
        payload["engine_config"] = target.get("engine_config") or {}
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
        result = store.transition_target(target["id"], target, changes)
        if result is None:
            raise HTTPException(409, "Target changed. Reload its current review.")
        return result

    def client() -> GitHubClient:
        if not (settings.resolved_central_runner_repo and settings.github_token.strip() and not settings.dry_run_github):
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
            raise HTTPException(409, "Verification requires the MSP worker.")
        if not is_registered(target.get("engine") or "terraform"):
            raise HTTPException(409, "This engine is not yet enabled for verification.")
        gh = client()
        nonce = uuid4().hex
        inputs = _inputs(target, settings.default_terraform_version)
        target = update(target, {**_CLEARED_VERIFICATION_FIELDS, "status": "verifying", "verification_id": nonce,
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
            conclusion = run.get("conclusion")
            if conclusion in {"cancelled", "timed_out"}:
                changes.update(
                    status="verification_failed",
                    verification_message="The verification run was cancelled." if conclusion == "cancelled"
                    else "The verification run timed out.",
                )
                return update(target, changes)
            artifacts = await gh.list_run_artifacts(run["id"])
            artifact = next((a for a in artifacts if a["name"] == f"target-verification-{nonce}"
                             and not a.get("expired")), None)
            try:
                files = await gh.download_artifact_files(artifact["id"]) if artifact else {}
            except (BadZipFile, ValueError):
                files = {}
            changes.update(status="verification_failed")
            if conclusion == "success":
                receipt = files.get("verification.json")
                if (isinstance(receipt, dict) and receipt.get("verification_id") == nonce
                        and receipt.get("target") == _inputs(target, settings.default_terraform_version)
                        and receipt.get("actual_account_id") == target["account_id"]
                        and isinstance(receipt.get("state_lineage"), str) and receipt["state_lineage"].strip()):
                    changes.update(status="verified", verification_message="Read-only plan verified.",
                                   state_lineage=receipt["state_lineage"], state_digest=receipt.get("state_digest"))
                else:
                    changes["verification_message"] = "The workflow receipt did not match the approved deployment target."
            else:
                receipt = files.get("failure.json")
                code = receipt.get("code") if isinstance(receipt, dict) and receipt.get("verification_id") == nonce else None
                if not isinstance(code, str) or code not in _FAILURE_MESSAGES:
                    code = "workflow"
                changes.update(verification_error_category=code, verification_message=_FAILURE_MESSAGES[code])
            return update(target, changes)
        except (GitHubError, httpx.RequestError) as exc:
            raise HTTPException(502, "GitHub verification status is temporarily unavailable.") from exc

    return routes
