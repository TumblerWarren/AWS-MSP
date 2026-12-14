"""Bind a central read-only verification result to the exact approved target."""

import asyncio
import json
import logging
import time
from uuid import uuid4
from zipfile import BadZipFile

import httpx
from fastapi import APIRouter, HTTPException

from ..config import Settings
from ..store import Store
from .onboarding import _CLEARED_VERIFICATION_FIELDS, _utcnow_iso, with_pinned_message
from .github_client import GitHubClient, GitHubError
from ballast_adapters.account_setup import role_setup_error
from ballast_adapters import is_registered
from ballast_adapters.hcl_base import build_managed_lockfile
from ballast_adapters.target_payload import HCL_ENGINES, engine_of, serialize_target

WORKFLOW = "ballast-verify.yml"


# Codes are produced by the trusted workflow. Never publish raw runner logs,
# exception text, state contents, or arbitrary strings from an artifact.
_FAILURE_MESSAGES = {
    "plan_role": "The plan role is not approved. Ballast sets BALLAST_APPROVED_PLAN_ROLES when you approve a binding; open the onboarding checklist to see a conflict with a value already in the repository.",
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
    "pin_stale": "Pinned providers no longer satisfy the repository constraints. Re-pin providers in Ballast.",
    "provisioner": "The repository uses a Terraform provisioner. Remove it from this deployment unit.",
    "referenced_file": "The Terraform configuration references a missing file. Check that it is committed at the pinned revision.",
    "prepare": "The worker could not prepare the pinned configuration. Check the compatibility report and workflow step.",
    "plan": "The read-only Terraform plan failed. Check the variable files and plan role read permissions.",
    "workflow": "The worker failed before verification finished. Open the workflow run to inspect the failed step.",
}


def _inputs(target: dict, default_tf_version: str = "1.10.5") -> dict:
    return serialize_target(target, default_tf_version, dispatch=False)


def _receipt_lockfile(target: dict, raw: object) -> dict | None:
    """The managed lockfile record for a receipt's lock text, or None unless the text is a valid Ballast pin."""
    if not (isinstance(raw, dict) and set(raw) == {"content", "sha256"} and isinstance(raw["content"], str)):
        return None
    try:
        managed = build_managed_lockfile(raw["content"], engine=engine_of(target), created_at=_utcnow_iso())
    except ValueError:
        return None
    return managed if managed["sha256"] == raw["sha256"] else None


class VerificationReconciler:
    """Reads finished central Verify runs and binds each result to its target.

    Used by the refresh endpoints and by the background watcher, so a finished run is picked up without a request.
    """

    def __init__(self, settings: Settings, store: Store):
        self.settings = settings
        self.store = store

    def current(self, target_id: str) -> dict:
        target = self.store.get_target(target_id)
        if not target:
            raise HTTPException(404, "Unknown onboarding target.")
        return target

    def update(self, target: dict, changes: dict) -> dict:
        result = self.store.transition_target(target["id"], target, changes)
        if result is None:
            raise HTTPException(409, "Target changed. Reload its current review.")
        return result

    def client(self, target: dict) -> GitHubClient:
        if not (self.settings.resolved_central_runner_repo and self.settings.github_token.strip() and not self.settings.dry_run_github):
            raise HTTPException(400, "Configure the central GitHub repository and credentials first.")
        central_repo = target["repo"]
        branch = target.get("branch") or self.settings.registered_repositories.get(target["repo"], "main")
        return GitHubClient(central_repo, self.settings.github_token, branch)

    async def refresh_from_runs(self, target: dict, gh: GitHubClient, runs: list[dict]) -> dict:
        nonce = target["verification_id"]
        try:
            run = next((r for r in runs if r.get("event") == "workflow_dispatch"
                        and r.get("display_title") == f"Verify Ballast target {nonce}"
                        and r.get("head_branch") == gh.default_branch), None)
            if run is None:
                if time.time() - target["verification_started"] > 3600:
                    return self.update(target, {"status": "verification_failed",
                                          "verification_message": "Could not locate the matching verification run."})
                return target
            changes = {"verification_url": run["html_url"]}
            if run["status"] != "completed":
                return self.update(target, changes)
            conclusion = run.get("conclusion")
            if conclusion in {"cancelled", "timed_out"}:
                changes.update(
                    status="verification_failed",
                    verification_message="The verification run was cancelled." if conclusion == "cancelled"
                    else "The verification run timed out.",
                )
                return self.update(target, changes)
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
                        and receipt.get("target") == _inputs(target, self.settings.default_terraform_version)
                        and receipt.get("actual_account_id") == target["account_id"]
                        and isinstance(receipt.get("state_lineage"), str) and receipt["state_lineage"].strip()):
                    managed = _receipt_lockfile(target, receipt.get("managed_lockfile"))
                    if "managed_lockfile" in receipt and managed is None:
                        changes["verification_message"] = "The workflow receipt carried an invalid provider lockfile."
                        return self.update(target, changes)
                    changes.update(status="verified", verification_message="Read-only plan verified." + (" " + target["workflow_warning"] if target.get("workflow_warning") else ""),
                                   verification_repin=False,
                                   state_lineage=receipt["state_lineage"], state_digest=receipt.get("state_digest"))
                    if managed is not None:
                        changes["managed_lockfile"] = managed
                        changes["compatibility"] = with_pinned_message(target.get("compatibility"), managed)
                    elif target.get("verification_repin"):
                        # The repository now commits its own lockfile, which always wins.
                        changes["managed_lockfile"] = None
                else:
                    changes["verification_message"] = "The workflow receipt did not match the approved deployment target."
            else:
                receipt = files.get("failure.json")
                code = receipt.get("code") if isinstance(receipt, dict) and receipt.get("verification_id") == nonce else None
                if not isinstance(code, str) or code not in _FAILURE_MESSAGES:
                    code = "workflow"
                guidance = None
                if isinstance(receipt, dict) and receipt.get("verification_id") == nonce:
                    guidance = role_setup_error(str(receipt.get("aws_error_code") or ""), str(receipt.get("role_arn") or ""),
                                                target.get("region") or self.settings.aws_region, self.settings.role_prefix)
                changes.update(verification_error_category="aws_auth" if guidance else code,
                               verification_message=guidance or _FAILURE_MESSAGES[code])
            return self.update(target, changes)
        except (GitHubError, httpx.RequestError) as exc:
            raise HTTPException(502, "GitHub verification status is temporarily unavailable.") from exc

    async def refresh_verifying(self, repo: str | None = None) -> list[dict]:
        """Refresh every verifying target (of one repository, or of all) from its central workflow runs."""
        targets = [target for target in self.store.list_targets() if target.get("status") == "verifying"
                   and (repo is None or target.get("repo", "").lower() == repo)]
        if not targets:
            return []
        results = []
        groups = {}
        for target in targets:
            gh = self.client(target)
            groups.setdefault((gh.repo, gh.default_branch), (gh, []))[1].append(target)
        for gh, grouped in groups.values():
            try:
                runs = await gh.list_workflow_runs("ballast-verify.yml", per_page=100)
            except (GitHubError, httpx.RequestError) as exc:
                raise HTTPException(502, "GitHub verification status is temporarily unavailable.") from exc
            results.extend([await self.refresh_from_runs(target, gh, runs) for target in grouped])
        return results

    async def watch(self, interval: float = 15.0) -> None:
        """Pick up finished Verify runs without a browser request, like the scan and restore watchers."""
        while True:
            await asyncio.sleep(interval)
            try:
                await self.refresh_verifying()
            except asyncio.CancelledError:
                raise
            except Exception:
                logging.getLogger(__name__).warning("Verify status refresh failed; retrying", exc_info=True)


def router(settings: Settings, store: Store) -> APIRouter:
    routes = APIRouter(prefix="/api/onboarding/targets")
    rec = VerificationReconciler(settings, store)

    current, update, client = rec.current, rec.update, rec.client
    refresh_from_runs = rec.refresh_from_runs

    async def start_verification(target_id: str, *, repin: bool) -> dict:
        target = current(target_id)
        if target["status"] == "verifying":
            return target
        if target["status"] not in {"approved", "verification_failed", "verified"}:
            raise HTTPException(409, "Approve this target before verification.")
        if target.get("runner") != "central":
            raise HTTPException(409, "Verification requires the Ballast worker.")
        if not is_registered(target.get("engine") or "terraform"):
            raise HTTPException(409, "This engine is not yet enabled for verification.")
        if repin and engine_of(target) not in HCL_ENGINES:
            raise HTTPException(409, "Only Terraform and OpenTofu targets use Ballast-managed provider pins.")
        gh = client(target)
        from .repo_workflows import caller_status
        try:
            status = await caller_status(settings, target, gh)
        except ValueError as exc:
            return update(target, {"status": "verification_failed", "verification_message": str(exc)})
        if status["missing"]:
            return update(target, {"status": "verification_failed", "verification_message": status["message"]})
        target = update(target, {"workflow_warning": status["message"] if status["changed"] else ""})
        nonce = uuid4().hex
        inputs = _inputs({**target, "verification_repin": repin}, settings.default_terraform_version)
        target = update(target, {**_CLEARED_VERIFICATION_FIELDS, "status": "verifying", "verification_id": nonce,
                                 "verification_started": time.time(), "verification_url": "",
                                 "verification_repin": repin,
                                 "verification_message": "Waiting for the central verification workflow."})
        try:
            await gh.dispatch_workflow(
                ("ballast-verify.yml"),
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

    @routes.post("/verify-all")
    async def verify_all(body: dict[str, str]) -> list[dict]:
        repo = body.get("repo", "").lower()
        if not repo:
            raise HTTPException(422, "A repository is required.")
        targets = [target for target in store.list_targets()
                   if target.get("repo", "").lower() == repo
                   and target.get("status") in {"approved", "verification_failed", "verifying"}]

        semaphore = asyncio.Semaphore(4)

        async def start(target):
            async with semaphore:
                try:
                    return await start_verification(target["id"], repin=False)
                except Exception as exc:
                    latest = current(target["id"])
                    # A competing request may have won the transition and dispatched.
                    if isinstance(exc, HTTPException) and exc.status_code == 409 and latest["status"] == "verifying":
                        return {**latest, "verification_message": "Already verifying"}
                    message = str(exc.detail) if isinstance(exc, HTTPException) else "Could not start verification. Please retry."
                    changes = {"status": "verification_failed", "verification_message": message}
                    saved = store.transition_target(latest["id"], latest, changes)
                    return saved or {**current(target["id"]), "verification_message": "Already verifying"}

        return await asyncio.gather(*(start(target) for target in targets))

    @routes.post("/{target_id}/verify")
    async def verify(target_id: str) -> dict:
        return await start_verification(target_id, repin=False)

    @routes.post("/{target_id}/repin")
    async def repin(target_id: str) -> dict:
        """Re-run verification and replace the Ballast-managed provider pin with a fresh one."""
        return await start_verification(target_id, repin=True)

    @routes.post("/refresh-repository")
    async def refresh_repository(body: dict[str, str]) -> list[dict]:
        repo = body.get("repo", "").lower()
        if not repo:
            raise HTTPException(422, "A repository is required.")
        return await rec.refresh_verifying(repo)

    @routes.post("/{target_id}/refresh")
    async def refresh(target_id: str) -> dict:
        target = current(target_id)
        if target["status"] != "verifying":
            return target
        gh = client(target)
        try:
            runs = await gh.list_workflow_runs(("ballast-verify.yml"), per_page=100)
        except (GitHubError, httpx.RequestError) as exc:
            raise HTTPException(502, "GitHub verification status is temporarily unavailable.") from exc
        return await refresh_from_runs(target, gh, runs)

    return routes
