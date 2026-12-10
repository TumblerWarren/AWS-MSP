"""Issue a short-lived engineer receipt for one central restore workflow attempt."""

import hashlib
import hmac
import json
import logging
import re
import time

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool

from .github_client import GitHubError
from .onboarding_prerequisites import restore_environment_check

logger = logging.getLogger(__name__)


def approval_storage_error(error: Exception) -> HTTPException:
    logger.error("Approval storage request failed", exc_info=error)
    return HTTPException(502, {"code": "approval_storage_failed", "message": "Could not access approval storage."})


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


async def load_review(gh, rem) -> dict:
    ci = json.loads(rem.policy_result_json or "{}").get("restore_ci") or {}
    if ci.get("runner") != "central" or rem.status != "awaiting_approval" or not rem.github_run_id:
        raise HTTPException(409, "Restore apply requires a central plan awaiting engineer approval.")
    try:
        run = await gh.get_workflow_run(rem.github_run_id)
        if (run.get("path") != ".github/workflows/central-restore.yml"
                or run.get("head_branch") != gh.default_branch
                or run.get("event") != "workflow_dispatch"
                or run.get("display_title") != f"Central Restore {rem.correlation_id}"
                or run.get("status") == "completed"
                or type(run.get("run_attempt")) is not int):
            raise HTTPException(409, "Could not bind this restore to the trusted workflow attempt.")
        attempt = run["run_attempt"]
        artifacts = await gh.list_run_artifacts(rem.github_run_id)
        name = f"central-restore-review-{rem.correlation_id}-{attempt}"
        matches = [item for item in artifacts if item.get("name") == name and not item.get("expired")]
        if len(matches) != 1 or not 0 < matches[0].get("size_in_bytes", 0) <= 65536:
            raise HTTPException(409, "The gated restore review manifest is unavailable.")
        files = await gh.download_artifact_files(matches[0]["id"])
        review = files.get("review.json")
    except GitHubError as exc:
        raise HTTPException(502, "Could not load the gated restore review from GitHub.") from exc
    bound = {
        "correlation_id": rem.correlation_id,
        "run_id": str(rem.github_run_id),
        "run_attempt": str(attempt),
        "inputs_digest": ci.get("inputs_digest"),
    }
    if (not isinstance(review, dict) or not bound["inputs_digest"]
            or any(review.get(key) != value for key, value in bound.items())
            or not re.fullmatch(r"[0-9a-f]{40}", str(review.get("revision")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(review.get("artifact_sha")))):
        raise HTTPException(409, "The gated restore manifest differs from the dispatched restore.")
    return review


async def issue_receipt(settings, gh, rem, actor: str, reviewed_manifest_sha: str) -> dict:
    secret = settings.restore_receipt_key.strip().encode()
    if len(secret) < 32 or not settings.drift_report_bucket:
        raise HTTPException(503, "Configure restore receipt signing and approval storage.")
    review = await load_review(gh, rem)
    if not hmac.compare_digest(hashlib.sha256(canonical_json(review)).hexdigest(), reviewed_manifest_sha):
        raise HTTPException(409, "The restore review changed. Review the current plan before approving.")
    check = await restore_environment_check(gh.repo, gh.token)
    if check["status"] != "pass":
        raise HTTPException(409, check["message"])
    payload = {"review": review, "approved_by": actor, "expires_at": int(time.time()) + 45 * 60}
    body = canonical_json({
        "payload": payload,
        "signature": hmac.new(secret, canonical_json(payload), hashlib.sha256).hexdigest(),
    })
    key = f"approvals/restore/{rem.correlation_id}/{review['run_id']}/{review['run_attempt']}.json"

    def write():
        try:
            boto3.client("s3", region_name=settings.aws_region).put_object(
                Bucket=settings.drift_report_bucket, Key=key, Body=body,
                ContentType="application/json", IfNoneMatch="*",
            )
        except (ClientError, BotoCoreError) as exc:
            if isinstance(exc, ClientError) and exc.response.get("Error", {}).get("Code") == "PreconditionFailed":
                raise HTTPException(409, "This workflow attempt already has a restore approval.") from exc
            raise approval_storage_error(exc) from exc

    await run_in_threadpool(write)
    return {"approved_by": actor, "expires_at": payload["expires_at"]}
