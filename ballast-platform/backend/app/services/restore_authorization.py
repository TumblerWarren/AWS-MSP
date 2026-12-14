"""Write the authorization that an engineer's Restore AWS selection represents.

The document goes to the approvals bucket at ``restore-authorizations/<correlation_id>.json``, the same trust model
as the PR approval records: only the backend role can write the prefix and the runner can only read it. The
workflow receives the correlation ID and the document's SHA-256. See ``ballast_policy.restore_authorization`` for the
document and the checks the runner makes.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from ballast_policy import restore_authorization as auth

from ..config import Settings
from .approval_storage import approval_storage_error

logger = logging.getLogger(__name__)

#: Fixed key for the prerequisite check. A second write is refused with 412, which still proves the backend may write.
PROBE_KEY = f"{auth.KEY_PREFIX}_write-check.json"


def authorization_store_configured(settings: Settings) -> bool:
    return bool(settings.drift_report_bucket.strip())


def _client(settings: Settings):
    return boto3.client("s3", region_name=settings.aws_region)


def _put(s3, settings: Settings, key: str, body: bytes) -> None:
    s3.put_object(
        Bucket=settings.drift_report_bucket.strip(),
        Key=key,
        Body=body,
        ContentType="application/json",
        IfNoneMatch="*",
        ServerSideEncryption="AES256",
        ChecksumSHA256=base64.b64encode(hashlib.sha256(body).digest()).decode(),
    )


def issue_restore_authorization(
    settings: Settings,
    *,
    decided_by: str,
    correlation_id: str,
    finding_id: str,
    finding_fingerprints: list[str],
    engine: str,
    target: dict[str, Any],
    allowed_addresses: list[str],
    expected_drift_hash: str,
    expected_commit: str,
    expected_lineage: str,
    expected_serial: str | int,
    targeted: bool,
    s3: Any | None = None,
) -> dict[str, Any] | None:
    """Write the selection's authorization and return its key, SHA-256 and expiry.

    Returns None when no approvals bucket is configured, so the restore stops after the plan. A failed write raises:
    the workflow must not start with an authorization hash for a document that does not exist.
    """
    if not authorization_store_configured(settings):
        return None
    payload = auth.build_payload(
        decided_by=decided_by,
        finding_fingerprints=finding_fingerprints,
        correlation_id=correlation_id,
        finding_id=finding_id,
        engine=engine,
        target=target,
        allowed_addresses=allowed_addresses,
        expected_drift_hash=expected_drift_hash,
        expected_commit=expected_commit,
        expected_lineage=expected_lineage,
        expected_serial=expected_serial,
        targeted=targeted,
    )
    document = auth.serialize(payload)
    key = auth.authorization_key(correlation_id)
    try:
        _put(s3 or _client(settings), settings, key, document)
    except (BotoCoreError, ClientError) as exc:
        raise approval_storage_error(exc) from exc
    return {"key": key, "sha256": auth.document_sha256(document), "expires_at": payload["expires_at"]}


def check_authorization_store(settings: Settings, s3: Any | None = None) -> tuple[bool, str]:
    """Whether the approvals bucket is configured and the backend may write the authorization prefix.

    The probe is a write-once object under the prefix. The first call creates it. Later calls get 412
    PreconditionFailed, which S3 returns only after the bucket and IAM policies have allowed the write.
    """
    if not authorization_store_configured(settings):
        return False, "No approvals bucket is configured (BALLAST_DRIFT_REPORT_BUCKET)."
    try:
        _put(s3 or _client(settings), settings, PROBE_KEY, b"{}")
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if exc.response.get("Error", {}).get("Code") == "PreconditionFailed" or status == 412:
            return True, "The backend can write the restore authorization prefix."
        logger.warning("Restore authorization write check failed: %s", exc.response.get("Error", {}).get("Code"))
        return False, "The backend cannot write restore-authorizations/ in the approvals bucket."
    except BotoCoreError:
        logger.warning("Restore authorization write check could not reach S3", exc_info=True)
        return False, "The approvals bucket could not be reached."
    return True, "The backend can write the restore authorization prefix."

