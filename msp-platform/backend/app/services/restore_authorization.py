"""Issue the signed authorization that an engineer's Restore AWS selection represents.

The runner verifies it before it plans and again before it assumes apply credentials. See
``msp_policy.restore_authorization`` for the payload and the checks.
"""

from __future__ import annotations

from typing import Any

from msp_policy import restore_authorization as auth

from ..config import Settings


def restore_signing_configured(settings: Settings) -> bool:
    return len(settings.restore_receipt_key.strip()) >= auth.MIN_SECRET_BYTES


def issue_restore_authorization(
    settings: Settings,
    *,
    authorized_by: str,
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
) -> dict[str, Any] | None:
    """Sign the selection, or return None when no signing key is configured (the restore then stops after the plan)."""
    if not restore_signing_configured(settings):
        return None
    payload = auth.build_payload(
        authorized_by=authorized_by,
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
    return {"token": auth.sign(settings.restore_receipt_key, payload), "expires_at": payload["expires_at"]}
