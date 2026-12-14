"""Restore authorization, written when an engineer selects Restore AWS.

The selection is the authorization. The backend writes a short-lived JSON document to the approvals bucket at
``restore-authorizations/<correlation_id>.json`` (write-once, server-side encrypted) and dispatches the central
restore workflow with only the correlation ID and the document's SHA-256. The runner can read that object and cannot
write it: the bucket policy denies writes under the prefix to every principal except the backend role. This is the
same trust model as the PR approval records. There is no shared secret.

The runner fetches the document, requires its SHA-256 to equal the dispatch input, checks it against the dispatch
before it plans, and checks it against the reviewed plan before it assumes apply credentials. Nothing after the plan
needs a human.

The document binds: the selecting engineer, the finding fingerprint(s), the drift hash, the commit, the target and
binding identity (a digest over the dispatched target JSON, which carries the reviewed identity), the exact resource
addresses, and the state lineage and serial. Stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Mapping

KIND = "ballast-restore-authorization"
VERSION = 2
#: Plan, apply and verify jobs have timeouts of 30, 45 and 30 minutes, plus queueing.
DEFAULT_TTL_SECONDS = 2 * 60 * 60
MAX_DOCUMENT_BYTES = 24_576
KEY_PREFIX = "restore-authorizations/"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_CORRELATION = re.compile(r"^restore-[0-9a-f]{32}$")


class AuthorizationError(ValueError):
    """The restore authorization is missing, malformed, tampered with, expired or bound to something else."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def target_digest(target: Mapping[str, Any]) -> str:
    """Digest of the dispatched target JSON: repo, root, workspace, account, region, roles, state and reviewed identity."""
    return hashlib.sha256(canonical_json(dict(target))).hexdigest()


def document_sha256(document: bytes) -> str:
    return hashlib.sha256(document).hexdigest()


def authorization_key(correlation_id: str) -> str:
    """The object key of a restore's authorization. Only a well-formed correlation ID maps to a key."""
    if not _CORRELATION.fullmatch(str(correlation_id)):
        raise AuthorizationError("The restore correlation ID is malformed.")
    return f"{KEY_PREFIX}{correlation_id}.json"


def bound_fields(
    *,
    correlation_id: str,
    finding_id: str,
    engine: str,
    target: Mapping[str, Any],
    allowed_addresses: list[str],
    expected_drift_hash: str,
    expected_commit: str,
    expected_lineage: str,
    expected_serial: str | int,
    targeted: bool,
) -> dict[str, Any]:
    """The dispatch-visible fields an authorization binds, in canonical form."""
    provider_roles = target.get("provider_roles") or (target.get("engine_config") or {}).get("provider_roles") or {}
    return {
        "correlation_id": str(correlation_id),
        "finding_id": str(finding_id),
        "engine": str(engine),
        "target_digest": target_digest(target),
        **({"accounts": sorted({target["account_id"], *(v["account_id"] for v in provider_roles.values())})} if provider_roles else {}),
        "allowed_addresses": sorted(str(a) for a in allowed_addresses),
        "expected_drift_hash": str(expected_drift_hash),
        "expected_commit": str(expected_commit),
        "expected_lineage": str(expected_lineage),
        "expected_serial": str(expected_serial),
        "targeted": bool(targeted),
    }


def build_payload(
    *,
    decided_by: str,
    finding_fingerprints: list[str],
    now: float | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    **fields: Any,
) -> dict[str, Any]:
    bound = bound_fields(**fields)
    authorization_key(bound["correlation_id"])
    if not bound["allowed_addresses"] or not _COMMIT.fullmatch(bound["expected_commit"]):
        raise AuthorizationError("A restore authorization needs the selected addresses and a full commit SHA.")
    if not decided_by.strip() or not finding_fingerprints:
        raise AuthorizationError("A restore authorization needs the selecting engineer and finding fingerprint(s).")
    issued = int(time.time() if now is None else now)
    return {
        "kind": KIND,
        "version": VERSION,
        **bound,
        "finding_fingerprints": sorted({str(f) for f in finding_fingerprints}),
        "decided_by": decided_by.strip(),
        "issued_at": issued,
        "expires_at": issued + int(ttl_seconds),
    }


def serialize(payload: Mapping[str, Any]) -> bytes:
    """The exact bytes stored in the bucket. Their SHA-256 is the dispatch input."""
    return canonical_json(dict(payload))


def load(document: bytes, expected_sha256: str, *, correlation_id: str | None = None, now: float | None = None) -> dict[str, Any]:
    """Return the payload of an unmodified, unexpired document whose SHA-256 is the dispatched one.

    Raises AuthorizationError otherwise. ``correlation_id`` is the one the document was fetched for.
    """
    expected = str(expected_sha256 or "").strip().lower()
    if not _HEX64.fullmatch(expected):
        raise AuthorizationError("Restore apply requires the engineer authorization hash from the Ballast selection.")
    if not document or len(document) > MAX_DOCUMENT_BYTES:
        raise AuthorizationError("The restore authorization is missing or too large.")
    if not hmac.compare_digest(document_sha256(document), expected):
        raise AuthorizationError("The restore authorization does not match the hash Ballast dispatched.")
    try:
        payload = json.loads(document)
    except ValueError as exc:
        raise AuthorizationError("The restore authorization is malformed.") from exc
    if not isinstance(payload, dict):
        raise AuthorizationError("The restore authorization is malformed.")
    if payload.get("kind") != KIND or payload.get("version") != VERSION:
        raise AuthorizationError("Unsupported restore authorization.")
    if correlation_id is not None and payload.get("correlation_id") != correlation_id:
        raise AuthorizationError("The restore authorization belongs to a different restore.")
    expires = payload.get("expires_at")
    if type(expires) is not int or expires <= (time.time() if now is None else now):
        raise AuthorizationError("The restore authorization has expired. Select Restore AWS again.")
    if not isinstance(payload.get("decided_by"), str) or not payload["decided_by"].strip():
        raise AuthorizationError("The restore authorization does not name an engineer.")
    return payload


def binding_mismatches(payload: Mapping[str, Any], **fields: Any) -> list[str]:
    """Names of the bound fields whose dispatched value differs from the authorized one."""
    actual = bound_fields(**fields)
    return [name for name, value in actual.items() if payload.get(name) != value]


def plan_mismatches(
    payload: Mapping[str, Any],
    *,
    plan_addresses: list[str],
    plan_drift_hash: str,
    plan_lineage: str,
    plan_serial: str | int,
    plan_commit: str,
) -> list[str]:
    """Differences between the gated plan and what the engineer authorized.

    The plan may leave an authorized address unchanged (already restored). It may never touch an address
    that was not authorized. Drift evidence and state identity must be exactly the authorized ones.
    """
    problems = []
    unauthorized = sorted(set(plan_addresses) - set(payload.get("allowed_addresses") or ()))
    if unauthorized:
        problems.append("addresses: the plan changes resources the engineer did not select: " + ", ".join(unauthorized))
    if plan_drift_hash != payload.get("expected_drift_hash"):
        problems.append("drift hash")
    if str(plan_lineage) != payload.get("expected_lineage") or str(plan_serial) != payload.get("expected_serial"):
        problems.append("state lineage or serial")
    if not _COMMIT.fullmatch(str(plan_commit)):
        problems.append("commit")
    return problems
