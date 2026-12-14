"""Canonical binding and state evidence shared by the trusted runner and backend."""

import hashlib
import json
import re
from dataclasses import asdict
from typing import Any

from ballast_policy import StateSnapshot

from .base import BoundUnit


REVIEW_CHANGED = "Reviewed binding or state changed. Sync a fresh scan and review again."
DIGEST_ENGINES = {"terragrunt", "cloudformation", "sam", "cdk", "pulumi"}


def binding_identity(unit: BoundUnit) -> dict[str, Any]:
    binding = json.dumps(asdict(unit), sort_keys=True, separators=(",", ":"))
    return {
        "target_id": unit.target_id,
        "binding_hash": hashlib.sha256(binding.encode()).hexdigest(),
        "engine": unit.identity.engine,
        "workspace": unit.identity.workspace,
        "state_locator": unit.identity.state_id,
    }


def binding_field_digests(unit: BoundUnit) -> dict[str, str]:
    """Per-field digests of the binding, so a hash mismatch can name the fields that differ."""
    fields: dict[str, str] = {}
    for key, value in asdict(unit).items():
        parts = value.items() if key in ("identity", "engine_config") and isinstance(value, dict) else [("", value)]
        for sub, item in parts:
            text = json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)
            fields[f"{key}.{sub}" if sub else key] = hashlib.sha256(text.encode()).hexdigest()[:16]
    return fields


def binding_differences(unit: BoundUnit, scanned: Any) -> list[str]:
    """Binding fields whose value changed since a scan reported ``scanned`` digests."""
    if not isinstance(scanned, dict):
        return []
    current = binding_field_digests(unit)
    return sorted(key for key in current.keys() | scanned.keys() if current.get(key) != scanned.get(key))


def review_mismatch(unit: BoundUnit, reviewed: Any) -> str:
    """Explain why ``require_reviewed_binding`` rejects ``reviewed``. Empty when it is accepted."""
    if not isinstance(reviewed, dict):
        return "the scan carries no review identity"
    expected = binding_identity(unit)
    for key in ("target_id", "engine", "workspace", "state_locator"):
        if reviewed.get(key) != expected[key]:
            return f"{key} is {expected[key]!r} now but the scan used {reviewed.get(key)!r}"
    if reviewed.get("binding_hash") != expected["binding_hash"]:
        return "the target binding changed after the scan was dispatched"
    try:
        require_reviewed_binding(unit, reviewed)
    except ValueError:
        return "the scan's state evidence is incomplete"
    return ""


def state_identity(state: StateSnapshot) -> dict[str, Any]:
    return {"lineage": state.lineage, "serial": state.serial, "digest": state.state_digest}


def require_reviewed_binding(unit: BoundUnit, reviewed: Any) -> dict[str, Any]:
    expected = binding_identity(unit)
    state = reviewed.get("state") if isinstance(reviewed, dict) else None
    if (not isinstance(reviewed, dict) or not all(expected.values())
            or any(reviewed.get(key) != val for key, val in expected.items())
            or not isinstance(state, dict) or set(state) != {"lineage", "serial", "digest"}
            or not isinstance(state["lineage"], str) or not state["lineage"].strip()
            or not (type(state["serial"]) is int or isinstance(state["serial"], str) and state["serial"].strip())
            or unit.identity.engine in DIGEST_ENGINES
            and not re.fullmatch(r"[a-f0-9]{64}", str(state["digest"] or ""))):
        raise ValueError(REVIEW_CHANGED)
    return state


def require_reviewed_state(reviewed: dict[str, Any], live: StateSnapshot) -> None:
    if reviewed != state_identity(live):
        raise ValueError(REVIEW_CHANGED)
