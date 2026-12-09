"""Plan redaction: nothing sensitive may leave CI or reach an AI agent."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any

from .plan import UNORDERED_SET_ATTRIBUTES, canonical_ordered

REDACTED = "(sensitive)"
_NO_SENSITIVE = object()

SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|private_key|access_key|credential|user_data|connection_string)",
    re.IGNORECASE,
)

# Only these top-level plan keys survive redaction. prior_state, planned_values,
# configuration and variables are dropped entirely (they can carry raw values).
KEPT_KEYS = (
    "format_version",
    "terraform_version",
    "resource_drift",
    "resource_changes",
    "relevant_attributes",
    "output_changes",
    "applyable",
    "complete",
    "errored",
    "timestamp",
)


def _apply_mask(value: Any, mask: Any) -> Any:
    if mask is True:
        return None if value is None else REDACTED
    if isinstance(value, dict) and isinstance(mask, dict):
        return {k: _apply_mask(v, mask.get(k, False)) for k, v in value.items()}
    if isinstance(value, list) and isinstance(mask, list):
        return [_apply_mask(v, mask[i] if i < len(mask) else False) for i, v in enumerate(value)]
    return value


def _scrub_json_string(raw: str) -> str:
    stripped = raw.strip()
    if not (stripped.startswith("{") or stripped.startswith("[")):
        return raw
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return raw
    if not isinstance(parsed, (dict, list)):
        return raw
    scrubbed = _scrub_keys(parsed)
    return json.dumps(scrubbed, separators=(",", ":"))


def _is_sensitive_env_pair(value: dict[str, Any]) -> bool:
    return (
        "name" in value
        and "value" in value
        and bool(SENSITIVE_KEY_RE.search(str(value.get("name") or "")))
        and value.get("value") not in (None, "", [], {})
        and not isinstance(value.get("value"), bool)
    )


def _is_sensitive_key(key: Any, val: Any) -> bool:
    return (
        bool(SENSITIVE_KEY_RE.search(str(key)))
        and not isinstance(val, bool)
        and val not in (None, "", [], {})
        and not str(key).endswith(("_arn", "_on_change"))
        and not str(key).startswith("manage_")
    )


def _scrub_keys(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        is_env_pair = _is_sensitive_env_pair(value)
        for k, v in value.items():
            if is_env_pair and k == "value":
                out[k] = REDACTED
            elif _is_sensitive_key(k, v):
                out[k] = REDACTED
            else:
                out[k] = _scrub_keys(v)
        return out
    if isinstance(value, list):
        return [_scrub_keys(v) for v in value]
    if isinstance(value, str):
        return _scrub_json_string(value)
    return value


def _extract_sensitive_values(value: Any, mask: Any, attr_name: str = "") -> Any:
    """Extract canonicalized sensitive values without emitting them in clear."""
    if mask is True:
        return _NO_SENSITIVE if value is None else canonical_ordered(value, attr_name)
    if isinstance(value, dict):
        sens: dict[str, Any] = {}
        is_env_pair = _is_sensitive_env_pair(value)
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            child_mask = mask.get(k, False) if isinstance(mask, dict) else False
            if child_mask is True:
                sub = _NO_SENSITIVE if v is None else canonical_ordered(v, str(k))
            elif is_env_pair and k == "value":
                sub = canonical_ordered(v, str(k))
            elif _is_sensitive_key(k, v):
                sub = canonical_ordered(v, str(k))
            else:
                sub = _extract_sensitive_values(v, child_mask, str(k))
            if sub is not _NO_SENSITIVE:
                sens[str(k)] = sub
        return sens if sens else _NO_SENSITIVE
    if isinstance(value, list):
        if attr_name in UNORDERED_SET_ATTRIBUTES:
            items: list[Any] = []
            for idx, item in enumerate(value):
                child_mask = mask[idx] if isinstance(mask, list) and idx < len(mask) else False
                sub = _extract_sensitive_values(item, child_mask, attr_name)
                if sub is not _NO_SENSITIVE:
                    items.append(sub)
            return canonical_ordered(items, attr_name) if items else _NO_SENSITIVE
        indexed: dict[str, Any] = {}
        for idx, item in enumerate(value):
            child_mask = mask[idx] if isinstance(mask, list) and idx < len(mask) else False
            sub = _extract_sensitive_values(item, child_mask, attr_name)
            if sub is not _NO_SENSITIVE:
                indexed[str(idx)] = sub
        return indexed if indexed else _NO_SENSITIVE
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                return _NO_SENSITIVE
            if isinstance(parsed, (dict, list)):
                return _extract_sensitive_values(parsed, False, attr_name)
    return _NO_SENSITIVE


def change_sensitive_digest(change: dict[str, Any]) -> str | None:
    """Compute a SHA-256 digest over canonical sensitive before/after values in a plan change.

    Returns None when the change contains no sensitive/masked values.
    """
    payload: dict[str, Any] = {}
    for side in ("before", "after"):
        if side in change:
            extracted = _extract_sensitive_values(change.get(side), change.get(f"{side}_sensitive", False))
            if extracted is not _NO_SENSITIVE:
                payload[side] = extracted
    if not payload:
        return None
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _redact_change(change: dict[str, Any], *, already_redacted: bool = False) -> dict[str, Any]:
    raw_change = change
    digest = change.get("msp_sensitive_digest") if already_redacted else change_sensitive_digest(raw_change)
    change = dict(change)
    for side in ("before", "after"):
        if side in change:
            masked = _apply_mask(change.get(side), change.get(f"{side}_sensitive", False))
            change[side] = _scrub_keys(masked)
    if digest:
        change["msp_sensitive_digest"] = digest
    return change


def redact_plan(plan: dict[str, Any]) -> dict[str, Any]:
    already_redacted = bool(plan.get("msp_redacted"))
    plan = copy.deepcopy(plan)
    out: dict[str, Any] = {k: plan[k] for k in KEPT_KEYS if k in plan}
    for key in ("resource_drift", "resource_changes"):
        out[key] = [
            {**entry, "change": _redact_change(entry.get("change") or {}, already_redacted=already_redacted)}
            for entry in out.get(key) or []
        ]
    if "output_changes" in out:
        out["output_changes"] = {
            name: _redact_change(ch, already_redacted=already_redacted)
            for name, ch in (out["output_changes"] or {}).items()
        }
    out["msp_redacted"] = True
    return out


def contains_unredacted_secret(obj: Any, needles: list[str]) -> bool:
    """Test helper: True if any raw needle value appears anywhere in obj."""
    if isinstance(obj, dict):
        return any(contains_unredacted_secret(v, needles) for v in obj.values())
    if isinstance(obj, list):
        return any(contains_unredacted_secret(v, needles) for v in obj)
    return isinstance(obj, str) and any(n in obj for n in needles)
