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


def _paths_to_mask(paths: tuple[tuple[str, ...], ...]) -> Any:
    if not paths:
        return False
    if () in paths:
        return True
    root: dict[str, Any] = {}
    for p in paths:
        cur = root
        for idx, seg in enumerate(p):
            if idx == len(p) - 1:
                cur[seg] = True
            else:
                if not isinstance(cur.get(seg), dict):
                    cur[seg] = {}
                cur = cur[seg]
    return root


def redact_changeset(cs: Any) -> Any:
    """Redact sensitive attributes, JSON-encoded secrets, and config provenance from a ChangeSet."""
    from dataclasses import replace

    from .changeset import AttrChange, ChangeSet, DriftEntry, OutputChange, ResourceChange, _equal

    if not isinstance(cs, ChangeSet):
        raise TypeError(f"Expected ChangeSet, got {type(cs).__name__}")

    def _redact_side(val: Any, sens_paths: tuple[tuple[str, ...], ...]) -> Any:
        masked = _apply_mask(copy.deepcopy(val), _paths_to_mask(sens_paths))
        return _scrub_keys(masked)

    def _compute_digest(before: Any, after: Any, b_paths: tuple[tuple[str, ...], ...], a_paths: tuple[tuple[str, ...], ...], existing: str | None) -> str | None:
        if cs.redacted and existing:
            return existing
        return change_sensitive_digest(
            {
                "before": before,
                "after": after,
                "before_sensitive": _paths_to_mask(b_paths),
                "after_sensitive": _paths_to_mask(a_paths),
            }
        )

    def _redact_attr(d: AttrChange, b_paths: tuple[tuple[str, ...], ...], a_paths: tuple[tuple[str, ...], ...]) -> AttrChange:
        b_mask = True if d.sensitive else _paths_to_mask(tuple(p[len(d.path_segments):] for p in b_paths if p[:len(d.path_segments)] == d.path_segments or d.path_segments[:len(p)] == p))
        a_mask = True if d.sensitive else _paths_to_mask(tuple(p[len(d.path_segments):] for p in a_paths if p[:len(d.path_segments)] == d.path_segments or d.path_segments[:len(p)] == p))
        b_red = _scrub_keys(_apply_mask(copy.deepcopy(d.before), b_mask))
        a_red = _scrub_keys(_apply_mask(copy.deepcopy(d.after), a_mask))
        added_red = tuple(_scrub_keys(_apply_mask(copy.deepcopy(x), a_mask)) for x in d.added)
        removed_red = tuple(_scrub_keys(_apply_mask(copy.deepcopy(x), b_mask)) for x in d.removed)
        return replace(d, before=b_red, after=a_red, added=added_red, removed=removed_red)

    new_rcs: list[ResourceChange] = []
    for rc in cs.resource_changes:
        s_dig = _compute_digest(rc.before, rc.after, rc.before_sensitive_paths, rc.after_sensitive_paths, rc.sensitive_digest)
        new_diffs = tuple(_redact_attr(d, rc.before_sensitive_paths, rc.after_sensitive_paths) for d in rc.attr_diffs)
        new_rcs.append(
            replace(
                rc,
                before=_redact_side(rc.before, rc.before_sensitive_paths),
                after=_redact_side(rc.after, rc.after_sensitive_paths),
                attr_diffs=new_diffs,
                config_provenance=None,
                sensitive_digest=s_dig,
            )
        )

    sens_by_addr: dict[str, list[str]] = {
        str(k): list(v) for k, v in ((cs.engine_metadata or {}).get("sensitive_digests_by_address") or {}).items()
    }
    new_drifts: list[DriftEntry] = []
    for de in cs.drift_entries:
        if de.sensitive_digest:
            sens_by_addr.setdefault(de.address, [])
            if de.sensitive_digest not in sens_by_addr[de.address]:
                sens_by_addr[de.address].append(de.sensitive_digest)
        if de.kind == "deleted":
            new_drifts.append(de)
            continue
        red_changes: list[AttrChange] = []
        for c in de.changes:
            rc_c = _redact_attr(c, (), ())
            leaf = rc_c.path_segments[-1] if rc_c.path_segments else ""
            is_tag = len(rc_c.path_segments) >= 2 and rc_c.path_segments[0] in ("tags", "tags_all")
            unchanged = rc_c.before == rc_c.after if is_tag else _equal(rc_c.before, rc_c.after, leaf)
            if not unchanged:
                red_changes.append(rc_c)
        if red_changes:
            new_drifts.append(replace(de, changes=tuple(red_changes)))

    new_outs: list[OutputChange] = []
    for oc in cs.output_changes:
        o_dig = oc.sensitive_digest if (cs.redacted and oc.sensitive_digest) else change_sensitive_digest(
            {
                "before": oc.before,
                "after": oc.after,
                "before_sensitive": oc.sensitive,
                "after_sensitive": oc.sensitive,
            }
        )
        b_out = _scrub_keys(_apply_mask(copy.deepcopy(oc.before), oc.sensitive))
        a_out = _scrub_keys(_apply_mask(copy.deepcopy(oc.after), oc.sensitive))
        new_outs.append(replace(oc, before=b_out, after=a_out, sensitive_digest=o_dig))

    new_meta = dict(cs.engine_metadata or {})
    if sens_by_addr:
        new_meta["sensitive_digests_by_address"] = {
            addr: sorted(set(digs)) for addr, digs in sens_by_addr.items()
        }

    return replace(
        cs,
        resource_changes=tuple(new_rcs),
        drift_entries=tuple(new_drifts),
        output_changes=tuple(new_outs),
        redacted=True,
        engine_metadata=new_meta,
    )


def contains_unredacted_secret(obj: Any, needles: list[str]) -> bool:
    """Test helper: True if any raw needle value appears anywhere in obj."""
    from dataclasses import is_dataclass

    if is_dataclass(obj) and not isinstance(obj, type):
        obj = obj.to_dict() if hasattr(obj, "to_dict") else vars(obj)
    if isinstance(obj, dict):
        return any(contains_unredacted_secret(v, needles) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(contains_unredacted_secret(v, needles) for v in obj)
    return isinstance(obj, str) and any(n in obj for n in needles)
