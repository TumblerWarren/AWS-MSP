"""Normalize scan evidence before it enters finding storage or review."""

import json
import re
from dataclasses import replace
from typing import Any

from msp_policy import ChangeSet, redact_changeset, redact_plan, terraform_plan_to_changeset
from msp_policy.redact import REDACTED

_CHANGE_KEYS = {
    "actions", "before", "after", "before_sensitive", "after_sensitive", "after_unknown",
    "replace_paths", "importing",
}
_RESOURCE_KEYS = {
    "address", "previous_address", "module_address", "mode", "type", "name", "index",
    "provider_name", "action_reason", "deposed",
}


def _sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def normalize_legacy_evidence(raw: dict, *, trusted_runner: bool = False) -> dict:
    def change(payload: dict) -> dict:
        clean = {k: v for k, v in payload.items() if k in _CHANGE_KEYS}
        if isinstance(clean.get("importing"), dict):
            clean["importing"] = {
                k: v for k, v in clean["importing"].items() if k in {"id", "unknown"}
            }
        if trusted_runner and _sha256(payload.get("msp_sensitive_digest")):
            clean["msp_sensitive_digest"] = payload["msp_sensitive_digest"]
        return clean

    plan = {k: v for k, v in raw.items() if k in {
        "format_version", "terraform_version", "applyable", "complete", "errored", "timestamp",
    }}
    for key in ("resource_drift", "resource_changes"):
        plan[key] = [
            {**{k: v for k, v in row.items() if k in _RESOURCE_KEYS}, "change": change(row.get("change") or {})}
            for row in raw.get(key) or []
        ]
    if "output_changes" in raw:
        plan["output_changes"] = {name: change(row) for name, row in (raw["output_changes"] or {}).items()}
    plan["msp_redacted"] = trusted_runner and raw.get("msp_redacted") is True
    return redact_plan(plan)


def _mask_paths(value: Any, paths: tuple[tuple[str, ...], ...]) -> Any:
    if not paths:
        return value
    if () in paths:
        return REDACTED
    if isinstance(value, list):
        return [_mask_paths(child, tuple(p[1:] for p in paths if p[0] == str(i))) for i, child in enumerate(value)]
    if isinstance(value, dict):
        return {key: _mask_paths(child, tuple(p[1:] for p in paths if p[0] == key)) for key, child in value.items()}
    return value


def normalize_typed_evidence(raw: dict, *, trusted_runner: bool = False) -> ChangeSet:
    normalized = ChangeSet.from_dict(raw)
    engine_metadata = {}
    diverged = normalized.engine_metadata.get("git_template_diverged")
    if isinstance(diverged, bool):
        engine_metadata["git_template_diverged"] = diverged
    digests = normalized.engine_metadata.get("sensitive_digests_by_address")
    if trusted_runner and isinstance(digests, dict):
        engine_metadata["sensitive_digests_by_address"] = {
            address: [item for item in items if _sha256(item)]
            for address, items in digests.items()
            if isinstance(items, list)
        }
    resource_masks = {row.address: (row.before_sensitive_paths, row.after_sensitive_paths)
                      for row in normalized.resource_changes}
    drifts = []
    for row in normalized.drift_entries:
        before, after = resource_masks.get(row.address, ((), ())) if not trusted_runner else ((), ())
        changes = tuple(
            replace(diff, sensitive=True)
            if _relative_paths(diff.path_segments, before) or _relative_paths(diff.path_segments, after)
            else diff
            for diff in row.changes
        )
        drifts.append(replace(
            row, changes=changes if row.kind == "modified" else (),
            sensitive_digest=row.sensitive_digest if trusted_runner and _sha256(row.sensitive_digest) else None,
        ))
    normalized = replace(
        normalized,
        redacted=trusted_runner and normalized.redacted,
        engine_metadata=engine_metadata,
        drift_entries=tuple(drifts),
        resource_changes=tuple(replace(row, sensitive_digest=None)
                               if not trusted_runner or not _sha256(row.sensitive_digest) else row
                               for row in normalized.resource_changes),
        output_changes=tuple(replace(row, sensitive_digest=None)
                             if not trusted_runner or not _sha256(row.sensitive_digest) else row
                             for row in normalized.output_changes),
    )
    redacted = redact_changeset(normalized)
    return replace(redacted, resource_changes=tuple(
        replace(
            row,
            before=_mask_paths(row.before, row.before_sensitive_paths),
            after=_mask_paths(row.after, row.after_sensitive_paths),
            attr_diffs=tuple(
                replace(
                    diff,
                    before=_mask_paths(diff.before, _relative_paths(diff.path_segments, row.before_sensitive_paths)),
                    after=_mask_paths(diff.after, _relative_paths(diff.path_segments, row.after_sensitive_paths)),
                    added=() if _relative_paths(diff.path_segments, row.after_sensitive_paths) else diff.added,
                    removed=() if _relative_paths(diff.path_segments, row.before_sensitive_paths) else diff.removed,
                )
                for diff in row.attr_diffs
            ),
        )
        for row in redacted.resource_changes
    ))


def _relative_paths(prefix: tuple[str, ...], paths: tuple[tuple[str, ...], ...]) -> tuple[tuple[str, ...], ...]:
    if any(prefix[:len(path)] == path for path in paths):
        return ((),)
    return tuple(path[len(prefix):] for path in paths if path[:len(prefix)] == prefix)


def persisted_restore_evidence(finding) -> ChangeSet:
    raw = json.loads(finding.redacted_plan_json or "{}")
    if "unit" in raw and "completeness" in raw:
        return normalize_typed_evidence(raw, trusted_runner=True)
    return terraform_plan_to_changeset(normalize_legacy_evidence(raw, trusted_runner=True), mode="restore_plan")
