"""Normalize ``pulumi refresh|preview --json`` documents into engine-neutral ChangeSets.

Pulumi masks secrets as ``[secret]`` (or an encrypted signature object in checkpoints) and
renders values that are unknown until apply as a fixed sentinel string. Both are tracked as
sensitive and unknown paths so ``redact_changeset`` and the policy gate can see them.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Iterable

from ballast_policy.changeset import (
    AttrChange,
    ChangeSet,
    Completeness,
    DriftEntry,
    OutputChange,
    ResourceChange,
    StateSnapshot,
    UnitIdentity,
    attribute_changes_segmented,
)
from ballast_policy.resource_types import to_canonical_type
from ballast_policy.risk import is_self_tamper_resource

UNKNOWN_VALUE = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"
SECRET_SIGNATURE = "4dabf18193072939515e22adb298388d"
SECRET_PLACEHOLDER = "[secret]"
STACK_TYPE = "pulumi:pulumi:Stack"

_REPLACEMENT_OPS = {"replace", "create-replacement", "delete-replaced", "read-replacement", "import-replacement"}
_IGNORED_OPS = {"same", "read"}
_DRIFT_OPS = {"refresh", "update", "delete", "same", "read"}
_SIMPLE_ACTIONS = {"create": ("create",), "update": ("update",), "delete": ("delete",), "import": ("import",)}
_PATH_TOKEN = re.compile(r'\[(\d+)\]|\["((?:[^"\\]|\\.)*)"\]|\.?([^.\[\]"]+)')


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_document(raw: bytes | str) -> dict[str, Any]:
    """Parse CLI JSON. Anything that is not a Pulumi preview/refresh digest is rejected."""
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("Pulumi returned unreadable JSON output") from exc
    if not isinstance(doc, dict) or not ({"steps", "changeSummary", "duration"} & doc.keys()):
        raise ValueError("Pulumi returned an unexpected JSON document")
    steps = doc.get("steps", [])
    if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
        raise ValueError("Pulumi returned malformed steps")
    return doc


def parse_path(path: str) -> tuple[str, ...]:
    """Split a Pulumi property path such as ``ingress[0].cidrBlocks["a.b"]`` into segments."""
    segments: list[str] = []
    for match in _PATH_TOKEN.finditer(path or ""):
        index, quoted, plain = match.groups()
        if index is not None:
            segments.append(index)
        elif quoted is not None:
            segments.append(quoted.replace('\\"', '"').replace("\\\\", "\\"))
        else:
            segments.append(plain)
    return tuple(segments)


def is_secret(value: Any) -> bool:
    return value == SECRET_PLACEHOLDER or (isinstance(value, dict) and SECRET_SIGNATURE in value)


def _marked(value: Any, predicate, path: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    if predicate(value):
        return [path]
    out: list[tuple[str, ...]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            out.extend(_marked(child, predicate, (*path, str(key))))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            out.extend(_marked(child, predicate, (*path, str(index))))
    return out


def _lookup(value: Any, path: tuple[str, ...]) -> Any:
    for part in path:
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def properties(state: dict[str, Any] | None, *, prefer: str) -> dict[str, Any] | None:
    """Merge inputs and outputs. ``prefer='outputs'`` favors live values, ``'inputs'`` desired ones."""
    if not isinstance(state, dict):
        return None
    inputs = state.get("inputs") if isinstance(state.get("inputs"), dict) else {}
    outputs = state.get("outputs") if isinstance(state.get("outputs"), dict) else {}
    return {**inputs, **outputs} if prefer == "outputs" else {**outputs, **inputs}


def normalized_properties(props: Any) -> Any:
    """Properties with every secret replaced by a constant so digests never depend on ciphertext."""
    if is_secret(props):
        return SECRET_PLACEHOLDER
    if isinstance(props, dict):
        return {str(k): normalized_properties(v) for k, v in sorted(props.items())}
    if isinstance(props, list):
        return [normalized_properties(v) for v in props]
    return props


def properties_digest(props: Any) -> str:
    blob = json.dumps(normalized_properties(props), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def _urn_parts(urn: str) -> tuple[str, str]:
    parts = urn.split("::")
    kind = parts[2].rsplit("$", 1)[-1] if len(parts) >= 4 else ""
    return kind, parts[-1] if len(parts) >= 4 else urn


def _identity(step: dict[str, Any], old: dict | None, new: dict | None) -> tuple[str, str, str]:
    urn = str(step.get("urn") or (new or old or {}).get("urn") or "")
    kind, name = _urn_parts(urn)
    return urn, str((new or {}).get("type") or (old or {}).get("type") or kind), name


def _paths(raw: Any) -> tuple[tuple[str, ...], ...]:
    return tuple(parse_path(item) for item in (raw or []) if isinstance(item, str) and item)


def _diff_attrs(rtype, ctype, before, after, step, *, replace_paths=()):
    before_secret = tuple(_marked(before, is_secret)) if before is not None else ()
    after_secret = tuple(_marked(after, is_secret)) if after is not None else ()
    unknown = tuple(_marked(after, lambda value: value == UNKNOWN_VALUE)) if after is not None else ()
    diffs = list(attribute_changes_segmented(
        ctype, before, after, resource_type=rtype, before_sensitive_paths=before_secret,
        after_sensitive_paths=after_secret, after_unknown_paths=unknown, replace_paths=replace_paths,
    ))
    covered = {d.path_segments for d in diffs}
    detailed = step.get("detailedDiff") if isinstance(step.get("detailedDiff"), dict) else {}
    for raw_path, info in sorted(detailed.items()):
        path = parse_path(raw_path)
        kind = str((info or {}).get("kind", "")) if isinstance(info, dict) else ""
        if not path or any(c[: len(path)] == path or path[: len(c)] == c for c in covered):
            continue
        old, new = _lookup(before, path), _lookup(after, path)
        diffs.append(AttrChange(path, old, new, sensitive=is_secret(old) or is_secret(new),
                                unknown_after=new == UNKNOWN_VALUE, causes_replacement=kind.endswith("-replace")))
    return tuple(diffs), before_secret, after_secret, unknown


def _document_errors(doc: dict[str, Any]) -> list[str]:
    diagnostics = doc.get("diagnostics")
    count = sum(1 for d in diagnostics or [] if isinstance(d, dict) and d.get("severity") == "error")
    return [f"Pulumi reported {count} error diagnostic(s)"] if count else []


def _group_by_urn(steps: Iterable[dict[str, Any]]) -> dict[str, list[tuple[int, dict[str, Any]]]]:
    grouped: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for index, step in enumerate(steps):
        urn = step.get("urn")
        grouped.setdefault(urn if isinstance(urn, str) and urn else f"<unnamed-{index}>", []).append((index, step))
    return grouped


def _drift_entry(step, engine: str) -> DriftEntry | None:
    old, new = step.get("oldState"), step.get("newState")
    old = old if isinstance(old, dict) else None
    new = new if isinstance(new, dict) else None
    op = step.get("op")
    urn, rtype, name = _identity(step, old, new)
    ctype = to_canonical_type(rtype, engine)
    parent = (new or old or {}).get("parent")
    native = (old or new or {}).get("id")
    native = native if isinstance(native, str) and native else None
    if op == "delete" or (new is None and old is not None and op in {"refresh", "update"}):
        return DriftEntry(urn, rtype, ctype, name, parent, "deleted", native)
    if op not in {"refresh", "update"} or old is None or new is None:
        return None
    before, after = properties(old, prefer="outputs"), properties(new, prefer="outputs")
    diffs, *_ = _diff_attrs(rtype, ctype, before, after, step)
    if not diffs:
        return None
    return DriftEntry(urn, rtype, ctype, name, parent, "modified", native, diffs)


def drift_entries(doc: dict[str, Any], engine: str = "pulumi") -> tuple[tuple[DriftEntry, ...], list[str]]:
    errors = _document_errors(doc)
    entries = []
    for step in doc.get("steps", []):
        op = step.get("op")
        if op not in _DRIFT_OPS:
            errors.append(f"Unsupported Pulumi refresh operation: {op}")
            continue
        if step.get("urn") and _urn_parts(step["urn"])[0] == STACK_TYPE:
            continue
        entry = _drift_entry(step, engine)
        if entry is not None:
            entries.append(entry)
    return tuple(sorted(entries, key=lambda e: e.address)), list(dict.fromkeys(errors))


def drift_changeset(doc: dict[str, Any], *, unit: UnitIdentity, state: StateSnapshot, mode: str = "drift",
                    version: str | None = None) -> ChangeSet:
    entries, errors = drift_entries(doc, unit.engine)
    ok = not errors
    return ChangeSet(
        unit, state, mode, _now(), Completeness(ok, False, not ok, error_messages=tuple(errors)),
        drift_entries=entries, engine_metadata={"pulumi_version": version, "change_summary": doc.get("changeSummary")},
    )


def _replacement(group):
    ops = [(index, step.get("op")) for index, step in group]
    names = {op for _, op in ops}
    if not (names & _REPLACEMENT_OPS or {"create", "delete"} <= names):
        return None
    if names - (_REPLACEMENT_OPS | {"create", "delete", "update", "same"}):
        return None
    first = {}
    for index, op in ops:
        first.setdefault(op, index)
    created = first.get("create-replacement", first.get("create"))
    deleted = first.get("delete-replaced", first.get("delete"))
    if created is not None and deleted is not None:
        return ("delete_before_create", ("delete", "create")) if deleted < created else (
            "create_before_destroy", ("create", "delete"))
    return "unknown", ("replace",)


def _states(group):
    old = new = None
    for _, step in group:
        if isinstance(step.get("oldState"), dict) and (old is None or step.get("op") in {"delete-replaced", "replace", "delete"}):
            old = step["oldState"]
        if isinstance(step.get("newState"), dict) and (new is None or step.get("op") in {"create-replacement", "replace", "create"}):
            new = step["newState"]
    return old, new


def _output_changes(stack_group) -> tuple[OutputChange, ...]:
    old, new = _states(stack_group)
    before = (old or {}).get("outputs") if isinstance((old or {}).get("outputs"), dict) else {}
    after = (new or {}).get("outputs") if isinstance((new or {}).get("outputs"), dict) else {}
    out = []
    for name in sorted(before.keys() | after.keys()):
        if before.get(name) == after.get(name) and name in before and name in after:
            continue
        actions = ("create",) if name not in before else ("delete",) if name not in after else ("update",)
        secret = is_secret(before.get(name)) or is_secret(after.get(name))
        out.append(OutputChange(name, actions, before.get(name), after.get(name), secret,
                                after.get(name) == UNKNOWN_VALUE))
    return tuple(out)


def preview_changeset(doc: dict[str, Any], *, unit: UnitIdentity, state: StateSnapshot, mode: str,
                      markers: Iterable[str] = (), targeted: bool = False,
                      version: str | None = None) -> ChangeSet:
    """Normalize ``pulumi preview --refresh --json`` into resource changes plus the refresh drift."""
    engine = unit.engine
    errors = _document_errors(doc)
    steps = doc.get("steps", [])
    refresh_steps = [s for s in steps if s.get("op") == "refresh"]
    refreshed, drift_errors = drift_entries({"steps": refresh_steps}, engine)
    errors.extend(drift_errors)
    restore = mode == "restore_plan"
    changes: list[ResourceChange] = []
    outputs: tuple[OutputChange, ...] = ()
    unknown_on_restore: list[str] = []
    protected = tuple(m.lower() for m in markers if m)
    self_tamper: list[str] = []

    planned = [s for s in steps if s.get("op") != "refresh"]
    for urn, group in sorted(_group_by_urn(planned).items()):
        ops = {step.get("op") for _, step in group}
        if _urn_parts(urn)[0] == STACK_TYPE:
            outputs = _output_changes(group)
            continue
        if ops <= _IGNORED_OPS:
            continue
        old, new = _states(group)
        _, rtype, name = _identity(group[0][1], old, new)
        ctype = to_canonical_type(rtype, engine)
        reason = _replacement(group)
        retain = bool((old or {}).get("retainOnDelete"))
        replace_reasons: tuple[str, ...] = ()
        replace_paths: tuple[tuple[str, ...], ...] = ()
        order = None
        certainty = "none"
        if reason is not None:
            order, actions = reason
            certainty = "always"
            raw = [r for _, s in group for r in (s.get("replaceReasons") or []) if isinstance(r, str)]
            replace_paths = _paths(raw)
            replace_reasons = tuple(dict.fromkeys(".".join(p) for p in replace_paths))
        elif len(ops - _IGNORED_OPS) == 1 and next(iter(ops - _IGNORED_OPS)) in _SIMPLE_ACTIONS:
            actions = _SIMPLE_ACTIONS[next(iter(ops - _IGNORED_OPS))]
            if actions == ("delete",) and retain:
                actions = ("forget",)
        else:
            errors.append(f"Unsupported Pulumi step combination: {urn}")
            continue
        before = properties(old, prefer="outputs")
        after = properties(new, prefer="inputs")
        detail = next((s for _, s in reversed(group) if s.get("detailedDiff")), group[-1][1])
        # A preview update step lists only planned properties in newState. Output-only values of the
        # refreshed oldState (id, arn, ownerId, provider defaults) are not changes, so compare like for like.
        compared = before
        if actions == ("update",) and isinstance(before, dict) and isinstance(after, dict):
            detailed_roots = {str(p).split(".")[0].split("[")[0] for p in (detail.get("detailedDiff") or {})}
            compared = {k: v for k, v in before.items() if k in after or k in detailed_roots}
        diffs, before_secret, after_secret, unknown = _diff_attrs(
            rtype, ctype, compared, after, detail, replace_paths=replace_paths)
        provider_id = (old or new or {}).get("id")
        change = ResourceChange(
            urn, rtype, ctype, name, actions, scope_path=(new or old or {}).get("parent"),
            provider_native_id=provider_id if isinstance(provider_id, str) and provider_id else None,
            replacement_certainty=certainty, replacement_order=order, replacement_reasons=replace_reasons,
            importing_id=str(new["id"]) if "import" in actions and isinstance(new, dict) and new.get("id") else None,
            importing_unknown="import" in actions and not (isinstance(new, dict) and new.get("id")),
            before=before, after=after, attr_diffs=diffs, before_sensitive_paths=before_secret,
            after_sensitive_paths=after_secret, after_unknown_paths=unknown, replace_paths=replace_paths,
        )
        if protected and is_self_tamper_resource(change, protected_markers=protected):
            self_tamper.append(urn)
        if restore and unknown and not set(actions) <= {"delete", "forget"}:
            unknown_on_restore.append(urn)
        changes.append(change)

    restoring = {c.address: c for c in changes}
    drift = tuple(replace(e, restore_actions=restoring[e.address].actions if e.address in restoring else None)
                  for e in refreshed)
    errors = list(dict.fromkeys(errors))
    if unknown_on_restore:
        errors.append("Restore plan contains values that are unknown until apply: " + ", ".join(sorted(unknown_on_restore)))
    ok = not errors
    return ChangeSet(
        unit, state, mode, _now(),
        Completeness(ok and not targeted, ok, not ok, targeted=targeted, error_messages=tuple(errors)),
        resource_changes=tuple(changes), drift_entries=drift, output_changes=outputs,
        engine_metadata={"pulumi_version": version, "change_summary": doc.get("changeSummary"),
                         "self_tamper_addresses": self_tamper},
    )
