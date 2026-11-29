"""Attribute-scoped comparison for adopting live values into Terraform."""

from __future__ import annotations

import json
import re
from typing import Any, Iterator

from .plan import canonical_ordered
from .redact import REDACTED

Path = tuple[str, ...]
MISSING = object()
_INSTANCE_INDEX = re.compile(r'\[(?:\d+|"(?:[^"\\]|\\.)*")\]')


def json_collection(value: Any) -> Any:
    """Decode structured JSON while preserving ordinary string values."""
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            return json.loads(value)
        except ValueError:
            pass
    return value


def equivalent(left: Any, right: Any, path: Path = ()) -> bool:
    if left is MISSING or right is MISSING:
        return left is right
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        key = path[-1] if path else ""
        return json.dumps(canonical_ordered(left, key), sort_keys=True) == json.dumps(
            canonical_ordered(right, key), sort_keys=True
        )
    return type(left) is type(right) and left == right


def evidence_equivalent(left: Any, right: Any, path: Path) -> bool:
    """Compare values across the evidence redactor's JSON-string formatting."""
    if isinstance(left, str) and isinstance(right, str):
        return equivalent(json_collection(left), json_collection(right), path)
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            evidence_equivalent(left[key], right[key], (*path, key)) for key in left
        )
    if isinstance(left, list) and isinstance(right, list):
        key = path[-1] if path else ""
        return len(left) == len(right) and all(
            evidence_equivalent(a, b, path)
            for a, b in zip(canonical_ordered(left, key), canonical_ordered(right, key))
        )
    return equivalent(left, right, path)


def leaves(before: Any, after: Any, path: Path = ()) -> Iterator[Path]:
    # Compare map keys literally. Lists are atomic, including provider sets.
    if path in (("tags",), ("tags_all",)):
        before = {} if before is MISSING or before is None else before
        after = {} if after is MISSING or after is None else after
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            yield from leaves(before.get(key, MISSING), after.get(key, MISSING), (*path, key))
    elif not equivalent(before, after, path):
        yield path


def at(value: Any, path: Path) -> Any:
    for part in path:
        value = value.get(part, MISSING) if isinstance(value, dict) else MISSING
    return value


def evidence_value(value: Any, path: Path) -> Any:
    result = at(value, path)
    return None if result is MISSING else result


def known(value: Any) -> bool:
    value = json_collection(value)
    if isinstance(value, dict):
        return all(known(item) for item in value.values())
    if isinstance(value, list):
        return all(known(item) for item in value)
    return value != REDACTED


def unknown_at(mask: Any, path: Path) -> bool:
    if mask is True:
        return True
    if path:
        return isinstance(mask, dict) and unknown_at(mask.get(path[0]), path[1:])
    if isinstance(mask, (dict, list)):
        return any(unknown_at(item, ()) for item in (mask.values() if isinstance(mask, dict) else mask))
    return False


def marked_paths(mask: Any, path: Path = ()) -> Iterator[Path]:
    if mask is True:
        yield path
    elif isinstance(mask, dict):
        for key, value in mask.items():
            yield from marked_paths(value, (*path, key))
    elif isinstance(mask, list):
        for idx, value in enumerate(mask):
            yield from marked_paths(value, (*path, str(idx)))


def path_label(address: str, path: Path) -> str:
    return address + "".join("[" + json.dumps(part, ensure_ascii=False) + "]" for part in path)


def configured_attributes(plan: dict, address: str) -> dict | None:
    """Return the configured expressions for an instance's resource declaration."""
    parts = _INSTANCE_INDEX.sub("", address).split(".")
    module = (plan.get("configuration") or {}).get("root_module") or {}
    while len(parts) > 2 and parts[0] == "module":
        call = (module.get("module_calls") or {}).get(parts[1]) or {}
        module = call.get("module") or {}
        parts = parts[2:]
    resource = next(
        (entry for entry in module.get("resources") or [] if entry.get("address") == ".".join(parts)),
        None,
    )
    return (resource.get("expressions") or {}) if resource else None


def adoption_findings(plan: dict, baseline: dict, intent: list[dict]) -> dict[str, list[str]]:
    """Report scope failures without including potentially sensitive plan values."""
    results: dict[str, list[str]] = {"ADOPTION_EVIDENCE": [], "ADOPTION_OUTCOME": [], "ADOPTION_SCOPE": []}

    def entries(document: dict) -> dict:
        return {
            (entry["address"], entry.get("deposed") or ""): entry
            for entry in document.get("resource_changes") or []
            if entry.get("mode", "managed") == "managed"
        }

    base, head = entries(baseline), entries(plan)
    drift = {
        (entry["address"], entry.get("deposed") or ""): entry
        for entry in baseline.get("resource_drift") or []
        if entry.get("mode", "managed") == "managed"
    }
    approved: dict[tuple[str, str], dict[Path, dict]] = {}
    for item in intent:
        key = (item["address"], "")
        path = tuple(item["path"])
        approved.setdefault(key, {})[path] = item

    for key in sorted(base.keys() | head.keys() | approved.keys()):
        address, _ = key
        left_entry, right_entry = base.get(key, {}), head.get(key, {})
        left, right = left_entry.get("change", {}), right_entry.get("change", {})
        selected = approved.get(key, {})
        if not selected and left_entry == right_entry:
            continue
        left_actions, right_actions = left.get("actions"), right.get("actions")
        operation_changed = left_actions != right_actions
        harmless = {"no-op", "read"}
        if not left or not right:
            existing = left or right
            if selected:
                results["ADOPTION_EVIDENCE"].extend(path_label(address, path) for path in selected)
            elif set(existing.get("actions") or ()) - harmless or existing.get("importing") or (
                (left_entry or right_entry).get("previous_address")
            ):
                results["ADOPTION_SCOPE"].append(address)
            continue
        replace_paths = [tuple(str(part) for part in path) for path in left.get("replace_paths") or ()]
        clears_replacement = (
            left_actions in (["delete", "create"], ["create", "delete"])
            and right_actions == ["no-op"]
            and left_entry.get("action_reason") in (None, "replace_because_cannot_update")
            and not right_entry.get("action_reason")
            and not right.get("replace_paths")
            and bool(replace_paths)
            and all(path and any(path[:len(allowed)] == allowed for allowed in selected) for path in replace_paths)
        )
        clears_update = bool(selected) and left_actions == ["update"] and right_actions == ["no-op"]
        base_config = configured_attributes(baseline, address) if clears_update or clears_replacement else None
        head_config = configured_attributes(plan, address) if clears_update or clears_replacement else None

        def retains_live_value(path: Path) -> bool:
            """A cleared operation can leave a previously unknown field at its refreshed value."""
            live = at(left.get("before"), path)
            return (
                (clears_update or clears_replacement)
                and bool(path)
                and base_config is not None and path[0] not in base_config
                and head_config is not None and path[0] not in head_config
                and live is not MISSING
                and unknown_at(left.get("after_unknown"), path)
                and at(left.get("after"), path) in (MISSING, None)
                and not unknown_at(right.get("after_unknown"), path)
                and equivalent(live, at(right.get("after"), path), path)
            )

        extra_fields = {"before", "after", "after_unknown", "actions", "before_sensitive", "after_sensitive"}
        entry_fields = ("type", "previous_address", "provider_name")
        if clears_replacement:
            extra_fields.add("replace_paths")
        else:
            entry_fields += ("action_reason",)
        left_metadata = {k: v for k, v in left.items() if k not in extra_fields}
        right_metadata = {k: v for k, v in right.items() if k not in extra_fields}
        if left_metadata != right_metadata or any(
            left_entry.get(field) != right_entry.get(field)
            for field in entry_fields
        ) or (operation_changed and not (clears_update or clears_replacement)):
            results["ADOPTION_SCOPE"].append(address)

        for path in leaves(left.get("before"), right.get("before")):
            results["ADOPTION_EVIDENCE"].append(path_label(address, path))
        for name in ("after_unknown", "before_sensitive", "after_sensitive"):
            altered_masks = set(marked_paths(left.get(name))) ^ set(marked_paths(right.get(name)))
            results["ADOPTION_SCOPE"].extend(
                path_label(address, path) for path in altered_masks
                if name != "after_unknown" or not retains_live_value(path)
            )
        for path in leaves(left.get("after"), right.get("after")):
            allowed = path in selected
            # An inherited effective tag can require one explicit per-resource tag.
            if len(path) == 2 and path[0] == "tags" and not allowed:
                effective_tag = selected.get(("tags_all", path[1]))
                allowed = effective_tag is not None and equivalent(
                    evidence_value(right.get("after"), path), effective_tag["live"], path
                ) and not unknown_at(right.get("after_unknown"), path)
            if not allowed and not retains_live_value(path):
                results["ADOPTION_SCOPE"].append(path_label(address, path))

        observed = drift.get(key, {}).get("change", {})
        for path, item in selected.items():
            label = path_label(address, path)
            approved_live = item["live"]
            approved_intended = item["intended"]
            live = evidence_value(left.get("before"), path)
            intended = evidence_value(left.get("after"), path)
            if (
                (left_actions != ["update"] and not clears_replacement)
                or not evidence_equivalent(evidence_value(observed.get("before"), path), approved_intended, path)
                or not evidence_equivalent(evidence_value(observed.get("after"), path), approved_live, path)
                or not evidence_equivalent(live, approved_live, path)
                or not evidence_equivalent(intended, approved_intended, path)
                or equivalent(live, intended, path)
                or unknown_at(left.get("after_unknown"), path)
                or unknown_at(left.get("after_sensitive"), path)
                or unknown_at(left.get("before_sensitive"), path)
            ):
                results["ADOPTION_EVIDENCE"].append(label)
            candidate = evidence_value(right.get("after"), path)
            matches_live = equivalent(candidate, live, path) or (
                right_actions == ["no-op"] and evidence_equivalent(candidate, live, path)
            )
            if not matches_live or unknown_at(right.get("after_unknown"), path):
                results["ADOPTION_OUTCOME"].append(label)

    for name in sorted(set(baseline.get("output_changes") or {}) | set(plan.get("output_changes") or {})):
        if (baseline.get("output_changes") or {}).get(name) != (plan.get("output_changes") or {}).get(name):
            results["ADOPTION_SCOPE"].append(path_label("output", (name,)))
    return results
