"""Terraform plan JSON parsing and attribute diffing.

Stdlib-only on purpose: this package is vendored into IaC repositories and runs
inside CI/CD as the deterministic policy gate.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Attributes that change on their own and must never be reported as drift.
VOLATILE_ATTRIBUTES: dict[str, frozenset[str]] = {
    "*": frozenset({"timeouts"}),
    "aws_db_instance": frozenset({"latest_restorable_time", "engine_version_actual", "replicas", "status"}),
    "aws_instance": frozenset({"instance_state"}),
}

# Provider schema attributes known to be unordered sets rather than ordered lists.
UNORDERED_SET_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "security_groups",
        "vpc_security_group_ids",
        "cidr_blocks",
        "ipv6_cidr_blocks",
        "ingress",
        "egress",
        "subnet_ids",
    }
)

RECOGNIZED_ACTION_TUPLES: frozenset[tuple[str, ...]] = frozenset(
    {
        ("no-op",),
        ("read",),
        ("create",),
        ("update",),
        ("delete",),
        ("delete", "create"),
        ("create", "delete"),
        ("forget",),
        ("create", "forget"),
    }
)

_EMPTY = (None, "", [], {})


def load_plan(path: str | Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def canonical(value: Any) -> Any:
    """Return an order-insensitive canonical form for evidence hashing."""
    if isinstance(value, dict):
        return {k: canonical(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        items = [canonical(v) for v in value]
        try:
            return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, default=str))
        except TypeError:  # pragma: no cover - defensive
            return items
    return value


def canonical_ordered(value: Any, attr_name: str = "") -> Any:
    """Canonicalize dicts while preserving list order unless attr_name is a known set."""
    if isinstance(value, dict):
        return {k: canonical_ordered(v, str(k)) for k, v in sorted(value.items())}
    if isinstance(value, list):
        items = [canonical_ordered(v, attr_name) for v in value]
        if attr_name in UNORDERED_SET_ATTRIBUTES:
            try:
                return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, default=str))
            except TypeError:  # pragma: no cover - defensive
                return items
        return items
    return value


def _is_empty(value: Any) -> bool:
    return any(value == e and type(value) is type(e) for e in _EMPTY if e is not None) or value is None


def _equal(a: Any, b: Any, attr_name: str = "") -> bool:
    if _is_empty(a) and _is_empty(b):
        return True
    return canonical_ordered(a, attr_name) == canonical_ordered(b, attr_name)


@dataclass(frozen=True)
class AttrChange:
    path: str
    before: Any
    after: Any
    added: list[Any] = field(default_factory=list)
    removed: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "before": self.before,
            "after": self.after,
            "added": self.added,
            "removed": self.removed,
        }

    def hash_dict(self) -> dict[str, Any]:
        leaf = self.path.split(".")[-1]
        return {
            "path": self.path,
            "before": canonical_ordered(self.before, leaf),
            "after": canonical_ordered(self.after, leaf),
        }


def _list_delta(before: list[Any] | None, after: list[Any] | None, attr_name: str = "") -> tuple[list[Any], list[Any]]:
    b = before or []
    a = after or []
    bk = [json.dumps(canonical_ordered(x, attr_name), sort_keys=True, default=str) for x in b]
    ak = [json.dumps(canonical_ordered(x, attr_name), sort_keys=True, default=str) for x in a]
    added = [x for x, k in zip(a, ak) if k not in bk]
    removed = [x for x, k in zip(b, bk) if k not in ak]
    return added, removed


def diff_values(before: Any, after: Any, path: str = "", attr_name: str = "") -> list[AttrChange]:
    if isinstance(before, dict) and isinstance(after, dict):
        out: list[AttrChange] = []
        for key in sorted(set(before) | set(after)):
            sub = f"{path}.{key}" if path else str(key)
            out.extend(diff_values(before.get(key), after.get(key), sub, str(key)))
        return out
    leaf = attr_name or path.split(".")[-1]
    # An explicitly empty AWS tag value differs from an absent tag.
    is_tag_value = path.startswith(("tags.", "tags_all."))
    unchanged = before == after if is_tag_value else _equal(before, after, leaf)
    if unchanged:
        return []
    if isinstance(before, list) or isinstance(after, list):
        added, removed = _list_delta(
            before if isinstance(before, list) else None,
            after if isinstance(after, list) else None,
            leaf,
        )
        return [AttrChange(path, before, after, added, removed)]
    return [AttrChange(path, before, after)]


def _normalize_empty_tags(value: Any) -> Any:
    """Normalize null AWS tag maps (tags/tags_all) to {} at any nesting depth."""
    if isinstance(value, dict):
        return {
            key: ({} if key in ("tags", "tags_all") and item is None else _normalize_empty_tags(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_normalize_empty_tags(item) for item in value]
    return value


def attribute_changes(resource_type: str, before: Any, after: Any) -> list[AttrChange]:
    """Diff two resource objects, dropping volatile attributes and tags_all duplicates."""
    ignored = VOLATILE_ATTRIBUTES["*"] | VOLATILE_ATTRIBUTES.get(resource_type, frozenset())
    if isinstance(before, dict) and isinstance(after, dict):
        # AWS represents an empty tag map as either null or an empty map (at top level or inside nested blocks).
        # Preserve literal key-level changes when adding the first tag or removing the last one.
        before = _normalize_empty_tags(before)
        after = _normalize_empty_tags(after)
    changes = [
        c for c in diff_values(before or {}, after or {})
        if c.path.split(".", 1)[0] not in ignored
    ]
    tag_changes = {c.path.split(".", 1)[1]: c for c in changes if c.path.startswith("tags.")}
    result = []
    for c in changes:
        if c.path.startswith("tags_all."):
            key = c.path.split(".", 1)[1]
            twin = tag_changes.get(key)
            if twin is not None and (twin.before, twin.after) == (c.before, c.after):
                continue
        result.append(c)
    return result


@dataclass(frozen=True)
class ResourceChange:
    address: str
    type: str
    name: str
    mode: str
    module_address: str | None
    actions: tuple[str, ...]
    before: Any
    after: Any
    action_reason: str | None = None
    importing_id: str | None = None
    importing_unknown: bool = False
    replace_paths: tuple[tuple[Any, ...], ...] = ()
    previous_address: str | None = None
    deposed: str | None = None
    before_sensitive: Any = None
    after_sensitive: Any = None

    @property
    def instance_key(self) -> tuple[str, str]:
        return (self.address, self.deposed or "")

    @property
    def is_noop(self) -> bool:
        return set(self.actions) <= {"no-op", "read"}

    @property
    def is_import(self) -> bool:
        return self.importing_id is not None or self.importing_unknown

    @property
    def is_move(self) -> bool:
        return bool(self.previous_address and self.previous_address != self.address)

    @property
    def is_forget(self) -> bool:
        return "forget" in self.actions

    @property
    def is_state_only(self) -> bool:
        return self.is_import or self.is_move or self.is_forget

    @property
    def has_effective_operation(self) -> bool:
        return (not self.is_noop) or self.is_state_only

    @property
    def is_recognized_action(self) -> bool:
        return self.actions in RECOGNIZED_ACTION_TUPLES

    @property
    def is_replace(self) -> bool:
        return "delete" in self.actions and "create" in self.actions

    @property
    def is_delete(self) -> bool:
        return self.actions == ("delete",)

    @property
    def is_create(self) -> bool:
        return self.actions == ("create",)

    @property
    def is_update(self) -> bool:
        return self.actions == ("update",)

    @property
    def kind(self) -> str:
        if self.is_forget:
            return "forget"
        if self.is_import and self.is_noop:
            return "import"
        if self.is_move and self.is_noop:
            return "move"
        if self.is_noop:
            return "no-op"
        if self.is_replace:
            return "replace"
        return self.actions[0]

    @property
    def resource_id(self) -> str | None:
        for obj in (self.before, self.after):
            if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                return obj["id"]
        if self.importing_id:
            return self.importing_id
        return None


def _parse(entry: dict[str, Any]) -> ResourceChange:
    change = entry.get("change") or {}
    imp = change.get("importing")
    importing_id = None
    importing_unknown = False
    if isinstance(imp, dict):
        if imp.get("id") is not None:
            importing_id = str(imp.get("id"))
        importing_unknown = bool(imp.get("unknown", False))
    raw_rp = change.get("replace_paths") or []
    replace_paths = tuple(tuple(p) for p in raw_rp if isinstance(p, (list, tuple)))
    return ResourceChange(
        address=entry["address"],
        type=entry.get("type", ""),
        name=entry.get("name", ""),
        mode=entry.get("mode", "managed"),
        module_address=entry.get("module_address"),
        actions=tuple(change.get("actions") or ("no-op",)),
        before=change.get("before"),
        after=change.get("after"),
        action_reason=change.get("action_reason") or entry.get("action_reason"),
        importing_id=importing_id,
        importing_unknown=importing_unknown,
        replace_paths=replace_paths,
        previous_address=entry.get("previous_address") or None,
        deposed=entry.get("deposed") or None,
        before_sensitive=change.get("before_sensitive"),
        after_sensitive=change.get("after_sensitive"),
    )


def resource_changes(plan: dict[str, Any]) -> list[ResourceChange]:
    return [_parse(e) for e in plan.get("resource_changes") or [] if e.get("mode", "managed") == "managed"]


def resource_drift(plan: dict[str, Any]) -> list[ResourceChange]:
    return [_parse(e) for e in plan.get("resource_drift") or [] if e.get("mode", "managed") == "managed"]
