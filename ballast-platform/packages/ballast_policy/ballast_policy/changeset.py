"""Engine-neutral ChangeSet model and Terraform plan adapter (stdlib-only)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Literal

from .plan import (
    UNORDERED_SET_ATTRIBUTES,
    VOLATILE_ATTRIBUTES,
    _equal,
    _list_delta,
    _normalize_empty_tags,
    canonical_ordered,
)
from .resource_types import to_canonical_type, volatile_attributes_for

EngineKind = Literal[
    "terraform",
    "opentofu",
    "terragrunt",
    "cloudformation",
    "sam",
    "cdk",
    "pulumi",
]

ActionKind = Literal[
    "no-op",
    "read",
    "create",
    "update",
    "delete",
    "replace",
    "import",
    "move",
    "forget",
]

ReplacementCertainty = Literal["none", "always", "conditional"]
ReplacementOrder = Literal["delete_before_create", "create_before_destroy", "unknown"]
DriftKind = Literal["modified", "deleted", "unmanaged_created", "not_checked", "unknown"]
ChangeSetMode = Literal["drift", "preview", "restore_plan", "verify"]

RECOGNIZED_ACTION_SEQUENCES: frozenset[tuple[str, ...]] = frozenset(
    {
        ("no-op",),
        ("read",),
        ("create",),
        ("update",),
        ("delete",),
        ("replace",),
        ("delete", "create"),
        ("create", "delete"),
        ("import",),
        ("import", "update"),
        ("move",),
        ("move", "update"),
        ("forget",),
        ("create", "forget"),
    }
)


def _marked_paths(mask: Any, path: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    out: list[tuple[str, ...]] = []
    if mask is True:
        out.append(path)
    elif isinstance(mask, dict):
        for key, value in mask.items():
            out.extend(_marked_paths(value, (*path, str(key))))
    elif isinstance(mask, list):
        for idx, value in enumerate(mask):
            out.extend(_marked_paths(value, (*path, str(idx))))
    return out


def _path_is_marked(paths: tuple[tuple[str, ...], ...], target: tuple[str, ...]) -> bool:
    for marked in paths:
        if marked == target[: len(marked)] or marked[: len(target)] == target:
            return True
    return False


def _strip_volatile_resource(canonical_type: str, obj: Any, *, resource_type: str = "") -> Any:
    if not isinstance(obj, dict):
        return obj
    ignored = volatile_attributes_for(canonical_type, resource_type=resource_type, legacy_volatile=VOLATILE_ATTRIBUTES)
    return {k: v for k, v in obj.items() if k not in ignored}


@dataclass(frozen=True)
class UnitIdentity:
    """Canonical identity of one deployable IaC unit (1:1 with a state/stack)."""

    engine: EngineKind
    repo: str
    path: str
    workspace: str
    environment: str
    account_id: str
    region: str
    state_id: str
    engine_version: str | None = None
    target_id: str | None = None

    def signature_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "repo": self.repo.lower(),
            "path": self.path,
            "workspace": self.workspace,
            "account_id": self.account_id,
            "region": self.region,
            "state_id": self.state_id,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "repo": self.repo,
            "path": self.path,
            "workspace": self.workspace,
            "environment": self.environment,
            "account_id": self.account_id,
            "region": self.region,
            "state_id": self.state_id,
            "engine_version": self.engine_version,
            "target_id": self.target_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UnitIdentity:
        return cls(
            engine=data.get("engine", "terraform"),
            repo=str(data.get("repo") or ""),
            path=str(data.get("path") or "."),
            workspace=str(data.get("workspace") or "default"),
            environment=str(data.get("environment") or ""),
            account_id=str(data.get("account_id") or ""),
            region=str(data.get("region") or ""),
            state_id=str(data.get("state_id") or ""),
            engine_version=data.get("engine_version"),
            target_id=data.get("target_id"),
        )


@dataclass(frozen=True)
class StateSnapshot:
    """Monotonic or content-addressed state identity used for staleness fencing."""

    commit_sha: str | None = None
    lineage: str | None = None
    serial: int | str | None = None
    state_digest: str | None = None

    def signature_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "lineage": self.lineage,
            "serial": self.serial,
            "state_digest": self.state_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "lineage": self.lineage,
            "serial": self.serial,
            "state_digest": self.state_digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> StateSnapshot:
        return cls(
            commit_sha=data.get("commit_sha"),
            lineage=data.get("lineage"),
            serial=data.get("serial"),
            state_digest=data.get("state_digest"),
        )


@dataclass(frozen=True)
class AttrChange:
    """Single attribute-level diff on a resource."""

    path_segments: tuple[str, ...]
    before: Any
    after: Any
    added: tuple[Any, ...] = ()
    removed: tuple[Any, ...] = ()
    sensitive: bool = False
    unknown_after: bool = False
    causes_replacement: bool = False

    @property
    def path(self) -> str:
        return ".".join(self.path_segments)

    def hash_dict(self, canonical_fn=canonical_ordered) -> dict[str, Any]:
        leaf = self.path_segments[-1] if self.path_segments else ""
        return {
            "path_segments": list(self.path_segments),
            "before": canonical_fn(self.before, leaf),
            "after": canonical_fn(self.after, leaf),
            "unknown_after": self.unknown_after,
            "causes_replacement": self.causes_replacement,
        }

    def legacy_hash_dict(self, canonical_fn=canonical_ordered) -> dict[str, Any]:
        leaf = self.path.split(".")[-1] if self.path else ""
        return {
            "path": self.path,
            "before": canonical_fn(self.before, leaf),
            "after": canonical_fn(self.after, leaf),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "path_segments": list(self.path_segments),
            "before": self.before,
            "after": self.after,
            "added": list(self.added),
            "removed": list(self.removed),
            "sensitive": self.sensitive,
            "unknown_after": self.unknown_after,
            "causes_replacement": self.causes_replacement,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttrChange:
        raw_segs = data.get("path_segments")
        if isinstance(raw_segs, (list, tuple)) and raw_segs:
            segs = tuple(str(s) for s in raw_segs)
        else:
            raw_path = str(data.get("path") or "")
            segs = tuple(raw_path.split(".")) if raw_path else ()
        return cls(
            path_segments=segs,
            before=data.get("before"),
            after=data.get("after"),
            added=tuple(data.get("added") or ()),
            removed=tuple(data.get("removed") or ()),
            sensitive=bool(data.get("sensitive", False)),
            unknown_after=bool(data.get("unknown_after", False)),
            causes_replacement=bool(data.get("causes_replacement", False)),
        )


def _diff_values_segmented(
    before: Any,
    after: Any,
    segs: tuple[str, ...] = (),
    attr_name: str = "",
) -> list[AttrChange]:
    if isinstance(before, dict) and isinstance(after, dict):
        out: list[AttrChange] = []
        for key in sorted(set(before) | set(after)):
            out.extend(_diff_values_segmented(before.get(key), after.get(key), (*segs, str(key)), str(key)))
        return out
    leaf = attr_name or (segs[-1] if segs else "")
    is_tag_value = len(segs) >= 2 and segs[0] in ("tags", "tags_all")
    unchanged = before == after if is_tag_value else _equal(before, after, leaf)
    if unchanged:
        return []
    if isinstance(before, list) or isinstance(after, list):
        added, removed = _list_delta(
            before if isinstance(before, list) else None,
            after if isinstance(after, list) else None,
            leaf,
        )
        return [AttrChange(segs, before, after, tuple(added), tuple(removed))]
    return [AttrChange(segs, before, after)]


def attribute_changes_segmented(
    canonical_type: str,
    before: Any,
    after: Any,
    *,
    resource_type: str = "",
    before_sensitive_paths: tuple[tuple[str, ...], ...] = (),
    after_sensitive_paths: tuple[tuple[str, ...], ...] = (),
    after_unknown_paths: tuple[tuple[str, ...], ...] = (),
    replace_paths: tuple[tuple[Any, ...], ...] = (),
) -> tuple[AttrChange, ...]:
    """Diff two resource objects into segmented AttrChange entries."""
    ignored = volatile_attributes_for(canonical_type, resource_type=resource_type, legacy_volatile=VOLATILE_ATTRIBUTES)
    if isinstance(before, dict) and isinstance(after, dict):
        before = _normalize_empty_tags(before)
        after = _normalize_empty_tags(after)
    raw_changes = [
        c for c in _diff_values_segmented(before or {}, after or {})
        if not c.path_segments or c.path_segments[0] not in ignored
    ]
    tag_changes = {
        c.path_segments[1:]: c
        for c in raw_changes
        if len(c.path_segments) >= 2 and c.path_segments[0] == "tags"
    }
    norm_replace = {tuple(str(p) for p in rp) for rp in replace_paths if rp}
    result: list[AttrChange] = []
    for c in raw_changes:
        if len(c.path_segments) >= 2 and c.path_segments[0] == "tags_all":
            twin = tag_changes.get(c.path_segments[1:])
            if twin is not None and (twin.before, twin.after) == (c.before, c.after):
                continue
        is_sens = _path_is_marked(before_sensitive_paths, c.path_segments) or _path_is_marked(
            after_sensitive_paths, c.path_segments
        )
        is_unk = _path_is_marked(after_unknown_paths, c.path_segments)
        causes_rep = any(c.path_segments[: len(rp)] == rp for rp in norm_replace)
        result.append(
            AttrChange(
                path_segments=c.path_segments,
                before=c.before,
                after=c.after,
                added=c.added,
                removed=c.removed,
                sensitive=is_sens,
                unknown_after=is_unk,
                causes_replacement=causes_rep,
            )
        )
    return tuple(result)


@dataclass(frozen=True)
class ResourceChange:
    """Engine-neutral planned operation on a managed cloud resource."""

    address: str
    resource_type: str
    canonical_type: str
    name: str
    actions: tuple[str, ...]
    instance_disambiguator: str = ""
    scope_path: str | None = None
    provider_native_id: str | None = None
    replacement_certainty: ReplacementCertainty = "none"
    replacement_order: ReplacementOrder | None = None
    replacement_reasons: tuple[str, ...] = ()
    action_reason: str | None = None
    importing_id: str | None = None
    importing_unknown: bool = False
    previous_address: str | None = None
    before: Any = None
    after: Any = None
    attr_diffs: tuple[AttrChange, ...] = ()
    before_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_unknown_paths: tuple[tuple[str, ...], ...] = ()
    config_provenance: dict[str, Any] | None = None
    replace_paths: tuple[tuple[Any, ...], ...] = ()
    sensitive_digest: str | None = None

    @property
    def type(self) -> str:
        """Backward-compatible alias for engine-native resource_type."""
        return self.resource_type

    @property
    def instance_key(self) -> tuple[str, str]:
        return (self.address, self.instance_disambiguator)

    @property
    def resource_id(self) -> str | None:
        if self.provider_native_id:
            return self.provider_native_id
        for obj in (self.before, self.after):
            if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                return obj["id"]
        if self.importing_id:
            return self.importing_id
        return None

    @property
    def is_noop(self) -> bool:
        return set(self.actions) <= {"no-op", "read"}

    @property
    def is_import(self) -> bool:
        return "import" in self.actions or self.importing_id is not None or self.importing_unknown

    @property
    def is_move(self) -> bool:
        return "move" in self.actions or bool(self.previous_address and self.previous_address != self.address)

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
    def is_replace(self) -> bool:
        return (
            "replace" in self.actions
            or ("delete" in self.actions and "create" in self.actions)
            or self.replacement_certainty in ("always", "conditional")
        )

    @property
    def is_delete(self) -> bool:
        return self.actions == ("delete",) and not self.is_replace

    @property
    def is_create(self) -> bool:
        return self.actions == ("create",) and not self.is_replace

    @property
    def is_update(self) -> bool:
        return "update" in self.actions and not self.is_replace and not self.is_delete

    @property
    def is_recognized_action(self) -> bool:
        return self.actions in RECOGNIZED_ACTION_SEQUENCES

    @property
    def kind(self) -> str:
        if self.is_forget:
            return "forget"
        if self.is_import and not self.is_update and not self.is_replace and not self.is_delete:
            return "import"
        if self.is_move and not self.is_update and not self.is_replace and not self.is_delete:
            return "move"
        if self.is_noop:
            return "no-op"
        if self.is_replace:
            return "replace"
        if self.is_delete:
            return "delete"
        if self.is_create:
            return "create"
        if self.is_update:
            return "update"
        return self.actions[0]

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "resource_type": self.resource_type,
            "canonical_type": self.canonical_type,
            "name": self.name,
            "actions": list(self.actions),
            "instance_disambiguator": self.instance_disambiguator,
            "scope_path": self.scope_path,
            "provider_native_id": self.provider_native_id,
            "replacement_certainty": self.replacement_certainty,
            "replacement_order": self.replacement_order,
            "replacement_reasons": list(self.replacement_reasons),
            "action_reason": self.action_reason,
            "importing_id": self.importing_id,
            "importing_unknown": self.importing_unknown,
            "previous_address": self.previous_address,
            "before": self.before,
            "after": self.after,
            "attr_diffs": [d.to_dict() for d in self.attr_diffs],
            "before_sensitive_paths": [list(p) for p in self.before_sensitive_paths],
            "after_sensitive_paths": [list(p) for p in self.after_sensitive_paths],
            "after_unknown_paths": [list(p) for p in self.after_unknown_paths],
            "config_provenance": self.config_provenance,
            "replace_paths": [list(p) for p in self.replace_paths],
            "sensitive_digest": self.sensitive_digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ResourceChange:
        return cls(
            address=str(data["address"]),
            resource_type=str(data.get("resource_type") or ""),
            canonical_type=str(data.get("canonical_type") or ""),
            name=str(data.get("name") or ""),
            actions=tuple(str(a) for a in (data.get("actions") or ("no-op",))),
            instance_disambiguator=str(data.get("instance_disambiguator") or ""),
            scope_path=data.get("scope_path"),
            provider_native_id=data.get("provider_native_id"),
            replacement_certainty=data.get("replacement_certainty", "none"),
            replacement_order=data.get("replacement_order"),
            replacement_reasons=tuple(str(r) for r in (data.get("replacement_reasons") or ())),
            action_reason=data.get("action_reason"),
            importing_id=data.get("importing_id"),
            importing_unknown=bool(data.get("importing_unknown", False)),
            previous_address=data.get("previous_address"),
            before=data.get("before"),
            after=data.get("after"),
            attr_diffs=tuple(AttrChange.from_dict(d) for d in (data.get("attr_diffs") or ())),
            before_sensitive_paths=tuple(tuple(str(s) for s in p) for p in (data.get("before_sensitive_paths") or ())),
            after_sensitive_paths=tuple(tuple(str(s) for s in p) for p in (data.get("after_sensitive_paths") or ())),
            after_unknown_paths=tuple(tuple(str(s) for s in p) for p in (data.get("after_unknown_paths") or ())),
            config_provenance=data.get("config_provenance"),
            replace_paths=tuple(tuple(p) for p in (data.get("replace_paths") or ())),
            sensitive_digest=data.get("sensitive_digest"),
        )


@dataclass(frozen=True)
class DriftEntry:
    """Observed out-of-band divergence between expected IaC/state and live AWS."""

    address: str
    resource_type: str
    canonical_type: str
    name: str
    scope_path: str | None
    kind: DriftKind
    provider_native_id: str | None = None
    changes: tuple[AttrChange, ...] = ()
    restore_actions: tuple[str, ...] | None = None
    restore_reason: str | None = None
    ignored_properties: tuple[str, ...] = ()
    sensitive_digest: str | None = None
    before_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_sensitive_paths: tuple[tuple[str, ...], ...] = ()

    instance_disambiguator: str = ""
    after_unknown_paths: tuple[tuple[str, ...], ...] = ()
    account_id: str | None = None
    region: str | None = None
    provider_config_key: str | None = None

    @property
    def type(self) -> str:
        return self.resource_type

    @property
    def module_address(self) -> str | None:
        return self.scope_path

    @property
    def resource_id(self) -> str | None:
        return self.provider_native_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "instance_disambiguator": self.instance_disambiguator,
            "after_unknown_paths": [list(p) for p in self.after_unknown_paths],
            "account_id": self.account_id,
            "region": self.region,
            "provider_config_key": self.provider_config_key,
            "type": self.resource_type,
            "resource_type": self.resource_type,
            "canonical_type": self.canonical_type,
            "name": self.name,
            "module_address": self.scope_path,
            "scope_path": self.scope_path,
            "kind": self.kind,
            "resource_id": self.provider_native_id,
            "provider_native_id": self.provider_native_id,
            "changes": [c.to_dict() for c in self.changes],
            "restore_actions": list(self.restore_actions) if self.restore_actions else None,
            "restore_reason": self.restore_reason,
            "ignored_properties": list(self.ignored_properties),
            "sensitive_digest": self.sensitive_digest,
            "before_sensitive_paths": [list(p) for p in self.before_sensitive_paths],
            "after_sensitive_paths": [list(p) for p in self.after_sensitive_paths],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DriftEntry:
        ra = data.get("restore_actions")
        return cls(
            address=str(data["address"]),
            instance_disambiguator=str(data.get("instance_disambiguator") or ""),
            after_unknown_paths=tuple(tuple(str(s) for s in p) for p in (data.get("after_unknown_paths") or ())),
            account_id=data.get("account_id"),
            region=data.get("region"),
            provider_config_key=data.get("provider_config_key"),
            resource_type=str(data.get("resource_type") or data.get("type") or ""),
            canonical_type=str(data.get("canonical_type") or ""),
            name=str(data.get("name") or ""),
            scope_path=data.get("scope_path") if "scope_path" in data else data.get("module_address"),
            kind=data.get("kind", "modified"),
            provider_native_id=data.get("provider_native_id") if "provider_native_id" in data else data.get("resource_id"),
            changes=tuple(AttrChange.from_dict(c) for c in (data.get("changes") or ())),
            restore_actions=tuple(str(a) for a in ra) if ra else None,
            restore_reason=data.get("restore_reason"),
            ignored_properties=tuple(str(p) for p in (data.get("ignored_properties") or ())),
            sensitive_digest=data.get("sensitive_digest"),
            before_sensitive_paths=tuple(tuple(str(s) for s in p) for p in (data.get("before_sensitive_paths") or ())),
            after_sensitive_paths=tuple(tuple(str(s) for s in p) for p in (data.get("after_sensitive_paths") or ())),
        )


@dataclass(frozen=True)
class OutputChange:
    """Planned change to a stack/root output value."""

    name: str
    actions: tuple[str, ...]
    before: Any = None
    after: Any = None
    sensitive: bool = False
    unknown_after: bool = False
    sensitive_digest: str | None = None
    before_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_unknown_paths: tuple[tuple[str, ...], ...] = ()

    @property
    def is_noop(self) -> bool:
        return set(self.actions) <= {"no-op", "read"}

    def sensitivity_paths(self) -> tuple[tuple[tuple[str, ...], ...], tuple[tuple[str, ...], ...]]:
        if self.sensitive and not (self.before_sensitive_paths or self.after_sensitive_paths):
            return ((),), ((),)  # Older evidence marked only the entire output.
        return self.before_sensitive_paths, self.after_sensitive_paths

    def signature_payload(self, canonical_fn=canonical_ordered) -> dict[str, Any]:
        payload = {
            "actions": list(self.actions),
            "before": canonical_fn(self.before),
            "after": canonical_fn(self.after),
            "sensitive": self.sensitive,
            "unknown_after": self.unknown_after,
        }
        for key in ("before_sensitive_paths", "after_sensitive_paths", "after_unknown_paths"):
            if paths := getattr(self, key):
                payload[key] = sorted(list(path) for path in set(paths))
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "actions": list(self.actions),
            "before": self.before,
            "after": self.after,
            "sensitive": self.sensitive,
            "unknown_after": self.unknown_after,
            "sensitive_digest": self.sensitive_digest,
            "before_sensitive_paths": [list(p) for p in self.before_sensitive_paths],
            "after_sensitive_paths": [list(p) for p in self.after_sensitive_paths],
            "after_unknown_paths": [list(p) for p in self.after_unknown_paths],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OutputChange:
        return cls(
            name=str(data["name"]),
            actions=tuple(str(a) for a in (data.get("actions") or ("no-op",))),
            before=data.get("before"),
            after=data.get("after"),
            sensitive=bool(data.get("sensitive", False)),
            unknown_after=bool(data.get("unknown_after", False)),
            sensitive_digest=data.get("sensitive_digest"),
            before_sensitive_paths=tuple(tuple(p) for p in (data.get("before_sensitive_paths") or ())),
            after_sensitive_paths=tuple(tuple(p) for p in (data.get("after_sensitive_paths") or ())),
            after_unknown_paths=tuple(tuple(p) for p in (data.get("after_unknown_paths") or ())),
        )


@dataclass(frozen=True)
class Completeness:
    """Explicit completeness & coverage status so gates fail closed on blind spots."""

    complete: bool
    applyable: bool
    errored: bool
    targeted: bool = False
    unchecked_resources: tuple[str, ...] = ()
    truncation_warnings: tuple[str, ...] = ()
    error_messages: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "complete": self.complete,
            "applyable": self.applyable,
            "errored": self.errored,
            "targeted": self.targeted,
            "unchecked_resources": list(self.unchecked_resources),
            "truncation_warnings": list(self.truncation_warnings),
            "error_messages": list(self.error_messages),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Completeness:
        return cls(
            complete=bool(data.get("complete", True)),
            applyable=bool(data.get("applyable", True)),
            errored=bool(data.get("errored", False)),
            targeted=bool(data.get("targeted", False)),
            unchecked_resources=tuple(str(x) for x in (data.get("unchecked_resources") or ())),
            truncation_warnings=tuple(str(x) for x in (data.get("truncation_warnings") or ())),
            error_messages=tuple(str(x) for x in (data.get("error_messages") or ())),
        )


@dataclass(frozen=True)
class ChangeSet:
    """Authoritative engine-neutral representation evaluated by ballast_policy.gate."""

    unit: UnitIdentity
    state: StateSnapshot
    mode: ChangeSetMode
    timestamp: str
    completeness: Completeness
    resource_changes: tuple[ResourceChange, ...] = ()
    drift_entries: tuple[DriftEntry, ...] = ()
    output_changes: tuple[OutputChange, ...] = ()
    redacted: bool = False
    schema_version: str = "1.0"
    engine_metadata: dict[str, Any] = field(default_factory=dict)

    def signature_payload(
        self,
        canonical_fn=canonical_ordered,
        strip_volatile_fn=None,
    ) -> dict[str, Any]:
        """Lossless canonical structure binding review to apply."""
        if strip_volatile_fn is None:
            strip_volatile_fn = lambda ctype, obj, rtype="": _strip_volatile_resource(
                ctype, obj, resource_type=rtype
            )
        rc_items = []
        for rc in self.resource_changes:
            if not rc.has_effective_operation:
                continue
            try:
                stripped_before = strip_volatile_fn(rc.canonical_type, rc.before, rc.resource_type)
                stripped_after = strip_volatile_fn(rc.canonical_type, rc.after, rc.resource_type)
            except TypeError:
                stripped_before = strip_volatile_fn(rc.canonical_type, rc.before)
                stripped_after = strip_volatile_fn(rc.canonical_type, rc.after)
            rc_items.append(
                {
                    "address": rc.address,
                    "instance_disambiguator": rc.instance_disambiguator,
                    "resource_type": rc.resource_type,
                    "canonical_type": rc.canonical_type,
                    "provider_native_id": rc.provider_native_id,
                    "actions": list(rc.actions),
                    "replacement_certainty": rc.replacement_certainty,
                    "replacement_order": rc.replacement_order,
                    "replacement_reasons": sorted(rc.replacement_reasons),
                    "action_reason": rc.action_reason,
                    "importing_id": rc.importing_id,
                    "importing_unknown": rc.importing_unknown,
                    "previous_address": rc.previous_address,
                    "before": canonical_fn(stripped_before),
                    "after": canonical_fn(stripped_after),
                    "before_sensitive_paths": sorted(list(p) for p in rc.before_sensitive_paths),
                    "after_sensitive_paths": sorted(list(p) for p in rc.after_sensitive_paths),
                    "after_unknown_paths": sorted(list(p) for p in rc.after_unknown_paths),
                    "attr_diffs": sorted(
                        (d.hash_dict(canonical_fn) for d in rc.attr_diffs),
                        key=lambda d: d["path_segments"],
                    ),
                }
            )
        rc_items.sort(key=lambda x: (x["address"], x["instance_disambiguator"]))

        drift_items = sorted(
            (
                {
                    "address": d.address,
                    "canonical_type": d.canonical_type,
                    "kind": d.kind,
                    "provider_native_id": d.provider_native_id,
                    "ignored_properties": sorted(d.ignored_properties),
                    "changes": sorted(
                        (c.hash_dict(canonical_fn) for c in d.changes),
                        key=lambda c: c["path_segments"],
                    ),
                }
                for d in self.drift_entries
            ),
            key=lambda x: x["address"],
        )

        out_items = {
            o.name: o.signature_payload(canonical_fn)
            for o in sorted(self.output_changes, key=lambda x: x.name)
            if not o.is_noop or o.before_sensitive_paths or o.after_sensitive_paths or o.after_unknown_paths
        }

        return {
            "schema_version": self.schema_version,
            "unit": self.unit.signature_dict(),
            "state": self.state.signature_dict(),
            "completeness": {
                "complete": self.completeness.complete,
                "applyable": self.completeness.applyable,
                "errored": self.completeness.errored,
                "targeted": self.completeness.targeted,
                "unchecked_resources": sorted(self.completeness.unchecked_resources),
            },
            "resource_changes": rc_items,
            "drift_entries": drift_items,
            "output_changes": out_items,
        }

    def signature(self, canonical_fn=canonical_ordered, strip_volatile_fn=None) -> str:
        blob = json.dumps(
            self.signature_payload(canonical_fn, strip_volatile_fn),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def drift_hash(
        self,
        addresses: Iterable[str],
        canonical_fn=canonical_ordered,
        *,
        legacy_v1: bool | None = None,
    ) -> str:
        """Stable evidence hash for human decision binding (evaluated on redacted ChangeSet)."""
        use_legacy = (self.unit.engine == "terraform") if legacy_v1 is None else legacy_v1
        by_addr = {e.address: e for e in self.drift_entries}
        raw_sens = (self.engine_metadata or {}).get("sensitive_digests_by_address") or {}
        sens_by_addr: dict[str, list[str]] = {
            str(addr): sorted({str(d) for d in digests if d})
            for addr, digests in raw_sens.items()
            if digests
        }
        for e in self.drift_entries:
            if e.sensitive_digest:
                sens_by_addr.setdefault(e.address, [])
                if e.sensitive_digest not in sens_by_addr[e.address]:
                    sens_by_addr[e.address].append(e.sensitive_digest)
                    sens_by_addr[e.address].sort()

        payload = []
        for address in sorted(set(addresses)):
            entry = by_addr.get(address)
            if use_legacy:
                item: dict[str, Any] = {
                    "address": address,
                    "kind": entry.kind if entry else None,
                    "changes": sorted(
                        (c.legacy_hash_dict(canonical_fn) for c in entry.changes),
                        key=lambda c: c["path"],
                    )
                    if entry
                    else [],
                }
            else:
                item = {
                    "address": address,
                    "kind": entry.kind if entry else None,
                    "changes": sorted(
                        (c.hash_dict(canonical_fn) for c in entry.changes),
                        key=lambda c: c["path_segments"],
                    )
                    if entry
                    else [],
                }
            if address in sens_by_addr and sens_by_addr[address]:
                item["sensitive_digests"] = sens_by_addr[address]
            payload.append(item)
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "unit": self.unit.to_dict(),
            "state": self.state.to_dict(),
            "mode": self.mode,
            "timestamp": self.timestamp,
            "completeness": self.completeness.to_dict(),
            "resource_changes": [rc.to_dict() for rc in self.resource_changes],
            "drift_entries": [de.to_dict() for de in self.drift_entries],
            "output_changes": [oc.to_dict() for oc in self.output_changes],
            "redacted": self.redacted,
            "engine_metadata": dict(self.engine_metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChangeSet:
        return cls(
            unit=UnitIdentity.from_dict(data.get("unit") or {}),
            state=StateSnapshot.from_dict(data.get("state") or {}),
            mode=data.get("mode", "preview"),
            timestamp=str(data.get("timestamp") or ""),
            completeness=Completeness.from_dict(data.get("completeness") or {}),
            resource_changes=tuple(ResourceChange.from_dict(r) for r in (data.get("resource_changes") or ())),
            drift_entries=tuple(DriftEntry.from_dict(d) for d in (data.get("drift_entries") or ())),
            output_changes=tuple(OutputChange.from_dict(o) for o in (data.get("output_changes") or ())),
            redacted=bool(data.get("redacted", False)),
            schema_version=str(data.get("schema_version") or "1.0"),
            engine_metadata=dict(data.get("engine_metadata") or {}),
        )


def _extract_tf_config_provenance(plan: dict[str, Any], address: str) -> dict[str, Any] | None:
    """Extract per-resource expressions, module calls, and variables from TF configuration."""
    import re

    config = plan.get("configuration")
    if not isinstance(config, dict):
        return None
    root_mod = config.get("root_module")
    if not isinstance(root_mod, dict):
        return None
    parts = re.sub(r'\[(?:\d+|"(?:[^"\\]|\\.)*")\]', "", address).split(".")
    module = root_mod
    mod_calls: list[dict[str, Any]] = []
    while len(parts) > 2 and parts[0] == "module":
        call = (module.get("module_calls") or {}).get(parts[1]) or {}
        mod_calls.append({"name": parts[1], "expressions": call.get("expressions") or {}})
        module = call.get("module") or {}
        parts = parts[2:]
    resource = next(
        (entry for entry in module.get("resources") or [] if entry.get("address") == ".".join(parts)),
        None,
    )
    if resource is None and not mod_calls:
        return None
    return {
        "expressions": (resource.get("expressions") or {}) if resource else None,
        "module_calls": mod_calls,
        "variables": plan.get("variables") or {},
    }


def _extract_provider_native_id(before: Any, after: Any, importing_id: str | None) -> str | None:
    for obj in (before, after):
        if isinstance(obj, dict) and isinstance(obj.get("id"), str):
            return obj["id"]
    return importing_id


def _unindexed_address(address: str) -> str:
    import re
    return re.sub(r'\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]', '', address)


def terraform_resource_provider_keys(plan: dict[str, Any]) -> dict[str, str]:
    """Configuration keys already resolve module provider passing in Terraform plan JSON.

    Also accept local keys plus module-call provider mappings for older producers.
    Instance keys are absent from configuration addresses.
    """
    config = plan.get("configuration") or {}
    result: dict[str, str] = {}

    def walk(module: dict[str, Any], prefix: str, passed: dict[str, str]) -> None:
        for resource in module.get("resources") or []:
            address = str(resource.get("address") or "")
            if prefix and not address.startswith(prefix):
                address = prefix + address
            key = str(resource.get("provider_config_key") or "")
            result[_unindexed_address(address)] = passed.get(key, key)
        for name, call in (module.get("module_calls") or {}).items():
            mappings = {**passed, **{k: passed.get(v, v) for k, v in (call.get("providers") or {}).items() if isinstance(v, str)}}
            # Native plans use globally unique provider_config_key values.
            walk(call.get("module") or {}, prefix + f"module.{name}.", mappings)

    walk(config.get("root_module") or {}, "", {})
    return result


def _binding_key(key: str) -> str:
    """Plan JSON names a module-owned provider ``x.y:aws.z``. Bindings spell it ``module.x.module.y:aws.z``."""
    module, sep, provider = key.rpartition(":")
    return "module." + module.replace(".", ".module.") + ":" + provider if sep and not module.startswith("module.") else key


def resource_account_region(entry: dict[str, Any], keys: dict[str, str], roles: dict[str, Any],
                            unit: UnitIdentity) -> tuple[str, str]:
    """Account and region of one resource.

    The account comes from the provider config the resource uses (``provider_roles``), then from the account in
    the resource's own ARN when the binding is multi-account, then from the target. A provider role sets the
    region only when it names one.
    """
    key = keys.get(_unindexed_address(str(entry.get("address") or "")), "")
    role = roles.get(key) or roles.get(_binding_key(key)) or {}
    account = role.get("account_id")
    # Only a resource whose provider config can't be resolved falls back to its ARN, and only to an account
    # the binding knows. A resolved but unbound provider runs in the target account, even when the resource
    # points at another account (for example a cross-account event target).
    known = {unit.account_id, *(r.get("account_id") for r in roles.values())}
    if roles and not account and not key:
        change = entry.get("change") or {}
        for value in (change.get("after"), change.get("before")):
            arn = str(value.get("arn") or "").split(":", 5) if isinstance(value, dict) else []
            if len(arn) == 6 and arn[0] == "arn" and arn[4] in known:
                account = arn[4]
                break
    return account or unit.account_id, role.get("region") or unit.region

def terraform_plan_to_changeset(
    plan: dict[str, Any],
    *,
    unit: UnitIdentity | None = None,
    state: StateSnapshot | None = None,
    mode: ChangeSetMode | None = None,
    targeted: bool = False,
    provider_roles: dict[str, Any] | None = None,
) -> ChangeSet:
    """Normalize a Terraform JSON plan (raw or ballast_redacted) into an engine-neutral ChangeSet."""
    from .redact import change_sensitive_digest

    already_redacted = bool(plan.get("ballast_redacted"))
    tf_version = plan.get("terraform_version")
    resolved_unit = unit or UnitIdentity(
        engine="terraform",
        repo="",
        path=".",
        workspace="default",
        environment="",
        account_id="",
        region="",
        state_id="",
        engine_version=tf_version,
    )
    resolved_state = state or StateSnapshot()
    if mode is not None:
        resolved_mode: ChangeSetMode = mode
    elif (plan.get("resource_drift") or []) and not (plan.get("resource_changes") or []):
        resolved_mode = "drift"
    else:
        resolved_mode = "preview"

    engine = resolved_unit.engine
    completeness = Completeness(
        complete=plan.get("complete") is not False,
        applyable=plan.get("applyable") is not False,
        errored=bool(plan.get("errored")),
        targeted=targeted,
    )

    rc_list: list[ResourceChange] = []
    rc_meta: dict[str, dict[str, Any]] = {}
    for entry in plan.get("resource_changes") or []:
        if entry.get("mode", "managed") != "managed":
            continue
        address = str(entry["address"])
        rtype = str(entry.get("type") or "")
        ctype = to_canonical_type(rtype, engine)
        change = entry.get("change") or {}
        actions = tuple(str(a) for a in (change.get("actions") or ("no-op",)))

        imp = change.get("importing")
        importing_id = None
        importing_unknown = False
        if isinstance(imp, dict):
            if imp.get("id") is not None:
                importing_id = str(imp.get("id"))
            importing_unknown = bool(imp.get("unknown", False))

        raw_rp = change.get("replace_paths") or []
        replace_paths = tuple(tuple(p) for p in raw_rp if isinstance(p, (list, tuple)))
        replacement_reasons = tuple(".".join(str(seg) for seg in p) for p in replace_paths)
        if "replace" in actions or ("delete" in actions and "create" in actions):
            replacement_certainty: ReplacementCertainty = "always"
        else:
            replacement_certainty = "none"
        if actions == ("create", "delete"):
            replacement_order: ReplacementOrder | None = "create_before_destroy"
        elif actions == ("delete", "create"):
            replacement_order = "delete_before_create"
        else:
            replacement_order = None

        before = change.get("before")
        after = change.get("after")
        before_sens = tuple(tuple(p) for p in _marked_paths(change.get("before_sensitive")))
        after_sens = tuple(tuple(p) for p in _marked_paths(change.get("after_sensitive")))
        after_unk = tuple(tuple(p) for p in _marked_paths(change.get("after_unknown")))

        attr_diffs = attribute_changes_segmented(
            ctype,
            before,
            after,
            resource_type=rtype,
            before_sensitive_paths=before_sens,
            after_sensitive_paths=after_sens,
            after_unknown_paths=after_unk,
            replace_paths=replace_paths,
        )

        sens_digest = change.get("ballast_sensitive_digest") if already_redacted else change_sensitive_digest(change)
        deposed = str(entry.get("deposed") or "")
        rc_obj = ResourceChange(
            address=address,
            resource_type=rtype,
            canonical_type=ctype,
            name=str(entry.get("name") or ""),
            actions=actions,
            instance_disambiguator=deposed,
            scope_path=entry.get("module_address"),
            provider_native_id=_extract_provider_native_id(before, after, importing_id),
            replacement_certainty=replacement_certainty,
            replacement_order=replacement_order,
            replacement_reasons=replacement_reasons,
            action_reason=change.get("action_reason") or entry.get("action_reason"),
            importing_id=importing_id,
            importing_unknown=importing_unknown,
            previous_address=entry.get("previous_address") or None,
            before=before,
            after=after,
            attr_diffs=attr_diffs,
            before_sensitive_paths=before_sens,
            after_sensitive_paths=after_sens,
            after_unknown_paths=after_unk,
            config_provenance=None if already_redacted else _extract_tf_config_provenance(plan, address),
            replace_paths=replace_paths,
            sensitive_digest=sens_digest,
        )
        rc_list.append(rc_obj)

        # Preserve non-secret entry/change metadata for adoption_findings parity
        ignored_change_keys = {"before", "after", "after_unknown", "actions", "before_sensitive", "after_sensitive", "ballast_sensitive_digest"}
        rc_meta[f"{address}\0{deposed}"] = {
            "provider_name": entry.get("provider_name"),
            "extra_change": {k: v for k, v in change.items() if k not in ignored_change_keys},
        }

    provider_keys = terraform_resource_provider_keys(plan)
    pending_by_addr = {rc.address: rc for rc in rc_list}
    drift_list: list[DriftEntry] = []
    unactionable: list[str] = []
    sens_digests_by_addr: dict[str, list[str]] = {}

    for entry in plan.get("resource_drift") or []:
        if entry.get("mode", "managed") != "managed" or "address" not in entry:
            continue
        address = str(entry["address"])
        rtype = str(entry.get("type") or "")
        ctype = to_canonical_type(rtype, engine)
        change = entry.get("change") or {}
        actions = tuple(str(a) for a in (change.get("actions") or ("no-op",)))
        before = change.get("before")
        after = change.get("after")

        sens_digest = change.get("ballast_sensitive_digest") if already_redacted else change_sensitive_digest(change)
        if isinstance(sens_digest, str) and sens_digest:
            sens_digests_by_addr.setdefault(address, []).append(sens_digest)

        before_sens = tuple(tuple(p) for p in _marked_paths(change.get("before_sensitive")))
        after_sens = tuple(tuple(p) for p in _marked_paths(change.get("after_sensitive")))

        is_del = actions == ("delete",) or (before is not None and after is None)
        if is_del:
            dkind: DriftKind = "deleted"
            dchanges: tuple[AttrChange, ...] = ()
        else:
            dkind = "modified"
            dchanges = attribute_changes_segmented(
                ctype,
                before,
                after,
                resource_type=rtype,
                before_sensitive_paths=before_sens,
                after_sensitive_paths=after_sens,
            )
            if not dchanges:
                continue

        restore = pending_by_addr.get(address)
        if dkind == "modified" and resolved_mode == "drift" and restore is not None and restore.is_noop:
            # Terraform refreshed values that the configuration does not manage, such as
            # attachment counts, rules owned by companion resources or provider defaults.
            # The plan changes nothing, so neither Restore nor Update IaC has work to do.
            unactionable.append(address)
            continue
        resource_account = resource_account_region(entry, provider_keys, provider_roles or {}, resolved_unit)
        drift_list.append(
            DriftEntry(
                address=address,
                instance_disambiguator=str(entry.get("deposed") or ""),
                after_unknown_paths=tuple(tuple(p) for p in _marked_paths(change.get("after_unknown"))),
                resource_type=rtype,
                canonical_type=ctype,
                name=str(entry.get("name") or ""),
                scope_path=entry.get("module_address"),
                kind=dkind,
                provider_config_key=provider_keys.get(_unindexed_address(address)),
                account_id=resource_account[0],
                region=resource_account[1],
                provider_native_id=_extract_provider_native_id(before, after, None),
                changes=dchanges,
                restore_actions=restore.actions if restore else None,
                restore_reason=restore.action_reason if restore else None,
                sensitive_digest=sens_digest,
                before_sensitive_paths=before_sens,
                after_sensitive_paths=after_sens,
            )
        )

    out_list: list[OutputChange] = []
    for name, ch in (plan.get("output_changes") or {}).items():
        ch_dict = ch or {}
        actions = tuple(str(a) for a in (ch_dict.get("actions") or ("no-op",)))
        before_sensitive = tuple(_marked_paths(ch_dict.get("before_sensitive")))
        after_sensitive = tuple(_marked_paths(ch_dict.get("after_sensitive")))
        after_unknown = tuple(_marked_paths(ch_dict.get("after_unknown")))
        s_dig = ch_dict.get("ballast_sensitive_digest") if already_redacted else change_sensitive_digest(ch_dict)
        out_list.append(
            OutputChange(
                name=str(name),
                actions=actions,
                before=ch_dict.get("before"),
                after=ch_dict.get("after"),
                sensitive=bool(before_sensitive or after_sensitive),
                unknown_after=bool(after_unknown),
                sensitive_digest=s_dig,
                before_sensitive_paths=before_sensitive,
                after_sensitive_paths=after_sensitive,
                after_unknown_paths=after_unknown,
            )
        )

    engine_meta: dict[str, Any] = {
        "terraform_version": tf_version,
        "format_version": plan.get("format_version"),
        "rc_meta": rc_meta,
    }
    if sens_digests_by_addr:
        engine_meta["sensitive_digests_by_address"] = {
            addr: sorted(set(digs)) for addr, digs in sens_digests_by_addr.items()
        }
    if unactionable:
        engine_meta["unactionable_drift"] = sorted(set(unactionable))

    return ChangeSet(
        unit=resolved_unit,
        state=resolved_state,
        mode=resolved_mode,
        timestamp=str(plan.get("timestamp") or ""),
        completeness=completeness,
        resource_changes=tuple(rc_list),
        drift_entries=tuple(drift_list),
        output_changes=tuple(out_list),
        redacted=already_redacted,
        schema_version="1.0",
        engine_metadata=engine_meta,
    )
