"""Drift extraction and evidence hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from .changeset import ChangeSet, terraform_plan_to_changeset
from .plan import AttrChange, ResourceChange, attribute_changes, resource_changes, resource_drift
from .redact import change_sensitive_digest, redact_changeset, redact_plan


@dataclass
class DriftEntry:
    address: str
    type: str
    name: str
    module_address: str | None
    kind: str  # "modified" | "deleted" | "state_ahead_of_code"
    resource_id: str | None
    changes: list[AttrChange] = field(default_factory=list)
    restore_actions: tuple[str, ...] | None = None
    restore_reason: str | None = None
    account_id: str | None = None
    region: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "account_id": self.account_id,
            "region": self.region,
            "type": self.type,
            "name": self.name,
            "module_address": self.module_address,
            "kind": self.kind,
            "resource_id": self.resource_id,
            "changes": [c.to_dict() for c in self.changes],
            "restore_actions": list(self.restore_actions) if self.restore_actions else None,
            "restore_reason": self.restore_reason,
        }


def drift_entries(plan: ChangeSet | dict[str, Any]) -> list[DriftEntry]:
    if isinstance(plan, ChangeSet):
        return [
            DriftEntry(
                address=e.address,
                account_id=e.account_id,
                region=e.region,
                type=e.resource_type,
                name=e.name,
                module_address=e.scope_path,
                kind=e.kind,
                resource_id=e.provider_native_id,
                changes=[
                    AttrChange(
                        path=c.path,
                        before=c.before,
                        after=c.after,
                        added=list(c.added),
                        removed=list(c.removed),
                    )
                    for c in e.changes
                ],
                restore_actions=e.restore_actions,
                restore_reason=e.restore_reason,
            )
            for e in plan.drift_entries
        ]
    pending: dict[str, ResourceChange] = {c.address: c for c in resource_changes(plan)}
    out: list[DriftEntry] = []
    for d in resource_drift(plan):
        restore = pending.get(d.address)
        if d.is_delete or (d.before is not None and d.after is None):
            kind, changes = "deleted", []
        else:
            if restore is not None and restore.is_noop:
                continue  # refreshed values the configuration doesn't manage; the plan changes nothing
            kind, changes = "modified", attribute_changes(d.type, d.before, d.after)
            if not changes:
                continue  # volatile noise only
        out.append(
            DriftEntry(
                address=d.address,
                type=d.type,
                name=d.name,
                module_address=d.module_address,
                kind=kind,
                resource_id=d.resource_id,
                changes=changes,
                restore_actions=restore.actions if restore else None,
                restore_reason=restore.action_reason if restore else None,
            )
        )
    return out




STATE_AHEAD_KIND = "state_ahead_of_code"
STATE_AHEAD_REASON = "delete_because_no_resource_config"


def state_ahead_entries(plan: ChangeSet | dict[str, Any]) -> list[DriftEntry]:
    """Resources the state tracks but the configuration no longer declares.

    A local ``terraform apply`` from an unmerged branch writes a resource to the shared state. Planned from the
    default branch, that resource is a plain delete whose reason is ``delete_because_no_resource_config``.
    Other delete reasons (``delete_because_wrong_repetition``, ``delete_because_count_index``,
    ``delete_because_each_key``) are changes in code shape and stay excluded, as does any address that also has
    a ``resource_drift`` row (that is drift, not state ahead of code).

    A raw or redacted plan dict is exact. A ``ChangeSet`` only knows the drift rows that survived volatile-noise
    filtering, and only counts when it was produced in ``drift`` mode.
    """
    out: list[DriftEntry] = []
    if isinstance(plan, ChangeSet):
        if plan.mode != "drift":
            return out
        drifted = {e.address for e in plan.drift_entries}
        for rc in plan.resource_changes:
            if (rc.actions == ("delete",) and rc.action_reason == STATE_AHEAD_REASON and not rc.instance_disambiguator
                    and rc.address not in drifted):
                out.append(DriftEntry(
                    address=rc.address, type=rc.resource_type, name=rc.name, module_address=rc.scope_path,
                    kind=STATE_AHEAD_KIND, resource_id=rc.resource_id, restore_reason=rc.action_reason,
                ))
        return out
    drifted = {row.get("address") for row in plan.get("resource_drift") or []}
    for row in plan.get("resource_changes") or []:
        change = row.get("change") or {}
        before = change.get("before")
        if (row.get("mode", "managed") == "managed" and not row.get("deposed")
                and list(change.get("actions") or []) == ["delete"]
                and (change.get("action_reason") or row.get("action_reason")) == STATE_AHEAD_REASON
                and row.get("address") not in drifted):
            ident = before.get("id") if isinstance(before, dict) else None
            out.append(DriftEntry(
                address=str(row["address"]), type=str(row.get("type") or ""), name=str(row.get("name") or ""),
                module_address=row.get("module_address"), kind=STATE_AHEAD_KIND,
                resource_id=ident if isinstance(ident, str) else None, restore_reason=STATE_AHEAD_REASON,
            ))
    return out


def drift_hash(plan: ChangeSet | dict[str, Any], addresses: Iterable[str]) -> str:
    """Stable hash of the drift observed for the given addresses.

    Used to bind an engineer's decision to the exact evidence they reviewed: the
    CI gate recomputes this from a fresh plan and blocks when it differs.

    Hash compatibility note:
        When any addressed resource carries sensitive or masked attributes,
        ``drift_hash`` includes ``ballast_sensitive_digest`` (a SHA-256 digest
        computed in the trusted redaction step over canonical sensitive values,
        never emitted in clear) so changes to masked attributes invalidate
        evidence. Plans with no sensitive attributes remain hash-compatible.
    """
    if isinstance(plan, ChangeSet):
        cs = plan if plan.redacted else redact_changeset(plan)
        return cs.drift_hash(addresses)
    redacted = plan if plan.get("ballast_redacted") else redact_plan(plan)
    cs = terraform_plan_to_changeset(redacted)
    return cs.drift_hash(addresses)


def fingerprint(
    *,
    commit_sha: str | None,
    state_serial: Any,
    state_lineage: str | None,
    address: str,
    drift_digest: str,
    engine: str = "terraform",
    state_digest: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "commit": commit_sha,
        "serial": state_serial,
        "lineage": state_lineage,
        "address": address,
        "drift": drift_digest,
    }
    if engine != "terraform":
        payload["engine"] = engine
    if state_digest is not None:
        payload["state_digest"] = state_digest
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
