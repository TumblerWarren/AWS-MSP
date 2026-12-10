"""Resolve every onboarded unit a PR can change (Phase 4 blast radius).

``resolve_blast_radius`` is the single entry point shared by the backend (to prepare the approval
record and the UI consumer list) and the trusted central runner (the authority that plans and gates).
It asks each engine adapter for its consumers, merges the answers, and reports what blocks:
unregistered consumers, opaque or unresolvable graphs, and fan-out above ``MSP_MAX_CONSUMER_UNITS``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from msp_policy.blast_radius import max_consumer_units, unit_id, unit_key

from ._cfn_inputs import git_tree
from .base import BoundUnit, RepoTree
from .cdk import CDK_ASSEMBLY_COMPARE_REASON
from .registry import get_adapter

CFN_FAMILY = frozenset({"cloudformation", "sam", "cdk"})
HCL_ENGINES = frozenset({"terraform", "opentofu"})


@dataclass(frozen=True)
class ConsumerUnit:
    """One onboarded unit that the change reaches."""

    key: str
    unit_id: str
    unit: BoundUnit
    payload: dict[str, Any]

    @property
    def identity(self) -> dict[str, Any]:
        ident = self.unit.identity
        return {
            "engine": ident.engine,
            "path": ident.path,
            "workspace": ident.workspace,
            "environment": ident.environment,
            "account_id": ident.account_id,
            "region": ident.region,
            "target_id": ident.target_id,
        }

    def row(self) -> dict[str, Any]:
        return {"key": self.key, "unit_id": self.unit_id, **self.identity}


@dataclass
class BlastRadius:
    consumers: list[ConsumerUnit] = field(default_factory=list)
    unregistered: list[dict[str, Any]] = field(default_factory=list)
    opaque: list[dict[str, Any]] = field(default_factory=list)
    trust_boundary_violations: list[str] = field(default_factory=list)
    scoped_paths: frozenset[str] = frozenset()
    hcl_dirs: frozenset[str] = frozenset()
    private_edits: dict[str, bool] = field(default_factory=dict)
    limit: int = 25

    def find(self, key: str) -> ConsumerUnit | None:
        return next((c for c in self.consumers if c.key == key), None)

    def blocking_reasons(self) -> list[str]:
        """Every reason the PR cannot be planned and gated. Empty means plan all consumers."""
        reasons = [
            f"UNREGISTERED_CONSUMERS_AFFECTED: {u['engine']} {u['path']} is not onboarded. {u['howto']}"
            for u in self.unregistered
        ]
        reasons += [f"OPAQUE_DEPENDENCY: {o['unit_path']} {o['reason']}".strip() for o in self.opaque]
        reasons += [f"TRUST_BOUNDARY_CHANGED: {message}" for message in self.trust_boundary_violations]
        if len(self.consumers) > self.limit:
            reasons.append(
                f"BLAST_RADIUS_EXCEEDS_LIMIT: {len(self.consumers)} consumers exceed MSP_MAX_CONSUMER_UNITS={self.limit}."
            )
        if not self.consumers:
            reasons.append("NO_CONSUMERS: the PR does not affect any onboarded unit.")
        return reasons

    def to_dict(self) -> dict[str, Any]:
        return {
            "consumers": [{**c.row(), "payload": c.payload} for c in self.consumers],
            "unregistered": self.unregistered,
            "opaque": self.opaque,
            "trust_boundary_violations": self.trust_boundary_violations,
            "limit": self.limit,
            "blocking_reasons": self.blocking_reasons(),
        }


def bound_unit_from_payload(payload: Mapping[str, Any]) -> BoundUnit:
    """Validate one onboarded target payload with the adapter that owns its engine."""
    engine = str(payload.get("engine") or "terraform").strip().lower()
    if engine not in HCL_ENGINES:
        binding = {k: v for k, v in payload.items() if k != "terraform_version"}
        if engine == "terragrunt":
            binding.pop("workspace", None)  # normalized runner payloads echo the implicit default workspace
        return get_adapter(engine).validate_binding(binding)
    from .hcl_base import target_to_bound_unit

    return target_to_bound_unit(dict(payload), engine=engine)  # type: ignore[arg-type]


def key_for_unit(unit: BoundUnit) -> str:
    ident = unit.identity
    return unit_key(
        ident.engine, ident.account_id, ident.region, ident.path, ident.workspace,
        unit.engine_config.get("var_files"),
    )


def _consumer(payload: dict[str, Any], unit: BoundUnit) -> ConsumerUnit:
    key = key_for_unit(unit)
    return ConsumerUnit(key, unit_id(key), unit, payload)


def _tree_for(repo_dir: Path, revision: str) -> RepoTree:
    tree, _ = git_tree(repo_dir, revision)
    return RepoTree("", "", revision, tree.files, local_dir=repo_dir, reader=tree.reader)


def _unreg(engine: str, path: str, shared: Iterable[str], howto: str) -> dict[str, Any]:
    return {"engine": engine, "path": path, "shared_paths": sorted(shared), "howto": howto}


CFN_ONBOARD_HINT = "Onboard it in MSP (Repositories > Discover > Approve target) or revert the change to its files."


def resolve_blast_radius(
    repo_dir: Path,
    base_rev: str,
    head_rev: str,
    changed_paths: Sequence[str],
    payloads: Iterable[Mapping[str, Any]],
    *,
    cdk_assembly_diff: Callable[[Sequence[ConsumerUnit]], tuple[set[Any], list[str]]] | None = None,
    limit: int | None = None,
) -> BlastRadius:
    """Return every onboarded unit whose dependency closure includes a changed path.

    ``payloads`` are all onboarded targets for the repository, as dispatched to the runner. Invalid
    payloads raise. Anything MSP cannot resolve is reported in ``opaque``, never silently dropped.
    ``cdk_assembly_diff`` receives the CDK candidates and returns pairs of app path and synthesized stack key
    (``aws://account/region/stack``) that differ between base and head, plus any errors.
    """
    changed = [p for p in changed_paths if p]
    result = BlastRadius(limit=max_consumer_units() if limit is None else limit)
    bound: list[tuple[dict[str, Any], BoundUnit]] = []
    seen: set[str] = set()
    for payload in payloads:
        raw = dict(payload)
        unit = bound_unit_from_payload(raw)
        key = key_for_unit(unit)
        if key in seen:
            continue
        seen.add(key)
        bound.append((raw, unit))
    by_unit = {id(unit): raw for raw, unit in bound}
    affected: dict[str, ConsumerUnit] = {}
    scoped: set[str] = set()
    hcl_dirs: set[str] = set()

    def add(units: Iterable[BoundUnit]) -> None:
        for unit in units:
            consumer = _consumer(by_unit[id(unit)], unit)
            affected.setdefault(consumer.key, consumer)

    hcl = [unit for _, unit in bound if unit.identity.engine in HCL_ENGINES]
    if hcl:
        adapter = get_adapter("opentofu" if any(u.identity.engine == "opentofu" for u in hcl) else "terraform")
        scan = adapter.scan_consumers(repo_dir, base_rev, head_rev, changed, hcl)  # type: ignore[attr-defined]
        add(scan.affected)
        hcl_dirs |= set(scan.covered)
        result.unregistered += [
            _unreg(adapter.engine, str(u["path"]), u["shared_paths"], str(u["howto"])) for u in scan.unregistered
        ]
        result.opaque += [
            {"unit_path": o.unit_path, "file_path": o.file_path, "reason": o.reason} for o in scan.opaque
        ]
        result.trust_boundary_violations += list(scan.trust_boundary_violations)
        hit_roots = {str(row["root_dir"]): bool(row["private_edits"]) for row in scan.matrix}
        for unit in scan.affected:
            result.private_edits[key_for_unit(unit)] = hit_roots.get(_norm(unit.identity.path), False)

    engines = sorted({unit.identity.engine for _, unit in bound} - HCL_ENGINES)
    tree = _tree_for(repo_dir, head_rev) if engines else None
    for engine in engines:
        units = [unit for _, unit in bound if unit.identity.engine == engine]
        resolution = get_adapter(engine).consumers(tree, base_rev, head_rev, changed, units)
        scoped |= set(resolution.scoped_paths)
        result.unregistered += [
            _unreg(u.engine, u.path, u.shared_paths, f"{u.reason}. {CFN_ONBOARD_HINT}")
            for u in resolution.affected_unregistered
        ]
        result.trust_boundary_violations += list(resolution.trust_boundary_violations)
        candidates = list(resolution.affected_registered)
        compare = [o for o in resolution.opaque_dependencies if o.reason == CDK_ASSEMBLY_COMPARE_REASON]
        other = [o for o in resolution.opaque_dependencies if o.reason != CDK_ASSEMBLY_COMPARE_REASON]
        result.opaque += [{"unit_path": o.unit_path, "file_path": o.file_path, "reason": o.reason} for o in other]
        if compare and cdk_assembly_diff is not None:
            consumers = [_consumer(by_unit[id(u)], u) for u in candidates]
            stack_keys, errors = cdk_assembly_diff(consumers)
            for error in errors:
                result.opaque.append({"unit_path": "*", "file_path": "", "reason": error})
            if not errors:
                # Entries are (app path, stack key). A bare stack key from an older callback matches any app.
                keyed = {item for item in stack_keys if isinstance(item, tuple)}
                bare = {item for item in stack_keys if isinstance(item, str)}
                matched = set()
                for unit in candidates:
                    ident = unit.identity
                    key = f"aws://{ident.account_id}/{ident.region}/{ident.workspace}"
                    for hit in ((ident.path, key), key):
                        if hit in keyed or hit in bare:
                            matched.add(hit)
                            add([unit])
                for app, stack_key in sorted(keyed - matched):
                    result.unregistered.append(
                        _unreg("cdk", app, changed,
                               f"The synthesized stack {stack_key} is not onboarded for this app. {CFN_ONBOARD_HINT}")
                    )
                for stack_key in sorted(bare - matched):
                    result.unregistered.append(
                        _unreg("cdk", stack_key, changed,
                               f"The synthesized stack {stack_key} is not onboarded. {CFN_ONBOARD_HINT}"))
                continue
        elif compare:
            result.opaque += [{"unit_path": o.unit_path, "file_path": o.file_path, "reason": o.reason} for o in compare]
        add(candidates)

    result.consumers = sorted(affected.values(), key=lambda c: c.key)
    result.scoped_paths = frozenset(scoped)
    result.hcl_dirs = frozenset(hcl_dirs)
    return result


def _norm(path: str) -> str:
    raw = (path or "").replace("\\", "/").strip().strip("/")
    return raw or "."
