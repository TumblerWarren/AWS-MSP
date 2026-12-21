"""Deterministic remediation policy gate.

AI investigates and prepares; this module validates. It is evaluated inside the
authorised CI/CD job against the authoritative plan, and again by the platform.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from .adoption import MISSING, adoption_findings, at, equivalent, known, leaves
from .changeset import ChangeSet, ResourceChange, _path_is_marked, terraform_plan_to_changeset
from .drift import drift_hash
from .plan import canonical_ordered
from .redact import redact_changeset
from .resource_types import (
    IMMUTABLE_REVISION_CANONICAL_TYPES,
    PROTECTED_CANONICAL_TYPE_PREFIXES,
    PROTECTED_CANONICAL_TYPES,
    canonical_or_native_match,
    is_protected_canonical_type,
    to_canonical_type,
)
from .risk import high_risk_reasons, is_self_tamper_resource

MODES = ("restore", "update", "apply", "verify")

# Approval intent kinds whose approval is not an attribute-level adoption of live values.
# adopt: one new resource block plus one import block for an unmanaged resource.
# codify_state: the resource block of a resource that state tracks and the configuration omits.
# adopt_cleanup: the follow-up that deletes the import block an Adopt PR left behind, once the resource is in state.
TASK_ADOPT = "adopt"
TASK_CODIFY_STATE = "codify_state"
TASK_ADOPT_CLEANUP = "adopt_cleanup"
TASK_KINDS = (TASK_ADOPT, TASK_CODIFY_STATE, TASK_ADOPT_CLEANUP)
# Rules that keep blocking in update mode, where every other failed check is downgraded to a review item.
BLOCKING_IN_UPDATE = frozenset({
    "STALE_COMMIT", "ADOPT_EXCLUSIVE", "CODIFY_STATE_NOOP", "CODIFY_STATE_EXCLUSIVE",
    "ADOPT_CLEANUP_NOOP", "ADOPT_CLEANUP_EXCLUSIVE",
})

# Attributes an Adopt PR may add in the in-place update that Terraform plans next to an import. The provider leaves
# these null in state after an import (tags stay empty when the provider has default_tags), or they are Terraform-only
# flags with no AWS effect, so the first apply writes them. Only additions count: see ``_adopt_additive_paths``.
ADOPT_ADDITIVE_ATTRIBUTES = frozenset({
    "tags", "tags_all", "force_destroy", "force_detach_policies", "skip_destroy", "apply_immediately",
    "skip_final_snapshot", "delete_automated_backups", "user_data_replace_on_change", "timeouts",
})

# Never destroy or replace these in automated reconciliation.
# Exact AWS and AWSCC (Cloud Control API) stateful/critical resource types.
PROTECTED_TYPES = frozenset(
    {
        # Relational, document, graph, analytical, and in-memory databases
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_rds_cluster_instance",
        "aws_rds_global_cluster",
        "aws_db_subnet_group",
        "aws_docdb_cluster",
        "aws_docdb_cluster_instance",
        "aws_docdb_subnet_group",
        "aws_neptune_cluster",
        "aws_neptune_cluster_instance",
        "aws_neptune_subnet_group",
        "aws_redshift_cluster",
        "aws_redshiftserverless_namespace",
        "aws_redshiftserverless_workgroup",
        "aws_dynamodb_table",
        "aws_memorydb_cluster",
        # Search, streaming, containers, and Kubernetes control planes
        "aws_opensearch_domain",
        "aws_opensearchserverless_collection",
        "aws_elasticsearch_domain",
        "aws_msk_cluster",
        "aws_msk_serverless_cluster",
        "aws_ecr_repository",
        "aws_eks_cluster",
        # Storage, backup, encryption keys, secrets, DNS zones, and core VPC
        "aws_s3_bucket",
        "aws_s3_directory_bucket",
        "aws_glacier_vault",
        "aws_ebs_volume",
        "aws_efs_file_system",
        "aws_backup_vault",
        "aws_kms_key",
        "aws_secretsmanager_secret",
        "aws_cognito_user_pool",
        "aws_route53_zone",
        "aws_vpc",
        "aws_subnet",
        # AWSCC (Cloud Control API) equivalents
        "awscc_rds_db_instance",
        "awscc_rds_db_cluster",
        "awscc_rds_db_subnet_group",
        "awscc_rds_global_cluster",
        "awscc_docdb_db_cluster",
        "awscc_docdb_db_instance",
        "awscc_neptune_db_cluster",
        "awscc_neptune_db_instance",
        "awscc_redshift_cluster",
        "awscc_redshiftserverless_namespace",
        "awscc_redshiftserverless_workgroup",
        "awscc_dynamodb_table",
        "awscc_dynamodb_global_table",
        "awscc_memorydb_cluster",
        "awscc_opensearchservice_domain",
        "awscc_opensearchserverless_collection",
        "awscc_msk_cluster",
        "awscc_msk_serverless_cluster",
        "awscc_ecr_repository",
        "awscc_eks_cluster",
        "awscc_s3_bucket",
        "awscc_s3express_directory_bucket",
        "awscc_ec2_volume",
        "awscc_efs_file_system",
        "awscc_backup_backup_vault",
        "awscc_kms_key",
        "awscc_secretsmanager_secret",
        "awscc_cognito_user_pool",
        "awscc_route53_hosted_zone",
        "awscc_ec2_vpc",
        "awscc_ec2_subnet",
    }
)

# Resource type prefixes covering stateful cache and filesystem families.
PROTECTED_TYPE_PREFIXES: tuple[str, ...] = (
    "aws_elasticache_",
    "aws_fsx_",
    "awscc_elasticache_",
    "awscc_fsx_",
)


def is_protected_type(resource_type: str) -> bool:
    """Return True if resource_type (engine-native or canonical) maps to a protected type."""
    if resource_type.startswith("AWS::"):
        return is_protected_canonical_type(resource_type)
    canonical = to_canonical_type(resource_type, "terraform")
    if is_protected_canonical_type(canonical):
        return True
    return resource_type in PROTECTED_TYPES or resource_type.startswith(PROTECTED_TYPE_PREFIXES)


def _is_protected_rc(rc: ResourceChange) -> bool:
    return is_protected_canonical_type(rc.canonical_type) or is_protected_type(rc.resource_type)


def _is_immutable_revision_rc(rc: ResourceChange) -> bool:
    return rc.canonical_type in IMMUTABLE_REVISION_CANONICAL_TYPES or rc.resource_type in IMMUTABLE_REVISION_TYPES


# AWS resource types that legitimately force replacement revisions when updated in scope.
IMMUTABLE_REVISION_TYPES = frozenset(
    {
        "aws_ecs_task_definition",
        "aws_launch_template",
        "aws_vpc_security_group_ingress_rule",
        "aws_vpc_security_group_egress_rule",
    }
)


@dataclass
class Check:
    id: str
    # pass | warn | review | fail. ``fail`` blocks. ``review`` never blocks: it marks a change the engineer
    # should look at before merging (risky but allowed changes, companion updates, other environments).
    status: str
    message: str
    addresses: list[str] = field(default_factory=list)


def _format_replace_paths(paths: tuple[tuple[Any, ...], ...], reasons: tuple[str, ...] = ()) -> str:
    if paths:
        formatted = [".".join(str(seg) for seg in p) for p in paths]
        return " (replace_paths: " + ", ".join(formatted) + ")"
    if reasons:
        return " (replace_paths: " + ", ".join(reasons) + ")"
    return ""


def _change_signature_map(cs: ChangeSet) -> dict[tuple[str, str], dict[str, Any]]:
    """Build a lossless, instance-keyed canonical signature map of managed operations."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for c in cs.resource_changes:
        if not c.has_effective_operation:
            continue
        diffs = []
        for diff in c.attr_diffs:
            leaf = diff.path_segments[-1] if diff.path_segments else ""
            diffs.append(
                {
                    "path_segments": list(diff.path_segments),
                    "before": canonical_ordered(diff.before, leaf),
                    "after": canonical_ordered(diff.after, leaf),
                }
            )
        diffs.sort(key=lambda d: d["path_segments"])
        out[c.instance_key] = {
            "address": c.address,
            "deposed": c.instance_disambiguator,
            "type": c.resource_type,
            "canonical_type": c.canonical_type,
            "actions": list(c.actions),
            "action_reason": c.action_reason,
            "importing_id": c.importing_id,
            "importing_unknown": c.importing_unknown,
            "previous_address": c.previous_address,
            "replace_paths": [list(p) for p in c.replace_paths],
            "replacement_certainty": c.replacement_certainty,
            "changes": diffs,
            "after_unknown_paths": sorted(list(p) for p in c.after_unknown_paths),
        }
    return out


def _output_signature_map(cs: ChangeSet | None) -> dict[str, dict[str, Any]]:
    if cs is None:
        return {}
    return {
        output.name: {
            **output.signature_payload(),
            "sensitive_digest": output.sensitive_digest,
        }
        for output in cs.output_changes
        if not output.is_noop or output.sensitive or output.unknown_after or
        output.before_sensitive_paths or output.after_sensitive_paths or output.after_unknown_paths
    }


def _normalize_import_specs(raw_items: Iterable[Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for item in raw_items:
        if isinstance(item, str) and item.strip():
            specs.append({"import_id": item.strip(), "resource_type": None, "address": None})
        elif isinstance(item, dict) and str(item.get("import_id") or "").strip():
            specs.append(
                {
                    "import_id": str(item["import_id"]).strip(),
                    "resource_type": str(item["resource_type"]).strip() if item.get("resource_type") else None,
                    "address": str(item["address"]).strip() if item.get("address") else None,
                }
            )
    return specs


def _normalize_create_specs(raw_items: Iterable[Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for item in raw_items:
        if isinstance(item, str) and item.strip():
            specs.append({"resource_type": item.strip(), "address": None})
        elif isinstance(item, dict) and str(item.get("resource_type") or "").strip():
            specs.append(
                {
                    "resource_type": str(item["resource_type"]).strip(),
                    "address": str(item["address"]).strip() if item.get("address") else None,
                }
            )
    return specs


def _match_import_spec(c: ResourceChange, specs: list[dict[str, Any]]) -> int | None:
    if c.importing_id is None:
        return None
    for idx, spec in enumerate(specs):
        if c.importing_id != spec["import_id"]:
            continue
        if spec["resource_type"] and not canonical_or_native_match(
            (spec["resource_type"],), resource_type=c.resource_type, canonical_type=c.canonical_type
        ):
            continue
        if spec["address"] and c.address != spec["address"]:
            continue
        return idx
    return None


def _match_create_spec(c: ResourceChange, specs: list[dict[str, Any]], used: set[int]) -> int | None:
    # Prefer exact address+type match first, then resource_type-only 1-to-1 slot.
    for idx, spec in enumerate(specs):
        if idx in used:
            continue
        if spec["address"] and c.address == spec["address"] and canonical_or_native_match(
            (spec["resource_type"],), resource_type=c.resource_type, canonical_type=c.canonical_type
        ):
            return idx
    for idx, spec in enumerate(specs):
        if idx in used or spec["address"]:
            continue
        if canonical_or_native_match(
            (spec["resource_type"],), resource_type=c.resource_type, canonical_type=c.canonical_type
        ):
            return idx
    return None


def _is_self_tamper_resource(c: ResourceChange) -> bool:
    return is_self_tamper_resource(c)


def _high_risk_reasons(c: ResourceChange) -> list[str]:
    return high_risk_reasons(c)


def _extract_attr_path(obj: Any, path: str) -> Any:
    if not isinstance(obj, dict) or not path:
        return None
    cur: Any = obj
    segs = path.split(".")
    idx = 0
    while idx < len(segs):
        if isinstance(cur, dict):
            rem = ".".join(segs[idx:])
            if rem in cur:
                return cur[rem]
            seg = segs[idx]
            if seg in cur:
                cur = cur[seg]
                idx += 1
                continue
            return None
        elif isinstance(cur, list) and segs[idx].isdigit() and int(segs[idx]) < len(cur):
            cur = cur[int(segs[idx])]
            idx += 1
        else:
            return None
    return cur


def _values_match(actual: Any, desired: Any, *, match_mode: str = "exact") -> bool:
    if match_mode == "contains_cidr":
        desired_str = str(desired or "").strip()
        if not desired_str or not isinstance(actual, list):
            return False
        matched_desired = False
        has_open_cidr = False
        for entry in actual:
            if isinstance(entry, dict):
                cidrs = list(entry.get("cidr_blocks") or []) + list(entry.get("ipv6_cidr_blocks") or [])
                if desired_str in cidrs:
                    matched_desired = True
                if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
                    has_open_cidr = True
            elif isinstance(entry, str):
                if entry == desired_str:
                    matched_desired = True
                if entry in ("0.0.0.0/0", "::/0"):
                    has_open_cidr = True
        return matched_desired and not has_open_cidr

    if actual is None and desired is not None:
        return False
    if canonical_ordered(actual) == canonical_ordered(desired):
        return True
    if isinstance(actual, (int, float, bool)) or isinstance(desired, (int, float, bool)):
        return str(actual).lower() == str(desired).lower()
    return str(actual) == str(desired)


def _import_update_approved(c: ResourceChange, expected_values: list[dict[str, Any]]) -> bool:
    """Require exactly the approved, known before/after transition at every changed path."""
    approval_by_path: dict[str, dict[str, Any]] = {}
    for value in expected_values:
        if value.get("address") != c.address:
            continue
        path = str(value["attribute_path"]).strip()
        if (
            path in approval_by_path
            or not {"expected_before", "desired_value"} <= value.keys()
            or value.get("match_mode", "exact") != "exact"
        ):
            return False
        approval_by_path[path] = value

    if not isinstance(c.before, dict) or not isinstance(c.after, dict) or c.after_unknown_paths:
        return False
    changed_paths = list(leaves(c.before, c.after))
    if not changed_paths or len(changed_paths) != len(approval_by_path):
        return False
    if {".".join(path) for path in changed_paths} != approval_by_path.keys():
        return False
    for path in changed_paths:
        value = approval_by_path[".".join(path)]
        if (
            _path_is_marked(c.before_sensitive_paths, path)
            or _path_is_marked(c.after_sensitive_paths, path)
            or not known(value["expected_before"])
            or not known(value["desired_value"])
            or not equivalent(at(c.before, path), value["expected_before"], path)
            or not equivalent(at(c.after, path), value["desired_value"], path)
        ):
            return False
    return True


def _adopt_additive_paths(c: ResourceChange) -> tuple[list[str] | None, str]:
    """Paths an import's in-place update adds, when every changed path is additive and allow-listed.

    Returns ``(paths, "")``, or ``(None, reason)`` for anything else. Fails closed when the before/after values
    are missing, masked or unknown, because a change cannot then be shown to be additive.
    """
    if not isinstance(c.before, dict) or not isinstance(c.after, dict) or not c.before or not c.after:
        return None, "before/after values are unavailable"
    if c.after_unknown_paths:
        return None, "planned values are unknown"
    if not known(c.before) or not known(c.after):
        return None, "before/after values are masked"
    changed = list(leaves(c.before, c.after))
    if not changed:
        return None, "an update is planned but no attribute difference is visible"
    sensitive = c.before_sensitive_paths + c.after_sensitive_paths
    paths: list[str] = []
    for path in changed:
        label = ".".join(path)
        if not path or path[0] not in ADOPT_ADDITIVE_ATTRIBUTES:
            return None, f"{label or 'a change'} is not an allow-listed attribute"
        if _path_is_marked(sensitive, path):
            return None, f"{label} is sensitive"
        if at(c.before, path) not in (MISSING, None):
            return None, f"{label} changes an existing value"
        if at(c.after, path) in (MISSING, None):
            return None, f"{label} has no planned value"
        paths.append(label)
    return sorted(paths), ""


def verification_unresolved(plan: ChangeSet | dict[str, Any], allowed: Iterable[str] = ()) -> list[str]:
    """List pending operations and drift. An empty scope means the entire unit.

    Moves touch both endpoints. Root/stack outputs belong to the entire unit
    because plans do not reliably attribute an output change to one resource.
    """
    cs = plan if isinstance(plan, ChangeSet) else terraform_plan_to_changeset(plan, mode="verify")
    scope = set(allowed)
    unresolved = {d.address for d in cs.drift_entries if not scope or d.address in scope}
    for c in cs.resource_changes:
        if c.has_effective_operation:
            unresolved.update(
                address for address in (c.address, c.previous_address)
                if address and (not scope or address in scope)
            )
    unresolved.update(f"output.{o.name}" for o in cs.output_changes if not o.is_noop)
    return sorted(unresolved)


def resolve_approved_adoptions(
    intent: dict[str, Any],
    *,
    mode: str = "update",
    allowed_imports: Iterable[Any] | None = None,
    approved_creates: Iterable[Any] | None = None,
    approved_replaces: Iterable[Any] | None = None,
    expected_values: Iterable[Any] | None = None,
    allow_create: bool | None = None,
) -> list[dict[str, Any]] | None:
    """Resolve approved_adoptions from an approval intent, failing closed on address-only update approvals."""
    if intent.get("task_kind") in TASK_KINDS and not intent.get("approved_adoptions"):
        return None  # A dedicated task approval carries its own typed rules, never an attribute adoption.
    if "approved_adoptions" in intent:
        raw = intent["approved_adoptions"]
        return [] if raw is None else (list(raw) if isinstance(raw, list) else raw)
    imports = list(allowed_imports) if allowed_imports is not None else list(intent.get("allowed_imports") or [])
    creates = list(approved_creates) if approved_creates is not None else list(intent.get("approved_creates") or [])
    replaces = list(approved_replaces) if approved_replaces is not None else list(intent.get("approved_replaces") or [])
    values = list(expected_values) if expected_values is not None else list(intent.get("expected_values") or [])
    can_create = allow_create if allow_create is not None else (intent.get("allow_create") is True)
    if mode == "update" and not (imports or creates or replaces or values or can_create):
        # Older address-only approvals cannot authorize attribute adoption.
        return []
    return None


def evaluate(
    plan: ChangeSet | dict[str, Any],
    mode: str,
    allowed: Iterable[str] = (),
    *,
    expected_drift_hash: str | None = None,
    expected_commit: str | None = None,
    actual_commit: str | None = None,
    allow_create: bool = False,
    baseline_plan: ChangeSet | dict[str, Any] | None = None,
    allow_scoped_changes: bool = False,
    scoped_custom_addresses: Iterable[str] = (),
    allowed_imports: Iterable[Any] = (),
    approved_creates: Iterable[Any] = (),
    approved_replaces: Iterable[str] = (),
    expected_values: Iterable[dict[str, Any]] = (),
    approved_adoptions: list[dict[str, Any]] | None = None,
    compare_unchanged: bool = False,
    commit_revalidated: bool = False,
    targeted: bool = False,
    collateral: bool = False,
    exclusive_import: bool = False,
    codify_state: bool = False,
    adopt_cleanup: bool = False,
    removed_imports: Iterable[Any] = (),
) -> dict[str, Any]:
    """Gate one plan.

    Hard-safety violations return ``fail`` and block. Changes that need human judgement return ``review``,
    which never blocks and is listed first in the PR output. ``collateral`` gates an environment the engineer
    did not select: every planned change there is a ``review`` item, except the hard blocks.

    ``exclusive_import`` gates an Adopt PR: the only change the PR introduces is one import at the approved
    address and type (``ADOPT_EXCLUSIVE``). Terraform may plan an in-place update next to it, but only when every
    changed path is an addition on ``ADOPT_ADDITIVE_ATTRIBUTES`` (reported by ``ADOPT_ADDITIVE_ONLY``).
    ``codify_state`` gates a PR that writes the missing block of a
    resource the state already tracks: every approved address plans as a no-op (``CODIFY_STATE_NOOP``) and the
    PR introduces no change anywhere else (``CODIFY_STATE_EXCLUSIVE``). ``adopt_cleanup`` gates the PR that deletes the
    import block an Adopt PR left behind: ``removed_imports`` names exactly that one import, its address must plan as a
    no-op (``ADOPT_CLEANUP_NOOP``), and the PR introduces no other change (``ADOPT_CLEANUP_EXCLUSIVE``). Only the
    no-op import of the approved address may leave the baseline plan. These rules keep blocking in update mode.
    """
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
    cs_mode = "restore_plan" if mode == "restore" else ("verify" if mode == "verify" else "preview")
    cs = plan if isinstance(plan, ChangeSet) else terraform_plan_to_changeset(plan, mode=cs_mode, targeted=targeted)
    baseline_cs: ChangeSet | None = (
        None
        if baseline_plan is None
        else (baseline_plan if isinstance(baseline_plan, ChangeSet) else terraform_plan_to_changeset(baseline_plan))
    )

    allowed_set = set(allowed)
    custom_addr_set = set(scoped_custom_addresses)
    approved_replace_set = set(approved_replaces)
    import_specs = _normalize_import_specs(allowed_imports)
    create_specs = _normalize_create_specs(approved_creates)
    checks: list[Check] = []
    # Adopt: approved import addresses whose in-place update only adds allow-listed attributes, and why others fail.
    additive_imports: dict[tuple[str, str], list[str]] = {}
    additive_rejections: dict[tuple[str, str], str] = {}

    all_changes = list(cs.resource_changes)
    changes = [c for c in all_changes if not c.is_noop]
    effective_ops = [c for c in all_changes if c.has_effective_operation]

    # 1. Plan integrity
    partial_restore = mode == "restore" and (targeted or cs.completeness.targeted)
    incomplete = not cs.completeness.complete
    unapplyable_with_ops = (
        mode in ("restore", "apply") and not cs.completeness.applyable
        and (bool(effective_ops) or any(not o.is_noop for o in cs.output_changes))
    )
    if cs.completeness.errored or (incomplete and not partial_restore) or unapplyable_with_ops:
        checks.append(Check("PLAN_VALID", "fail", "Terraform reported an errored or incomplete plan."))
    else:
        checks.append(Check("PLAN_VALID", "pass", "Plan completed without errors."))
    if cs.completeness.unchecked_resources:
        unchecked_hit = sorted(set(cs.completeness.unchecked_resources) & allowed_set) if allowed_set else sorted(cs.completeness.unchecked_resources)
        if mode == "verify" or (mode == "restore" and unchecked_hit):
            checks.append(
                Check(
                    "UNCHECKED_RESOURCES",
                    "fail",
                    "Plan contains unchecked resources whose drift or restore state cannot be verified.",
                    unchecked_hit or sorted(cs.completeness.unchecked_resources),
                )
            )
        else:
            checks.append(
                Check(
                    "UNCHECKED_RESOURCES",
                    "warn",
                    "Plan contains resources not checked by engine drift detection.",
                    sorted(cs.completeness.unchecked_resources),
                )
            )
    if not cs.redacted:
        checks.append(Check("PLAN_REDACTED", "warn", "Plan was evaluated before redaction projection."))

    unrecognized = [c.address for c in all_changes if not c.is_recognized_action]
    if unrecognized:
        checks.append(
            Check("RECOGNIZED_ACTIONS", "fail", "Plan contains unrecognized Terraform action sequences.", unrecognized)
        )

    is_scoped_update = mode == "update" and (
        bool(allowed_set) or bool(import_specs) or bool(create_specs) or baseline_cs is not None
        or exclusive_import or codify_state or adopt_cleanup
    )

    # 2. Global protected-resource guard (skipped here in baseline-aware scoped mode so unchanged baseline items are attributed cleanly)
    if mode in ('update', 'apply') and not is_scoped_update:
        destructive = [c.address for c in changes if (c.is_delete or c.is_replace) and _is_protected_rc(c)]
        if destructive:
            checks.append(
                Check("PROTECTED_RESOURCES", "fail", "Plan would delete or replace protected resources.", destructive)
            )
        else:
            checks.append(Check("PROTECTED_RESOURCES", "pass", "No protected resource is deleted or replaced."))

    # 3. Mode-specific rules
    if mode == "update" and (approved_adoptions is not None or compare_unchanged):
        valid = isinstance(approved_adoptions, list) and bool(approved_adoptions)
        paths: set[tuple[str, tuple[str, ...]]] = set()
        for item in approved_adoptions if valid else []:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("address"), str)
                or item["address"] not in allowed_set
                or not isinstance(item.get("path"), list)
                or not item["path"]
                or any(not isinstance(part, str) or not part for part in item["path"])
                or not {"intended", "live"} <= item.keys()
                or not known(item["intended"])
                or not known(item["live"])
            ):
                valid = False
                break
            key = (item["address"], tuple(item["path"]))
            if key in paths:
                valid = False
                break
            paths.add(key)
        if (compare_unchanged and approved_adoptions is not None) or not (compare_unchanged or valid):
            checks.append(Check("ADOPTION_INTENT", "fail", "A valid attribute-level adoption approval is required."))
        elif not baseline_cs or baseline_cs.completeness.errored or not baseline_cs.completeness.complete:
            checks.append(Check("BASELINE_VALID", "fail", "A complete baseline plan is required for this comparison."))
        elif cs.redacted or baseline_cs.redacted:
            checks.append(Check("ADOPTION_EVIDENCE", "fail", "Compare the original plans inside the trusted policy job."))
        else:
            messages = {
                "ADOPTION_EVIDENCE": "Baseline and candidate must agree with the approved live and intended evidence.",
                "ADOPTION_OUTCOME": "Candidate must plan the approved live value at these paths.",
                "ADOPTION_SCOPE": "Unapproved plan changes. Preserve the baseline at these paths.",
            }
            deviations = adoption_findings(cs, baseline_cs, [] if compare_unchanged else approved_adoptions)
            for code, paths_with_issues in deviations.items():
                if paths_with_issues:
                    checks.append(Check(code, "fail", messages[code], sorted(set(paths_with_issues))))
            if not any(deviations.values()):
                checks.append(Check("ADOPTION_VERIFIED", "pass", "Only approved adoption changes affect the Terraform plan."))
    elif mode == "restore":
        if partial_restore and incomplete:
            unrepresented = (
                allowed_set - {c.address for c in all_changes}
            ) | set(cs.completeness.unchecked_resources)
            if unrepresented or cs.completeness.truncation_warnings:
                checks.append(Check(
                    "TARGETED_SCOPE_COVERAGE", "fail",
                    "Incomplete targeted plan lacks full evidence for approved addresses or their dependencies.",
                    sorted(unrepresented),
                ))
        if not allowed_set:
            checks.append(Check("SCOPE_DEFINED", "fail", "Restore requires an explicit list of allowed addresses."))
        state_ops = [c.address for c in effective_ops if c.is_state_only]
        if state_ops:
            checks.append(
                Check("RESTORE_STATE_OPS_BLOCKED", "fail", "Restore cannot execute import, move, or forget operations.", state_ops)
            )
        ignored_drift = [
            d.address
            for d in cs.drift_entries
            if d.address in allowed_set and d.ignored_properties
        ]
        if ignored_drift:
            checks.append(
                Check(
                    "RESTORE_IGNORED_PROPERTIES",
                    "fail",
                    "Restore cannot revert drifted properties ignored by the engine.",
                    sorted(set(ignored_drift)),
                )
            )
        out_of_scope = [c.address for c in changes if c.address not in allowed_set]
        checks.append(
            Check("SCOPE", "fail", "Plan changes resources outside the approved scope (blast radius).", out_of_scope)
            if out_of_scope
            else Check("SCOPE", "pass", "Every change is within the approved scope.")
        )
        in_scope = [c for c in changes if c.address in allowed_set]
        replaces = [c.address for c in in_scope if c.is_replace]
        deletes = [c.address for c in in_scope if c.is_delete]
        creates = [c.address for c in in_scope if c.is_create]
        checks.append(
            Check(
                "NO_REPLACEMENT",
                "fail" if replaces else "pass",
                "Restore would replace resources." if replaces else "No replacements.",
                replaces,
            )
        )
        checks.append(
            Check(
                "NO_DELETION",
                "fail" if deletes else "pass",
                "Restore would delete resources." if deletes else "No deletions.",
                deletes,
            )
        )
        deleted = {entry.address for entry in cs.drift_entries if entry.kind == "deleted"}
        unrelated_creates = sorted(set(creates) - deleted)
        if unrelated_creates:
            checks.append(Check(
                "NO_CREATION", "fail", "Restore can only re-create resources observed missing in AWS.",
                unrelated_creates,
            ))
        recreated = sorted(set(creates) & deleted)
        if recreated:
            checks.append(Check("RESTORE_RECREATION", "pass", "Restore re-creates deleted selected resources.", recreated))
        changed = {c.address for c in changes}
        nothing = sorted(a for a in allowed_set if a not in changed)
        if nothing:
            checks.append(
                Check("RESTORE_EFFECTIVE", "warn", "No change planned for some approved addresses (already restored?).", nothing)
            )
        changed_outputs = sorted(o.name for o in cs.output_changes if not o.is_noop)
        if changed_outputs:
            checks.append(
                Check("RESTORE_OUTPUT_CHANGES", "warn", "Restore plan also modifies Terraform output value(s).", changed_outputs)
            )

    elif is_scoped_update:
        if baseline_cs is not None and (baseline_cs.completeness.errored or not baseline_cs.completeness.complete):
            checks.append(Check("BASELINE_VALID", "fail", "A complete baseline plan is required for this comparison."))
        # Output changes never block (a block needs a hard-safety reason) but the merge review should see them.
        head_outputs, base_outputs = _output_signature_map(cs), _output_signature_map(baseline_cs)
        changed_outputs = [
            f"output.{name}" for name in sorted(head_outputs.keys() | base_outputs.keys())
            if head_outputs.get(name) != base_outputs.get(name)
        ]
        if changed_outputs:
            checks.append(Check("OUTPUT_CHANGES", "review", "The PR changes Terraform output(s) other stacks may read.",
                                changed_outputs))
        expected_val_list = [
            ev for ev in expected_values if isinstance(ev, dict) and str(ev.get("attribute_path") or "").strip()
        ]

        pr_sigs = _change_signature_map(cs)
        base_sigs = _change_signature_map(baseline_cs) if baseline_cs is not None else {}
        pr_by_key = {c.instance_key: c for c in effective_ops}

        pr_introduced: list[ResourceChange] = []
        pr_cleared_baseline: list[str] = []
        baseline_protected_residual: list[str] = []

        for key in sorted(set(pr_sigs) | set(base_sigs)):
            pr_s = pr_sigs.get(key)
            base_s = base_sigs.get(key)
            if pr_s == base_s:
                candidate = pr_by_key.get(key)
                if candidate is not None:
                    if candidate.is_import and candidate.is_update:
                        # The approved import lane must account for any live writes that will execute.
                        pr_introduced.append(candidate)
                    elif (candidate.is_delete or candidate.is_replace) and _is_protected_rc(candidate):
                        baseline_protected_residual.append(key[0])
                continue
            if key in pr_by_key:
                pr_introduced.append(pr_by_key[key])
            elif base_s is not None:
                pr_cleared_baseline.append(base_s["address"])

        if baseline_protected_residual:
            checks.append(
                Check(
                    "BASELINE_PROTECTED_WARNING",
                    "warn",
                    "Untouched baseline already plans protected delete/replace (blocked at deploy until resolved).",
                    sorted(set(baseline_protected_residual)),
                )
            )

        protected_bad: list[str] = []
        tamper_bad: list[str] = []
        import_bad: list[str] = []
        unapproved_imports: list[str] = []
        clean_imports: list[str] = []
        import_updates: list[str] = []
        unapproved_import_updates: list[str] = []
        matched_import_indices: set[int] = set()
        used_create_indices: set[int] = set()
        approved_created: list[str] = []
        unapproved_creates: list[str] = []
        moved_addrs: list[str] = []
        forget_addrs: list[str] = []
        unapproved_deletes: list[str] = []
        immutable_replaces: list[str] = []
        approved_replaced: list[str] = []
        stateful_replaces: list[str] = []
        dirty_scoped: list[str] = []
        scoped_custom: list[str] = []
        companion_updates: list[str] = []
        collateral_changes: list[str] = []
        high_risk_msgs: list[str] = []
        high_risk_addrs: list[str] = []

        def _record_high_risk(rc: ResourceChange) -> None:
            risk_msgs = _high_risk_reasons(rc)
            if risk_msgs:
                high_risk_msgs.extend(risk_msgs)
                high_risk_addrs.append(rc.address)

        def _collateral_label(rc: ResourceChange) -> str:
            paths = ", ".join(d.path for d in rc.attr_diffs[:6])
            return f"{rc.address} ({'+'.join(rc.actions)}{': ' + paths if paths else ''})"

        for c in pr_introduced:
            if _is_self_tamper_resource(c):
                tamper_bad.append(c.address)

            if c.is_create or c.is_update or c.is_replace or "create" in c.actions:
                _record_high_risk(c)

            if c.is_import:
                if (c.is_delete or c.is_replace) and _is_protected_rc(c):
                    protected_bad.append(c.address)
                if c.importing_unknown or c.is_move or c.actions not in (
                    ("no-op",), ("import",), ("update",), ("import", "update"),
                ) or c.is_replace:
                    import_bad.append(f"{c.address} (actions={list(c.actions)}, unknown={c.importing_unknown})")
                    continue
                m_idx = _match_import_spec(c, import_specs)
                if m_idx is None:
                    unapproved_imports.append(f"{c.address} (id={c.importing_id})")
                    continue
                matched_import_indices.add(m_idx)
                if c.is_update:
                    spec = import_specs[m_idx]
                    if (
                        exclusive_import and not collateral and len(import_specs) == 1
                        and spec["address"] and spec["resource_type"] and c.actions in (("update",), ("import", "update"))
                    ):
                        # An Adopt import may add allow-listed attributes. That is reported by ADOPT_ADDITIVE_ONLY.
                        additive, why = _adopt_additive_paths(c)
                        if additive is not None:
                            additive_imports[c.instance_key] = additive
                            continue
                        additive_rejections[c.instance_key] = why
                    if spec["address"] and spec["resource_type"] and _import_update_approved(c, expected_val_list):
                        import_updates.append(c.address)
                    else:
                        unapproved_import_updates.append(c.address)
                else:
                    clean_imports.append(c.address)
                continue

            if (c.is_delete or c.is_replace) and _is_protected_rc(c):
                protected_bad.append(c.address)
                continue

            if c.is_forget:
                forget_addrs.append(c.address)
                continue

            if c.is_move and (c.is_noop or c.actions == ("move",)):
                moved_addrs.append(f"{c.previous_address} -> {c.address}")
                continue

            if collateral and (c.is_create or c.is_delete or c.is_replace or c.is_update):
                # An environment the engineer did not select. Hard blocks above still apply. Everything else is shown.
                collateral_changes.append(_collateral_label(c))
                continue

            if c.is_create:
                c_idx = _match_create_spec(c, create_specs, used_create_indices)
                if c_idx is not None:
                    used_create_indices.add(c_idx)
                    approved_created.append(f"{c.address} ({c.type})")
                else:
                    unapproved_creates.append(f"{c.address} ({c.type})")
                continue

            if c.is_delete:
                unapproved_deletes.append(c.address)
                continue

            if c.is_replace:
                rp_note = _format_replace_paths(c.replace_paths, c.replacement_reasons)
                if _is_immutable_revision_rc(c) and c.address in allowed_set:
                    immutable_replaces.append(f"{c.address}{rp_note}")
                elif c.address in approved_replace_set:
                    approved_replaced.append(f"{c.address}{rp_note}")
                else:
                    stateful_replaces.append(f"{c.address}{rp_note}")
                continue

            if c.is_update:
                if c.address in allowed_set:
                    if c.address in custom_addr_set or (allow_scoped_changes and not custom_addr_set):
                        scoped_custom.append(c.address)
                    else:
                        dirty_scoped.append(c.address)
                else:
                    paths = ", ".join(d.path for d in c.attr_diffs)
                    label = f"{c.address} ({paths or 'update'})"
                    companion_updates.append(label)

        # Require every adopted (non-custom) scoped address to reconcile to no-op even if baseline == PR
        handled_special = set(protected_bad) | {a.split(" (")[0] for a in immutable_replaces + approved_replaced + stateful_replaces} | set(unapproved_deletes)
        for c in effective_ops:
            if (
                c.address in allowed_set
                and c.address not in custom_addr_set
                and not (allow_scoped_changes and not custom_addr_set)
                and c.address not in handled_special
                and not c.is_noop
                and not c.is_import
                and not c.is_create
                and not c.is_move
            ):
                if c.address not in dirty_scoped:
                    dirty_scoped.append(c.address)

        if exclusive_import:
            # An Adopt PR adds one resource and imports one live object. Nothing else may change in any environment.
            approved_one = (
                len(import_specs) == 1 and bool(import_specs[0]["address"]) and bool(import_specs[0]["resource_type"])
            )
            pure_imports: list[str] = []
            offenders: list[str] = []
            for c in pr_introduced:
                if (
                    approved_one and not collateral and c.is_import and not c.importing_unknown
                    and not c.is_move and _match_import_spec(c, import_specs) is not None
                ):
                    if c.actions in (("import",), ("no-op",)) or c.instance_key in additive_imports:
                        pure_imports.append(c.address)
                        continue
                why = additive_rejections.get(c.instance_key)
                offenders.append(f"{c.address} ({'+'.join(c.actions)}{': ' + why if why else ''})")
            offenders += [f"{address} (baseline change cleared)" for address in pr_cleared_baseline]
            offenders += changed_outputs
            problems = []
            if not collateral and not approved_one:
                problems.append("The approval must name exactly one import with its address and resource type.")
            if not collateral and len(pure_imports) != 1:
                problems.append(
                    "The PR plan must introduce exactly one pure import at the approved address and type, "
                    "optionally with an in-place update that only adds allow-listed attributes."
                )
            if offenders:
                problems.append("The PR introduces other changes.")
            checks.append(
                Check("ADOPT_EXCLUSIVE", "fail", " ".join(problems), sorted(set(offenders or pure_imports)))
                if problems
                else Check("ADOPT_EXCLUSIVE", "pass", "The PR introduces exactly one import and nothing else.",
                           pure_imports)
            )
            if additive_imports and not problems:
                checks.append(Check(
                    "ADOPT_ADDITIVE_ONLY", "warn",
                    "The first apply adds these attributes to the imported resource in AWS. Nothing existing changes.",
                    sorted(path for paths in additive_imports.values() for path in paths),
                ))

        if codify_state:
            # The resource already exists in state. Declaring it must plan no change for it and none elsewhere.
            not_noop = []
            for address in sorted(allowed_set):
                rows = [c for c in all_changes if c.address == address]
                if not rows or any(c.has_effective_operation for c in rows):
                    not_noop.append(address)
            if not allowed_set or not_noop:
                checks.append(Check(
                    "CODIFY_STATE_NOOP", "fail",
                    "Every approved address must plan as a no-op once its block is declared."
                    if allowed_set else "Codifying state needs the address of the resource to declare.",
                    not_noop,
                ))
            else:
                checks.append(Check("CODIFY_STATE_NOOP", "pass", "The declared resource plans as a no-op.",
                                    sorted(allowed_set)))
            codify_offenders = [
                f"{c.address} ({'+'.join(c.actions)})" for c in pr_introduced if c.address not in allowed_set
            ]
            codify_offenders += [f"{a} (baseline change cleared)" for a in pr_cleared_baseline if a not in allowed_set]
            codify_offenders += changed_outputs
            checks.append(
                Check("CODIFY_STATE_EXCLUSIVE", "fail", "The PR introduces changes beyond declaring the resource.",
                      sorted(set(codify_offenders)))
                if codify_offenders
                else Check("CODIFY_STATE_EXCLUSIVE", "pass", "The PR introduces no change beyond the declared resource.")
            )

        if adopt_cleanup:
            # The Adopt PR left its import block behind. Deleting it must change nothing: the resource is in state.
            removed_specs = _normalize_import_specs(removed_imports)
            approved_one = (
                len(removed_specs) == 1 and bool(removed_specs[0]["address"]) and bool(removed_specs[0]["resource_type"])
                and allowed_set == {removed_specs[0]["address"]}
            )
            cleanup_address = removed_specs[0]["address"] if approved_one else None

            def _is_noop_import_of_approval(address: str) -> bool:
                sigs = [s for s in base_sigs.values() if s["address"] == address]
                return bool(sigs) and all(
                    s["actions"] == ["no-op"] and s["importing_id"] == removed_specs[0]["import_id"]
                    and not s["importing_unknown"] and not s["previous_address"]
                    for s in sigs
                )

            if not collateral:
                rows = [c for c in all_changes if c.address == cleanup_address]
                if not approved_one or not rows or any(c.has_effective_operation for c in rows):
                    checks.append(Check(
                        "ADOPT_CLEANUP_NOOP", "fail",
                        "The approved address must exist and plan as a no-op once its import block is removed.",
                        sorted(allowed_set),
                    ))
                else:
                    checks.append(Check("ADOPT_CLEANUP_NOOP", "pass", "The adopted resource plans as a no-op.",
                                        [cleanup_address]))
            cleanup_offenders = [f"{c.address} ({'+'.join(c.actions)})" for c in pr_introduced]
            cleanup_offenders += [
                f"{a} (baseline change cleared)" for a in pr_cleared_baseline
                if collateral or not (approved_one and a == cleanup_address and _is_noop_import_of_approval(a))
            ]
            cleanup_offenders += changed_outputs
            cleanup_problems = []
            if not collateral and not approved_one:
                cleanup_problems.append(
                    "The approval must name exactly one removed import with its address and resource type, "
                    "and approve that address only.")
            if cleanup_offenders:
                cleanup_problems.append("The PR introduces changes beyond removing the import block.")
            checks.append(
                Check("ADOPT_CLEANUP_EXCLUSIVE", "fail", " ".join(cleanup_problems), sorted(set(cleanup_offenders)))
                if cleanup_problems
                else Check("ADOPT_CLEANUP_EXCLUSIVE", "pass", "The PR introduces no change beyond removing the import block.")
            )

        checks.append(
            Check(
                "PROTECTED_RESOURCES",
                "fail" if protected_bad else "pass",
                "PR would delete or replace protected resources."
                if protected_bad
                else "No PR-introduced delete or replace on protected resources.",
                protected_bad,
            )
        )
        if tamper_bad:
            checks.append(
                Check("NO_SELF_TAMPER", "fail", "Plan changes reconciliation trust or IAM controls.", tamper_bad)
            )
        if import_bad:
            checks.append(
                Check("IMPORT_SAFETY", "fail", "Unsafe or unresolved Terraform import detected.", import_bad)
            )
        if unapproved_imports:
            checks.append(
                Check("UNAPPROVED_IMPORT", "fail", "PR contains unapproved Terraform import IDs.", unapproved_imports)
            )
        if clean_imports:
            checks.append(Check("IMPORT_VERIFIED", "pass", "Exact approved Terraform import(s) verified cleanly.", clean_imports))
        if unapproved_import_updates:
            checks.append(Check(
                "IMPORT_WITH_UPDATE", "fail",
                "Import also changes live attributes without exact, address-scoped before/after approvals.",
                unapproved_import_updates,
            ))
        if import_updates:
            checks.append(Check(
                "APPROVED_IMPORT_UPDATE" if unapproved_import_updates else "IMPORT_WITH_UPDATE", "pass",
                "Import updates match the approved live attribute transitions.", import_updates,
            ))
        if forget_addrs:
            checks.append(
                Check("NO_UNAPPROVED_FORGET", "fail", "PR uses `removed` state forget operations without separate approval.", forget_addrs)
            )
        if moved_addrs:
            checks.append(Check("MOVED_RESOURCES", "warn", "PR moves state addresses via `moved` blocks.", moved_addrs))
        if unapproved_creates:
            checks.append(
                Check("UNAPPROVED_CREATE", "fail", "PR creates unapproved resources.", unapproved_creates)
            )
        if approved_created:
            checks.append(
                Check("NEW_RESOURCES_CREATED", "review", "PR creates engineer-approved new resource(s).", approved_created)
            )
        if unapproved_deletes:
            checks.append(
                Check("NO_UNAPPROVED_DELETE", "fail", "PR would delete existing managed resources.", unapproved_deletes)
            )
        if stateful_replaces:
            checks.append(
                Check("NO_STATEFUL_REPLACE", "fail", "PR forces replacement of stateful resource(s).", stateful_replaces)
            )
        if immutable_replaces:
            checks.append(
                Check(
                    "IMMUTABLE_REVISION",
                    "review",
                    "PR replaces immutable revision resource(s) inside approved scope.",
                    immutable_replaces,
                )
            )
        if approved_replaced:
            checks.append(
                Check(
                    "APPROVED_REPLACE",
                    "review",
                    "PR executes engineer-approved replacement(s).",
                    approved_replaced,
                )
            )
        if dirty_scoped:
            checks.append(
                Check("SCOPED_RECONCILED", "fail", "Adopted scoped resources still plan changes in PR.", dirty_scoped)
            )
        elif allowed_set and (custom_addr_set < allowed_set) and not (allow_scoped_changes and not custom_addr_set):
            checks.append(
                Check(
                    "SCOPED_RECONCILED",
                    "pass",
                    "Scoped resource(s) reconciled to 0 planned changes.",
                    sorted(allowed_set - custom_addr_set),
                )
            )
        if scoped_custom:
            checks.append(
                Check(
                    "SCOPED_CUSTOM_UPDATES",
                    "warn",
                    "Scoped custom Terraform update(s) will apply on next deploy.",
                    scoped_custom,
                )
            )
        if companion_updates:
            checks.append(
                Check(
                    "COMPANION_UPDATES",
                    "review",
                    "The PR also updates resource(s) outside the selected scope. Confirm these companion edits are intended.",
                    companion_updates,
                )
            )
        if collateral_changes:
            checks.append(
                Check(
                    "ENVIRONMENT_CHANGES",
                    "review",
                    "This PR changes the plan of an environment you did not select.",
                    collateral_changes,
                )
            )
        if high_risk_msgs:
            checks.append(
                Check(
                    "HIGH_RISK_CHANGE",
                    "review",
                    "; ".join(dict.fromkeys(high_risk_msgs)),
                    sorted(set(high_risk_addrs)),
                )
            )

        # Verify requested imports and desired custom values were actually honored in the PR plan.
        missing_imports: list[str] = []
        for idx, spec in enumerate(import_specs):
            if idx in matched_import_indices:
                continue
            already_bound = any(
                c.resource_id == spec["import_id"]
                and (not spec["address"] or c.address == spec["address"])
                and (
                    not spec["resource_type"]
                    or canonical_or_native_match(
                        (spec["resource_type"],), resource_type=c.resource_type, canonical_type=c.canonical_type
                    )
                )
                for c in all_changes
            )
            if not already_bound:
                missing_imports.append(spec["import_id"])
        if missing_imports:
            checks.append(
                Check(
                    "UNAPPROVED_IMPORT",
                    "fail",
                    "Approved import ID(s) did not appear in PR Terraform plan or destination binding.",
                    missing_imports,
                )
            )

        missing_vals: list[str] = []
        checked_val_addrs: list[str] = []
        for ev in expected_val_list:
            attr_path = str(ev["attribute_path"]).strip()
            desired = ev.get("desired_value")
            match_mode = str(ev.get("match_mode") or "exact")
            target_addr = ev.get("address")
            checked_val_addrs.append(f"{target_addr or '*'}.{attr_path}")
            candidates = [c for c in all_changes if not target_addr or c.address == target_addr]
            matched_val = any(
                _values_match(_extract_attr_path(c.after, attr_path), desired, match_mode=match_mode)
                for c in candidates
            )
            if not matched_val:
                missing_vals.append(f"{target_addr or '*'}.{attr_path} (value mismatch)")
        if missing_vals:
            checks.append(
                Check(
                    "OUTCOME_CHECK",
                    "fail",
                    "Planned after-state does not match requested custom value(s).",
                    missing_vals,
                )
            )
        elif expected_val_list:
            checks.append(
                Check(
                    "OUTCOME_CHECK",
                    "pass",
                    "Planned after-state matches engineer-specified custom value(s).",
                    checked_val_addrs,
                )
            )

    elif mode in ("update", "verify"):
        addrs = verification_unresolved(cs, allowed_set) if mode == "verify" else [c.address for c in changes]
        checks.append(
            Check("NO_CHANGES", "fail", "Terraform still plans changes; code does not match live AWS.", addrs)
            if addrs
            else Check("NO_CHANGES", "pass", "Plan shows no changes: Terraform matches live AWS.")
        )
    elif mode == "apply":
        apply_forgets = [c.address for c in effective_ops if c.is_forget]
        if apply_forgets:
            checks.append(
                Check("NO_UNAPPROVED_FORGET", "fail", "Apply plan cannot execute unapproved `removed` forget operations.", apply_forgets)
            )
        risky = [
            f"{c.address}{_format_replace_paths(c.replace_paths, c.replacement_reasons)}" if c.is_replace else c.address
            for c in changes
            if c.is_delete or c.is_replace
        ]
        if risky:
            checks.append(Check("DESTRUCTIVE_CHANGES", "warn", "Plan deletes or replaces resources.", risky))

    if mode == "update" and allow_create and not create_specs and not any(c.id == "UNAPPROVED_CREATE" for c in checks):
        checks.append(
            Check(
                "UNAPPROVED_CREATE",
                "fail",
                "allow_create in update mode requires explicit typed approved_creates specifications.",
            )
        )

    # 4. Stale evidence
    resolved_actual_commit = actual_commit or cs.state.commit_sha
    if expected_commit:
        if resolved_actual_commit and resolved_actual_commit != expected_commit:
            if commit_revalidated:
                checks.append(
                    Check(
                        "STALE_COMMIT",
                        "pass",
                        f"Terraform commit advanced cleanly ({expected_commit[:8]} -> {resolved_actual_commit[:8]}) with identical plan and configuration.",
                    )
                )
            else:
                checks.append(
                    Check(
                        "STALE_COMMIT",
                        "fail",
                        f"Terraform commit changed since the decision ({expected_commit[:8]} -> {resolved_actual_commit[:8]}).",
                    )
                )
        else:
            checks.append(Check("STALE_COMMIT", "pass", "Terraform commit matches the approved evidence."))
    actual_hash = None
    if expected_drift_hash:
        evidence_cs = baseline_cs if approved_adoptions is not None and baseline_cs is not None else cs
        hash_cs = evidence_cs if evidence_cs.redacted else redact_changeset(evidence_cs)
        actual_hash = drift_hash(hash_cs, allowed_set)
        if actual_hash != expected_drift_hash:
            if allowed_set and allowed_set <= {address for address, _ in additive_imports}:
                pass  # The only drift is the additive import update, which ADOPT_ADDITIVE_ONLY already reports.
            else:
                checks.append(
                    Check(
                        "STALE_EVIDENCE",
                        "fail",
                        "Live drift differs from the evidence the engineer approved.",
                        sorted(allowed_set),
                    )
                )
        else:
            checks.append(Check("STALE_EVIDENCE", "pass", "Live drift matches the approved evidence."))

    summary = {"create": 0, "update": 0, "delete": 0, "replace": 0, "import": 0, "move": 0, "forget": 0, "no-op": 0}
    for c in all_changes:
        summary[c.kind if c.kind in summary else "no-op"] += 1

    if mode == "update":
        reported_tamper = set(cs.engine_metadata.get("self_tamper_addresses") or [])
        baseline_ops = _change_signature_map(baseline_cs) if baseline_cs is not None else {}
        head_ops = _change_signature_map(cs)
        introduced = [c for c in effective_ops if head_ops[c.instance_key] != baseline_ops.get(c.instance_key)]
        tamper = sorted({c.address for c in introduced if c.address in reported_tamper or _is_self_tamper_resource(c)})
        protected = sorted({c.address for c in introduced if (c.is_delete or c.is_replace) and _is_protected_rc(c)})
        for check_id, message, addresses in (
            ("NO_SELF_TAMPER", "Plan changes reconciliation trust or IAM controls.", tamper),
            ("PROTECTED_RESOURCES", "Plan would delete or replace protected resources.", protected),
        ):
            if addresses and not any(check.id == check_id and check.status != "pass" for check in checks):
                checks = [check for check in checks if check.id != check_id]
                checks.append(Check(check_id, "review", message, addresses))
        # Updates end in GitHub review. Only the revision binding is a blocking
        # policy check here; agent-authored additions are checked on the diff.
        for check in checks:
            if check.status == "fail" and check.id not in BLOCKING_IN_UPDATE:
                check.status = "review"

    decision = "block" if any(c.status == "fail" for c in checks) else "allow"
    return {
        "decision": decision,
        "mode": mode,
        "allowed_addresses": sorted(allowed_set),
        "checks": [asdict(c) for c in checks],
        "needs_review": [asdict(c) for c in checks if c.status == "review"],
        "summary": summary,
        "changes": [
            {
                "address": c.address,
                "type": c.resource_type,
                "actions": list(c.actions),
                "importing_id": c.importing_id,
                "replace_paths": [list(p) for p in c.replace_paths],
            }
            for c in effective_ops
        ],
        "drift_hash": actual_hash,
        "terraform_version": cs.unit.engine_version or (cs.engine_metadata or {}).get("terraform_version"),
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


STATUS_ICON = {"pass": "✅", "fail": "❌", "warn": "⚠️", "review": "👀"}


def _code(text: Any, limit: int = 160) -> str:
    """Untrusted text as a one-line inline code span that cannot break out of a table cell."""
    value = " ".join(str(text).split())
    value = value.replace("`", "'").replace("|", "\\|")
    return "`" + (value if len(value) <= limit else value[: limit - 1] + "…") + "`"


def _message_cell(text: Any) -> str:
    """Gate messages keep their inline code. Table breaks, HTML and mentions are neutralised."""
    value = " ".join(str(text).split())
    for char in ("|", "<", ">", "@"):
        value = value.replace(char, "\\" + char)
    return value


def to_markdown(result: dict[str, Any]) -> str:
    verdict = "ALLOWED" if result["decision"] == "allow" else "BLOCKED"
    s = result["summary"]
    lines = [
        f"### Ballast policy gate: **{verdict}** (mode `{result['mode']}`)",
        "",
        (
            f"Plan: {s.get('create', 0)} to create, {s.get('update', 0)} to update, "
            f"{s.get('replace', 0)} to replace, {s.get('delete', 0)} to delete, "
            f"{s.get('import', 0)} to import, {s.get('move', 0)} moved, {s.get('forget', 0)} forgotten."
        ),
        "",
    ]
    ordered = sorted(result["checks"], key=lambda c: 0 if c["status"] == "fail" else 1 if c["status"] == "review" else 2)
    lines += ["| Check | Result | Detail |", "|---|---|---|"]
    for c in ordered:
        addrs = ", ".join(_code(a) for a in c["addresses"])
        detail = _message_cell(c["message"]) + (f" {addrs}" if addrs else "")
        lines.append(f"| {_code(c['id'])} | {STATUS_ICON.get(c['status'], c['status'])} {c['status']} | {detail} |")
    return "\n".join(lines) + "\n"
