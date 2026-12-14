"""Engine-neutral high-risk change detection and control-plane self-tamper guards (stdlib-only)."""

from __future__ import annotations

import json
from itertools import zip_longest
from typing import Any, Iterable, Iterator

from .plan import UNORDERED_SET_ATTRIBUTES, _equal, _list_delta

_RECONCILE_SELF_PROTECTED_NAMES: tuple[str, ...] = (
    "ballast-ci-",
    "ballast-investigator-",
    "ballast-platform-task",
    "ballast-drift-reports",
)

_OPEN_CIDR_PATHS: frozenset[str] = frozenset(
    {
        "ingress",
        "cidr_ipv4",
        "cidr_ipv6",
        "cidr_blocks",
        "ipv6_cidr_blocks",
        "SecurityGroupIngress",
        "CidrIp",
        "CidrIpv6",
        "cidrIp",
        "cidrIpv6",
        "cidrBlocks",
        "ipv6CidrBlocks",
    }
)

_IAM_RISK_PATHS: frozenset[str] = frozenset(
    {
        "assume_role_policy",
        "inline_policy",
        "inlinePolicy",
        "Policies",
        "policy",
        "policy_arn",
        "managed_policy_arns",
        "AssumeRolePolicyDocument",
        "PolicyDocument",
        "ManagedPolicyArns",
        "assumeRolePolicy",
        "policies",
        "policyArn",
        "managedPolicyArns",
    }
)

_BACKUP_RETENTION_PATHS: frozenset[str] = frozenset(
    {"backup_retention_period", "BackupRetentionPeriod", "backupRetentionPeriod"}
)

_DELETION_PROTECTION_PATHS: frozenset[str] = frozenset(
    {
        "deletion_protection",
        "disable_api_termination",
        "DeletionProtection",
        "DisableApiTermination",
        "deletionProtection",
        "disableApiTermination",
    }
)


def is_self_tamper_resource(rc: Any, *, protected_markers: Iterable[str] = ()) -> bool:
    """Return True if a ResourceChange targets Ballast's own IAM roles or report buckets."""
    canonical = getattr(rc, "canonical_type", "") or ""
    rtype = getattr(rc, "resource_type", getattr(rc, "type", "")) or ""
    is_iam_or_s3 = canonical.startswith(("AWS::IAM::", "AWS::S3::Bucket")) or rtype.startswith(
        ("aws_iam_", "aws_s3_bucket", "awscc_iam_", "awscc_s3_bucket")
    )
    if not is_iam_or_s3:
        return False
    markers = list(_RECONCILE_SELF_PROTECTED_NAMES) + [m.lower() for m in protected_markers if m]
    blob = json.dumps(
        {"address": getattr(rc, "address", ""), "before": getattr(rc, "before", None), "after": getattr(rc, "after", None)},
        default=str,
    ).lower()
    return any(marker in blob for marker in markers)


def _changed_descendants(
    path: tuple[str, ...], before: Any, after: Any
) -> Iterator[tuple[tuple[str, ...], Any, Any]]:
    leaf = path[-1] if path else ""
    if _equal(before, after, leaf):
        return
    yield path, before, after
    if isinstance(before, dict) or isinstance(after, dict):
        left = before if isinstance(before, dict) else {}
        right = after if isinstance(after, dict) else {}
        for key in sorted(left.keys() | right.keys()):
            yield from _changed_descendants((*path, key), left.get(key), right.get(key))
    if isinstance(before, list) or isinstance(after, list):
        left = before if isinstance(before, list) else []
        right = after if isinstance(after, list) else []
        if leaf in UNORDERED_SET_ATTRIBUTES:
            added, removed = _list_delta(left, right, leaf)
            pairs = [(None, item) for item in added] + [(item, None) for item in removed]
        else:
            pairs = zip_longest(left, right)
        for index, (old, new) in enumerate(pairs):
            yield from _changed_descendants((*path, str(index)), old, new)


def high_risk_reasons(rc: Any) -> list[str]:
    """Identify high-risk effects on security and availability, including nested values."""
    reasons: dict[str, str] = {}
    canonical = getattr(rc, "canonical_type", "") or ""
    rtype = getattr(rc, "resource_type", getattr(rc, "type", "")) or ""
    is_iam = canonical.startswith("AWS::IAM::") or rtype.startswith(("aws_iam_", "awscc_iam_"))

    def inspect(path: tuple[str, ...], before: Any, after: Any) -> None:
        leaf = path[-1] if path else ""
        label = ".".join(path)
        if leaf in _OPEN_CIDR_PATHS:
            if isinstance(after, list):
                after, _ = _list_delta(before if isinstance(before, list) else [], after, leaf)
            after_blob = json.dumps(after, default=str)
            if "0.0.0.0/0" in after_blob or "::/0" in after_blob:
                reasons[label] = f"{rc.address}: introduces open public CIDR on {label}"
        elif is_iam and leaf in _IAM_RISK_PATHS:
            reasons[label] = f"{rc.address}: modifies IAM permissions/trust ({label})"
        elif leaf in _BACKUP_RETENTION_PATHS and type(before) in (int, float) and type(after) in (int, float):
            if after < before:
                reasons[label] = f"{rc.address}: lowers {label} ({before} -> {after})"
        elif leaf in _DELETION_PROTECTION_PATHS and before is True and after is False:
            reasons[label] = f"{rc.address}: disables {label}"

    for diff in getattr(rc, "attr_diffs", ()) or ():
        segments = diff.path_segments or tuple(filter(None, diff.path.split(".")))
        for path, before, after in _changed_descendants(segments, diff.before, diff.after):
            inspect(path, before, after)

    if getattr(rc, "is_replace", False) or "create" in getattr(rc, "actions", ()):
        # A new instance can have risky values absent from the attribute diff.
        for path, before, after in _changed_descendants((), None, getattr(rc, "after", None)):
            inspect(path, before, after)

    security_paths = _OPEN_CIDR_PATHS | _BACKUP_RETENTION_PATHS | _DELETION_PROTECTION_PATHS
    if is_iam:
        security_paths |= _IAM_RISK_PATHS
    for path in getattr(rc, "after_unknown_paths", ()) or ():
        if not path or security_paths.intersection(path):
            label = ".".join(path) or "(resource)"
            reasons.setdefault(label, f"{rc.address}: unresolved security-sensitive value ({label})")

    return list(reasons.values())
