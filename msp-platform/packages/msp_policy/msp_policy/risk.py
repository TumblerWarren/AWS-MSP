"""Engine-neutral high-risk change detection and control-plane self-tamper guards (stdlib-only)."""

from __future__ import annotations

import json
from typing import Any, Iterable

_RECONCILE_SELF_PROTECTED_NAMES: tuple[str, ...] = (
    "msp-ci-",
    "msp-investigator-",
    "msp-platform-task",
    "msp-drift-reports",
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
    """Return True if a ResourceChange targets MSP's own IAM roles or report buckets."""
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


def high_risk_reasons(rc: Any) -> list[str]:
    """Identify security/availability high-risk attribute changes on a ResourceChange."""
    reasons: list[str] = []
    canonical = getattr(rc, "canonical_type", "") or ""
    rtype = getattr(rc, "resource_type", getattr(rc, "type", "")) or ""
    is_iam = canonical.startswith("AWS::IAM::") or rtype.startswith(("aws_iam_", "awscc_iam_"))
    diffs = getattr(rc, "attr_diffs", ()) or ()
    for d in diffs:
        segs = getattr(d, "path_segments", ()) or ()
        p = getattr(d, "path", "") or ".".join(segs)
        leaf = segs[-1] if segs else p.rsplit(".", 1)[-1]
        if p in _OPEN_CIDR_PATHS or leaf in _OPEN_CIDR_PATHS:
            added = getattr(d, "added", ())
            after_val = list(added) if added else getattr(d, "after", None)
            after_blob = json.dumps(after_val, default=str)
            if "0.0.0.0/0" in after_blob or "::/0" in after_blob:
                reasons.append(f"{rc.address}: introduces open public CIDR on {p}")
        elif is_iam and (p in _IAM_RISK_PATHS or leaf in _IAM_RISK_PATHS):
            reasons.append(f"{rc.address}: modifies IAM permissions/trust ({p})")
        elif (p in _BACKUP_RETENTION_PATHS or leaf in _BACKUP_RETENTION_PATHS) and isinstance(
            d.before, (int, float)
        ) and isinstance(d.after, (int, float)):
            if not isinstance(d.before, bool) and not isinstance(d.after, bool) and d.after < d.before:
                reasons.append(f"{rc.address}: lowers {p} ({d.before} -> {d.after})")
        elif (p in _DELETION_PROTECTION_PATHS or leaf in _DELETION_PROTECTION_PATHS) and (
            d.before is True and d.after is False
        ):
            reasons.append(f"{rc.address}: disables {p}")
    return reasons
