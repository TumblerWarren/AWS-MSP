"""MSP deterministic policy core: plan parsing, redaction, drift hashing, gate."""

from .changeset import (
    RECOGNIZED_ACTION_SEQUENCES,
    AttrChange as ChangeSetAttrChange,
    ChangeSet,
    Completeness,
    DriftEntry as ChangeSetDriftEntry,
    OutputChange,
    ResourceChange as ChangeSetResourceChange,
    StateSnapshot,
    UnitIdentity,
    attribute_changes_segmented,
    terraform_plan_to_changeset,
)
from .compatibility import (
    CAPABILITY_NAMES,
    CompatibilityReport,
    CompatibilityRule,
    RuleLocation,
    build_compatibility_report,
)
from .drift import DriftEntry, drift_entries, drift_hash, fingerprint
from .gate import (
    IMMUTABLE_REVISION_TYPES,
    MODES,
    PROTECTED_TYPE_PREFIXES,
    PROTECTED_TYPES,
    evaluate,
    is_protected_type,
    resolve_approved_adoptions,
    to_markdown,
)
from .plan import (
    AttrChange,
    ResourceChange,
    attribute_changes,
    canonical_ordered,
    load_plan,
    resource_changes,
    resource_drift,
)
from .redact import REDACTED, redact_changeset, redact_plan
from .resource_types import (
    CANONICAL_TYPE_BY_TERRAFORM,
    IMMUTABLE_REVISION_CANONICAL_TYPES,
    PROTECTED_CANONICAL_TYPE_PREFIXES,
    PROTECTED_CANONICAL_TYPES,
    VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE,
    is_protected_canonical_type,
    to_canonical_type,
)
from .risk import high_risk_reasons, is_self_tamper_resource
from .stacks import CANONICAL_ROOTS, validate_root_dir

__version__ = "0.1.0"

__all__ = [
    "AttrChange",
    "CANONICAL_ROOTS",
    "CANONICAL_TYPE_BY_TERRAFORM",
    "CAPABILITY_NAMES",
    "ChangeSet",
    "ChangeSetAttrChange",
    "ChangeSetDriftEntry",
    "ChangeSetResourceChange",
    "CompatibilityReport",
    "CompatibilityRule",
    "Completeness",
    "DriftEntry",
    "IMMUTABLE_REVISION_CANONICAL_TYPES",
    "IMMUTABLE_REVISION_TYPES",
    "MODES",
    "OutputChange",
    "PROTECTED_CANONICAL_TYPES",
    "PROTECTED_CANONICAL_TYPE_PREFIXES",
    "PROTECTED_TYPES",
    "PROTECTED_TYPE_PREFIXES",
    "REDACTED",
    "RECOGNIZED_ACTION_SEQUENCES",
    "ResourceChange",
    "RuleLocation",
    "StateSnapshot",
    "UnitIdentity",
    "VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE",
    "attribute_changes",
    "attribute_changes_segmented",
    "build_compatibility_report",
    "canonical_ordered",
    "drift_entries",
    "drift_hash",
    "evaluate",
    "fingerprint",
    "high_risk_reasons",
    "is_protected_canonical_type",
    "is_protected_type",
    "is_self_tamper_resource",
    "load_plan",
    "redact_changeset",
    "redact_plan",
    "resolve_approved_adoptions",
    "resource_changes",
    "resource_drift",
    "terraform_plan_to_changeset",
    "to_canonical_type",
    "to_markdown",
    "validate_root_dir",
]
