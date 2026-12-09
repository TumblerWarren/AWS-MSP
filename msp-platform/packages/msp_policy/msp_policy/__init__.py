"""MSP deterministic policy core: plan parsing, redaction, drift hashing, gate."""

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
from .redact import REDACTED, redact_plan
from .stacks import CANONICAL_ROOTS, validate_root_dir

__version__ = "0.1.0"

__all__ = [
    "AttrChange",
    "CANONICAL_ROOTS",
    "DriftEntry",
    "IMMUTABLE_REVISION_TYPES",
    "MODES",
    "PROTECTED_TYPES",
    "PROTECTED_TYPE_PREFIXES",
    "REDACTED",
    "ResourceChange",
    "attribute_changes",
    "canonical_ordered",
    "drift_entries",
    "drift_hash",
    "evaluate",
    "fingerprint",
    "is_protected_type",
    "load_plan",
    "redact_plan",
    "resolve_approved_adoptions",
    "resource_changes",
    "resource_drift",
    "to_markdown",
    "validate_root_dir",
]
