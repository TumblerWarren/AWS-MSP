"""MSP deterministic policy core: plan parsing, redaction, drift hashing, gate."""

from .drift import DriftEntry, drift_entries, drift_hash, fingerprint
from .gate import IMMUTABLE_REVISION_TYPES, MODES, PROTECTED_TYPES, evaluate, to_markdown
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
    "REDACTED",
    "ResourceChange",
    "attribute_changes",
    "canonical_ordered",
    "drift_entries",
    "drift_hash",
    "evaluate",
    "fingerprint",
    "load_plan",
    "redact_plan",
    "resource_changes",
    "resource_drift",
    "to_markdown",
    "validate_root_dir",
]
