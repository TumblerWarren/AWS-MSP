"""Multi-engine IaC adapter package for Ballast."""

from .base import (
    AdapterCapabilities,
    ApplyResult,
    BoundUnit,
    ConsumerResolution,
    DetectedUnit,
    EngineAdapter,
    ExecutionContext,
    OpaqueDependency,
    PreviewResult,
    RepoTree,
    ReviewedArtifact,
    RevisionSpec,
    StaticCheckResult,
    UnregisteredConsumer,
)
from .detection import ENGINE_LABELS, DiscoveredUnit, discover_repo, unsupported_engine_compatibility
from .registry import (
    ENGINE_KINDS,
    detect_all,
    discover_all,
    get_adapter,
    is_registered,
    register_adapter,
    registered_engines,
)

__version__ = "0.1.0"

__all__ = [
    "AdapterCapabilities",
    "ApplyResult",
    "BoundUnit",
    "ConsumerResolution",
    "DetectedUnit",
    "DiscoveredUnit",
    "ENGINE_KINDS",
    "ENGINE_LABELS",
    "EngineAdapter",
    "ExecutionContext",
    "OpaqueDependency",
    "PreviewResult",
    "RepoTree",
    "ReviewedArtifact",
    "RevisionSpec",
    "StaticCheckResult",
    "UnregisteredConsumer",
    "detect_all",
    "discover_all",
    "discover_repo",
    "get_adapter",
    "is_registered",
    "register_adapter",
    "registered_engines",
    "unsupported_engine_compatibility",
]
