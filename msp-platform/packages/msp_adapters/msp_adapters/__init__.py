"""Multi-engine IaC adapter package for MSP."""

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
from .registry import ENGINE_KINDS, detect_all, get_adapter, register_adapter, registered_engines

__version__ = "0.1.0"

__all__ = [
    "AdapterCapabilities",
    "ApplyResult",
    "BoundUnit",
    "ConsumerResolution",
    "DetectedUnit",
    "ENGINE_KINDS",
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
    "get_adapter",
    "register_adapter",
    "registered_engines",
]
