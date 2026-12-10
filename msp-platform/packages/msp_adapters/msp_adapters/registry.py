"""Central registry resolving EngineAdapter implementations by engine name."""

from __future__ import annotations

from typing import Callable

from .base import DetectedUnit, EngineAdapter, RepoTree

ENGINE_KINDS: tuple[str, ...] = (
    "terraform",
    "opentofu",
    "terragrunt",
    "cloudformation",
    "sam",
    "cdk",
    "pulumi",
)


def _load_terraform_adapter() -> EngineAdapter:
    from .terraform import TerraformAdapter

    return TerraformAdapter()


def _load_cloudformation_adapter() -> EngineAdapter:
    from .cloudformation import CloudFormationAdapter

    return CloudFormationAdapter()


def _load_sam_adapter() -> EngineAdapter:
    from .sam import SamAdapter

    return SamAdapter()


def _load_cdk_adapter() -> EngineAdapter:
    from .cdk import CdkAdapter

    return CdkAdapter()


def _load_opentofu_adapter() -> EngineAdapter:
    from .opentofu import OpenTofuAdapter

    return OpenTofuAdapter()


def _load_terragrunt_adapter() -> EngineAdapter:
    from .terragrunt import TerragruntAdapter

    return TerragruntAdapter()


def _load_pulumi_adapter() -> EngineAdapter:
    from .pulumi import PulumiAdapter

    return PulumiAdapter()


_ADAPTER_FACTORIES: dict[str, Callable[[], EngineAdapter]] = {
    "terraform": _load_terraform_adapter,
    "cloudformation": _load_cloudformation_adapter,
    "sam": _load_sam_adapter,
    "cdk": _load_cdk_adapter,
    "opentofu": _load_opentofu_adapter,
    "terragrunt": _load_terragrunt_adapter,
    "pulumi": _load_pulumi_adapter,
}


def register_adapter(engine: str, factory: Callable[[], EngineAdapter]) -> None:
    if engine not in ENGINE_KINDS:
        raise ValueError(f"Unknown engine kind: {engine!r}")
    _ADAPTER_FACTORIES[engine] = factory


def registered_engines() -> tuple[str, ...]:
    return tuple(sorted(_ADAPTER_FACTORIES))


def is_registered(engine: str) -> bool:
    return str(engine or "").strip().lower() in _ADAPTER_FACTORIES


def get_adapter(engine: str = "terraform") -> EngineAdapter:
    norm = str(engine or "terraform").strip().lower()
    factory = _ADAPTER_FACTORIES.get(norm)
    if factory is None:
        raise ValueError(f"Unsupported or unregistered IaC engine: {engine!r}")
    return factory()


def detect_all(repo_tree: RepoTree) -> list[DetectedUnit]:
    units: list[DetectedUnit] = []
    for engine in registered_engines():
        units.extend(get_adapter(engine).detect(repo_tree))
    return units


def discover_all(repo_tree: RepoTree):
    """Discover all IaC units across registered adapters and detection-only heuristics."""
    from .detection import discover_repo

    return discover_repo(repo_tree)
