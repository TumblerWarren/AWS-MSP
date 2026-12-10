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


def _load_opentofu_adapter() -> EngineAdapter:
    from .opentofu import OpenTofuAdapter

    return OpenTofuAdapter()


_ADAPTER_FACTORIES: dict[str, Callable[[], EngineAdapter]] = {
    "terraform": _load_terraform_adapter,
    "opentofu": _load_opentofu_adapter,
}


def register_adapter(engine: str, factory: Callable[[], EngineAdapter]) -> None:
    if engine not in ENGINE_KINDS:
        raise ValueError(f"Unknown engine kind: {engine!r}")
    _ADAPTER_FACTORIES[engine] = factory


def registered_engines() -> tuple[str, ...]:
    return tuple(sorted(_ADAPTER_FACTORIES))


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
