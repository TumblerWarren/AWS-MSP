"""Canonical Terraform stack registry shared across workflows, policy gate, and platform."""

from __future__ import annotations

from pathlib import PurePosixPath

CANONICAL_ROOTS: tuple[str, ...] = (
    "msp-sandbox-infra/stacks/networking",
    "msp-sandbox-infra/stacks/ec2",
    "msp-sandbox-infra/stacks/database",
    "msp-sandbox-infra/infra",
)

LEGACY_STANDALONE_ROOTS: tuple[str, ...] = ("infra",)


def normalize_root_dir(root_dir: str) -> str:
    cleaned = (root_dir or "").replace("\\", "/").strip().strip("/")
    if not cleaned or ".." in PurePosixPath(cleaned).parts:
        raise ValueError(f"Invalid Terraform root directory: {root_dir!r}")
    return cleaned


def validate_root_dir(root_dir: str, *, allow_legacy_infra: bool = True) -> str:
    cleaned = normalize_root_dir(root_dir)
    allowed = set(CANONICAL_ROOTS)
    if allow_legacy_infra:
        allowed.update(LEGACY_STANDALONE_ROOTS)
    if cleaned not in allowed:
        raise ValueError(
            f"Unsupported Terraform root directory {root_dir!r}; expected one of {sorted(allowed)}"
        )
    return cleaned
