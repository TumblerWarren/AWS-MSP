"""Canonical Terraform stack registry shared across workflows, policy gate, and platform."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Iterable

CANONICAL_ROOTS: tuple[str, ...] = (
    "ballast-sandbox-infra/stacks/networking",
    "ballast-sandbox-infra/stacks/ec2",
    "ballast-sandbox-infra/stacks/database",
    "ballast-sandbox-infra/infra",
)

LEGACY_STANDALONE_ROOTS: tuple[str, ...] = ("infra",)


def normalize_root_dir(root_dir: str) -> str:
    raw = (root_dir or "").replace("\\", "/").strip()
    if raw in (".", "./"):
        return "."
    cleaned = raw.strip("/")
    if not cleaned or raw.startswith("/"):
        raise ValueError(f"Invalid Terraform root directory: {root_dir!r}")
    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts or any(":" in part for part in posix.parts):
        raise ValueError(f"Invalid Terraform root directory: {root_dir!r}")
    return posix.as_posix()


def validate_root_dir(
    root_dir: str,
    *,
    allow_legacy_infra: bool = True,
    allowed_roots: Iterable[str] | None = None,
    allow_any_relative: bool = False,
) -> str:
    cleaned = normalize_root_dir(root_dir)
    if allow_any_relative:
        return cleaned
    if allowed_roots is not None:
        allowed = {normalize_root_dir(r) for r in allowed_roots}
    else:
        allowed = set(CANONICAL_ROOTS)
        if allow_legacy_infra:
            allowed.update(LEGACY_STANDALONE_ROOTS)
    if cleaned not in allowed:
        raise ValueError(
            f"Unsupported Terraform root directory {root_dir!r}; expected one of {sorted(allowed)}"
        )
    return cleaned
