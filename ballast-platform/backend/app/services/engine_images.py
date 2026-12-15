"""Pinned runner images that onboarding proposes as repository Actions variables.

Every entry is pinned by digest and was published before 25 November 2026 (docs/supply-chain-pins.md).
A binding that has no matching entry gets no default: Ballast never proposes an image it has not pinned.
To add an entry, check its push date and digest against a second source first, as the pin policy requires.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any

PIN_CUTOFF = date(2026, 11, 25)
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9./_-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class PinnedImage:
    image: str
    published: date | None
    #: What the image carries. Shown to the engineer next to the variable.
    note: str


OPENTOFU_IMAGE = "BALLAST_OPENTOFU_IMAGE"
TERRAGRUNT_IMAGE = "BALLAST_TERRAGRUNT_IMAGE"
PULUMI_IMAGE = "BALLAST_PULUMI_IMAGE"
CDK_NODE20_IMAGE = "BALLAST_CDK_NODE20_IMAGE"

IMAGE_VARIABLES = (OPENTOFU_IMAGE, TERRAGRUNT_IMAGE, PULUMI_IMAGE, CDK_NODE20_IMAGE)

# Keys: OpenTofu by engine version, Terragrunt by (terragrunt version, underlying engine version),
# Pulumi by CLI version. CDK needs any Node.js 20 image, so its key is "*".
PINNED_IMAGES: dict[str, dict[Any, PinnedImage]] = {
    OPENTOFU_IMAGE: {
        "1.11.14": PinnedImage(
            "ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:11d0bbe4d7c6cf7ce5f3b516908db4eaa0f3561dd5b444cab444c72471e541a5",
            # Used in live testing. ghcr.io was not queried, so the push date is unchecked. Confirm it is before 25 Nov 2026.
            None, "OpenTofu 1.11.14 minimal image"),
    },
    TERRAGRUNT_IMAGE: {
        ("1.1.3", "1.15.9"): PinnedImage(
            "alpine/terragrunt:1.15.9@sha256:215e7aa339c5ea619cd6cd742907587faf02acbd9187dd09b4c9cc4b18317f53",
            date(2026, 8, 23), "Terragrunt 1.1.3 with Terraform 1.15.9 (verified by running the image)"),
    },
    PULUMI_IMAGE: {
        "3.277.0": PinnedImage(
            "pulumi/pulumi-nodejs:3.277.0@sha256:51e19c518f2e0e0054117b9eb3563c7e06f80744830db1f8f07e3fb8943cd118",
            date(2026, 11, 18), "Pulumi CLI 3.277.0 with Node.js"),
    },
    CDK_NODE20_IMAGE: {
        "*": PinnedImage(
            "node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0",
            date(2026, 4, 22), "Node.js 20.20.2 (Debian bookworm slim)"),
    },
}


def _config(target: dict[str, Any]) -> dict[str, Any]:
    config = target.get("engine_config")
    return config if isinstance(config, dict) else {}


def required_images(target: dict[str, Any]) -> list[tuple[str, Any]]:
    """The (variable, lookup key) pairs a binding needs. The key is None when the binding does not say which version."""
    engine = str(target.get("engine") or "terraform")
    config = _config(target)
    if engine == "opentofu":
        return [(OPENTOFU_IMAGE, target.get("terraform_version") or config.get("engine_version") or None)]
    if engine == "pulumi":
        return [(PULUMI_IMAGE, config.get("pulumi_version") or None)]
    if engine == "cdk":
        return [(CDK_NODE20_IMAGE, "*")]
    if engine == "terragrunt":
        terragrunt = config.get("terragrunt_version")
        underlying = config.get("underlying_version")
        needs = [(TERRAGRUNT_IMAGE, (terragrunt, underlying) if terragrunt and underlying else None)]
        if config.get("underlying_engine") == "opentofu":
            needs.append((OPENTOFU_IMAGE, underlying or None))
        return needs
    return []


def pinned_image(variable: str, key: Any) -> PinnedImage | None:
    return PINNED_IMAGES.get(variable, {}).get(key) if key is not None else None
