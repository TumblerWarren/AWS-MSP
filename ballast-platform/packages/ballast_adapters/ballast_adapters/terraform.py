"""Terraform EngineAdapter implementation."""

from __future__ import annotations

from ballast_policy.changeset import EngineKind

from .hcl_base import HclPlanAdapter


class TerraformAdapter(HclPlanAdapter):
    """Concrete EngineAdapter for HashiCorp Terraform (>= 1.5.0)."""

    engine: EngineKind = "terraform"
    image_prefix: str = "hashicorp/terraform"
    min_version: tuple[int, ...] = (1, 5, 0)
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",)
    allowed_lock_prefixes: tuple[str, ...] = ("registry.terraform.io/hashicorp/",)
