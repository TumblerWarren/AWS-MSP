"""OpenTofu adapter for the central HCL runner."""

from .hcl_base import HclPlanAdapter


class OpenTofuAdapter(HclPlanAdapter):
    engine = "opentofu"
    min_version = (1, 7, 0)
    allowed_registries = ("registry.opentofu.org", "registry.terraform.io")
    allowed_lock_prefixes = tuple(f"{registry}/hashicorp/" for registry in allowed_registries)
