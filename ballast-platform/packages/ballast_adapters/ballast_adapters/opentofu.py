"""OpenTofu adapter for the central HCL runner."""

from .hcl_base import HclPlanAdapter


class OpenTofuAdapter(HclPlanAdapter):
    engine = "opentofu"
    min_version = (1, 7, 0)
    allowed_registries = ("registry.opentofu.org", "registry.terraform.io")
    allowed_lock_prefixes = tuple(f"{registry}/hashicorp/" for registry in allowed_registries)

    def detect(self, repo_tree):
        """Claim only roots with OpenTofu evidence (.tofu files, .opentofu-version, OpenTofu lockfile entries).

        HCL detection alone cannot tell the engines apart; without this every Terraform root would be
        claimed as OpenTofu, because OpenTofu runs earlier in discovery precedence.
        """
        from .detection import detect_opentofu

        tofu_dirs = {unit.path for unit in detect_opentofu(repo_tree)}
        return [unit for unit in super().detect(repo_tree) if unit.path in tofu_dirs]
