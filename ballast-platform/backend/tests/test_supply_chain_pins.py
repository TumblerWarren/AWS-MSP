"""Pins that keep HashiCorp's December 2026 CI compromise (HCSEC-2026-64) out of what Ballast runs."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from ballast_adapters.hcl_base import TERRAFORM_IMAGE_DIGESTS, engine_image

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_every_workflow_action_is_pinned_to_a_full_commit_sha():
    unpinned = []
    for workflow in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
        for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), 1):
            match = re.match(r"\s*-?\s*uses:\s*([^\s#]+)", line)
            if match and not match.group(1).startswith("./") and not re.search(r"@[0-9a-f]{40}$", match.group(1)):
                unpinned.append(f"{workflow.name}:{number}: {match.group(1)}")
    assert not unpinned


def test_terraform_runs_from_a_digest_pinned_image():
    image = engine_image({"engine": "terraform", "terraform_version": "1.10.5"})
    assert image == f"hashicorp/terraform:1.10.5@{TERRAFORM_IMAGE_DIGESTS['1.10.5']}"
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) for digest in TERRAFORM_IMAGE_DIGESTS.values())


def test_unpinned_terraform_version_is_refused():
    with pytest.raises(ValueError, match="not a pinned version"):
        engine_image({"engine": "terraform", "terraform_version": "1.17.3"})


@pytest.mark.parametrize("root", ["infra", "bootstrap", "bootstrap/org"])
def test_platform_roots_pin_the_aws_provider_exactly_and_commit_the_lockfile(root):
    directory = REPO_ROOT / "ballast-platform" / root
    assert 'version = "= 5.100.0"' in (directory / "main.tf").read_text(encoding="utf-8")
    lock = (directory / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert 'version     = "5.100.0"' in lock and "h1:" in lock
