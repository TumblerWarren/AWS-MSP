# Supply-chain pins

HashiCorp found malicious activity in its CI on 5 December 2026 (bulletin HCSEC-2026-64) and advised pinning
Terraform, providers and HashiCorp GitHub Actions to releases from before the incident. Ballast and the three IaC repos
only use releases published before 25 November 2026.

| What | Pin | Published |
|---|---|---|
| Terraform CLI (platform image, sandbox, Ballast runs) | `hashicorp/terraform:1.10.5@sha256:679ac5e0…` | 22 Jan 2025 |
| Other Terraform versions Ballast may run | `TERRAFORM_IMAGE_DIGESTS` in `packages/ballast_adapters/ballast_adapters/hcl_base.py`; any other version is refused | all before 25 Nov 2026 |
| AWS provider | `= 5.100.0`, checksums in committed `.terraform.lock.hcl` | 12 Jun 2025 |
| Random provider (IaC repos) | `= 3.9.1`, checksums in committed `.terraform.lock.hcl` | 11 Sep 2026 |
| `hashicorp/setup-terraform` | `b9cd54a3c349d3f38e8881555d616ced269862dd` (v3.1.2) | 19 Aug 2024 |
| Other GitHub Actions | full commit SHA, with the tag in a comment | |

Runner images that onboarding sets as repository variables (table in `backend/app/services/engine_images.py`):

| Variable | Pin | Published |
|---|---|---|
| `BALLAST_OPENTOFU_IMAGE` | `ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:11d0bbe4…` | not checked (see below) |
| `BALLAST_TERRAGRUNT_IMAGE` | `alpine/terragrunt:1.15.9@sha256:215e7aa3…` (Terragrunt 1.1.3, Terraform 1.15.9) | 23 Aug 2026 |
| `BALLAST_PULUMI_IMAGE` | `pulumi/pulumi-nodejs:3.277.0@sha256:51e19c51…` | 18 Nov 2026 |
| `BALLAST_CDK_NODE20_IMAGE` | `node:20.20.2-bookworm-slim@sha256:2cf067cf…` | 22 Apr 2026 |

The digests and dates were checked against Docker Hub. The OpenTofu image is on ghcr.io, which was not queried; confirm its push date is before 25 November 2026 before relying on it. Ballast proposes an image only for the exact engine version in its table.

Rules:

- Workflows use `uses: owner/action@<40-char sha> # <tag>`. `test_supply_chain_pins.py` fails on any tag reference.
- No `terraform init -upgrade` in any workflow.
- To add a Terraform version or provider release, check its push date and digest or hashes against a second source
  (Docker Hub tag history, registry `published-at`, HashiCorp's changelog) first.
