# Supply-chain pins

HashiCorp found malicious activity in its CI on 5 December 2026 (bulletin HCSEC-2026-64) and advised pinning
Terraform, providers and HashiCorp GitHub Actions to releases from before the incident. MSP and the three IaC repos
only use releases published before 25 November 2026.

| What | Pin | Published |
|---|---|---|
| Terraform CLI (platform image, sandbox, MSP runs) | `hashicorp/terraform:1.10.5@sha256:679ac5e0…` | 22 Jan 2025 |
| Other Terraform versions MSP may run | `TERRAFORM_IMAGE_DIGESTS` in `packages/msp_adapters/msp_adapters/hcl_base.py`; any other version is refused | all before 25 Nov 2026 |
| AWS provider | `= 5.100.0`, checksums in committed `.terraform.lock.hcl` | 12 Jun 2025 |
| Random provider (IaC repos) | `= 3.9.1`, checksums in committed `.terraform.lock.hcl` | 11 Sep 2026 |
| `hashicorp/setup-terraform` | `b9cd54a3c349d3f38e8881555d616ced269862dd` (v3.1.2) | 19 Aug 2024 |
| Other GitHub Actions | full commit SHA, with the tag in a comment | |

Rules:

- Workflows use `uses: owner/action@<40-char sha> # <tag>`. `test_supply_chain_pins.py` fails on any tag reference.
- No `terraform init -upgrade` in any workflow.
- To add a Terraform version or provider release, check its push date and digest or hashes against a second source
  (Docker Hub tag history, registry `published-at`, HashiCorp's changelog) first.
