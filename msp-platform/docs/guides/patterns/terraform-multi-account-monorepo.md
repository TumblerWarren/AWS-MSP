# Pattern: Multi-Account Monorepo and Provider-Alias Roots

## When to Use

Use this pattern when one repository contains:
- Separate roots targeting different AWS accounts (e.g. hub `135443845882` and member `334741109785`), **and/or**
- A single root that deploys into two or more accounts using Terraform `provider "aws"` aliases (e.g. `aws` / `aws.hub` and `aws.member`) with MSP `provider_roles` bindings.

## Minimal Repository Layout

```text
my-multi-account-monorepo/
├── .github/workflows/
│   ├── deploy.yml             # selects deployment role per root
│   ├── msp-drift.yml
│   ├── msp-pr-check.yml
│   ├── msp-restore.yml
│   └── msp-verify.yml
└── stacks/
    ├── hub-app/               # resources & state in hub account
    │   ├── .terraform.lock.hcl
    │   ├── backend.hcl
    │   ├── main.tf
    │   └── versions.tf
    ├── member-app/            # resources & state in member account
    │   ├── .terraform.lock.hcl
    │   ├── backend.hcl
    │   ├── main.tf
    │   └── versions.tf
    └── shared/                # single root deploying to hub + member via provider alias
        ├── .terraform.lock.hcl
        ├── backend.hcl
        ├── main.tf            # provider "aws" {} + provider "aws" { alias = "member" assume_role {...} }
        └── versions.tf        # required_version >= 1.10.0
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/msp-ci-plan-readonly`
  - `AWS_ROLE_ARN` = primary/hub deploy role ARN (when all roots share one entry role)
  - `MSP_APPROVED_PLAN_ROLES` = comma-separated or JSON list of any **non-standard** plan role ARNs (standard `msp-ci-plan-readonly` and chained `<prefix>member-plan` are automatically accepted when `AWS_CI_PLAN_ROLE_ARN` is set).
  - `MSP_APPROVED_APPLY_ROLES` = comma-separated or JSON list of apply role ARNs when multiple roots use **different** apply roles (for example both `arn:aws:iam::135443845882:role/msp-iac-test-deploy` and `arn:aws:iam::334741109785:role/msp-iac-test-deploy`), since `AWS_ROLE_ARN` only holds one ARN.
- **IAM trust for provider-alias roots (`stacks/shared` / `stacks/two-accounts`):**
  - The member apply role (`arn:aws:iam::<member>:role/<deploy-role>`) must allow `sts:AssumeRole` from the root's primary session role (e.g. `arn:aws:iam::<hub>:role/<deploy-role>`), because `apply` runs under the primary apply role and Terraform assumes the alias role.
  - Member accounts must also have `<prefix>member-plan`, `<prefix>state-reader`, and `<prefix>member-investigator` from `bootstrap/org/roles.json`.
- **Pinned image:** `hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28` (must be Terraform `>= 1.10` for `provider_roles` ephemeral variables).

## Binding Values

Set **`pr_group=root`** when each root deploys separately.

### Example 1: `stacks/shared` (`msp-iac-test-multi` — default `aws` on hub + `aws.member` alias)

| Field | Value |
|---|---|
| `root` | `stacks/shared` |
| `pr_group` | `root` |
| `account_id` | `135443845882` (hub) |
| `state_locator` | `s3://msp-sandbox-tfstate-135443845882/msp-iac-test-multi/shared/terraform.tfstate` |
| `plan_role_arn` | `arn:aws:iam::135443845882:role/msp-ci-plan-readonly` |
| `apply_role_arn` | `arn:aws:iam::135443845882:role/msp-iac-test-deploy` |
| **Provider accounts (`provider_roles`)** | `aws` -> account `135443845882`, plan `msp-ci-plan-readonly`, apply `msp-iac-test-deploy`<br>`aws.member` -> account `334741109785`, plan `msp-member-plan`, apply `arn:aws:iam::334741109785:role/msp-iac-test-deploy` |

### Example 2: `stacks/two-accounts` (`msp-iac-test-member` — two aliased providers `aws.hub` and `aws.member`)

Bind `aws.hub` to hub `msp-ci-plan-readonly` / `arn:aws:iam::135443845882:role/msp-iac-test-deploy` and `aws.member` to `arn:aws:iam::334741109785:role/msp-member-plan` / `arn:aws:iam::334741109785:role/msp-iac-test-deploy`.

## How `provider_roles` Works Safely

MSP generates ephemeral `variable "msp_role_*"` declarations and a temporary `zzzz_msp_bound_providers_override.tf` inside the runner projection (never committed to the repo). Because ephemeral inputs are not stored in `.tfplan` files, the saved plan bytes stay identical between read-only `plan` (`member-plan`) and `apply` (repository apply role).

## Supported Actions and Refusals

- **Restore AWS:** Supported for single-account roots and `provider_roles` roots when every alias in `provider_roles` has an `apply_role_arn`.
- **Update IaC:** Supported (`pr_group=root` opens one PR per root unless a shared module triggers cross-root grouping).
- **Defer:** Supported.
- **Refusals:**
  - `provider_roles` with Terraform `< 1.10` (or OpenTofu `< 1.11`) is refused.
  - Any `provider` block with `assume_role` inside a **child module** is refused (`move the provider configuration to the root and pass its alias to the module`).
  - Any root `provider` declaring `assume_role` that is not listed in `provider_roles` is refused.
  - Binding an alias to a hub role (`msp-ci-plan-readonly`) when the root's own runner session is a member role is refused (hub roles do not trust member roles).
  - Unapproved member-account apply roles missing from `MSP_APPROVED_APPLY_ROLES` / `MSP_APPROVED_ROLES` are refused.

## Worked Examples (`msp-iac-test-multi` and `msp-iac-test-member`)

- **`msp-iac-test-multi`:** Three roots: `stacks/hub-app` (`135443845882`), `stacks/member-app` (`334741109785`, state in `s3://msp-tfstate-334741109785`), and `stacks/shared` (deploys CloudWatch log groups and SQS queues into both accounts via `aws` and `aws.member`, state in hub bucket). `.github/workflows/deploy.yml` selects the deployment role per `root`.
- **`msp-iac-test-member` (`stacks/two-accounts`):** Uses `aws.hub` and `aws.member` aliases with `prod.tfvars` and `msp-platform/bootstrap/org/iac-test-deploy.json` (commit `4e94f98`) for assume-role chaining across accounts.

## Live Verification Status

**Not yet verified live.** Check 10 (Multi-account) was blocked in [live-acceptance-2026-12-13.md](../../validation/live-acceptance-2026-12-13.md), and neither `live-multi-account.md` nor `live-multi-account-monorepo.md` is present on `origin/master`.
