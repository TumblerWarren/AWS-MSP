# Pattern: Multi-Account Monorepo and Provider-Alias Roots

## When to Use

Use this pattern when one repository contains:
- Separate roots targeting different AWS accounts (e.g. hub `135443845882` and member `334741109785`), **and/or**
- A single root that deploys into two or more accounts using Terraform `provider "aws"` aliases (e.g. `aws` / `aws.hub` and `aws.member`) with Ballast `provider_roles` bindings.

## Minimal Repository Layout

```text
my-multi-account-monorepo/
├── .github/workflows/
│   ├── deploy.yml             # selects deployment role per root
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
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
  - `AWS_ROLE_ARN` = primary/hub deploy role ARN (when all roots share one entry role)
  - **Set by Ballast after approval, not by hand:**
    - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly`
    - `BALLAST_APPROVED_PLAN_ROLES` = JSON list of the hub role, every target `plan_role_arn` and every provider alias `plan_role_arn`.
    - `BALLAST_APPROVED_APPLY_ROLES` = JSON list of the apply roles you entered, including every provider alias apply role (for example both `arn:aws:iam::135443845882:role/msp-iac-test-deploy` and `arn:aws:iam::334741109785:role/msp-iac-test-deploy` in the test fixtures), since `AWS_ROLE_ARN` only holds one ARN.
    - If the repository already holds a different value, Ballast shows a conflict and leaves it. It keeps an existing value that already allows every role (a longer list or `*`), and updates a value it wrote itself when a later binding needs more roles.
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
| `plan_role_arn` | `arn:aws:iam::135443845882:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | `arn:aws:iam::135443845882:role/msp-iac-test-deploy` |
| **Provider accounts (`provider_roles`)** | `aws` -> account `135443845882`, plan `ballast-ci-plan-readonly`, apply `msp-iac-test-deploy`<br>`aws.member` -> account `334741109785`, plan `ballast-member-plan`, apply `arn:aws:iam::334741109785:role/msp-iac-test-deploy` |

### Example 2: `stacks/two-accounts` (`msp-iac-test-member` — two aliased providers `aws.hub` and `aws.member`)

Bind `aws.hub` to hub `ballast-ci-plan-readonly` / `arn:aws:iam::135443845882:role/msp-iac-test-deploy` and `aws.member` to `arn:aws:iam::334741109785:role/ballast-member-plan` / `arn:aws:iam::334741109785:role/msp-iac-test-deploy`.

## How `provider_roles` Works Safely

Ballast generates ephemeral `variable "ballast_role_*"` declarations and a temporary `zzzz_ballast_bound_providers_override.tf` inside the runner projection (never committed to the repo). Because ephemeral inputs are not stored in `.tfplan` files, the saved plan bytes stay identical between read-only `plan` (`member-plan`) and `apply` (repository apply role).

## Supported Actions and Refusals

- **Restore AWS:** Supported for single-account roots and `provider_roles` roots when every alias in `provider_roles` has an `apply_role_arn`.
- **Update IaC:** Supported (`pr_group=root` opens one PR per root unless a shared module triggers cross-root grouping).
- **Defer:** Supported.
- **Refusals:**
  - `provider_roles` with Terraform `< 1.10` (or OpenTofu `< 1.11`) is refused.
  - Any `provider` block with `assume_role` inside a **child module** is refused (`move the provider configuration to the root and pass its alias to the module`).
  - Any root `provider` declaring `assume_role` that is not listed in `provider_roles` is refused.
  - Binding an alias to a hub role (`ballast-ci-plan-readonly`) when the root's own runner session is a member role is refused (hub roles do not trust member roles).
  - Member-account apply roles missing from `BALLAST_APPROVED_APPLY_ROLES` / `BALLAST_APPROVED_ROLES` are refused. Ballast writes the variable after approval, so this appears only when a conflicting value already in the repository blocks the update (the checklist shows it).

## Worked Examples (`msp-iac-test-multi` and `msp-iac-test-member`)

- **`msp-iac-test-multi`:** Three roots: `stacks/hub-app` (`135443845882`), `stacks/member-app` (`334741109785`, state in `s3://msp-tfstate-334741109785`), and `stacks/shared` (deploys CloudWatch log groups and SQS queues into both accounts via `aws` and `aws.member`, state in hub bucket). `.github/workflows/deploy.yml` selects the deployment role per `root`.
- **`msp-iac-test-member` (`stacks/two-accounts`):** Uses `aws.hub` and `aws.member` aliases with `prod.tfvars` and `ballast-platform/bootstrap/org/iac-test-deploy.json` (commit `4e94f98`) for assume-role chaining across accounts.

## Live Verification Status

**Verified live (full A–F) on 2026-12-15** on the fresh Ballast install ([ballast-multi-account.md](../../validation/ballast-multi-account.md)):
- **`msp-iac-test-multi` (`stacks/hub-app`, `stacks/member-app`, `stacks/shared`):** Passed own deploys (`49464937563`, `49464940669`, `49464943619`), Verify, clean baselines, Restore AWS (`49475237915`, `49475242755`, `49475247769`), Defer, and **Update IaC (`pr_group=root`)** — PR #7 (`stacks/shared`, gate `49497532776`), PR #8 (`stacks/member-app`, gate `49497551017`), and PR #9 (`stacks/hub-app`, gate `49497569942`) merged serially with clean rescans (`scan-06ec32cf`, `scan-e292fe2b`, `scan-c2ab7ab0`), deferred SQS findings preserved, and final zero-finding scans (`scan-8bcca9fa`, `scan-b6a02f0b`, `scan-b4f8392f`).
- **`msp-iac-test-member` (`stacks/member`, `stacks/two-accounts`):** Passed full A–F including Update IaC PR #10 and PR #11 (`49495029343`, `49495049650`) and grouped cross-account Restore AWS (`49480751814`). Earlier 2026-12-14 runs are recorded in [live-multi-account-monorepo.md](../../validation/live-multi-account-monorepo.md) and [live-multi-account.md](../../validation/live-multi-account.md).
