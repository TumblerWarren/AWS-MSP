# Pattern: Terraform Monorepo

## When to Use

Use this pattern when one repository contains multiple independent Terraform roots (for example `stacks/orders` and `stacks/payments`), optionally sharing local modules under `modules/`. Set `pr_group=root` when each root has its own deploy action and you want separate Update IaC PRs per root.

## Minimal Repository Layout

```text
my-monorepo/
├── .github/workflows/
│   ├── terraform-deploy.yml   # dispatches per stack input
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── modules/
│   ├── dynamodb-table/
│   ├── event-bus/
│   └── observability/
└── stacks/
    ├── orders/
    │   ├── .terraform.lock.hcl
    │   ├── backend.hcl
    │   ├── main.tf
    │   ├── prod.tfvars
    │   └── versions.tf
    └── payments/
        ├── .terraform.lock.hcl
        ├── backend.hcl
        ├── main.tf
        ├── prod.tfvars
        └── versions.tf
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (set by Ballast after approval)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `AWS_REGION` = target region (e.g. `ap-south-1`)
- **Environment:** `ballast-onboarding`
- **Pinned images & versions:**
  - Terraform image from `TERRAFORM_IMAGE_DIGESTS`, e.g. `hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28`.
  - Committed `.terraform.lock.hcl` inside each root directory.

## Binding Values

Onboard each stack as its own target and check **Open a separate PR for this root** (`pr_group=root`) when each root deploys independently:

| Field | `orders` Target | `payments` Target |
|---|---|---|
| `engine` | `terraform` | `terraform` |
| `root` | `stacks/orders` | `stacks/payments` |
| `environment` | `prod` | `prod` |
| `pr_group` | `root` | `root` |
| `workspace` | `default` | `default` |
| `state_locator` | `s3://<bucket>/msp-iac-microservices/orders/terraform.tfstate` | `s3://<bucket>/msp-iac-microservices/payments/terraform.tfstate` |
| `variable_files` | `prod.tfvars` | `prod.tfvars` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN | Repository apply role ARN |
| `terraform_version` | `1.10.5` | `1.10.5` |

## Supported Actions and Refusals

- **Restore AWS:** Supported per root/state file.
- **Update IaC:** Supported. With `pr_group=root`, Ballast opens separate branches and PRs (`stacks/orders` vs `stacks/payments`). If a patch edits a shared file (such as `modules/observability/main.tf`) used by both roots, Ballast automatically merges their PR groups and runs `ballast-pr-check.yml` across every affected consumer root.
- **Defer:** Supported per finding.
- **Refusals:** A PR that affects an unregistered root in the same repo, has opaque `file()`/dynamic module dependencies, or exceeds `BALLAST_MAX_CONSUMER_UNITS` (25) blocks in **Ballast Policy Gate**.

## Worked Example (`msp-iac-microservices-monorepo`)

- **Repository:** `TumblerWarren/msp-iac-microservices-monorepo` (branches `main` / `release`), with `stacks/orders` and `stacks/payments` sharing `modules/dynamodb-table`, `modules/event-bus`, and `modules/observability`.
- **Live acceptance scenario (`live-acceptance-2026-12-13.md`):**
  - **Restore AWS:** Restored `stacks/orders` billing queue (`fnd_01fdac4edc`, `VisibilityTimeout` 240 -> 90, run `49149188712`) and `stacks/payments` log group (`fnd_b3de041dc0`, retention 90 -> 30, run `49149192091`).
  - **Defer:** Deferred `stacks/orders` log finding `fnd_955d9f4c13`; it stayed deferred across scans, restores, and PRs.
  - **Update IaC (`pr_group=root`):** Batch `b1ce05bc55f64a3dbe795cee8a7abf8e` opened two independent PRs: PR #8 (`stacks/orders`, `d176e37a`, gate `49156588305`) and PR #9 (`stacks/payments`, `6f91ec5e`, gate `49156600894`). Both merged and rescans (`49157367428`, `49157374099`) were clean of open drift.

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-original-repos.md](../../validation/ballast-original-repos.md): `msp-iac-microservices-monorepo` `stacks/orders` & `stacks/payments`, own applies `49464992010` / `49464995553`, Verify `49472692212`, Restore AWS `49474887847` / `49476623044`, Defer `fnd_b03962944c`, Update IaC PR #20 with gate `49481792665` and clean payments rescan `scan-9ecfd842`, and final clean orders rescan `49485812665`). Earlier 2026-12-13 and 2026-12-14 runs are recorded in [live-acceptance-2026-12-13.md](../../validation/live-acceptance-2026-12-13.md) and [live-regression-original-repos.md](../../validation/live-regression-original-repos.md).
