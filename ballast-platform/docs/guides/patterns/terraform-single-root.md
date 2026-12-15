# Pattern: Single-Root Terraform

## When to Use

Use this pattern when one repository manages a single Terraform root directory (for example `envs/prod` or `.`) with one S3 state key in a single AWS account.

## Minimal Repository Layout

```text
my-terraform-repo/
├── .github/workflows/
│   ├── terraform-deploy.yml
│   ├── ballast-drift.yml          # installed by Ballast PR
│   ├── ballast-pr-check.yml       # installed by Ballast PR
│   ├── ballast-restore.yml        # installed by Ballast PR
│   └── ballast-verify.yml         # installed by Ballast PR
├── envs/prod/
│   ├── .terraform.lock.hcl
│   ├── backend.hcl            # bucket = "<state-bucket>"
│   ├── main.tf
│   ├── prod.tfvars
│   └── versions.tf            # backend "s3" { key = "..." region = "..." use_lockfile = true }
└── modules/
    └── network/
        └── main.tf
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (set by Ballast after approval)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN (needed for repo deploys and **Restore AWS**)
  - `AWS_REGION` = target region (e.g. `ap-south-1`)
- **Environment:** `ballast-onboarding` (for read-only Ballast jobs)
- **Pinned images & versions:**
  - Terraform image is resolved from `TERRAFORM_IMAGE_DIGESTS` in `hcl_base.py`. Default `1.10.5` uses `hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28`.
  - Providers in `.terraform.lock.hcl` pinned to pre-incident releases (e.g. `hashicorp/aws = 5.100.0`, `hashicorp/random = 3.9.1`).

## Binding Values

| Field | Value |
|---|---|
| `engine` | `terraform` |
| `root` (`unit path`) | `envs/prod` (or `.`) |
| `environment` | `prod` |
| `pr_group` | `repo` (default) |
| `workspace` | `default` |
| `account_id` | `<hub_account_id>` |
| `region` | `ap-south-1` |
| `state_locator` | `s3://<state-bucket>/msp-iac-compute-security/prod/terraform.tfstate` |
| `plan_role_arn` | `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |
| `terraform_version` | `1.10.5` |
| `variable_files` | `prod.tfvars` |

## Supported Actions and Refusals

- **Restore AWS:** Supported (targeted and workspace-level). Refuses deletes, replacements, out-of-scope changes, state ops, and unapproved output changes; requires `apply_role_arn`.
- **Update IaC:** Supported. Refuses new provisioners (`local-exec`, `remote-exec`), `data "external"`, `data "http"`, new providers, and unapproved module sources; blocks if `Ballast Policy Gate` fails or head/base SHAs move.
- **Defer:** Supported. Persists deferral without blocking scans, restores, or other PRs.
- **Refused at onboarding/prepare:** Non-S3 backends, unpinned Terraform versions outside `TERRAFORM_IMAGE_DIGESTS`, symlinks/paths escaping the checkout, and provisioners or `external` data sources.

## Worked Example (`msp-iac-compute-security`)

- **Repository:** `TumblerWarren/msp-iac-compute-security` (`main` branch), root `envs/prod`, `prod.tfvars`, state key `msp-iac-compute-security/prod/terraform.tfstate`.
- **Workflows:** `.github/workflows/terraform-deploy.yml` sets `working-directory: envs/prod`, validates request on `.` before checkout, runs `terraform init -input=false -backend-config=backend.hcl`, and deploys on `main`.
- **Live acceptance scenario:**
  1. Injected CloudWatch Log Group retention drift (`90 -> 14` on `/msp/msp-sec-app/prod/app`, `fnd_573626c1c8`) and chose **Restore AWS** -> `ballast-restore.yml` passed Plan, Apply, and Verify, and rescan `scan-ac58509b` reported 0 findings.
  2. Injected drift (`fnd_5f3f3f363a`) and chose **Update IaC** -> Ballast opened PR #9 (`ee6ff05c`), `Ballast Policy Gate` passed, and post-merge rescan `scan-30b2bbde` reported 0 findings.

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-original-repos.md](../../validation/ballast-original-repos.md): own apply `49464981902`, Verify `49472661143`, clean baseline `49473007336`, Restore AWS `49474877366`, Defer `fnd_37d3b558af`, Update IaC PR #19 with gate `49483311937` and clean rescan `scan-d3467650`, and final clean rescan `49485808636`). Earlier 2026-12-13 and 2026-12-14 runs are recorded in [live-acceptance-2026-12-13.md](../../validation/live-acceptance-2026-12-13.md) and [live-regression-original-repos.md](../../validation/live-regression-original-repos.md).
