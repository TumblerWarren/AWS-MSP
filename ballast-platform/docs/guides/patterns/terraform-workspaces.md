# Pattern: Terraform Workspaces

## When to Use

Use this pattern when one Terraform root manages multiple environments (such as `prod` and `staging`) through named Terraform workspaces sharing one base S3 backend key and `workspace_key_prefix`.

## Minimal Repository Layout

```text
my-workspace-repo/
├── .github/workflows/
│   ├── terraform-deploy.yml
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── .terraform.lock.hcl
├── backend.hcl                # bucket = "<state-bucket>"
├── main.tf
├── prod.tfvars
├── staging.tfvars
└── versions.tf                # backend "s3" { key = "..." workspace_key_prefix = "ballast-edge-env" }
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (set by Ballast after approval)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `AWS_REGION` = target region (e.g. `ap-south-1`)
- **Environment:** `ballast-onboarding`
- **Pinned images & versions:**
  - Terraform image from `TERRAFORM_IMAGE_DIGESTS`, e.g. `hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28`.
  - Providers pinned in `.terraform.lock.hcl` (`hashicorp/aws = 5.100.0`, `hashicorp/random = 3.9.1`).

## Binding Values

Onboard one target per workspace. Both targets share `root = .` and the same base `state_locator`:

| Field | `prod` Target | `staging` Target |
|---|---|---|
| `engine` | `terraform` | `terraform` |
| `root` | `.` | `.` |
| `environment` | `prod` | `staging` |
| `pr_group` | `repo` | `repo` |
| `workspace` | `prod` | `staging` |
| `workspace_key_prefix` | `ballast-edge-env` (defaults to `env:` if omitted) | `ballast-edge-env` |
| `state_locator` (base) | `s3://<bucket>/msp-iac-edge-platform/terraform.tfstate` | `s3://<bucket>/msp-iac-edge-platform/terraform.tfstate` |
| Effective S3 state key | `ballast-edge-env/prod/msp-iac-edge-platform/terraform.tfstate` | `ballast-edge-env/staging/msp-iac-edge-platform/terraform.tfstate` |
| `variable_files` | `prod.tfvars` | `staging.tfvars` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN | Repository apply role ARN |
| `terraform_version` | `1.10.5` | `1.10.5` |

## Supported Actions and Refusals

- **Restore AWS:** Supported per workspace.
- **Update IaC:** Supported. Workspaces of one root share the same HCL code, so `ballast-pr-check.yml` plans **every** onboarded workspace in that root (`prod` and `staging`) as collateral consumers. If a patch edits `main.tf`, any workspace whose plan changes unexpectedly blocks unless approved.
- **Defer:** Supported per finding.
- **Refusals:** Unregistered workspaces of the root or shared-file edits that cause unintended diffs in sibling workspaces block **Ballast Policy Gate**.

## Worked Example (`msp-iac-edge-platform`)

- **Repository:** `TumblerWarren/msp-iac-edge-platform` (`main` branch).
- **Workflows:** `.github/workflows/terraform-deploy.yml` runs `terraform init -backend-config=backend.hcl`, `terraform workspace select -or-create "$TF_WORKSPACE_NAME"`, and applies with `-var-file=${{ inputs.environment }}.tfvars`.
- **Live acceptance scenario:**
  - Verified both `prod` (run `49139434177`) and `staging` (run `49140084087`).
  - Baseline scans clean (`49141126239`, `49141129080`).
  - Injected drift in `prod` (`fnd_948e352bb9`), chose **Update IaC** -> PR #4 (`fb11a345`) edited `prod.tfvars` (`log_retention_days = 90`), `Ballast Policy Gate` checked both `prod` and `staging`, and post-merge rescans (`49145459282`, `49145462192`) returned zero findings.

## Live Verification Status

**Verified live** on **2026-12-14** in [live-terraform-workspaces.md](../../validation/live-terraform-workspaces.md) (`msp-iac-edge-platform`, prod and staging). Passed: repository deploy, clean apply with zero findings in both workspaces, Restore AWS (run 49162829313, clean rescan 49163209383), Update IaC (PR 10, gate 49164326314, clean scans 49164789083 and 49164793144), Defer (deferred log survived a scan and an independent queue restore 49165493439), staging/prod isolation, and one repository batch restoring both workspaces (prod 49164118243, staging 49164121394). The [acceptance report](../../validation/live-acceptance-2026-12-13.md) covers checks 4, 5 and 7 on 2026-12-13.
