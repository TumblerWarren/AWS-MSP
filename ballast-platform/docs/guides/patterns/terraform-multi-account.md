# Pattern: Multi-Account Terraform (Member Account State & Resources)

## When to Use

Use this pattern when both the Terraform state bucket and the deployed AWS resources reside in an AWS Organizations member account rather than the hub account where Ballast runs.

## Minimal Repository Layout

```text
my-member-repo/
├── .github/workflows/
│   ├── deploy.yml             # assumes member deploy role via OIDC
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
└── stacks/member/
    ├── .terraform.lock.hcl
    ├── .terraform-version     # 1.10.5
    ├── backend.hcl            # bucket = "ballast-tfstate-<member_account_id>"
    ├── main.tf
    ├── prod.tfvars
    └── versions.tf
```

## Required Variables, Org Roles, and Pinned Images

- **Organization StackSet (`bootstrap/org/roles.json`) deployed in the member account:**
  - `<prefix>member-plan`: assumed via STS role chaining from hub `ballast-ci-plan-readonly` during Verify, Drift, PR check, and Restore plan/verify.
  - `<prefix>state-reader`: assumed by `member-plan` (or `ballast-ci-plan-readonly`) to read `*.tfstate` in the member account's state bucket.
  - `<prefix>member-investigator`: assumed directly by Ballast's ECS task (`ballast-platform-task-role`) when investigating findings in the member account.
- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (hub role used to start the chain into `<prefix>member-plan`; set by Ballast after approval)
  - `BALLAST_APPROVED_PLAN_ROLES` and `BALLAST_APPROVED_APPLY_ROLES` are set by Ballast after approval. They list the hub role, the member plan role and every apply role you entered. Do not maintain them by hand.
  - `AWS_ROLE_ARN` = member account deploy/apply role ARN (`arn:aws:iam::<member_account_id>:role/<repo-deploy-role>`)
  - `AWS_REGION` = `ap-south-1`
- **Member deploy role OIDC trust:** Must include the member account's GitHub OIDC provider and trust both `repo:owner/repo:ref:refs/heads/main` and `repo:owner@*/repo@*:ref:refs/heads/main`.
- **Environment:** `ballast-onboarding`
- **Pinned image:** `hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28`

## Binding Values

| Field | Value |
|---|---|
| `engine` | `terraform` |
| `root` | `stacks/member` |
| `environment` | `prod` |
| `pr_group` | `repo` (or `root` if multiple stacks) |
| `workspace` | `default` |
| `account_id` | `<member_account_id>` (e.g. `334741109785`) |
| `region` | `ap-south-1` |
| `state_locator` | `s3://msp-tfstate-334741109785/msp-iac-test-member/member/terraform.tfstate` |
| `state_account_id` | `334741109785` (optional when equal to `account_id`; required when state lives in a separate account) |
| `state_role_arn` | `arn:aws:iam::334741109785:role/ballast-state-reader` (needed when state account differs from plan session account) |
| `plan_role_arn` | `arn:aws:iam::334741109785:role/ballast-member-plan` |
| `apply_role_arn` | `arn:aws:iam::334741109785:role/<repo-deploy-role>` |
| `terraform_version` | `1.10.5` |
| `variable_files` | `prod.tfvars` |

## Supported Actions and Refusals

- **Restore AWS:** Supported. `ballast-restore.yml` chains `AWS_CI_PLAN_ROLE_ARN -> member-plan` for plan/verify, and assumes `apply_role_arn` directly via OIDC for apply.
- **Update IaC:** Supported.
- **Defer:** Supported.
- **Refusals:**
  - `plan_role_arn` and `apply_role_arn` must belong to `account_id`.
  - `state_role_arn` (if set) must belong to `state_account_id`.
  - A plan role that is not `<prefix>member-plan` must be in `BALLAST_APPROVED_PLAN_ROLES`. Ballast adds every bound plan role to that variable. If the repository already holds a different list, the checklist shows a conflict and Ballast does not overwrite it.
  - If the member state bucket uses a customer-managed KMS key, `StateKmsKeyArns` and the KMS key policy must allow `ballast-state-reader` before Verify or scans succeed.

## Worked Example (`msp-iac-test-member` -> `stacks/member`)

- **Repository:** `TumblerWarren/msp-iac-test-member` (`main` branch).
- **Layout:** `stacks/member` defines CloudWatch Log Group, SQS Queue, and SNS Topic in member account `334741109785`, with state in `s3://msp-tfstate-334741109785/msp-iac-test-member/member/terraform.tfstate`.
- **Deploy workflow:** `.github/workflows/deploy.yml` (`stack = member`) assumes `vars.AWS_ROLE_ARN` via OIDC and runs `terraform init -backend-config=backend.hcl`.
- **Test StackSet:** `ballast-platform/bootstrap/org/iac-test-deploy.json` provides the test GitHub OIDC provider, `msp-iac-test-deploy` role, and `msp-tfstate-334741109785` bucket in member accounts (test fixture only; real installs use their own deploy role).

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-multi-account.md](../../validation/ballast-multi-account.md): `msp-iac-test-member`, `stacks/member` and `stacks/two-accounts`, member account `334741109785`). Passed: own deploys (`49464931147`, `49464934234`), Verify (`49467419984`, `49467425742`), clean baselines, Restore AWS (`49477181841`, grouped cross-account `49480751814`), member investigation `inv_81ee78bbe1`, Defer, Update IaC PR #10 (`49495029343`, `stacks/member`) and PR #11 (`49495049650`, `stacks/two-accounts`) with clean rescans (`scan-30199e3a`, `scan-decc55b7`). Earlier 2026-12-14 results are in [live-multi-account.md](../../validation/live-multi-account.md).
