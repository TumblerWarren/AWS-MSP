# Pattern: Terragrunt

## When to Use

Use this pattern when your repository organizes Terraform or OpenTofu units with leaf `terragrunt.hcl` files, a parent `root.hcl` (`remote_state` / `generate`), local or pinned remote `terraform.source` modules, and optional `dependency` blocks. Onboard one target per leaf `terragrunt.hcl` unit.

## Minimal Repository Layout

```text
my-terragrunt-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── .terraform-version         # e.g. 1.15.9 (or .opentofu-version)
├── .terragrunt-version        # e.g. 1.1.3 (>= 0.88.0)
├── live/
│   ├── root.hcl               # remote_state { backend = "s3" generate = { path = "backend.tf" ... } }
│   ├── network/
│   │   └── terragrunt.hcl
│   └── app/
│       └── terragrunt.hcl     # dependency "network" { config_path = "../network" }
└── modules/
    ├── network/
    │   ├── .terraform.lock.hcl
    │   ├── main.tf
    │   └── versions.tf
    └── app/
        ├── .terraform.lock.hcl
        ├── main.tf
        └── versions.tf
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN (yours; Ballast suggests it as the apply role)
  - **Set by Ballast after approval:** `AWS_CI_PLAN_ROLE_ARN` (`arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly`) and `BALLAST_TERRAGRUNT_IMAGE`, a digest-pinned image containing both `terragrunt` (`>= 0.88.0`) and the bound `terraform` or `tofu` binary. For Terragrunt 1.1.3 with Terraform 1.15.9 Ballast sets
    `alpine/terragrunt:1.15.9@sha256:215e7aa339c5ea619cd6cd742907587faf02acbd9187dd09b4c9cc4b18317f53`.
    `BALLAST_OPENTOFU_IMAGE` is set the same way when `underlying_engine = opentofu` and a pinned OpenTofu version matches. For any other combination Ballast sets nothing and the checklist asks you to pin an image yourself. An existing different value is shown as a conflict and never overwritten.
  - OpenTofu underneath with an encrypted-state passphrase: store it as an SSM `SecureString` at `/ballast/iac-secrets/<owner>/<repo>/<name>` and reference that path.
  - `BALLAST_APPROVED_MODULE_SOURCES` = required if using remote `terraform.source` or remote Terraform modules
  - `BALLAST_TERRAGRUNT_ALLOWED_ENV` = optional comma-separated env variable names allowed inside `get_env()`
  - `BALLAST_TERRAGRUNT_GENERATE_PATTERNS` = optional comma-separated `*.tf` patterns beyond `backend.tf`, `provider.tf`, `providers.tf`, `versions.tf`, `terraform.tf`
  - `BALLAST_TERRAGRUNT_EGRESS_NETWORK` / `BALLAST_TERRAGRUNT_EGRESS_PROXY` = optional prebuilt internal Docker egress network/proxy; when omitted, `terragrunt_egress_proxy.py` automatically starts `python:3.12-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89` on an `--internal` network allowing `s3.*.amazonaws.com` and `sts.*.amazonaws.com`
- **Environment:** `ballast-onboarding`

## Binding Values

| Field | `live/network` | `live/app` |
|---|---|---|
| `engine` | `terragrunt` | `terragrunt` |
| `path` (`unit path`) | `live/network` | `live/app` |
| `underlying_engine` | `terraform` (or `opentofu`) | `terraform` |
| `underlying_version` | `1.15.9` | `1.15.9` |
| `terragrunt_version` | `1.1.3` | `1.1.3` |
| `state_bucket` | `<state-bucket>` | `<state-bucket>` |
| `state_key` | `msp-iac-test-terragrunt/network/terraform.tfstate` | `msp-iac-test-terragrunt/app/terraform.tfstate` |
| `dependency_state_keys` | `[]` | `["s3://<state-bucket>/msp-iac-test-terragrunt/network/terraform.tfstate"]` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN | Repository apply role ARN |

## Supported Actions and Refusals

- **Restore AWS:** Supported per leaf unit. Checks `rendered_config_sha256` at apply time so upstream output or include changes require a new review.
- **Update IaC:** Supported for a single unit (`_prepare_tg_pr` is single-unit only).
- **Defer:** Supported.
- **Refusals:**
  - `run_cmd()`, `sops_decrypt_file()`, `get_aws_*()`, `before_hook`, `after_hook`, `error_hook`, `extra_arguments`, `engine` blocks, `download_dir`, `terragrunt.hcl.json`, and `stack_generated = true` at execution time.
  - `mock_outputs` during **Restore AWS** (allowed with warning for drift/PRs; blocked at restore).
  - Any `dependency` block reading an unlisted state key, or reading dependency outputs using a separate `state_role_arn`.
  - Unpinned remote `terraform.source` (must use `?ref=<40-hex-sha>` or exact `version=`).
  - Terragrunt PRs touching an unregistered unit or opaque dependency.
  - Terragrunt restore when the checked-out commit differs from the reviewed commit.

## Worked Example (`msp-iac-test-terragrunt`)

- **Repository:** `TumblerWarren/msp-iac-test-terragrunt` (`main` branch).
- **Units:** `live/network` deploys SQS queue `msp-iac-test-terragrunt-events` via `modules/network`. `live/app` declares `dependency "network" { config_path = "../network" }` and passes `dependency.network.outputs.queue_name` and `queue_arn` into `modules/app` (CloudWatch log group `/ballast/iac-test-terragrunt/app`).
- **State layout:** `live/root.hcl` generates `backend.tf` with `key = "msp-iac-test-terragrunt/${path_relative_to_include()}/terraform.tfstate"`.

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-opentofu-terragrunt.md](../../validation/ballast-opentofu-terragrunt.md): `msp-iac-test-terragrunt`, `live/network` & `live/app`; checks A–D and F passed, Update IaC PR #10 with policy gate `49487106083` merged, clean rescan `scan-3c9adb06`, and final zero-finding scans `scan-b23bd6ef` and `scan-1287776b`). Earlier 2026-12-14 results are recorded in [live-opentofu-terragrunt.md](../../validation/live-opentofu-terragrunt.md).
