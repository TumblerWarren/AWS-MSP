# Pattern: OpenTofu

## When to Use

Use this pattern when your repository uses OpenTofu (`>= 1.7.0`, or `>= 1.11.0` for `secret_vars` / `provider_roles` / ephemeral inputs), identified by `.tofu` files, `.opentofu-version`, `registry.opentofu.org/` lockfile entries, or `terraform { encryption { ... } }` blocks.

## Minimal Repository Layout

```text
my-opentofu-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── .opentofu-version          # e.g. 1.11.14
└── infra/
    ├── .terraform.lock.hcl    # registry.opentofu.org/hashicorp/aws = 5.100.0
    ├── main.tofu
    └── versions.tofu          # backend "s3" + optional encryption { ... }
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN (yours; Ballast suggests it as the apply role)
  - `BALLAST_APPROVED_SECRET_PREFIXES` = required if using `encryption_passphrase_secret_ref` or `secret_vars` (e.g. `ssm:/ballast/iac-secrets/<owner>/<repo>/`)
  - **Set by Ballast after approval:** `AWS_CI_PLAN_ROLE_ARN` (`arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly`) and `BALLAST_OPENTOFU_IMAGE`, the digest-pinned minimal image matching the bound `engine_version`. For `1.11.14` Ballast sets
    `ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:11d0bbe4d7c6cf7ce5f3b516908db4eaa0f3561dd5b444cab444c72471e541a5`.
    For another version Ballast sets nothing and the checklist asks you to pin an image yourself. An existing different value is shown as a conflict and never overwritten.
- **Environment:** `ballast-onboarding`

## Binding Values

| Field | Value |
|---|---|
| `engine` | `opentofu` |
| `root` | `infra` |
| `environment` | `sandbox` |
| `workspace` | `default` |
| `account_id` | `<account_id>` |
| `region` | `ap-south-1` |
| `state_locator` | `s3://<bucket>/msp-iac-test-opentofu/terraform.tfstate` |
| `terraform_version` (`engine_version`) | `1.11.14` (must match `BALLAST_OPENTOFU_IMAGE` tag) |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN |
| `encryption_kms_key_arn` | Optional: KMS key ARN if using `key_provider "aws_kms"` |
| `encryption_passphrase_secret_ref` | Optional: for `pbkdf2` (`TF_ENCRYPTION`), an SSM `SecureString` at `/ballast/iac-secrets/<owner>/<repo>/<name>` (lowercase). Approval refuses any other path. Create the parameter before Verify. |

## Supported Actions and Refusals

- **Restore AWS:** Supported. If state/plan encryption is configured, both `state` and `plan` encryption blocks must set `enforced = true`, and the runner verifies the saved plan's encrypted envelope before upload and apply.
- **Update IaC:** Supported (patcher supports `.tofu`, `.tofu.json`, and `.hcl`).
- **Defer:** Supported.
- **Refusals:**
  - `BALLAST_OPENTOFU_IMAGE` without `-minimal@sha256:<64-hex>` or mismatched version is refused (`docker_exec.py` mounts host CA certs for `-minimal` scratch images).
  - `key_provider "external"` in `terraform.encryption` is hard-blocked (`OT_NO_EXTERNAL_KEY_PROVIDER`).
  - Dynamic `backend` or `module.source` expressions that cannot be statically resolved fail closed (`OT_STATIC_TRUST_BOUNDARY`).
  - `runner: existing` is refused (OpenTofu requires central runner workflows).
  - OpenTofu `< 1.7.0` is refused; `secret_vars` and `provider_roles` require `>= 1.11.0`.

## Worked Example (`msp-iac-test-opentofu`)

- **Repository:** `TumblerWarren/msp-iac-test-opentofu` (`main` branch), `.opentofu-version` = `1.11.14`, root `infra/`.
- **Encryption:** `infra/versions.tofu` configures `key_provider "pbkdf2" "ballast" {}` with `method "aes_gcm" "ballast"` and `enforced = true` for both `state` and `plan`. `.github/workflows/deploy.yml` fetches the passphrase from SSM and exports `TF_ENCRYPTION`. The test repository predates the per-repository rule and kept its passphrase at `/ballast/iac-test-opentofu/encryption-passphrase`. On current master use `/ballast/iac-secrets/tumblerwarren/msp-iac-test-opentofu/<name>`.
- **Resources:** SQS queue `msp-iac-test-opentofu-events` and CloudWatch log group `/ballast/iac-test-opentofu/app` in `infra/main.tofu`.

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-opentofu-terragrunt.md](../../validation/ballast-opentofu-terragrunt.md): `msp-iac-test-opentofu`, root `infra`; checks A–D and F passed, Update IaC PR #11 with policy gate `49486089509` merged, clean rescan `scan-ab7c556f`, deferred log finding preserved, and final zero-finding scan `scan-7f4f7aee`). Earlier 2026-12-14 results are recorded in [live-opentofu-terragrunt.md](../../validation/live-opentofu-terragrunt.md).
