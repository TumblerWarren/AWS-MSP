# Pattern: OpenTofu

## When to Use

Use this pattern when your repository uses OpenTofu (`>= 1.7.0`, or `>= 1.11.0` for `secret_vars` / `provider_roles` / ephemeral inputs), identified by `.tofu` files, `.opentofu-version`, `registry.opentofu.org/` lockfile entries, or `terraform { encryption { ... } }` blocks.

## Minimal Repository Layout

```text
my-opentofu-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── msp-drift.yml
│   ├── msp-pr-check.yml
│   ├── msp-restore.yml
│   └── msp-verify.yml
├── .opentofu-version          # e.g. 1.11.14
└── infra/
    ├── .terraform.lock.hcl    # registry.opentofu.org/hashicorp/aws = 5.100.0
    ├── main.tofu
    └── versions.tofu          # backend "s3" + optional encryption { ... }
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/msp-ci-plan-readonly`
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `MSP_OPENTOFU_IMAGE` = **required**, digest-pinned minimal image matching the bound `engine_version`, e.g.:
    `ghcr.io/opentofu/opentofu:1.11.14-minimal@sha256:11d0bbe4d7c6cf7ce5f3b516908db4eaa0f3561dd5b444cab444c72471e541a5`
  - `MSP_APPROVED_SECRET_PREFIXES` = required if using `encryption_passphrase_secret_ref` or `secret_vars` (e.g. `ssm:/msp/iac-secrets/,ssm:/msp/iac-test-opentofu/`)
- **Environment:** `msp-onboarding`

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
| `terraform_version` (`engine_version`) | `1.11.14` (must match `MSP_OPENTOFU_IMAGE` tag) |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/msp-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN |
| `encryption_kms_key_arn` | Optional: KMS key ARN if using `key_provider "aws_kms"` |
| `encryption_passphrase_secret_ref` | Optional: SSM parameter or Secrets Manager ARN for `pbkdf2` (`TF_ENCRYPTION`) |

## Supported Actions and Refusals

- **Restore AWS:** Supported. If state/plan encryption is configured, both `state` and `plan` encryption blocks must set `enforced = true`, and the runner verifies the saved plan's encrypted envelope before upload and apply.
- **Update IaC:** Supported (patcher supports `.tofu`, `.tofu.json`, and `.hcl`).
- **Defer:** Supported.
- **Refusals:**
  - `MSP_OPENTOFU_IMAGE` without `-minimal@sha256:<64-hex>` or mismatched version is refused (`docker_exec.py` mounts host CA certs for `-minimal` scratch images).
  - `key_provider "external"` in `terraform.encryption` is hard-blocked (`OT_NO_EXTERNAL_KEY_PROVIDER`).
  - Dynamic `backend` or `module.source` expressions that cannot be statically resolved fail closed (`OT_STATIC_TRUST_BOUNDARY`).
  - `runner: existing` is refused (OpenTofu requires central runner workflows).
  - OpenTofu `< 1.7.0` is refused; `secret_vars` and `provider_roles` require `>= 1.11.0`.

## Worked Example (`msp-iac-test-opentofu`)

- **Repository:** `TumblerWarren/msp-iac-test-opentofu` (`main` branch), `.opentofu-version` = `1.11.14`, root `infra/`.
- **Encryption:** `infra/versions.tofu` configures `key_provider "pbkdf2" "msp" {}` with `method "aes_gcm" "msp"` and `enforced = true` for both `state` and `plan`. `.github/workflows/deploy.yml` fetches the passphrase from SSM `/msp/iac-test-opentofu/encryption-passphrase` and exports `TF_ENCRYPTION`.
- **Resources:** SQS queue `msp-iac-test-opentofu-events` and CloudWatch log group `/msp/iac-test-opentofu/app` in `infra/main.tofu`.

## Live Verification Status

**Not yet verified live.** No `live-opentofu-terragrunt.md` report exists on `origin/master`.
