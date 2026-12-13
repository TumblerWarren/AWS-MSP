# Pattern: Pulumi

## When to Use

Use this pattern when your repository manages a Pulumi TypeScript/Node.js project (`Pulumi.yaml` with `runtime: nodejs` and `package-lock.json`) storing state in an **S3 DIY backend** (`s3://bucket[/prefix]?region=...`) with `awskms://` or runner-managed `passphrase` secrets.

## Minimal Repository Layout

```text
my-pulumi-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── msp-drift.yml
│   ├── msp-pr-check.yml
│   ├── msp-restore.yml
│   └── msp-verify.yml
├── Pulumi.yaml                # runtime: nodejs, backend.url: s3://...
├── Pulumi.dev.yaml            # secretsprovider: passphrase | awskms://...
├── index.ts
├── package.json
├── package-lock.json          # npm lockfile with @pulumi/aws pinned
└── tsconfig.json
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` = `arn:aws:iam::<hub_account_id>:role/msp-ci-plan-readonly` (grants `ssm:GetParameter` on `/msp/iac-secrets/*` and `kms:Decrypt` via SSM in `infra/ci_plan_role.tf` when using SSM passphrases)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `MSP_PULUMI_IMAGE` = **required**, digest-pinned image containing Pulumi CLI (`>= 3.100.0`) and Node 20/npm, e.g.:
    `pulumi/pulumi-nodejs:3.277.0@sha256:51e19c518f2e0e0054117b9eb3563c7e06f80744830db1f8f07e3fb8943cd118`
  - `MSP_APPROVED_SECRET_PREFIXES` = required when using `passphrase` secrets, e.g. `ssm:/msp/iac-secrets/`
  - `MSP_ENABLE_PULUMI_RESTORE` = `true` to opt in to Restore AWS (**defaults to `false`**)
  - Optional overrides: `MSP_PULUMI_PLUGIN_DIR`, `MSP_PULUMI_REGISTRY_NETWORK`/`PROXY`, `MSP_PULUMI_EGRESS_NETWORK`/`PROXY`, `MSP_PULUMI_APPROVED_VERSIONS`, `MSP_PULUMI_RUNNER`, `MSP_SANDBOX_OFFLINE_ONLY=true`. When omitted on `ubuntu-latest`, `sandbox_setup.py` automatically installs the locked `@pulumi/aws` resource plugin from `package-lock.json` and starts internal Docker registry and egress proxies.
- **Environment:** `msp-onboarding`

## Binding Values

| Field | Value |
|---|---|
| `engine` | `pulumi` |
| `project_path` (`unit path`) | `.` |
| `project_name` | `msp-iac-test-pulumi` (`name:` in `Pulumi.yaml`) |
| `stack_name` | `dev` (from `Pulumi.dev.yaml`) |
| `backend_type` | `s3` |
| `backend_url` | `s3://<bucket>/msp-iac-test-pulumi?region=ap-south-1` |
| `secrets_provider` | `passphrase` (or `awskms://...`) |
| `passphrase_secret_ref` | `ssm:/msp/iac-secrets/msp-iac-test-pulumi-passphrase` |
| `kms_key_arn` | Required only when `secrets_provider` uses an `awskms://` alias or key ID |
| `pulumi_version` | `3.277.0` (`>= 3.100.0`) |
| `runtime` | `nodejs` |
| `resource_types` | e.g. `["aws:cloudwatch/logGroup:LogGroup", "aws:sqs/queue:Queue", "aws:ec2/securityGroup:SecurityGroup"]` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/msp-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |

## Supported Actions and Refusals

- **Drift scan & Verify:** Supported without executing user code (`pulumi refresh --preview-only --json`, never `--run-program`).
- **Restore AWS:** Disabled by default. When `MSP_ENABLE_PULUMI_RESTORE=true`, supports **only in-place tag updates on existing `aws:ec2/instance:Instance` and `aws:ec2/securityGroup:SecurityGroup` resources** (`ec2:CreateTags` / `ec2:DeleteTags` scoped to exact ARN and reviewed tag keys/values). Refuses creates, deletes, replaces, any non-tag diff, any other resource type, unknown IDs, `.apply()`-hidden resources, and oversized (> 2,048-char) STS session policies.
- **Update IaC:** **Not supported (`HTTP 409`).**
- **Defer:** Supported.
- **Other refusals:** `pulumi_cloud` backend, Python/Go/.NET/Java/YAML runtimes, `allow_refresh_run_program`, passphrase without `passphrase_secret_ref`, and stack config keys overriding `aws:accessKey` / `aws:assumeRole*` / `aws:endpoints`.

## Worked Example (`msp-iac-test-pulumi`)

- **Repository:** `TumblerWarren/msp-iac-test-pulumi` (`main` branch).
- **Stack:** `dev` (`Pulumi.yaml`, `Pulumi.dev.yaml`), S3 backend `s3://msp-sandbox-tfstate-135443845882/msp-iac-test-pulumi?region=ap-south-1`, passphrase stored in SSM `/msp/iac-secrets/msp-iac-test-pulumi-passphrase`.
- **Resources (`index.ts`):** CloudWatch log group `/msp/test-pulumi/app`, SQS queue `msp-test-pulumi-queue`, and tagged EC2 security group `msp-test-pulumi-sg` (supporting `--scenario tag-only` for Restore AWS tag tests and `--scenario non-tag` for refusal testing).

## Live Verification Status

**Not yet verified live.** No `live-pulumi-cdk.md` report exists on `origin/master`, and `pulumi-operations.md` notes that `up --plan --refresh` has not been verified against a live S3 backend.
