# Pattern: Pulumi

## When to Use

Use this pattern when your repository manages a Pulumi TypeScript/Node.js project (`Pulumi.yaml` with `runtime: nodejs` and `package-lock.json`) storing state in an **S3 DIY backend** (`s3://bucket[/prefix]?region=...`) with `awskms://` or runner-managed `passphrase` secrets.

## Minimal Repository Layout

```text
my-pulumi-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── Pulumi.yaml                # runtime: nodejs, backend.url: s3://...
├── Pulumi.dev.yaml            # secretsprovider: passphrase | awskms://...
├── index.ts
├── package.json
├── package-lock.json          # npm lockfile with @pulumi/aws pinned
└── tsconfig.json
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN (yours; Ballast suggests it as the apply role)
  - `BALLAST_APPROVED_SECRET_PREFIXES` = required when using `passphrase` secrets, e.g. `ssm:/ballast/iac-secrets/<owner>/<repo>/`
  - **Set by Ballast after approval:** `AWS_CI_PLAN_ROLE_ARN` (`arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly`), which may read `/ballast/iac-secrets/*` while each run's session policy narrows that to the repository's own path, and `BALLAST_PULUMI_IMAGE`, a digest-pinned image with Pulumi CLI (`>= 3.100.0`) and Node 20/npm. For Pulumi `3.277.0` Ballast sets
    `pulumi/pulumi-nodejs:3.277.0@sha256:51e19c518f2e0e0054117b9eb3563c7e06f80744830db1f8f07e3fb8943cd118`.
    For another version Ballast sets nothing and the checklist asks you to pin an image yourself. An existing different value is shown as a conflict and never overwritten.
  - `BALLAST_ENABLE_PULUMI_RESTORE` = `true` to opt in to Restore AWS (**defaults to `false`**)
  - Optional overrides: `BALLAST_PULUMI_PLUGIN_DIR`, `BALLAST_PULUMI_REGISTRY_NETWORK`/`PROXY`, `BALLAST_PULUMI_EGRESS_NETWORK`/`PROXY`, `BALLAST_PULUMI_APPROVED_VERSIONS`, `BALLAST_PULUMI_RUNNER`, `BALLAST_SANDBOX_OFFLINE_ONLY=true`. When omitted on `ubuntu-latest`, `sandbox_setup.py` automatically installs the locked `@pulumi/aws` resource plugin from `package-lock.json` and starts internal Docker registry and egress proxies.
- **Environment:** `ballast-onboarding`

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
| `passphrase_secret_ref` | `ssm:/ballast/iac-secrets/<owner>/<repo>/<name>` (lowercase; approval refuses any other path; create the `SecureString` before Verify) |
| `kms_key_arn` | Required only when `secrets_provider` uses an `awskms://` alias or key ID |
| `pulumi_version` | `3.277.0` (`>= 3.100.0`) |
| `runtime` | `nodejs` |
| `resource_types` | e.g. `["aws:cloudwatch/logGroup:LogGroup", "aws:sqs/queue:Queue", "aws:ec2/securityGroup:SecurityGroup"]` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |

## Supported Actions and Refusals

- **Drift scan & Verify:** Supported without executing user code (`pulumi refresh --preview-only --json`, never `--run-program`).
- **Restore AWS:** Disabled by default. When `BALLAST_ENABLE_PULUMI_RESTORE=true`, supports **only in-place tag updates on existing `aws:ec2/instance:Instance` and `aws:ec2/securityGroup:SecurityGroup` resources** (`ec2:CreateTags` / `ec2:DeleteTags` scoped to exact ARN and reviewed tag keys/values). Refuses creates, deletes, replaces, any non-tag diff, any other resource type, unknown IDs, `.apply()`-hidden resources, and oversized (> 2,048-char) STS session policies.
- **Update IaC:** **Not supported (`HTTP 409`).**
- **Defer:** Supported.
- **Other refusals:** `pulumi_cloud` backend, Python/Go/.NET/Java/YAML runtimes, `allow_refresh_run_program`, passphrase without `passphrase_secret_ref`, and stack config keys overriding `aws:accessKey` / `aws:assumeRole*` / `aws:endpoints`.

## Worked Example (`msp-iac-test-pulumi`)

- **Repository:** `TumblerWarren/msp-iac-test-pulumi` (`main` branch).
- **Stack:** `dev` (`Pulumi.yaml`, `Pulumi.dev.yaml`), S3 backend `s3://ballast-tfstate-135443845882/msp-iac-test-pulumi?region=ap-south-1`, passphrase stored in SSM. The test repository predates the per-repository rule and used `/ballast/iac-secrets/msp-iac-test-pulumi-passphrase`. On current master use `/ballast/iac-secrets/tumblerwarren/msp-iac-test-pulumi/<name>`.
- **Resources (`index.ts`):** CloudWatch log group `/ballast/test-pulumi/app`, SQS queue `ballast-test-pulumi-queue`, and tagged EC2 security group `ballast-test-pulumi-sg` (supporting `--scenario tag-only` for Restore AWS tag tests and `--scenario non-tag` for refusal testing).

## Live Verification Status

**Partly verified live** ([report](../../validation/live-pulumi-cdk.md)). Proven: Verify passed (run 49278466179) after fixes `ff3d724`, `97970cf` and `4e3a818`, and the default Restore refusal is confirmed (the plan job refuses Pulumi Restore while `BALLAST_ENABLE_PULUMI_RESTORE` is unset). **Not proven:** the opt-in tag-only Restore AWS and the Update IaC refusal. Testing stopped by decision with `BALLAST_ENABLE_PULUMI_RESTORE` unset. Restore apply failures found live were fixed on master (the last, `31adf37`), but no restore ran after it. The test repository's binding also still uses the old passphrase path, which master now refuses, so it must be rebound before another scan. Treat scans and Verify as live-tested and the opt-in Restore AWS as unproven.
