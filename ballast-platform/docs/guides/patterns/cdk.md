# Pattern: AWS CDK

## When to Use

Use this pattern when your repository defines an AWS CDK v2 TypeScript/Node.js 20 application (`cdk.json`, `package.json`, and `package-lock.json`) synthesized into a CloudFormation stack.

## Minimal Repository Layout

```text
my-cdk-repo/
├── .github/workflows/
│   ├── deploy.yml
│   ├── ballast-drift.yml
│   ├── ballast-pr-check.yml
│   ├── ballast-restore.yml
│   └── ballast-verify.yml
├── bin/
│   └── app.ts
├── lib/
│   └── test-cdk-stack.ts
├── cdk.json                   # { "app": "./node_modules/.bin/ts-node ...", ... }
├── cdk.context.json           # required if the app uses any context lookups
├── package.json               # no workspaces, no preinstall/install/postinstall/prepare scripts
└── package-lock.json          # npm lockfileVersion 2 or 3, registry.npmjs.org + sha512 only
```

## Required Variables and Pinned Images

- **Repository GitHub Actions variables:**
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN (yours; Ballast suggests it as the apply role)
  - **Set by Ballast after approval:** `AWS_CI_PLAN_ROLE_ARN` (`arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly`) and `BALLAST_CDK_NODE20_IMAGE`, a digest-pinned Node.js 20 image. Ballast sets
    `node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0`.
    An existing different value is shown as a conflict and never overwritten.
  - Optional self-hosted/offline overrides: `BALLAST_CDK_RUNNER`, `BALLAST_CDK_REGISTRY_NETWORK`, `BALLAST_CDK_REGISTRY_PROXY`, `BALLAST_SANDBOX_OFFLINE_ONLY=true`. When omitted on `ubuntu-latest`, `sandbox_setup.py` automatically pulls `BALLAST_CDK_NODE20_IMAGE` and starts an internal Docker registry proxy allowing only `.tgz` downloads from `registry.npmjs.org`.
- **Environment:** `ballast-onboarding`

## Binding Values

| Field | Value |
|---|---|
| `engine` | `cdk` |
| `path` (`cdk_app_dir`) | `.` |
| `runtime` | `node20` |
| `cdk_version` | Exact `aws-cdk` version in `package-lock.json` (e.g. `2.1149.0`) |
| `stack_name` | `msp-iac-test-cdk` |
| `stack_role_arn` | CloudFormation service role ARN if required for restore |
| `bootstrap_qualifier` | `hnb659fds` (default) |
| `capabilities` | `[]` (or IAM capabilities required by the synthesized stack) |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |

## Supported Actions and Refusals

- **Restore AWS:** Supported via CloudFormation `REVERT_DRIFT` change sets after zero-credential offline synthesis (`cdk synth --no-lookups` with `--network=none`). Whole-stack only (every drifted resource in the stack must be selected).
- **Update IaC:** **Not supported (`HTTP 409`).**
- **Defer:** Supported.
- **Refusals:**
  - Any runtime other than `node20` (Python/Go/Java CDK bindings fail compatibility).
  - Missing `package-lock.json`, `lockfileVersion` outside `{2, 3}`, npm `workspaces`, `preinstall`/`install`/`postinstall`/`prepare` lifecycle scripts, bundled/linked packages, or packages not pinned to `https://registry.npmjs.org/*.tgz` with `sha512-...` integrity.
  - Uncached lookups under `cdk synth --no-lookups` (must be pre-cached in `cdk.context.json`).
  - Unregistered `cdk.json` apps in the repository (blocks PR checks).
  - Partial stack restore or asset changes requiring S3/ECR uploads during read-only preview.

## Worked Example (`msp-iac-test-cdk`)

- **Repository:** `TumblerWarren/msp-iac-test-cdk` (`main` branch).
- **App:** `bin/app.ts` instantiates `TestCdkStack(app, 'msp-iac-test-cdk', { env: { account: '135443845882', region: 'ap-south-1' } })` creating SQS queue `msp-test-cdk-queue` and CloudWatch log group `/msp/test-cdk/app`.
- **Dependencies:** `package.json` pins `aws-cdk` `2.1149.0` and `aws-cdk-lib` `2.278.0` with no lifecycle scripts and a v3 `package-lock.json`.
- **Deploy workflow:** `.github/workflows/deploy.yml` supports `bootstrap`, `plan` (`cdk synth --no-lookups`), `apply` (`cdk deploy`), and `destroy` using `node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0`.

## Live Verification Status

**Verified live** on **2026-12-15** on the fresh Ballast install ([ballast-cfn-sam-cdk.md](../../validation/ballast-cfn-sam-cdk.md): `msp-iac-test-cdk`; Restore AWS run `49476643925` with clean rescan `scan-488667a2`, Update IaC refused cleanly with `HTTP 409`, Defer `fnd_ba7eadfeb4` persisted across rescans, and final clean scan `scan-bcb074a1` reported 0 findings). Earlier 2026-12-13 and 2026-12-14 results (including Restore `49263913532`) are recorded in [live-pulumi-cdk.md](../../validation/live-pulumi-cdk.md).
