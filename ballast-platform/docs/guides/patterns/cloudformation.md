# Pattern: AWS CloudFormation

## When to Use

Use this pattern when your repository defines AWS CloudFormation templates (`.yaml`, `.yml`, `.json`, `.template`) deployed directly as CloudFormation stacks (one target binding per existing deployed stack).

## Minimal Repository Layout

```text
my-cfn-repo/
├── .github/
│   ├── deploy/
│   │   └── service-role.yaml  # CloudFormation execution service role (cloudformation.amazonaws.com)
│   └── workflows/
│       ├── deploy.yml
│       ├── ballast-drift.yml
│       ├── ballast-pr-check.yml
│       ├── ballast-restore.yml
│       └── ballast-verify.yml
└── cloudformation/
    └── template.yaml
```

## Required Variables, Roles, and Pinned Images

- **No engine container image required:** CloudFormation parsing runs in trusted Python (`awscli` / `boto3` + pinned `cloudformation-ci-requirements.txt` in `ubuntu-latest`).
- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` (set by Ballast after approval) = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (with `cloudformation:DetectStackDrift`, `CreateChangeSet`, `DeleteChangeSet`, and `ReadOnlyAccess` from `bootstrap/org/roles.json` / `roles.json`)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `AWS_REGION` = `ap-south-1`
- **CloudFormation service role (`stack_role_arn`):** The deployed stack must have a dedicated CloudFormation service role trusting `cloudformation.amazonaws.com` (for example `arn:aws:iam::<account_id>:role/msp-iac-test-cfn-service`), distinct from the Ballast plan/apply roles.
- **Environment:** `ballast-onboarding`

## Binding Values

| Field | Value |
|---|---|
| `engine` | `cloudformation` |
| `path` (`unit path`) | `cloudformation` |
| `stack_name` | `msp-iac-test-cfn` |
| `stack_arn` | Deployed stack ARN (optional on form; resolved and pinned at Verify) |
| `stack_role_arn` | `arn:aws:iam::<account_id>:role/msp-iac-test-cfn-service` |
| `template_path` | `cloudformation/template.yaml` |
| `parameter_files` | `[]` (or list of JSON `ParameterKey`/`ParameterValue` files) |
| `capabilities` | `[]` (or `CAPABILITY_IAM`, `CAPABILITY_NAMED_IAM`, `CAPABILITY_AUTO_EXPAND`) |
| `resource_types` | e.g. `["AWS::SQS::Queue", "AWS::Logs::LogGroup", "AWS::SNS::Topic"]` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` (or `member-plan`) |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |

## Supported Actions and Refusals

- **Restore AWS:** Supported via CloudFormation drift-aware change sets (`DeploymentMode: REVERT_DRIFT`).
  - **Whole-stack only:** Every drifted resource in the stack must be selected (`CloudFormation restore requires selection of every drifted resource in the stack`).
  - **Refuses:** Partial selection, `NOT_CHECKED`/`UNSUPPORTED` drift status, `ResourceDriftIgnoredProperties`, `Replacement="True"` or `"Conditional"`, `Action="Dynamic"`, nested-stack restore, and missing `stack_role_arn` or `apply_role_arn`.
- **Update IaC:** **Not supported (`HTTP 409`).** Ballast refuses Update IaC for CloudFormation until stack-bound PR approvals are supported.
- **Defer:** Supported.
- **Other refusals/warnings:** Custom `Transform` macros (outside `AWS::Serverless-2016-10-31` and `AWS::LanguageExtensions`), `Fn::ForEach::*`, `Custom::*` resources, and local non-S3 assets block or warn at compatibility/prepare.

## Worked Example (`msp-iac-test-cloudformation` -> `cloudformation/template.yaml`)

- **Repository:** `TumblerWarren/msp-iac-test-cloudformation` (`main` branch).
- **Stack:** `msp-iac-test-cfn` in `ap-south-1` containing `AppQueue` (`AWS::SQS::Queue`), `AppLogGroup` (`AWS::Logs::LogGroup`), and `AppTopic` (`AWS::SNS::Topic`).
- **Service role:** `.github/deploy/service-role.yaml` deploys `msp-iac-test-cfn-service`; `.github/workflows/deploy.yml` passes `--role-arn "$SERVICE_ROLE_ARN"` when running `aws cloudformation deploy`.

## Live Verification Status

**Verified live** on **2026-12-14** in [live-cloudformation-sam.md](../../validation/live-cloudformation-sam.md) (stack `msp-iac-test-cfn`). Passed: deploy from main (apply run 49278300038), clean baseline, Restore AWS (plan, apply and verify), independent deferrals, and a final clean scan `scan-30d521b7` with zero findings. Update IaC is refused with a clear message because the engine does not support it, which matches the limits in this guide.

The report names the Ballast fixes this depends on, including `bff4fcd` (typed multi-account scan resolution with string serials) and a regression test for resolving an in-sync finding after a complete CloudFormation drift scan.
