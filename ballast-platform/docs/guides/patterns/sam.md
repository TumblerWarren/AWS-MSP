# Pattern: AWS SAM

## When to Use

Use this pattern when your repository uses an AWS SAM template declaring `Transform: AWS::Serverless-2016-10-31` (optionally with `samconfig.toml`), where Lambda code uses `InlineCode` or pre-published `s3://` URIs.

## Minimal Repository Layout

```text
my-sam-repo/
├── .github/
│   ├── deploy/
│   │   └── service-role.yaml
│   └── workflows/
│       ├── deploy.yml
│       ├── ballast-drift.yml
│       ├── ballast-pr-check.yml
│       ├── ballast-restore.yml
│       └── ballast-verify.yml
└── sam/
    ├── samconfig.toml         # [<env>.deploy.parameters] stack_name, region, role_arn, capabilities
    └── template.yaml          # Transform: AWS::Serverless-2016-10-31
```

## Required Variables, Roles, and Pinned Images

- **No SAM build container required:** SAM templates are parsed directly by Python and submitted to CloudFormation with `CAPABILITY_AUTO_EXPAND` (`sam build` / `sam package` are not executed by Ballast).
- **Repository GitHub Actions variables:**
  - `AWS_CI_PLAN_ROLE_ARN` (set by Ballast after approval) = `arn:aws:iam::<hub_account_id>:role/ballast-ci-plan-readonly` (grants `cloudformation:CreateChangeSet` on `arn:aws:cloudformation:*:aws:transform/Serverless-2016-10-31` in `bootstrap/org/roles.json`)
  - `AWS_ROLE_ARN` = repository deploy/apply role ARN
  - `AWS_REGION` = `ap-south-1`
- **CloudFormation service role (`stack_role_arn`):** Must trust `cloudformation.amazonaws.com` and hold permissions to manage the SAM resources (for example `iam:CreateRole`/`PassRole` for the Lambda execution role).
- **Environment:** `ballast-onboarding`

## Binding Values

Ballast detects one unit per environment section in `samconfig.toml` (for example `default`):

| Field | Value |
|---|---|
| `engine` | `sam` |
| `path` (`unit path`) | `sam` |
| `stack_name` | `msp-iac-test-sam` |
| `stack_role_arn` | `arn:aws:iam::<account_id>:role/msp-iac-test-cfn-service` |
| `template_path` | `sam/template.yaml` |
| `samconfig_path` | `sam/samconfig.toml` |
| `config_env` | `default` |
| `capabilities` | `["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"]` |
| `plan_role_arn` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` |
| `apply_role_arn` | Repository apply role ARN (`AWS_ROLE_ARN`) |

## Supported Actions and Refusals

- **Restore AWS:** Supported via CloudFormation `REVERT_DRIFT` change sets under the same whole-stack rules as CloudFormation (every drifted resource in the stack must be selected).
- **Update IaC:** **Not supported (`HTTP 409`).**
- **Defer:** Supported.
- **Refusals:**
  - Local `CodeUri`, `ContentUri`, or `DefinitionUri` paths (must be `s3://...` or `InlineCode`; local SAM packaging is unsupported: `SAM local assets require packaging outside Ballast`).
  - `samconfig.toml` values (`stack_name`, `region`, `role_arn`, `template_file`, `capabilities`) that disagree with the approved Ballast binding.
  - Partial stack restore, `NOT_CHECKED` drift resources, or conditional replacements.

## Worked Example (`msp-iac-test-cloudformation` -> `sam/`)

- **Repository:** `TumblerWarren/msp-iac-test-cloudformation` (`main` branch).
- **Template:** `sam/template.yaml` defines `Transform: AWS::Serverless-2016-10-31`, `HandlerLogGroup` (`AWS::Logs::LogGroup`), and `HandlerFunction` (`AWS::Serverless::Function`, `python3.12`, `InlineCode`).
- **Config:** `sam/samconfig.toml` binds `[default.deploy.parameters]` with `stack_name = "msp-iac-test-sam"`, `region = "ap-south-1"`, `role_arn = "arn:aws:iam::135443845882:role/msp-iac-test-cfn-service"`, and `capabilities = "CAPABILITY_IAM CAPABILITY_AUTO_EXPAND"`.

## Live Verification Status

**Verified live** on **2026-12-14** in [live-cloudformation-sam.md](../../validation/live-cloudformation-sam.md) (stack `msp-iac-test-sam`). Passed: deploy, clean baseline, and two consecutive Restore AWS runs on a Lambda `Timeout` and `Description` change (restore runs 49314643488 and 49315591208, each with plan, apply and verify success, and the template still carries the SAM `Transform`). Rescan `scan-f3b32d26` reports zero findings. The SAM log group finding stayed deferred while the function finding was restored. Update IaC is refused with a clear message because the engine does not support it.
