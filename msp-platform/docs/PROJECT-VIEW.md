# MSP project view

MSP detects AWS drift against GitHub IaC. Engineers choose Restore AWS, Update IaC or Defer for every open repository item, then review Update IaC PRs before merging. These are the two human checkpoints. Agents receive sanitized source and evidence, never credentials or state.

## Runtime and ownership

- `backend/`: FastAPI, onboarding, orchestration, investigation and sandbox patching. ECS stores SQLite on encrypted EFS (`infra/data.tf`); S3 holds redacted reports and immutable authorizations; DynamoDB coordinates operations.
- `frontend/`: React console. `packages/msp_policy`: deterministic gates and redaction. `packages/msp_adapters`: Terraform, OpenTofu, Terragrunt, CloudFormation, SAM, CDK and Pulumi.
- `bootstrap/`: state bucket, OIDC and `msp-ci-terraform` for platform deploy/teardown. Permissions are inline in `bootstrap/main.tf`; this code attaches no AdministratorAccess policy.
- `infra/ci_plan_role.tf`: platform deploy creates `msp-ci-plan-readonly`, trusting the MSP repo and every key in `MSP_TERRAFORM_REPOSITORIES` in both OIDC subject forms. It reads AWS/state, handles lockfiles/reports and chains to member-plan/state-reader.
- `bootstrap/org/roles.json`: member-plan, state-reader and member-investigator. StackSets skip the management account; install the same template separately there when needed. Investigation uses the finding account's investigator.
- `.github/workflows/`: four reusable `msp-*` workflows, platform deploy/destroy and artifact cleanup. SHA-pinned callers execute in each IaC repo. Restore directly assumes the repo apply role. Each repo separately owns its normal deploy workflow.

## Engine behavior

Pulumi restore defaults off; `MSP_ENABLE_PULUMI_RESTORE=true` enables tag-only updates on existing EC2 instances/security groups. Only S3 backends are supported. CloudFormation/SAM/CDK restore requires every drifted stack resource selected; Update IaC is unavailable. Terragrunt dependencies require approved upstream state keys; dependency reads with a separate bound state-reader role fail closed. These are implemented limits, replacing the old design proposal.

Updates use one PR per repo by default or approved `pr_group=root` groups; shared edits combine groups. PR checks plan affected consumers and bind results to head/base. Restore applies the saved gated artifact, rejects deletes/replacements/out-of-scope operations and verifies afterward.

## Setup and evidence

Follow [Setup from zero](MVP.md#setup-from-zero) for ordered prerequisites and variables. IaC repos need Actions variables `AWS_ROLE_ARN` and `AWS_CI_PLAN_ROLE_ARN`. Hosting needs distinct `MSP_API_TOKEN`/`MSP_AGENT_TOKEN` and `MSP_GITHUB_PAT` secrets plus `MSP_ALLOWED_UI_CIDRS`, `TF_STATE_BUCKET`, `MSP_TERRAFORM_REPOSITORIES`, `MSP_ORGANIZATION_ID`. Deploy sets `MSP_WORKFLOWS_REF` to its commit and `MSP_CENTRAL_RUNNER_REPO` to the MSP repo. See [pins](supply-chain-pins.md).

[GOAL.md](GOAL.md) records live acceptance evidence and outstanding checks. Offline code/tests cannot establish external repository workflow contents, live IAM attachments, account/KMS access or end-to-end restore/PR operation. Use the backend test command in MVP plus frontend type-check, lint and build before release.
