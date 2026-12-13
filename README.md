# MSP — AWS AI Infrastructure Drift Investigation & Reconciliation Platform

This repository contains the MSP platform application, its AWS infrastructure, the OIDC/state bootstrap Terraform, and the reusable GitHub Actions workflows executed inside IaC repositories to verify, scan, gate PRs and restore AWS with each repository's own pipeline role.

| Directory | Role |
|---|---|
| [`msp-platform/bootstrap/`](./msp-platform/bootstrap) | One-time AWS bootstrap Terraform (S3 state bucket + GitHub OIDC provider and CI role `msp-ci-terraform`). The read-only `msp-ci-plan-readonly` role is created by the platform deploy workflow (`msp-platform/infra/ci_plan_role.tf`). |
| [`msp-platform/infra/`](./msp-platform/infra) | Platform AWS infrastructure Terraform (ECS Fargate cluster/service, ECR repositories, managed coding worker, `msp-platform-operations` DynamoDB table, private S3 drift-reports bucket). |
| [`msp-platform/`](./msp-platform) | Shared `msp_policy` safety core, FastAPI backend, **AWS Strands** Investigation Agent (with official AWS Labs MCP servers), **OpenAI Agents SDK** Terraform Patcher on Amazon Bedrock, React UI, and central runner scripts. |
| [`.github/workflows/`](./.github/workflows) | Platform deploy/destroy workflows (`deploy-platform-infra.yml`, `destroy-platform-infra.yml`), repository-owned reusable workflows (`msp-verify.yml`, `msp-drift.yml`, `msp-pr-check.yml`, `msp-restore.yml`), and artifact maintenance (`cleanup-operation-artifacts.yml`). |

MSP never changes customer AWS directly: it writes GitHub branches, PRs and workflow dispatches plus its own reports, approvals and operations storage. Deploy the three read-only organization roles through [bootstrap/org](msp-platform/bootstrap/org/README.md). Customer AWS writes run only in the IaC repository using its existing apply role.

## Quick Start (Local — Zero AWS/GitHub Needed First)

### 1. See it working (offline demo)
```powershell
cd msp-platform\scripts\demo
.\run-local-demo.ps1
```
Starts the console at `http://127.0.0.1:8080` with three seeded drift findings and prints the sign-in token. No AWS or GitHub needed. The full walkthrough, the live demo script, what is verified and the known limits are in [`msp-platform/docs/MVP.md`](msp-platform/docs/MVP.md).

### 2. Run the backend and frontend for development
```powershell
cd msp-platform\backend
uv run uvicorn app.main:app --reload --port 8000
```
```powershell
cd msp-platform\frontend
npm run dev
```
Open `http://localhost:5173`.

### 3. Run the Automated Test Suite
```powershell
cd msp-platform\backend
uv run pytest
```

## Deploying to AWS & Onboarding External Repositories
1. Bootstrap state & GitHub OIDC once via [`msp-platform/scripts/deploy_aws.ps1`](msp-platform/scripts/deploy_aws.ps1) (targeting `msp-platform/bootstrap`), or ensure `AWS_CI_ROLE_ARN` (platform deploy secret), `AWS_CI_PLAN_ROLE_ARN` (Actions variable), `TF_STATE_BUCKET`, and `AWS_REGION` are configured on the repository.
2. Run **Deploy Platform AWS Infrastructure** ([deploy-platform-infra.yml](.github/workflows/deploy-platform-infra.yml)) with `host_on_aws_fargate=true` (requires `MSP_API_TOKEN`, distinct `MSP_AGENT_TOKEN`, and `MSP_GITHUB_PAT` secrets plus the `MSP_ALLOWED_UI_CIDRS` variable) or `false` for IAM/ECR/S3/DynamoDB only.
3. Deploy target IaC repositories (if not already deployed) with **Deploy Target Terraform Repository** ([terraform-deploy.yml](.github/workflows/terraform-deploy.yml)): pick a preset or `custom`, run `plan`, then `apply`. It reuses the OIDC role from step 1 and needs `MSP_GITHUB_PAT` (Contents: read on the target repos) and `TF_STATE_BUCKET`. The job summary prints the values for the MSP onboarding form.
5. Use the **Repositories** page to discover, approve, and verify external Terraform repositories (`msp-verify.yml`), then run drift scans (`msp-drift.yml`), PR policy gates (`msp-pr-check.yml`), and guarded restores (`msp-restore.yml`).
6. Tear down platform AWS resources when done using **Destroy Platform AWS Infrastructure** ([destroy-platform-infra.yml](.github/workflows/destroy-platform-infra.yml)) — recommended when ECS/DynamoDB/report bucket are deployed — or [`msp-platform/scripts/destroy.ps1`](msp-platform/scripts/destroy.ps1).
