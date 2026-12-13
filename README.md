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

## Deploying to AWS and onboarding repositories

Follow [Setup from zero](msp-platform/docs/MVP.md#setup-from-zero) for the ordered checklist and required variables, or browse the [user guides](msp-platform/docs/guides/README.md). Bootstrap creates state/OIDC and the platform deployment role; platform deploy creates the hub plan role and hosts the app with SQLite on encrypted EFS. Deploy sets the workflow revision to its commit.

Each IaC repo owns its deploy workflow and apply role. Set Actions variables `AWS_ROLE_ARN` and `AWS_CI_PLAN_ROLE_ARN` there, deploy its infrastructure, then discover/approve bindings in MSP, merge the workflow installation PR and Verify. MSP's reusable workflows execute in that repository.

See [supply-chain pins](msp-platform/docs/supply-chain-pins.md) before changing Terraform/providers/Actions. Use platform destroy when retiring the service; remove org roles and bootstrap separately.
