# MSP — AWS AI Infrastructure Drift Investigation & Reconciliation Platform (MVP 1)

This repository contains the platform and sandbox infrastructure. Active GitHub Actions workflows live in `.github/workflows/`; the sandbox uses independent Terraform stacks.

| Directory | Role |
|---|---|
| [`msp-sandbox-infra/`](./msp-sandbox-infra) | **Infrastructure deployment repo** — Sandbox Terraform (VPC, Subnets, Security Groups, EC2, RDS), AWS bootstrap (state bucket + GitHub OIDC role), vendored `msp_policy`, and GitHub Actions workflows (`drift-check.yml`, `restore.yml`, `pr-plan.yml`). |
| [`msp-platform/`](./msp-platform) | **Application + application-infra repo** — Shared `msp_policy` safety core, platform IAM Terraform (`msp-investigator-readonly` role), FastAPI backend, **AWS Strands** Investigation Agent (with official AWS Labs MCP servers), **OpenAI Agents SDK** Terraform Patcher on Amazon Bedrock, and Greptile-style React UI. |

## Quick Start (Local — Zero AWS/GitHub Needed First)

### 1. Run the Backend
```powershell
cd msp-platform\backend
uv run uvicorn app.main:app --reload --port 8000
```

### 2. Run the Frontend
```powershell
cd msp-platform\frontend
npm run dev
```
Open `http://localhost:5173`, click **Load Demo Drift**, run **Investigate with AI**, and exercise both **Restore AWS** and **Update Terraform** + **Verify**.

### 3. Run the Automated Test Suite
```powershell
cd msp-platform\backend
uv run pytest
```

## Connecting Real AWS & GitHub
1. Follow the [sandbox setup](msp-sandbox-infra/README.md) to bootstrap credentials and deploy the split stacks in this repository.
2. Deploy the platform with **Deploy Platform AWS Infrastructure**, or configure `msp-platform/backend/.env` from `.env.example` for local use.
3. Configure `MSP_GITHUB_REPO` for this repository, `MSP_GITHUB_TOKEN`, `MSP_INVESTIGATOR_ROLE_ARN`, and `MSP_TERRAFORM_ROOTS` for the deployed stack folders.
4. Use **Inject Sandbox Test Drift**, then **Drift Check** and **Sync GitHub**. See the [scenario matrix and CLI examples](msp-sandbox-infra/README.md#inject-sandbox-test-drift).
5. Tear down sandbox resources when done to avoid ongoing EC2/RDS charges:
   ```powershell
   powershell -ExecutionPolicy Bypass -File msp-platform\scripts\destroy.ps1 -StateBucket <state_bucket_name>
   ```
