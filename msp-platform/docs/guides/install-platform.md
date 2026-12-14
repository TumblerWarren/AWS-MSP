# Install the MSP Platform

This guide covers deploying the MSP platform application, its hub IAM roles, and the organization-wide read-only roles from zero.

## 1. AWS Organization and Account Prerequisites

1. Create an AWS Organization with **all features** enabled, a hub account (where MSP runs), and any member accounts you plan to onboard.
2. Enable **CloudFormation StackSets trusted access** in AWS Organizations.
3. Choose one primary AWS region (default `ap-south-1`).
4. Ensure the hub account has a default VPC with subnets (required by `msp-platform/infra/main.tf` when `host_on_aws_fargate=true`).
5. Enable Amazon Bedrock model access in the target Bedrock region (`ap-south-1` by default) for the investigation and patcher models:
   - Investigation defaults to `apac.amazon.nova-pro-v1:0` (also cataloged: `apac.amazon.nova-lite-v1:0`).
   - Patcher defaults to `in.moonshotai.kimi-k3.1` (also cataloged: `minimax.minimax-m2.5`, `in.moonshotai.kimi-k3`).
6. Install local tools on the operator workstation for the one-time bootstrap:
   - Terraform `1.10.5` (or Docker to run `hashicorp/terraform:1.10.5`)
   - AWS CLI v2
   - Administrator credentials for the hub account (for `bootstrap/`) and organization management or delegated StackSets admin credentials (for `bootstrap/org/`).
7. Create the MSP GitHub repository (for example `owner/AWS-MSP`) and your IaC repositories. Keep all committed `.terraform.lock.hcl` files and SHA-pinned GitHub Actions intact (see [supply-chain-pins.md](../supply-chain-pins.md)).

## 2. Run One-Time Hub Bootstrap (`msp-platform/bootstrap/`)

Bootstrap creates three resources in the hub account:
- S3 state bucket (default `msp-sandbox-tfstate-<account_id>`, versioned, SSE-AES256, public access blocked)
- GitHub Actions OIDC provider (`token.actions.githubusercontent.com`)
- Platform deployment role `msp-ci-terraform` with inline permissions for deploying and destroying MSP infrastructure

### Inputs (`msp-platform/bootstrap/main.tf`)

| Variable | Required | Default | Description |
|---|---|---|---|
| `github_repo` | Yes | — | Central MSP GitHub repository (`owner/repo`). Trusted with `:*` in both plain and ID subject forms. |
| `platform_github_repo` | No | `""` | Optional second platform repository (`owner/repo`) also trusted with `:*`. |
| `additional_github_repositories` | No | `[]` | IaC repositories allowed to assume `msp-ci-terraform` on `main` only. |
| `onboarded_github_repositories` | No | `[]` | IaC repositories trusted as their own CI (`owner/repo`) on `main` only. |
| `aws_region` | No | `ap-south-1` | Region for the state bucket and DynamoDB table ARN scope. |
| `state_bucket_name` | No | `""` | Custom S3 state bucket name; defaults to `msp-sandbox-tfstate-<account_id>`. |

### Steps

1. Copy `msp-platform/bootstrap/terraform.tfvars.example` to `msp-platform/bootstrap/terraform.tfvars` and edit `github_repo` (and `onboarded_github_repositories` if your IaC repos reuse `msp-ci-terraform` on `main`):

   ```hcl
   github_repo = "your-org/AWS-MSP"
   onboarded_github_repositories = [
     "your-org/your-iac-repo",
   ]
   ```

2. Authenticate to the hub AWS account and run Terraform:

   ```powershell
   cd msp-platform/bootstrap
   terraform init -input=false
   terraform apply -input=false
   ```

   Alternatively, run the helper script from the repository root:

   ```powershell
   .\msp-platform\scripts\deploy_aws.ps1 -GitHubRepo "your-org/AWS-MSP" -Region "ap-south-1"
   ```

3. Record the outputs:
   - `ci_role_arn` (for example `arn:aws:iam::<hub_account_id>:role/msp-ci-terraform`)
   - `state_bucket_name` (for example `msp-sandbox-tfstate-<hub_account_id>`)

## 3. Configure MSP Repository Environment (`sandbox`)

In the MSP GitHub repository, create the environment named **`sandbox`** and configure these secrets and variables before running the platform deploy workflow.

### Required Secrets (Environment `sandbox`)

| Secret | Required | Description |
|---|---|---|
| `AWS_CI_ROLE_ARN` | Yes (or `AWS_CI_APPLY_ROLE_ARN`) | `ci_role_arn` output from bootstrap (`arn:aws:iam::<hub_account_id>:role/msp-ci-terraform`). |
| `MSP_API_TOKEN` | Yes (when hosting on Fargate) | Static admin password and bearer token for signing in to the UI and calling mutating APIs. |
| `MSP_AGENT_TOKEN` | Yes (when hosting on Fargate) | Separate bearer token for `/invocations` preparation calls. **Must differ from `MSP_API_TOKEN`.** Cannot authorize Restore AWS or PR approvals. |
| `MSP_GITHUB_PAT` | Yes (when hosting on Fargate) | GitHub PAT for reading repos, opening workflow install and patch PRs, dispatching workflows, and reading checks/variables. |

#### Exact Fine-Grained Permissions for `MSP_GITHUB_PAT`

Scope the fine-grained PAT to the MSP repository and all onboarded IaC repositories:

| Permission | Access | Why MSP needs it |
|---|---|---|
| **Contents** | Read and write | Read trees, blobs, `.tfvars`, workflows; create branches and commit workflow callers and patches |
| **Pull requests** | Read and write | Open, update, list, and inspect workflow install PRs and Update IaC PRs |
| **Actions** | Read and write | Dispatch `msp-*` workflows and read runs, jobs, and redacted artifacts |
| **Workflows** | Read and write | Commit caller files under `.github/workflows/` in workflow installation PRs |
| **Checks** | Read and write | Read and publish `MSP Policy Gate` check runs |
| **Variables** | Read | Read repository and `msp-onboarding` environment Actions variables during prerequisite checks |
| **Secrets** | Read | List secret names (never values) during prerequisite checks |
| **Administration** | Read | Read branch protection rules (`strict` status checks and required approving reviews); if omitted, branch protection checks report `Unverified` |

> If you also publish classic commit statuses across repositories or use a GitHub App token for checks, `MSP Policy Gate` uses `statuses: write` (`MSP_CHECKS_TOKEN` or `MSP_GITHUB_PAT`).

### Required Variables (Environment `sandbox` or Repository)

| Variable | Required | Default | Description |
|---|---|---|---|
| `TF_STATE_BUCKET` | Yes | — | `state_bucket_name` output from bootstrap |
| `AWS_REGION` | Yes | `ap-south-1` | Deployment region |
| `MSP_ORGANIZATION_ID` | Yes (for orgs) | `""` | AWS Organization ID (`o-...`). Restricts `member-investigator` and `member-plan` assumptions to this org. |
| `MSP_TERRAFORM_REPOSITORIES` | Yes | `{}` | JSON map of onboarded repositories to branches, e.g. `{"your-org/repo":"main"}`. Grants OIDC trust on `msp-ci-plan-readonly`. |
| `MSP_ALLOWED_UI_CIDRS` | Yes (when Fargate=true) | — | Non-empty JSON array of IPv4 CIDRs allowed on port 8080, e.g. `["203.0.113.10/32"]`. `0.0.0.0/0` is rejected. |
| `MSP_ROLE_PREFIX` | No | `msp-` | Prefix for organization roles; must match the StackSet `RolePrefix`. |
| `MSP_PATCHER_MODEL_ID` | No | `in.moonshotai.kimi-k3.1` | Default Bedrock model for the IaC patcher |
| `MSP_PATCHER_BEDROCK_REGION` | No | `""` | Bedrock region override for the patcher |
| `MSP_PATCHER_DOCKER_HOST` | No | `""` | External TLS Docker endpoint (`tcp://host:2376`). Leave empty to use the managed EC2 worker. |
| `MSP_PATCHER_DOCKER_TLS_SECRET_ARN` | No | `""` | Secrets Manager ARN for external worker TLS certificates (set both or neither) |
| `MSP_PATCHER_SANDBOX_IMAGE` | No | `msp-terraform-sandbox:1.10.5` | Sandbox image name when using an external worker |
| `MSP_WORKER_SUBNET_CIDR` | No | `""` | Optional CIDR in the default VPC for the managed worker subnet |
| `MSP_APPROVED_SECRET_PREFIXES` | No | `""` | Comma-separated `ssm:/` or `secretsmanager:` prefixes for OpenTofu/Terraform/Pulumi secret refs |

> Note: `deploy-platform-infra.yml` also supports `AWS_CI_APPLY_ROLE_ARN` as an override for `AWS_CI_ROLE_ARN`, or static fallback `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` if OIDC role secrets are empty.

## 4. Deploy the Platform Workflow (`.github/workflows/deploy-platform-infra.yml`)

1. Open **Actions -> Deploy Platform AWS Infrastructure -> Run workflow** in the MSP repository.
2. Select branch `master` (or your release branch) and set **`host_on_aws_fargate` = `true`**.
3. The workflow performs these actions:
   - Validates `MSP_API_TOKEN`, distinct `MSP_AGENT_TOKEN`, `MSP_GITHUB_PAT`, and restricted `MSP_ALLOWED_UI_CIDRS`.
   - Sets `MSP_WORKFLOWS_REF` to the last commit that changed the reusable workflows (`msp-platform/scripts/workflows_pin.py`), which can be older than the commit being deployed, and `MSP_CENTRAL_RUNNER_REPO` to the MSP repository. The checkout uses `fetch-depth: 0` for this. A deploy that changes no workflow leaves the pin unchanged, so onboarded repositories need no install PR.
   - Creates `msp-ci-plan-readonly` (`msp-platform/infra/ci_plan_role.tf`), trusting the MSP repo and every key in `MSP_TERRAFORM_REPOSITORIES` in both plain and ID subject forms (`repo:owner/repo:*` and `repo:owner@*/repo@*:*`).
   - Provisions ECR repositories (`msp-platform`, `msp-terraform-sandbox`), DynamoDB table `msp-platform-operations` (with deletion protection), private S3 bucket `msp-drift-reports-<account_id>-<region>`, encrypted EFS (`msp-platform-data`) for persistent SQLite storage (`/data/msp.db`), Secrets Manager secrets, ECS Fargate cluster/service (`msp-platform-service`), and the managed EC2 coding worker (`msp-platform-coding-worker`, `t3.small`).
   - Builds and pushes the platform and sandbox Docker images by digest, configures mutual TLS on the worker, and runs `python -m app.agents.worker_probe` on ECS to verify the coding sandbox.

## 5. Deploy Read-Only Organization Roles (`msp-platform/bootstrap/org/roles.json`)

The template `msp-platform/bootstrap/org/roles.json` creates three read-only roles in every target account:
- `<prefix>member-plan`: `ReadOnlyAccess` plus `sts:AssumeRole` on `<prefix>state-reader` within the org. Trusts hub `msp-ci-plan-readonly`.
- `<prefix>state-reader`: Read-only access to `*.tfstate` objects and bucket listing in its own account (no writes, lockfiles, or DynamoDB). Trusts `msp-ci-plan-readonly` and `<prefix>member-plan`.
- `<prefix>member-investigator`: `ReadOnlyAccess` and `AWSCloudTrail_ReadOnlyAccess` with explicit `Deny` on `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `s3:GetObject`, and `s3:GetObjectVersion`. Trusts only the hub backend task role (`msp-platform-task-role`).

### Template Parameters (`bootstrap/org/roles.json`)

| Parameter | Default | Description |
|---|---|---|
| `HubAccountId` | (required) | 12-digit AWS account ID where MSP runs |
| `OrganizationId` | `""` | AWS Organization ID (`o-...`). Leave empty only for single-account quick-create stacks without Organizations. |
| `RolePrefix` | `msp-` | Prefix for all three role names; must match `MSP_ROLE_PREFIX` |
| `HubBackendRoleName` | `msp-platform-task-role` | Name of the ECS task role in the hub account |
| `StateKmsKeyArns` | `""` | Comma-delimited list of customer-managed KMS key ARNs encrypting S3 state objects (empty = none) |
| `StateBucketPrefix` | `""` | Optional bucket name prefix (up to 40 chars, lowercase/digits/dots/hyphens) to narrow `state-reader` to matching buckets |

### Option A: Deploy from Management Account via CLI

Run from `msp-platform/bootstrap/org/` (replace `111111111111`, `o-exampleorgid`, and `r-vfyq` with your hub account ID, org ID, and org root ID):

**Bash:**
```sh
aws cloudformation activate-organizations-access
aws cloudformation create-stack-set \
  --stack-set-name msp-organization-roles \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --template-body file://roles.json \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=HubAccountId,ParameterValue=111111111111 ParameterKey=OrganizationId,ParameterValue=o-exampleorgid
aws cloudformation create-stack-instances \
  --stack-set-name msp-organization-roles \
  --deployment-targets OrganizationalUnitIds=r-vfyq \
  --regions ap-south-1
```

**PowerShell** (quote every `ParameterKey=...,ParameterValue=...` pair because bare commas create arrays):
```powershell
aws cloudformation activate-organizations-access
aws cloudformation create-stack-set --region ap-south-1 `
  --stack-set-name msp-organization-roles `
  --permission-model SERVICE_MANAGED `
  --auto-deployment "Enabled=true,RetainStacksOnAccountRemoval=false" `
  --template-body file://roles.json `
  --capabilities CAPABILITY_NAMED_IAM `
  --parameters "ParameterKey=HubAccountId,ParameterValue=111111111111" "ParameterKey=OrganizationId,ParameterValue=o-exampleorgid"
aws cloudformation create-stack-instances --region ap-south-1 `
  --stack-set-name msp-organization-roles `
  --deployment-targets "OrganizationalUnitIds=r-vfyq" `
  --regions ap-south-1
```

Add `--call-as DELEGATED_ADMIN` if running from a delegated StackSets administrator account.

### Option B: Deploy via AWS Console or Terraform

- **Console:** Open **CloudFormation -> StackSets -> Create StackSet**, choose **Service-managed permissions**, upload `msp-platform/bootstrap/org/roles.json`, fill the parameters above, enable automatic deployment (`RetainStacksOnAccountRemoval=false`), and target your organization root (`r-...`) in `ap-south-1`.
- **Terraform:** Apply `msp-platform/bootstrap/org/main.tf` with `hub_account_id`, `organization_id`, `target_ids = ["r-vfyq"]`, and optional `call_as`, `role_prefix`, `hub_backend_role_name`, `state_kms_key_arns`, and `state_bucket_prefix`.

### Management Account & Encrypted State Notes

1. **Management account:** Service-managed StackSets skip the organization management account. If MSP investigates or reads resources/state in the management account, install `roles.json` there manually as a regular stack:
   ```sh
   aws cloudformation create-stack --stack-name msp-account-roles --template-body file://roles.json --capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=HubAccountId,ParameterValue=111111111111 ParameterKey=OrganizationId,ParameterValue=o-exampleorgid
   ```
2. **Hub account (`HubAccountId`):** If the hub account is in a member OU, the StackSet deploys the roles there too. Otherwise install `roles.json` in the hub account so `msp-member-investigator` exists for hub findings.
3. **Customer-managed KMS keys:** If state buckets use CMKs, pass their ARNs in `StateKmsKeyArns` and ensure each key policy enables account-root IAM policies or allows `arn:aws:iam::<account>:role/<prefix>state-reader` to call `kms:Decrypt` and `kms:DescribeKey` when `kms:ViaService` matches `s3.*.amazonaws.com`.

## 6. Find the App URL and Sign In

1. Find the service public IP:
   - Run **Actions -> Platform power (`on`)**, which prints `App URL: http://<public-ip>:8080` in the job summary, **or**
   - In the AWS ECS console, open cluster `msp-platform-cluster` -> service `msp-platform-service` -> running task -> **ENI public IP**.
2. Connect from an IP inside `MSP_ALLOWED_UI_CIDRS` to `http://<public-ip>:8080`.
3. Sign in with username `admin` (or `MSP_LOGIN_USERNAME`) and password = your `MSP_API_TOKEN`.
4. The session cookie (`msp_session`) lasts **12 hours**.

## 7. Cost, Pause, and Resume

Planning estimate in `ap-south-1` (730 hours/month, before tax/credits; Bedrock, CloudWatch logs, transfer, and ECR storage extra):
- **Running (Fargate Spot + managed `t3.small` worker + endpoints + EBS + Secrets Manager):** ~$60/month (compared to ~$103/month on-demand).
- **Paused:** ~$29/month (3 VPC interface endpoints ~$24, Secrets Manager ~$2, 30 GB gp3 ~$2.88, EFS pennies).

To pause and resume without losing SQLite data on EFS:
1. Run **Actions -> Platform power** (`.github/workflows/platform-power.yml`) with **`state` = `off`**. This scales `msp-platform-service` to `0` and stops `msp-platform-coding-worker`.
2. Run **Platform power** with **`state` = `on`** to start the worker, scale ECS to `1`, and print the new public IP (`http://<ip>:8080`).

## 8. Teardown

1. Run **Actions -> Destroy Platform AWS Infrastructure** (`.github/workflows/destroy-platform-infra.yml`) with **`confirm` = `destroy`**.
   - Stops ECS writers, disables deletion protection on `msp-platform-operations`, empties the drift-reports S3 bucket (including `approvals/*` and `restore-authorizations/*`), runs `terraform destroy` on `msp-platform/infra/`, and purges pending legacy Secrets Manager entries.
2. Remove the organization StackSet instances before deleting the StackSet:
   ```sh
   aws cloudformation update-stack-set --stack-set-name msp-organization-roles --use-previous-template --auto-deployment Enabled=false,RetainStacksOnAccountRemoval=false --capabilities CAPABILITY_NAMED_IAM
   aws cloudformation delete-stack-instances --stack-set-name msp-organization-roles --deployment-targets OrganizationalUnitIds=r-vfyq --regions ap-south-1 --no-retain-stacks
   aws cloudformation delete-stack-set --stack-set-name msp-organization-roles
   ```
   Delete any manually installed management-account stack (`aws cloudformation delete-stack --stack-name msp-account-roles`).
3. Destroy `msp-platform/bootstrap/` locally only when retiring the state bucket and OIDC provider (`terraform destroy` inside `msp-platform/bootstrap/`, after emptying `TF_STATE_BUCKET` if needed).
