# Install Ballast (From Zero to Running Platform)

This guide walks through installing Ballast from scratch: prerequisites, AWS Organizations StackSet deployment (Step 1), GitHub configuration (Step 2), and Fargate deployment, login, power management, and teardown (Step 3).

> If you are migrating from an earlier MSP installation with a Terraform-owned plan role, follow [Hub plan role ownership transfer](../MIGRATION-TO-BALLAST.md#hub-plan-role-ownership-transfer-2026-12-15) before updating the StackSet.

---

## Prerequisites

Verify these requirements before starting:

1. **AWS Organization and Accounts:**
   - An AWS Organization with **all features enabled**.
   - At least two member accounts (or one hub member account + additional workload member accounts):
     - **Hub account** (member account, *not* the organization management account — CloudFormation StackSets skip the management account). Example in this repo's test environment: `135443845882`.
     - **Member account(s)** where customer IaC workloads live (optional for single-account installs, required for multi-account). Example: `334741109785`.
   - **Region:** Pick one primary deployment region (default `ap-south-1`). Deploy the StackSet and the Ballast platform in that same region.
   - **Default VPC and subnets** must exist in the hub account and region (used by ECS Fargate and the managed EC2 coding worker).
   - **CloudFormation StackSets trusted access** enabled in AWS Organizations (using management account or a delegated StackSets administrator).

2. **GitHub Organization & Repositories:**
   - Your Ballast platform repository (for example `your-org/AWS-MSP`, branched from `master` or your chosen `PlatformBranch`).
   - One or more IaC repositories to onboard later (you can add them after installing the platform).

3. **Fine-Grained GitHub PAT (`BALLAST_GITHUB_PAT`):**
   Create a fine-grained Personal Access Token scoped to the **Ballast platform repository** and **all onboarded IaC repositories** with these exact permissions:

   | Repository Permission | Access | Why Ballast needs it |
   |---|---|---|
   | **Contents** | Read and write | Read trees, `.tf`/`.tfvars`, workflows; create branches and commit caller workflows and Update IaC patches |
   | **Pull requests** | Read and write | Open, update, list, and inspect workflow install PRs and Update IaC PRs |
   | **Actions** | Read and write | Dispatch `ballast-*` workflows and inspect runs, jobs, and redacted artifacts |
   | **Workflows** | Read and write | Commit `.github/workflows/ballast-*.yml` caller files in workflow installation PRs |
   | **Checks** | Read and write | Read and publish `Ballast Policy Gate` check runs |
   | **Variables** | Read and write | Read repository/environment Actions variables during checks and write `AWS_CI_PLAN_ROLE_ARN`, `BALLAST_APPROVED_*`, and pinned engine image variables after binding approval |
   | **Secrets** | Read | List secret names (never values) during prerequisite checks |
   | **Administration** | Read | Read branch protection rules (`strict` status checks and required reviews); if omitted, branch protection checks report `Unverified` |

   > Optional: If you use classic commit statuses across repositories or a separate token for checks, `Ballast Policy Gate` uses `statuses: write` (`BALLAST_CHECKS_TOKEN` or `BALLAST_GITHUB_PAT`).

4. **Amazon Bedrock Model Access:**
   Enable model access in the hub account (in `ap-south-1` or your chosen Bedrock region) for:
   - **Investigation model (default):** `apac.amazon.nova-pro-v1:0` (or `apac.amazon.nova-lite-v1:0`).
   - **IaC patcher model (`BALLAST_PATCHER_MODEL_ID`):** `deploy-platform-infra.yml` defaults to `in.moonshotai.kimi-k3.1`, which hit Bedrock `429 Too many requests` throttling during live tests. **`minimax.minimax-m2.5`** succeeded in live tests and is recommended (or `in.moonshotai.kimi-k3`). You can also override the region via `BALLAST_PATCHER_BEDROCK_REGION`.

5. **Local Tools (for CLI StackSet deployment or optional local checks):**
   - AWS CLI v2 with organization management (or delegated StackSet admin) credentials.
   - Git (`>= 2.x`).
   - Python 3.12 (only needed for local scripts/tests; Fargate builds run on GitHub Actions `ubuntu-latest`).

---

## Step 1 (AWS): Deploy the Organization StackSet (`ballast-organization-roles`)

A fresh Ballast installation deploys **exactly one StackSet** from [`ballast-platform/bootstrap/org/roles.json`](../../bootstrap/org/roles.json). (Do *not* deploy `iac-test-deploy.json` — that template is only for this repository's automated test fixtures.)

### What the StackSet Creates

- **In every target account (hub and member accounts):**
  - `<RolePrefix>member-plan` (`ReadOnlyAccess` + `sts:AssumeRole` to `<RolePrefix>state-reader`)
  - `<RolePrefix>state-reader` (read-only `*.tfstate` and `s3:ListBucket` / `GetBucketLocation` in its own account)
  - `<RolePrefix>member-investigator` (`ReadOnlyAccess` + `AWSCloudTrail_ReadOnlyAccess` with explicit denies on Secrets Manager, SSM, KMS decrypt, and S3 `GetObject`)
- **Only in the hub account (`IsHub` condition, when `AWS::AccountId == HubAccountId`):**
  - `ballast-ci-terraform` (CI role for `deploy-platform-infra.yml`, `destroy-platform-infra.yml`, `platform-power.yml`, and `cleanup-operation-artifacts.yml`; trusts only `PlatformRepository` on `PlatformBranch`)
  - `ballast-platform-boundary` (mandatory IAM permissions boundary for all Terraform-managed runtime roles)
  - `<RolePrefix>ci-plan-readonly` (hub read-only plan role; trusts `PlanRoleRepositories` in plain and numeric-ID subject forms at any ref; has `ReadOnlyAccess` and scoped inline grants, no runtime boundary)
  - Optional GitHub OIDC provider (`token.actions.githubusercontent.com`) when `CreateGitHubOidcProvider=true`
  - Optional retained Terraform state S3 bucket (versioned, AES256, public-access-blocked) when `CreatePlatformStateBucket=true`

### StackSet Parameters

| Parameter | Default | Required / Behavior | Explanation & Recommended Value |
|---|---|---|---|
| `HubAccountId` | *(required)* | 12-digit AWS account ID | Member account ID where Ballast Fargate runs (example: `135443845882`). Must **not** be the management account. |
| `OrganizationId` | `""` | `o-...` or empty | AWS Organization ID (example: `o-g1ewf4fzkl`). Restricts `member-plan`, `state-reader`, and `member-investigator` trust to your org (`aws:PrincipalOrgID`). |
| `RolePrefix` | `ballast-` | IAM-safe prefix | Prefix for org roles (`ballast-member-plan`, `ballast-state-reader`, `ballast-member-investigator`, `ballast-ci-plan-readonly`). Must match `BALLAST_ROLE_PREFIX`. |
| `HubBackendRoleName` | `ballast-platform-task-role` | Role name in hub | ECS task role name that assumes `<RolePrefix>member-investigator`. Keep default `ballast-platform-task-role`. |
| `PlatformRepository` | `TumblerWarren/AWS-MSP` | `owner/repo` | Your Ballast platform GitHub repository (for example `your-org/AWS-MSP`). |
| `PlatformBranch` | `master` | Branch name | Only GitHub Actions runs of `PlatformRepository` on this branch (`refs/heads/<PlatformBranch>`) can assume `ballast-ci-terraform`. |
| `PlanRoleRepositories` | `""` | Comma-separated `owner/repo` list | GitHub `owner/repo` allow-list (wildcards allowed, e.g. `your-org/iac-*`) for `<RolePrefix>ci-plan-readonly`. **Empty trusts nobody.** Include `PlatformRepository` only if needed. |
| `Region` | `ap-south-1` | AWS region | Deployment region for ECR/Logs/DynamoDB/S3/SSM ARNs in policies. |
| `CreateGitHubOidcProvider` | `true` | `true` or `false` | `true` on a fresh hub account. Set `false` if `token.actions.githubusercontent.com` already exists in the hub account (CloudFormation fails if a provider already exists). |
| `CreatePlatformStateBucket` | `true` | `true` or `false` | `true` to create a new retained S3 state bucket in the hub. Set `false` to reuse an existing state bucket. |
| `PlatformStateBucketName` | `""` | Bucket name or empty | Empty defaults to `ballast-tfstate-<HubAccountId>`. Required if `CreatePlatformStateBucket=false` (example in test install: `msp-sandbox-tfstate-135443845882`). |
| `StateBucketPrefix` | `""` | Bucket prefix or empty | Narrows `<RolePrefix>state-reader` to buckets starting with this prefix (e.g. `tf-state`). Empty allows `*.tfstate` in any bucket in that account. |
| `StateKmsKeyArns` | `""` | Comma-separated key ARNs | Leave empty for SSE-S3 / AWS-managed encryption. If state buckets use customer-managed KMS keys, list their ARNs here and allow `<RolePrefix>state-reader` in each KMS key policy via `s3.*.amazonaws.com`. |

### Deploy via AWS Console (Click-by-Click)

1. Sign in to the **AWS Organizations management account** (or delegated StackSets administrator) and select region **`ap-south-1`** (or your chosen `Region`).
2. Open **AWS CloudFormation -> StackSets**.
   - If prompted at the top, click **Enable trusted access** for CloudFormation StackSets.
3. Click **Create StackSet**:
   - **Permissions:** Select **Service-managed permissions**.
   - **Prepare template:** Select **Template is ready** -> **Upload a template file** -> choose `ballast-platform/bootstrap/org/roles.json` -> **Next**.
4. **Specify StackSet details:**
   - **StackSet name:** `ballast-organization-roles`
   - Fill in every parameter from the table above (specifically `HubAccountId`, `OrganizationId`, `PlatformRepository`, `PlatformBranch`, `PlanRoleRepositories`, and `CreateGitHubOidcProvider` / `CreatePlatformStateBucket` / `PlatformStateBucketName`). Click **Next**.
5. **Configure StackSet options:** Leave defaults (or add tags), click **Next**.
6. **Set deployment options:**
   - **Deployment targets:** Select **Deploy to organization** (targets the organization root `r-...` so both the hub account and all member accounts are covered, including future accounts) or **Deploy to organizational units (OUs)** covering the hub and target member OUs.
   - **Automatic deployment:** **Activated** (and choose **Delete stacks** on account removal).
   - **Specify regions:** Select **one region only** (for example `ap-south-1`). Click **Next**.
7. **Review:** Scroll to the bottom, check **I acknowledge that AWS CloudFormation might create IAM resources with custom names** (`CAPABILITY_NAMED_IAM`), and click **Submit**.
8. Wait on the **Stack instances** tab until all account instances reach **`SUCCEEDED`**.

### Deploy via AWS CLI (Alternative)

Use your organization management account (or delegated admin, adding `--call-as DELEGATED_ADMIN`) in `ap-south-1`:

**Bash:**
```bash
aws cloudformation create-stack-set \
  --region ap-south-1 \
  --stack-set-name ballast-organization-roles \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --capabilities CAPABILITY_NAMED_IAM \
  --template-body file://ballast-platform/bootstrap/org/roles.json \
  --parameters \
    ParameterKey=HubAccountId,ParameterValue=135443845882 \
    ParameterKey=OrganizationId,ParameterValue=o-g1ewf4fzkl \
    ParameterKey=RolePrefix,ParameterValue=ballast- \
    ParameterKey=HubBackendRoleName,ParameterValue=ballast-platform-task-role \
    ParameterKey=PlatformRepository,ParameterValue=your-org/AWS-MSP \
    ParameterKey=PlatformBranch,ParameterValue=master \
    'ParameterKey=PlanRoleRepositories,ParameterValue="your-org/iac-*"' \
    ParameterKey=Region,ParameterValue=ap-south-1 \
    ParameterKey=CreateGitHubOidcProvider,ParameterValue=true \
    ParameterKey=CreatePlatformStateBucket,ParameterValue=true \
    ParameterKey=PlatformStateBucketName,ParameterValue= \
    ParameterKey=StateBucketPrefix,ParameterValue= \
    ParameterKey=StateKmsKeyArns,ParameterValue=

aws cloudformation create-stack-instances \
  --region ap-south-1 \
  --stack-set-name ballast-organization-roles \
  --deployment-targets OrganizationalUnitIds=r-xxxx \
  --regions ap-south-1
```

**PowerShell:**
> Quote every `ParameterKey=...,ParameterValue=...` argument in PowerShell so commas inside parameters do not split arguments.

```powershell
aws cloudformation create-stack-set `
  --region ap-south-1 `
  --stack-set-name ballast-organization-roles `
  --permission-model SERVICE_MANAGED `
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false `
  --capabilities CAPABILITY_NAMED_IAM `
  --template-body file://ballast-platform/bootstrap/org/roles.json `
  --parameters `
    'ParameterKey=HubAccountId,ParameterValue=135443845882' `
    'ParameterKey=OrganizationId,ParameterValue=o-g1ewf4fzkl' `
    'ParameterKey=RolePrefix,ParameterValue=ballast-' `
    'ParameterKey=HubBackendRoleName,ParameterValue=ballast-platform-task-role' `
    'ParameterKey=PlatformRepository,ParameterValue=your-org/AWS-MSP' `
    'ParameterKey=PlatformBranch,ParameterValue=master' `
    'ParameterKey=PlanRoleRepositories,ParameterValue="your-org/iac-*"' `
    'ParameterKey=Region,ParameterValue=ap-south-1' `
    'ParameterKey=CreateGitHubOidcProvider,ParameterValue=true' `
    'ParameterKey=CreatePlatformStateBucket,ParameterValue=true' `
    'ParameterKey=PlatformStateBucketName,ParameterValue=' `
    'ParameterKey=StateBucketPrefix,ParameterValue=' `
    'ParameterKey=StateKmsKeyArns,ParameterValue='

aws cloudformation create-stack-instances `
  --region ap-south-1 `
  --stack-set-name ballast-organization-roles `
  --deployment-targets OrganizationalUnitIds=r-xxxx `
  --regions ap-south-1
```

*(If Ballast ever needs read-only access to resources or state in the **management account** itself, deploy `ballast-platform/bootstrap/org/roles.json` there manually as a single CloudFormation stack because service-managed StackSets skip the management account.)*

### Copy Outputs from the Hub Stack

Open the **CloudFormation Console in the hub account** (region `ap-south-1`) -> **Stacks** -> select the `StackSet-ballast-organization-roles-...` stack -> **Outputs** tab, and record:

| Output | Example Value | Where you use it |
|---|---|---|
| `CiRoleArn` | `arn:aws:iam::135443845882:role/ballast-ci-terraform` | Step 2 GitHub Secret `AWS_CI_ROLE_ARN` |
| `StateBucketName` | `ballast-tfstate-135443845882` (or `msp-sandbox-tfstate-135443845882`) | Step 2 GitHub Variable `TF_STATE_BUCKET` |
| `HubPlanRoleArn` | `arn:aws:iam::135443845882:role/ballast-ci-plan-readonly` | Step 4 verification (written automatically by Ballast onboarding) |
| `PermissionsBoundaryArn` | `arn:aws:iam::135443845882:policy/ballast-platform-boundary` | Verified automatically by `deploy-platform-infra.yml` |
| `TemplateVersion` | `2026-12-19.2` | Track which permission release is installed |

### Updating the StackSet for Future Releases (`template_version` Bumps)

When a new Ballast release adds AWS infrastructure or changes CI/boundary permissions, `ballast-platform/bootstrap/org/ci-permissions.yaml` bumps `template_version` and regenerates `roles.json`. Before deploying that release:
1. If you run **Deploy Platform AWS Infrastructure** without updating the StackSet first, the preflight script (`ci_permissions_preflight.py`) runs `iam:SimulatePrincipalPolicy` against `ballast-ci-terraform` and stops before touching resources with:
   `This release needs new permissions: update the ballast-organization-roles StackSet to template <version>`
2. An administrator updates the existing `ballast-organization-roles` StackSet in CloudFormation with the new `ballast-platform/bootstrap/org/roles.json`, **preserving all existing parameter values and creation flags** (`CreateGitHubOidcProvider`, `CreatePlatformStateBucket`, `PlatformStateBucketName`, `PlanRoleRepositories`, `PlatformBranch`), and waits for all stack instances to reach `SUCCEEDED`.
3. Re-run **Deploy Platform AWS Infrastructure**.

> **Step 1 Troubleshooting:**
> - **Stack instance fails with `OIDCProvider already exists` or `Bucket already exists`:** Set `CreateGitHubOidcProvider=false` or `CreatePlatformStateBucket=false` (and provide `PlatformStateBucketName`).
> - **PowerShell fails with `Parameter 'HubAccountId' must match pattern [0-9]{12}`:** Quote every `'ParameterKey=...,ParameterValue=...'` item in PowerShell.
> - **No hub outputs (`CiRoleArn` missing):** Confirm `HubAccountId` matched the hub member account ID and the StackSet target OU/root included that hub account (not just the management account).

---

## Step 2 (GitHub): Configure Platform Repository Secrets & Variables

In your **Ballast platform GitHub repository** (e.g. `your-org/AWS-MSP`), go to **Settings -> Secrets and variables -> Actions**.

> **Important:** `deploy-platform-infra.yml`, `destroy-platform-infra.yml`, `platform-power.yml`, and `cleanup-operation-artifacts.yml` do **not** declare a GitHub `environment:` on their jobs. Add these as **Repository secrets** and **Repository variables** (do *not* put them only inside an environment such as `sandbox`, or the deploy workflow will see empty values).

### Repository Secrets (`Settings -> Secrets and variables -> Actions -> Secrets`)

| Secret Name | Required | Example Format | Where it comes from |
|---|---|---|---|
| `AWS_CI_ROLE_ARN` | **Yes** | `arn:aws:iam::135443845882:role/ballast-ci-terraform` | `CiRoleArn` output from the hub StackSet instance (Step 1) |
| `BALLAST_API_TOKEN` | **Yes** (Fargate) | Strong random 32+ char string | Generate yourself (used as the UI `admin` login password and mutating API bearer token) |
| `BALLAST_AGENT_TOKEN` | **Yes** (Fargate) | Distinct strong random 32+ char string | Generate yourself. **Must differ from `BALLAST_API_TOKEN`.** Used only for `/invocations` preparation calls; cannot authorize Restore AWS. |
| `BALLAST_GITHUB_PAT` | **Yes** (Fargate) | `github_pat_...` | Fine-grained GitHub PAT with the exact permissions listed in Prerequisites |
| `AWS_CI_APPLY_ROLE_ARN` | Optional | `arn:aws:iam::135443845882:role/...` | Overrides `AWS_CI_ROLE_ARN` if set; normally leave unset |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` | Optional fallback | Static IAM credentials | Used only if both `AWS_CI_APPLY_ROLE_ARN` and `AWS_CI_ROLE_ARN` are empty; leave unset when using OIDC |

### Repository Variables (`Settings -> Secrets and variables -> Actions -> Variables`)

| Variable Name | Required | Default | Example Value | Where it comes from / Notes |
|---|---|---|---|---|
| `TF_STATE_BUCKET` | **Yes** | — | `ballast-tfstate-135443845882` | `StateBucketName` output from the hub StackSet instance (Step 1) |
| `AWS_REGION` | **Yes** | `ap-south-1` | `ap-south-1` | Same region used in Step 1 (`Region`) |
| `BALLAST_ALLOWED_UI_CIDRS` | **Yes** (Fargate) | — | `["203.0.113.42/32"]` | Non-empty JSON array of IPv4 CIDRs allowed on port `8080`. **`0.0.0.0/0` is rejected.** Use your VPN/office/home public IPv4 `/32`. |
| `BALLAST_ORGANIZATION_ID` | Recommended (Orgs) | `""` | `o-g1ewf4fzkl` | Your AWS Organization ID (`o-...`). Restricts member role assumptions to your org. |
| `BALLAST_PATCHER_MODEL_ID` | Recommended | `in.moonshotai.kimi-k3.1` | `minimax.minimax-m2.5` | Default Bedrock model for Update IaC patching. Setting `minimax.minimax-m2.5` avoids Kimi K3.1 `429` throttling. |
| `BALLAST_ROLE_PREFIX` | Optional | `ballast-` | `ballast-` | Must match StackSet `RolePrefix` |
| `BALLAST_TERRAFORM_REPOSITORIES` | Optional | `{}` | `{"your-org/iac-repo":"main"}` | JSON map of pre-registered repos to branches. **App registration only** — does not grant AWS IAM trust (use `PlanRoleRepositories` in Step 1). Can be left `{}` and discovered via UI. |
| `BALLAST_APPROVED_SECRET_PREFIXES` | Optional | `""` | `ssm:/ballast/iac-secrets/` | Comma-separated `ssm:/` or `secretsmanager:` prefixes for secret refs |
| `BALLAST_PATCHER_BEDROCK_REGION` | Optional | `""` | `ap-south-1` | Bedrock region override for the patcher if different from model default |
| `BALLAST_PATCHER_DOCKER_HOST` | Optional | `""` | `tcp://sandbox.internal:2376` | External TLS Docker endpoint. Leave empty to use the Terraform-managed EC2 worker. |
| `BALLAST_PATCHER_DOCKER_TLS_SECRET_ARN` | Optional | `""` | `arn:aws:secretsmanager:...` | Secrets Manager ARN (`ca.pem`, `cert.pem`, `key.pem`) for external worker. Set both external worker vars or neither. |
| `BALLAST_PATCHER_SANDBOX_IMAGE` | Optional | `ballast-terraform-sandbox:1.10.5` | `ballast-terraform-sandbox:1.10.5` | Image name when using an external Docker worker |
| `BALLAST_WORKER_SUBNET_CIDR` | Optional | `""` | `172.31.96.0/28` | Optional unused CIDR in the default VPC for the managed worker subnet |

> **Step 2 Troubleshooting:**
> - **Workflow fails immediately at `Validate security prerequisites`:** Verify `BALLAST_API_TOKEN`, `BALLAST_AGENT_TOKEN` (must not equal `BALLAST_API_TOKEN`), `BALLAST_GITHUB_PAT`, and `BALLAST_ALLOWED_UI_CIDRS` (must be valid JSON array of `/1`–`/32` IPv4 CIDRs) are saved as **Repository** secrets/variables, not only inside an environment.
> - **OIDC `AccessDenied` assuming `ballast-ci-terraform`:** Ensure you are running the workflow on `PlatformBranch` (default `master`) and `PlatformRepository` in the StackSet matches `<owner>/<repo>`.

---

## Step 3 (Deploy): Run Deploy Platform, Connect, Log In, Power & Teardown

### 3.1 Run the Deploy Workflow

1. In your Ballast platform repository on GitHub, click **Actions**.
2. In the left sidebar, click **Deploy Platform AWS Infrastructure** (`.github/workflows/deploy-platform-infra.yml`).
3. Click **Run workflow**:
   - **Use workflow from:** `Branch: master` (must match `PlatformBranch` from Step 1).
   - **`host_on_aws_fargate`:** check **`true`** (enabled).
4. Click **Run workflow**.

### 3.2 What Deploy Platform Does and Creates

The workflow executes in order:
1. **Validates prerequisites** (`BALLAST_API_TOKEN`, distinct `BALLAST_AGENT_TOKEN`, `BALLAST_GITHUB_PAT`, `BALLAST_ALLOWED_UI_CIDRS`).
2. **Resolves `BALLAST_WORKFLOWS_REF`** via `ballast-platform/scripts/workflows_pin.py` (the last commit that modified `.github/workflows/ballast-*.yml`, `ballast-platform/scripts`, `ballast-platform/packages`, or `workflow_contracts.json`). If a later release changes no reusable workflows, existing onboarded repos need no install PR.
3. **Runs CI permission preflight** (`render_ci_permissions.py --check` and `ci_permissions_preflight.py`) and passes `ballast-platform-boundary` to Terraform.
4. **Resumes the managed coding worker** if it was previously stopped by `platform-power.yml`.
5. **Applies base AWS resources** (`ballast-platform/infra`):
   - ECR repositories: `ballast-platform` and `ballast-terraform-sandbox`
   - DynamoDB table: `ballast-platform-operations` (with deletion protection enabled)
   - CloudWatch log group: `/ecs/ballast-platform`
   - Private S3 bucket: `ballast-drift-reports-<hub_account_id>-<region>` (drift reports, plans, immutable approvals, and restore authorizations)
   - Encrypted EFS filesystem (`ballast-platform-data`) mounting `/data/ballast.db` so SQLite data survives normal ECS restarts and redeploys
   - Secrets Manager secrets for tokens and worker mutual TLS
   - IAM runtime roles (`ecs_execution`, `platform_task` = `ballast-platform-task-role`, `worker`), each bounded by `ballast-platform-boundary`
   - ECS Fargate cluster (`ballast-platform-cluster`) and service (`ballast-platform-service`) using `FARGATE_SPOT`
   - Managed EC2 coding worker (`ballast-platform-coding-worker`, `t3.small`)
6. **Builds & pushes Docker images by digest**, provisions mutual TLS on the managed worker, updates the ECS task definition, and runs `python -m app.agents.worker_probe` on ECS to verify sandbox TLS, execution, and cleanup.
7. **Waits for `ballast-platform-service` stability** and prints outputs to the Job Summary.

### 3.3 Find the App URL

`ballast-platform-service` assigns a public IPv4 address directly on the running task's Elastic Network Interface (ENI) with no ALB. **Every task restart, redeploy, Spot interruption, or `platform-power.yml` `off`/`on` cycle assigns a new public IP.**

Find the current URL in any of three ways:

- **AWS Console:**
  1. Open **Amazon ECS -> Clusters -> `ballast-platform-cluster` -> Services -> `ballast-platform-service`**.
  2. Click the **Tasks** tab -> click the running Task ID.
  3. Under **Configuration -> Network -> Public IP**, copy the IPv4 address.
  4. Open **`http://<PublicIP>:8080`** in your browser (from an IP address inside `BALLAST_ALLOWED_UI_CIDRS`).

- **PowerShell (hub credentials):**
  ```powershell
  $task = aws ecs list-tasks --region ap-south-1 --cluster ballast-platform-cluster --service-name ballast-platform-service --desired-status RUNNING --query "taskArns[0]" --output text
  $eni  = aws ecs describe-tasks --region ap-south-1 --cluster ballast-platform-cluster --tasks $task --query "tasks[0].attachments[].details[?name=='networkInterfaceId'].value[] | [0]" --output text
  $ip   = aws ec2 describe-network-interfaces --region ap-south-1 --network-interface-ids $eni --query "NetworkInterfaces[0].Association.PublicIp" --output text
  Write-Host "App URL: http://${ip}:8080"
  ```

- **Bash (hub credentials):**
  ```bash
  task=$(aws ecs list-tasks --region ap-south-1 --cluster ballast-platform-cluster --service-name ballast-platform-service --desired-status RUNNING --query 'taskArns[0]' --output text)
  eni=$(aws ecs describe-tasks --region ap-south-1 --cluster ballast-platform-cluster --tasks "$task" --query 'tasks[0].attachments[].details[?name==`networkInterfaceId`].value[] | [0]' --output text)
  ip=$(aws ec2 describe-network-interfaces --region ap-south-1 --network-interface-ids "$eni" --query 'NetworkInterfaces[0].Association.PublicIp' --output text)
  echo "App URL: http://$ip:8080"
  ```

### 3.4 Log In to the Ballast Console

1. Browse to `http://<PublicIP>:8080`.
2. On the **Sign in to Ballast** screen:
   - **Username:** `admin` (default `BALLAST_LOGIN_USERNAME`)
   - **Password:** the exact value of your `BALLAST_API_TOKEN` secret
3. Click **Sign in**.

Ballast sets an `HttpOnly` `ballast_session` cookie valid for **12 hours**.
> **Note:** An active browser login session is required to authorize **Restore AWS**. Calling the API with only a `Bearer $BALLAST_API_TOKEN` header (without logging in via `/api/auth/login`) runs Restore AWS as plan-only because no restore authorization document is written.

### 3.5 Cost and Power On / Off (`platform-power.yml`)

Planning estimate in `ap-south-1` (730 hours/month, before tax/credits, excluding Bedrock/log/transfer usage):
- **Active (~$60/month):** Fargate Spot (~$11.40), `t3.small` worker (~$16), 3 single-AZ VPC interface endpoints (~$24), 1 public IPv4 (~$3.65), Secrets Manager (~$2), 30 GB gp3 (~$2.88), plus minimal EFS storage.
- **Paused (~$29/month):** VPC endpoints, secrets, and EBS/EFS storage remain billed while compute stops.

To pause or resume compute without losing your EFS database or configuration:
1. In GitHub, open **Actions -> Platform power** (`.github/workflows/platform-power.yml`) -> **Run workflow**.
2. Choose **`off`** to scale `ballast-platform-service` to `0` and stop `ballast-platform-coding-worker`.
3. Choose **`on`** to start the worker, scale `ballast-platform-service` back to `1`, and print the **new `App URL: http://<ip>:8080`** directly in the workflow's Job Summary.

### 3.6 Teardown (`destroy-platform-infra.yml`)

To remove all platform AWS resources created by Terraform:
1. Wait for or cancel any in-flight scans, restores, or PR batches. Back up any needed data from EFS or S3 (`ballast-drift-reports-...`).
2. In GitHub, open **Actions -> Destroy Platform AWS Infrastructure** (`.github/workflows/destroy-platform-infra.yml`) -> **Run workflow**.
3. Type **`destroy`** in the `confirm` input and run it.
   - The workflow disables DynamoDB deletion protection via `platform_teardown.py`, empties all object versions from `ballast-drift-reports-<account>-<region>`, runs `terraform destroy`, and cleans up platform secrets.
   - **What is retained:** Your Terraform state bucket (`TF_STATE_BUCKET`) and the StackSet roles (`ballast-organization-roles`) remain intact.
4. Only after no consumers use the roles, delete the StackSet instances and StackSet `ballast-organization-roles` from the management account. Never delete a shared GitHub OIDC provider or live customer state bucket that other pipelines still use.

> **Step 3 Troubleshooting:**
> - **Browser times out on `http://<PublicIP>:8080`:** Confirm your current public IPv4 is inside `BALLAST_ALLOWED_UI_CIDRS` (your ISP IP may have changed, or the ECS task restarted with a new IP).
> - **Preflight stops deploy with `This release needs new permissions`:** Update `ballast-organization-roles` StackSet first (Step 1), then re-run deploy.
> - **Coding worker probe fails during deploy:** Check CloudWatch log group `/ecs/ballast-platform` for the probe task ID printed in the error message.

---

## Next Step

Your Ballast platform is live. Continue to [onboard-repository.md](onboard-repository.md) to onboard your first IaC repository.
