# Install Ballast

## 1. Deploy one organization StackSet

Use organization management or delegated administrator credentials in ap-south-1. Enable trusted access for service-managed StackSets. In CloudFormation > StackSets create `ballast-organization-roles`, upload `ballast-platform/bootstrap/org/roles.json`, select service-managed permissions and acknowledge CAPABILITY_NAMED_IAM. Target the organization root (including the hub member account), in one region only, ap-south-1; enable automatic deployment. StackSets never deploy to the management account: the hub must be a member account.

Every target gets member-plan, state-reader and member-investigator read-only roles. Only the hub gets ballast-ci-terraform with generated, scoped platform deployment permissions, the runtime permissions boundary, and the admin-owned hub plan role. CI trust is limited to PlatformRepository on PlatformBranch. Hub plan trust uses PlanRoleRepositories at any ref, in plain and ID forms with sts.amazonaws.com audience; it has ReadOnlyAccess and scoped inline permissions without the platform runtime boundary. CI cannot modify it. Only the hub can create the optional OIDC provider and retained, versioned, AES256 encrypted, public-access-blocked state bucket.

| Parameter | Default | Value for this install |
| --- | --- | --- |
| HubAccountId | required | 135443845882 |
| OrganizationId | empty | o-g1ewf4fzkl |
| RolePrefix | ballast- | ballast- |
| HubBackendRoleName | ballast-platform-task-role | ballast-platform-task-role |
| PlatformRepository | TumblerWarren/AWS-MSP | TumblerWarren/AWS-MSP |
| PlatformBranch | master | master (only this branch of PlatformRepository can use the CI role) |
| PlanRoleRepositories | empty (trust nobody) | TumblerWarren/msp-iac-*,TumblerWarren/AWS-MSP |
| Region | ap-south-1 | ap-south-1 |
| CreateGitHubOidcProvider | true | false (provider already exists) |
| CreatePlatformStateBucket | true | false (keep existing bucket) |
| PlatformStateBucketName | empty resolves to ballast-tfstate-${AWS::AccountId} | msp-sandbox-tfstate-135443845882 |
| StateBucketPrefix | empty | empty |
| StateKmsKeyArns | empty | empty |

For a fresh install leave both creation flags true. For existing resources set them false and explicitly name the existing bucket; the role trusts the existing account OIDC provider ARN. Never create a duplicate provider or replace a live state bucket. Wait for all instances to succeed. Read CiRoleArn, StateBucketName, PermissionsBoundaryArn and TemplateVersion from the hub account's stack outputs.

## 2. Configure GitHub and run Deploy Platform

Set secret AWS_CI_ROLE_ARN to CiRoleArn and variable TF_STATE_BUCKET to StateBucketName in the Ballast repository's sandbox environment. Set AWS_REGION=ap-south-1 and the remaining application settings below. Run Deploy Platform AWS Infrastructure (`deploy-platform-infra.yml`). The StackSet already created the hub plan role (HubPlanRoleArn output); the workflow deploys the platform runtime. Existing installations with a Terraform-owned plan role must first follow the [ownership transfer](../MIGRATION-TO-BALLAST.md#hub-plan-role-ownership-transfer-2026-12-15).

## Configure Ballast Repository Environment (`sandbox`)

In the Ballast GitHub repository, create the environment named **`sandbox`** and configure these secrets and variables before running the platform deploy workflow.

### Required Secrets (Environment `sandbox`)

| Secret | Required | Description |
|---|---|---|
| `AWS_CI_ROLE_ARN` | Yes | `CiRoleArn` output from the hub StackSet instance (`arn:aws:iam::<hub_account_id>:role/ballast-ci-terraform`). |
| `BALLAST_API_TOKEN` | Yes (when hosting on Fargate) | Static admin password and bearer token for signing in to the UI and calling mutating APIs. |
| `BALLAST_AGENT_TOKEN` | Yes (when hosting on Fargate) | Separate bearer token for `/invocations` preparation calls. **Must differ from `BALLAST_API_TOKEN`.** Cannot authorize Restore AWS or PR approvals. |
| `BALLAST_GITHUB_PAT` | Yes (when hosting on Fargate) | GitHub PAT for reading repos, opening workflow install and patch PRs, dispatching workflows, and reading checks/variables. |

#### Exact Fine-Grained Permissions for `BALLAST_GITHUB_PAT`

Scope the fine-grained PAT to the Ballast repository and all onboarded IaC repositories:

| Permission | Access | Why Ballast needs it |
|---|---|---|
| **Contents** | Read and write | Read trees, blobs, `.tfvars`, workflows; create branches and commit workflow callers and patches |
| **Pull requests** | Read and write | Open, update, list, and inspect workflow install PRs and Update IaC PRs |
| **Actions** | Read and write | Dispatch `ballast-*` workflows and read runs, jobs, and redacted artifacts |
| **Workflows** | Read and write | Commit caller files under `.github/workflows/` in workflow installation PRs |
| **Checks** | Read and write | Read and publish `Ballast Policy Gate` check runs |
| **Variables** | Read | Read repository and `ballast-onboarding` environment Actions variables during prerequisite checks |
| **Secrets** | Read | List secret names (never values) during prerequisite checks |
| **Administration** | Read | Read branch protection rules (`strict` status checks and required approving reviews); if omitted, branch protection checks report `Unverified` |

> If you also publish classic commit statuses across repositories or use a GitHub App token for checks, `Ballast Policy Gate` uses `statuses: write` (`BALLAST_CHECKS_TOKEN` or `BALLAST_GITHUB_PAT`).

### Required Variables (Environment `sandbox` or Repository)

| Variable | Required | Default | Description |
|---|---|---|---|
| `TF_STATE_BUCKET` | Yes | — | `StateBucketName` output from the hub StackSet instance |
| `AWS_REGION` | Yes | `ap-south-1` | Deployment region |
| `BALLAST_ORGANIZATION_ID` | Yes (for orgs) | `""` | AWS Organization ID (`o-...`). Restricts `member-investigator` and `member-plan` assumptions to this org. |
| `BALLAST_TERRAFORM_REPOSITORIES` | Optional | `{}` | JSON map of onboarded repositories to branches, e.g. `{"your-org/repo":"main"}`. Application registration only; AWS trust is controlled by the StackSet parameter PlanRoleRepositories. |
| `BALLAST_ALLOWED_UI_CIDRS` | Yes (when Fargate=true) | — | Non-empty JSON array of IPv4 CIDRs allowed on port 8080, e.g. `["203.0.113.10/32"]`. `0.0.0.0/0` is rejected. |
| `BALLAST_ROLE_PREFIX` | No | `ballast-` | Prefix for organization roles; must match the StackSet `RolePrefix`. |
| `BALLAST_PATCHER_MODEL_ID` | No | `in.moonshotai.kimi-k3.1` | Default Bedrock model for the IaC patcher |
| `BALLAST_PATCHER_BEDROCK_REGION` | No | `""` | Bedrock region override for the patcher |
| `BALLAST_PATCHER_DOCKER_HOST` | No | `""` | External TLS Docker endpoint (`tcp://host:2376`). Leave empty to use the managed EC2 worker. |
| `BALLAST_PATCHER_DOCKER_TLS_SECRET_ARN` | No | `""` | Secrets Manager ARN for external worker TLS certificates (set both or neither) |
| `BALLAST_PATCHER_SANDBOX_IMAGE` | No | `ballast-terraform-sandbox:1.10.5` | Sandbox image name when using an external worker |
| `BALLAST_WORKER_SUBNET_CIDR` | No | `""` | Optional CIDR in the default VPC for the managed worker subnet |
| `BALLAST_APPROVED_SECRET_PREFIXES` | No | `""` | Comma-separated `ssm:/` or `secretsmanager:` prefixes for OpenTofu/Terraform/Pulumi secret refs |

> Note: `deploy-platform-infra.yml` also supports `AWS_CI_APPLY_ROLE_ARN` as an override for `AWS_CI_ROLE_ARN`, or static fallback `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` if OIDC role secrets are empty.

## 3. Run Deploy Platform (`.github/workflows/deploy-platform-infra.yml`)

1. Open **Actions -> Deploy Platform AWS Infrastructure -> Run workflow** in the Ballast repository.
2. Select branch `master` (or your release branch) and set **`host_on_aws_fargate` = `true`**.
3. The workflow performs these actions:
   - Validates `BALLAST_API_TOKEN`, distinct `BALLAST_AGENT_TOKEN`, `BALLAST_GITHUB_PAT`, and restricted `BALLAST_ALLOWED_UI_CIDRS`.
   - Sets `BALLAST_WORKFLOWS_REF` to the last commit that changed the reusable workflows (`ballast-platform/scripts/workflows_pin.py`), which can be older than the commit being deployed, and `BALLAST_CENTRAL_RUNNER_REPO` to the Ballast repository. The checkout uses `fetch-depth: 0` for this. A deploy that changes no workflow leaves the pin unchanged, so onboarded repositories need no install PR.
   - Uses the hub plan role already installed by the StackSet. Add repositories to PlanRoleRepositories unless a wildcard covers them; application registration does not change IAM trust.
   - Provisions ECR repositories (`ballast-platform`, `ballast-terraform-sandbox`), DynamoDB table `ballast-platform-operations` (with deletion protection), private S3 bucket `ballast-drift-reports-<account_id>-<region>`, encrypted EFS (`ballast-platform-data`) for persistent SQLite storage (`/data/ballast.db`), Secrets Manager secrets, ECS Fargate cluster/service (`ballast-platform-service`), and the managed EC2 coding worker (`ballast-platform-coding-worker`, `t3.small`).
   - Builds and pushes the platform and sandbox Docker images by digest, configures mutual TLS on the worker, and runs `python -m app.agents.worker_probe` on ECS to verify the coding sandbox.


## Release permissions

The CI role can manage platform resources with Ballast ARN prefixes and Project=ballast-platform tags. It cannot change its own identity, the StackSet roles, or the boundary. Platform roles must use ballast-platform-boundary; PassRole is limited to ECS tasks and EC2. See [permissions](../permissions.md) for scopes and the maintenance process.

Before deploying a release that adds a component, an administrator updates the same StackSet to the release template once. Deploy Platform simulates its required actions first and fails with `This release needs new permissions: update the ballast-organization-roles StackSet to template <version>` if grants are missing. The workflow derives the runtime boundary ARN in the hub and passes it to Terraform. Existing unbounded platform roles must be updated to use this boundary before inline policy changes; existing untagged resources require an administrator to apply the Project tag first.

## Retirement

Destroy the platform first. Remove StackSet instances only after no consumers need their roles. The state bucket has Retain on deletion and replacement; preserve its data and the shared GitHub provider. Never remove a provider still used by other repositories. The iac-test-deploy.json fixture is separate from installation.
