# ballast-platform

Application and platform infrastructure for the AWS AI Infrastructure Drift Investigation & Reconciliation Platform.

## Structure
- `bootstrap/` — One organization StackSet creating read-only member roles and hub-only the Terraform S3 state bucket, GitHub OIDC provider, and platform CI role (`ballast-ci-terraform`). The hub plan role `ballast-ci-plan-readonly` is created by platform deploy in `infra/ci_plan_role.tf`.
- `packages/ballast_policy/` — Stdlib-only deterministic Terraform plan parser, redactor, evidence fingerprinter, adoption coverage analyzer, and remediation policy gate.
- `infra/` — Application infrastructure Terraform: creates ECS Fargate service, ECR repositories, managed Docker worker, `ballast-platform-operations` DynamoDB table, private S3 drift-reports bucket, and encrypted EFS for the SQLite database.
- `backend/` — FastAPI + SQLModel (SQLite) backend:
  - `app/agents/investigator.py` — **AWS Strands Agents SDK** (`BedrockModel`) mounting official AWS Labs MCP servers (`awslabs.aws-api-mcp-server` in `READ_OPERATIONS_ONLY=true` mode + `awslabs.cloudtrail-mcp-server`) under the read-only STS role.
  - `app/agents/patcher.py` — **OpenAI Agents SDK SandboxAgent** with built-in coding tools on an isolated checkout for **Update Terraform** PRs.
  - `app/services/orchestrator.py` — End-to-end orchestration: drift ingestion, investigation, fingerprint-bound decisions (`restore` vs `update_terraform`), deterministic policy checks, verification, and audit logging.
  - `app/services/change_source.py`, `state_observations.py`, `discovery.py`, `patch_tasks.py` - change source attribution, state written outside the pipeline, unmanaged-resource discovery and the Adopt, codify-state and import-cleanup tasks. See [docs/guides/unmanaged-and-out-of-band.md](docs/guides/unmanaged-and-out-of-band.md).
- `frontend/` — React + TypeScript + Vite + Tailwind Cloudscape-themed console UI.
- `scripts/` — `central_runner.py`, `verify_target.py`, `destroy.ps1`.

## Drift reports in S3

The central Drift Check workflow (`ballast-drift.yml`) writes its redacted plan, metadata, and drift summary as one JSON object under `drift-reports/<owner>/<repo>/<run-id>/<attempt>.json`. The platform stack creates a private, encrypted report bucket with a 14-day expiration policy. The ECS task role reads these reports when you click **Sync GitHub**. Older GitHub reports can still be imported while their artifacts are available.

When deploying with the bootstrap OIDC role, update the organization StackSet to grant the CI roles access to the report bucket. If CI uses AWS access keys, grant their IAM principal the report bucket permissions defined in the bootstrap policy. Run **Deploy Platform AWS Infrastructure** with `host_on_aws_fargate=true` for ECS, using the same AWS account and region as Drift Check. The deploy summary shows the bucket name. Local backend or Docker Compose users can set `BALLAST_DRIFT_REPORT_BUCKET` in `backend/.env` and use AWS credentials with report read access.

For the hosted UI, sign in as `admin` using the value of the `BALLAST_API_TOKEN` deployment secret as your password. The browser session lasts 12 hours and survives a page refresh. Local operators can set `BALLAST_LOGIN_USERNAME` and `BALLAST_API_TOKEN` in the backend environment. Give agent clients a separate `BALLAST_AGENT_TOKEN` bearer credential for `POST /invocations`. It can investigate existing findings. Engineers and authenticated scan ingestion use `BALLAST_API_TOKEN`.

Use **Destroy Platform AWS Infrastructure** (`destroy-platform-infra.yml`) to tear down the platform stack cleanly: it stops ECS writers, unlocks DynamoDB deletion protection on `ballast-platform-operations`, and empties the drift-reports bucket before calling `terraform destroy`.

## Bedrock model routing

Strands investigations default to Amazon Nova Pro (`apac.amazon.nova-pro-v1:0`). Select Amazon Nova Lite (`apac.amazon.nova-lite-v1:0`) for lighter investigations. Both profiles default to the Mumbai Bedrock endpoint and can route inference across APAC. `BALLAST_BEDROCK_REGION` or the ECS `bedrock_region` variable sets the endpoint for a supported deployment default. AWS and CloudTrail tools use the platform AWS region. [Amazon Nova Pro](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-nova-pro.html) · [Amazon Nova Lite](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-nova-lite.html)

Terraform patching defaults to Kimi K3.1 Pro (`in.moonshotai.kimi-k3.1`) through Bedrock Chat Completions, with India geographic inference from Mumbai. Select **MiniMax M2.5** for Mumbai in-region inference. The backend signs requests using the AWS credential chain or ECS task role. Cross-Region models need `bedrock:InvokeModel` access to the profile and destination models. `BALLAST_PATCHER_MODEL_ID` and `BALLAST_PATCHER_BEDROCK_REGION` set deployment overrides. [Kimi K3.1 Pro](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-moonshot-ai-kimi-k3-1-highspeed.html) · [MiniMax M2.5](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-minimax-minimax-m2-5.html)

Each agent only accepts models listed for it in AI model settings, including deployment overrides. Unsupported saved preferences fall back to the deployment default. An unsupported deployment default uses the built-in default model and Mumbai endpoint.

## Coding sandbox

SandboxAgent can search the staged repository, edit files, and run shell commands and local checks. The Docker sandbox has no network access, so commands that need external providers or dependencies require a worker image with those dependencies already installed. Trusted CI (`ballast-pr-check.yml`) runs the authoritative Terraform plan. The backend retrieves the sandbox changes and checks them against the approved root before creating the PR.

Live-value adoption prompts distinguish `terraform_baseline_value`, `live_value` and `approved_target_value` per approved address and literal path. For adoption the target equals the live value. A generated baseline-to-target diff shows the requested configuration change, while redacted resource-scoped plan JSON supplies evidence with explicit drift/restore direction labels. The plan context is the reviewed scan snapshot, not a new plan against the PR checkout; it grants no additional edit scope. The original approval record remains unchanged for evidence checks. An offline preflight rejects directly configured literals that disagree with these targets and gives the patcher one correction attempt before failing without updating the trusted checkout or opening a PR. Expressions, modules, provider defaults and possible primitive type conversions still require the trusted CI plan to verify the result and scope. An offline check that finds no known literal mismatch does not certify a successful remediation.

Mixed remediation decisions use one review/submit flow. Collection adoption displays the complete
live field value and requires an explicit inline approval (`approved_full_fields`). The backend
checks that every displayed decision in that field selects ordinary Terraform adoption, then
binds the approval to the full reviewed field rather than an element preview. Other fields may
still select Restore AWS; restores on the same resource stay held until PR merge and a fresh scan.
Deploy the frontend and backend changes together so this approval is validated by the API.

Patch requests are coordinated per repository/account/region/root/workspace/resource. On ECS,
`BALLAST_OPERATION_TABLE` selects the shared `ballast-platform-operations` DynamoDB registry; ECS refuses
new patch requests without it. Local development uses transactional SQLite records instead.
An identical active decision reuses its operation, while a conflicting decision returns HTTP 409.
Clients may send a stable `request_id` for retries; changing parameters under that ID is rejected.
After a definitive failure, an explicit new attempt uses a new ID. The frontend supplies these IDs.

New scans fence older proposals. Conditional finding updates preserve newer or resolved findings.
Generation leases last five minutes and renew while the worker is active. Uncertain publication
keeps the resource reserved. Retrying the same decision after lease expiry reconciles the existing
branch/PR and replays the exact immutable approval, using a persisted Git bundle if the worker
was replaced before pushing. Human branch changes are never overwritten. A revision requested by
the engineer is pushed to the same PR and the policy gate runs again for it (no separate approval);
uncertain revisions are held for manual review. The authenticated GET endpoint
`/api/findings/{finding_id}/patch-operation` exposes phase, branch and known PR receipt without
exposing ownership credentials. Older uncoordinated PRs are detected and require review before
starting a new proposal for that address. This conservative check can also flag the same address
in another Terraform root, so review that PR's root before resolving the conflict.

The registry and immutable `operations/` S3 artifacts persist coordination and publication recovery;
the existing SQLite UI history/model traces are still local to the task. After replacement, sync
a fresh scan to rebuild the finding view. This is not a migration of all application data.

The daily `Clean Up Terminal Patch Artifacts` GitHub workflow removes operation-owned recovery
files 14 days after a confirmed PR close/merge or a failure/stale result before publication.
Active operations, open PRs, uncertain publications/revisions and published stale proposals retain
their files regardless of lease age. Artifacts are grouped under `operations/<operation_id>/`;
older ungrouped artifacts are retained for manual review. Replaced operations keep compact
registry history. Cleanup leaves registry/request tombstones and marks collected attempts before
deleting files, so retries still return their compact terminal receipt. It also retries partial
deletions and collects unused blobs belonging to a safely finished operation. No blanket S3 or
DynamoDB TTL is used for this data. Update the StackSet CI permissions before enabling
the workflow; the schedule runs from the default branch and requires the sandbox environment's
AWS credentials. Local SQLite artifacts are not processed by this AWS maintenance workflow.

Provisioning explicitly creates and checks the protected operation registry before deploying app
images. Explicit platform destruction stops the dedicated ECS cluster's writers before emptying
the report bucket, then disables deletion protection only on the table verified against Terraform
state and the current AWS account/region. A failed teardown attempts to restore protection on any
surviving table. These workflow changes do not run provisioning or destruction automatically.

Prompt limits are conservative UTF-8 byte ceilings, not tokenizer estimates: 96,000 bytes for the
initial system/task prompt, 24,000 for optional plan context, and 192,000 for accumulated input/tool
history. Complete approved targets and constraints are never truncated. An oversized mandatory
input fails before model invocation; optional omitted entries are reported explicitly.

Rollout order: pause new patch submissions and drain active workers; merge the trusted CI/policy
changes; update the StackSet CI permissions; provision the operation table and task-role/S3
permissions; then deploy the backend/frontend and sync fresh scans. Coordinated CI reads the
registry before planning and again before the policy verdict. Existing legacy approval records
retain their original CI validation. Do not roll back to an uncoordinated backend while new
operations are active. No infrastructure changes are applied by the local tests.

For local use, start Docker and build the worker image on the daemon that will execute jobs:

```sh
docker build -t ballast-terraform-sandbox:1.10.5 ballast-platform/sandbox
```

Set `BALLAST_PATCHER_SANDBOX_BACKEND=docker` in the backend environment. Set `BALLAST_PATCHER_SANDBOX_IMAGE` if you built the image under a different tag. When running the backend directly it can use a local Docker daemon. A containerized backend can connect to the same private TLS worker used by ECS.

For **ECS Fargate**, leave the two external-worker variables empty to provision a managed worker automatically. The deploy workflow publishes the sandbox image to ECR, creates the TLS bundles in Secrets Manager, and starts a dedicated private EC2 worker. Terraform attaches the worker endpoint and client secret to the ECS task. The workflow then starts a one-off Fargate task that connects over TLS, runs `terraform version` in an isolated sandbox, and cleans it up.

The managed worker is one always-on `t3.small` with an encrypted disk and private service endpoints. The app runs one coding session at a time. If the default worker subnet overlaps an existing subnet, set `BALLAST_WORKER_SUBNET_CIDR` to a free range inside the platform VPC. Update the StackSet CI policy before deploying with the repository's OIDC role.

The deploy workflow issues new TLS bundles when the current bundles are at least 60 days old. Run the workflow before the certificates expire at 90 days. TLS rotation, sandbox image changes, and AMI updates can replace the single worker, so schedule those redeployments when no patch is running.

For an **external Docker worker**, install the sandbox image on the daemon and restrict its TLS port to the ECS service network. Set both repository variables below for the platform deploy workflow, or pass the corresponding Terraform variables directly.

- `BALLAST_PATCHER_DOCKER_HOST` with a private endpoint such as `tcp://sandbox.internal:2376`.
- `BALLAST_PATCHER_DOCKER_TLS_SECRET_ARN` with the ARN of a Secrets Manager secret encrypted by the default `aws/secretsmanager` key. Its JSON object uses `ca.pem`, `cert.pem`, and `key.pem` for the client certificate material.
- `BALLAST_PATCHER_SANDBOX_IMAGE` if using a custom image tag.

The task execution role reads the client TLS secret and the app container uses it to authenticate to the Docker worker. The worker sandbox receives the working files. The app retains the TLS material and its AWS and GitHub credentials. Scans and investigations can run when the worker is unavailable. [OpenAI sandbox clients](https://openai.github.io/openai-agents-python/sandbox/clients/) · [Fargate container isolation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-security-considerations.html)

## Central repository onboarding and remediation

Reconciliation is autonomous with exactly two human checkpoints. (1) The engineer selects Restore AWS, Update IaC or Defer in Ballast. (2) For Update IaC, the engineer reviews the PR in GitHub before merging and, if unhappy, asks the agent in Ballast to revise it. Everything else is deterministic: hard-safety checks block, and changes that need judgement are shown in the PR under **Needs your review** instead of needing a separate approval. Agents prepare and investigate. They cannot select a direction, write a restore authorization or merge.

Use the **Repositories** page to discover any external AWS Terraform repository and branch, approve a target (`runner: central`, S3 state locator, `plan_role_arn`, `apply_role_arn`, optional `workspace` and `var_files`), and run **Verify** (`ballast-verify.yml`).

### How Ballast reads your CI

Discovery reads checked-in GitHub Actions workflows at the selected revision. It expands literal matrices and follows reusable workflows stored in the same repository. Terraform, OpenTofu, and Terragrunt commands can supply the root, workspace, ordered variable files, and partial S3 backend settings. Ballast also reads checked-in backend files, CLI version files, and Atlantis projects. The binding form shows the source of each suggestion. If a repository has no CI or metadata, discovery still uses its HCL and files.

Review the inferred account and choose the read-only plan role and optional restore role the Ballast worker can assume. The repository's CI role is shown for reference. Where CI relies on runtime expressions or custom scripts, supply the missing settings. For a referenced `TF_VAR_*` input, enter an SSM parameter path or Secrets Manager ARN for the worker to use. The runner requires these inputs to be declared sensitive and ephemeral. Discovery reads reference names from the workflow and never retrieves their values. Literal `TF_VAR_*` values are also omitted; unresolved inputs are flagged even when their expression has no named secret reference.

Ballast reads workflow, job, and step `env`, `TF_WORKSPACE`, workspace select/new, `-chdir` and working directories, `init -backend-config=key=value` or checked-in files, and ordered `-var-file` arguments. Literal shell assignments and exports are scoped to their run step. Exact CLI pins come from setup-terraform/setup-opentofu, `.terraform-version`, `.opentofu-version`, and `.tool-versions`. Configure-aws-credentials supplies account and region hints. Atlantis projects supply roots, workspaces, versions, and init/plan extra arguments. A single conventional `*.tfbackend` or `backend.hcl` file can fill partial backend settings. Each distinct root/workspace/var-file tuple becomes a separate candidate; conflicting hints and runtime expressions require input.

Inference is read-only: Ballast does not run workflows, evaluate arbitrary expressions or scripts, fetch external reusable workflows, or read GitHub secret values. Local reusable workflow `with` inputs and secret-name mappings are followed with bounded recursion. Discovery remains subject to its file and text budgets. Terragrunt hints are shown in its engine-specific binding form; its current runner still uses the default workspace and does not accept explicit var files, so CI configurations needing those features require runner support before execution.

- **Run Drift Scan** dispatches `ballast-drift.yml` per verified target, projecting HCL safely and running read-only Terraform plans in a container.
- **Sync GitHub** ingests the redacted drift reports from S3 (or workflow artifacts).
- **Review workspace restore** / **Restore AWS** dispatches `ballast-restore.yml` for a verified central target. Selecting **Restore AWS** while signed in is the only human step: Ballast writes a write-once authorization to the approvals bucket, bound to the finding, drift hash, commit, target and state identity (only the backend role can write it, the runner can only read it), and the runner plans, gates, applies and verifies without another approval. `BALLAST_ENABLE_RESTORE=false` on the worker is the operator kill switch. See the [restore apply runbook](docs/restore-apply.md).
- **CloudFormation, SAM, and CDK** support whole-stack restore when every drifted resource is selected. Update IaC is unavailable for these engines until they have a stack-bound approval format.
- **Update Terraform** opens a PR in the target repository and validates exact revisions and changed roots via `ballast-pr-check.yml`. The gate posts a **Ballast Policy Gate** check run and one updating PR comment that start with **Needs your review** (risky changes, other environments affected, creates, deletes and replacements), then show each environment's plan. Only hard-safety violations block. The engineer reviews the PR in GitHub before merging and, if unhappy, asks the agent in Ballast to revise it. See [Ballast Policy Gate](docs/pr-policy-gate.md).
- For mixed update/restore decisions on different fields of the same resource, only the update selections enter the Terraform adoption targets. The restore is held until that PR is merged and a fresh scan is reviewed, so it preserves the newly adopted configuration. Collection fields (such as security-group lists) require approval of the complete field value; overlapping or ambiguous sub-item decisions are rejected.

### Multi-account setup

See [the organization setup kit](bootstrap/org/README.md) for StackSets, individual account quick-create links and full teardown. Backend settings:

- `BALLAST_HUB_ACCOUNT_ID`: hub AWS account ID; empty uses the backend AWS caller's account for setup links.
- `BALLAST_ROLE_PREFIX`: standard role prefix, default `ballast-`; match StackSet `RolePrefix`.
- `BALLAST_ORGANIZATION_ID`: optional organization ID; empty selects explicit hub-account trust for individual account setup.

The existing `BALLAST_DRIFT_REPORT_BUCKET` privately hosts the CloudFormation template with one-hour presigned read links. The backend requires PutObject/GetObject on `drift-reports/bootstrap/*`. The hub read-only role may assume member-plan across the organization.

## Workflows in IaC repositories

Publish Ballast's reusable workflows and set `BALLAST_WORKFLOWS_REF` to the full 40-character SHA of the last commit that changed them. Platform deploy does this itself with `ballast-platform/scripts/workflows_pin.py`.
Configure StackSet `PlatformRepository` and `PlatformBranch`, deploy the organization StackSet,
and keep infra `member_investigator_enabled=true`. Deploy the organization-root StackSet from `bootstrap/org` to every member account, including the hub. Install the same template manually in the management account if needed: StackSets skip it. Investigation always uses member-investigator.
Create `ballast-onboarding` and `sandbox` environments in each IaC repository. Configure runner variables,
including plan/apply role ARNs, allowlists and the hub reports/approvals buckets there. Plan roles are read-only;
only restore apply uses `sandbox`. Ballast needs contents, pull requests, actions, workflows and checks write
permissions (plus commit statuses write when using a GitHub App). Repository maintainers are trusted as with
other CI; no customized OIDC subject is needed.

Approve a target, merge Ballast's workflow installation PR on its branch (and the default branch), then Verify.
Missing callers block Verify; modified callers only warn. After changing the pinned SHA, open an update PR with
`POST /api/onboarding/workflow-install/<target-id>`. See
[repository setup](docs/design/repo-owned-workflows.md) for role,
environment, secrets, update and rollback details.

Ballast never changes customer AWS directly: it writes GitHub branches/PRs/dispatches and its own reports, approvals and operations records. Restore runs in the IaC repository using its existing pipeline apply role. Without that engineer-entered binding Restore is unavailable. Deploy the three read-only roles organization-wide with [bootstrap/org](bootstrap/org/README.md); no Ballast apply roles or fallback investigator identity exist.

For complete deployment variables and ordered prerequisites, see [Setup from zero](docs/MVP.md#setup-from-zero) and [supply-chain pins](docs/supply-chain-pins.md).
