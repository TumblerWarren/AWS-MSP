# msp-platform

Application repository for the AWS AI Infrastructure Drift Investigation & Reconciliation Platform (MVP 1).

## Structure
- `packages/msp_policy/` — Stdlib-only deterministic Terraform plan parser, redactor, evidence fingerprinter, and remediation policy gate. Vendored into `msp-sandbox-infra/scripts/msp_policy` via `scripts/sync_policy_vendor.ps1`.
- `infra/` — Application infrastructure Terraform: creates the `msp-investigator-readonly` IAM role (`ReadOnlyAccess` + `AWSCloudTrail_ReadOnlyAccess` + Bedrock inference + explicit **Deny** on Secrets Manager, SSM Parameter Store, KMS Decrypt, and the Terraform state S3 bucket).
- `backend/` — FastAPI + SQLModel (SQLite) backend:
  - `app/agents/investigator.py` — **AWS Strands Agents SDK** (`BedrockModel`) mounting official AWS Labs MCP servers (`awslabs.aws-api-mcp-server` in `READ_OPERATIONS_ONLY=true` mode + `awslabs.cloudtrail-mcp-server`) under the read-only STS role. Zero custom agent loop or brittle tool glue.
  - `app/agents/patcher.py` — **OpenAI Agents SDK SandboxAgent** with built-in coding tools on an isolated checkout for **Update Terraform** PRs.
  - `app/services/orchestrator.py` — End-to-end orchestration: drift ingestion, investigation, fingerprint-bound decisions (`restore` vs `update_terraform`), deterministic policy checks, verification, and audit logging.
- `frontend/` — React + TypeScript + Vite + Tailwind dark developer UI.
- `scripts/` — `simulate_drift.py`, `sync_policy_vendor.ps1`, `destroy.ps1`.

## Drift reports in S3

The Drift Check workflow writes its redacted plan, metadata, and drift summary as one JSON object under `drift-reports/<owner>/<repo>/<run-id>/<attempt>.json`. The platform stack creates a private, encrypted report bucket with a 14-day expiration policy. The ECS task role reads these reports when you click **Sync GitHub**. Older GitHub reports can still be imported while their artifacts are available.

When deploying with the bootstrap OIDC role, apply the updated sandbox bootstrap stack to grant the CI role access to the report bucket. If CI uses AWS access keys, grant their IAM principal the report bucket permissions defined in the bootstrap policy. Run **Deploy Platform AWS Infrastructure** with `host_on_aws_fargate=true` for ECS, using the same AWS account and region as Drift Check. The deploy summary shows the bucket name. Local backend or Docker Compose users can set `MSP_DRIFT_REPORT_BUCKET` in `backend/.env` and use AWS credentials with report read access.

For the hosted UI, sign in as `admin` using the value of the `MSP_API_TOKEN` deployment secret as your password. The browser session lasts 12 hours and survives a page refresh. Local operators can set `MSP_LOGIN_USERNAME` and `MSP_API_TOKEN` in the backend environment. API automation can continue to use the bearer header.

Back up or remove any retained reports before destroying the platform stack. Terraform protects the report bucket from deletion while it contains objects.

## Bedrock model routing

Strands investigations default to Amazon Nova Pro (`apac.amazon.nova-pro-v1:0`). Select Amazon Nova Lite (`apac.amazon.nova-lite-v1:0`) for lighter investigations. Both profiles default to the Mumbai Bedrock endpoint and can route inference across APAC. `MSP_BEDROCK_REGION` or the ECS `bedrock_region` variable sets the endpoint for a supported deployment default. AWS and CloudTrail tools use the platform AWS region. [Amazon Nova Pro](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-nova-pro.html) · [Amazon Nova Lite](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-nova-lite.html)

Terraform patching defaults to Kimi K3.1 Pro (`in.moonshotai.kimi-k3.1`) through Bedrock Chat Completions, with India geographic inference from Mumbai. Select **MiniMax M2.5** for Mumbai in-region inference. The backend signs requests using the AWS credential chain or ECS task role. Cross-Region models need `bedrock:InvokeModel` access to the profile and destination models. `MSP_PATCHER_MODEL_ID` and `MSP_PATCHER_BEDROCK_REGION` set deployment overrides. [Kimi K3.1 Pro](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-moonshot-ai-kimi-k3-1-highspeed.html) · [MiniMax M2.5](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-minimax-minimax-m2-5.html)

Each agent only accepts models listed for it in AI model settings, including deployment overrides. Unsupported saved preferences fall back to the deployment default. An unsupported deployment default uses the built-in default model and Mumbai endpoint.

## Coding sandbox

SandboxAgent can search the staged repository, edit files, and run shell commands and local checks. The Docker sandbox has no network access, so commands that need external providers or dependencies require a worker image with those dependencies already installed. Trusted CI runs the authoritative Terraform plan. The backend retrieves the sandbox changes and checks them against the approved root before creating the PR.

Live-value adoption prompts distinguish `terraform_baseline_value`, `live_value` and `approved_target_value` per approved address and literal path. For adoption the target equals the live value. A generated baseline-to-target diff shows the requested configuration change, while redacted resource-scoped plan JSON supplies evidence with explicit drift/restore direction labels. The plan context is the reviewed scan snapshot, not a new plan against the PR checkout; it grants no additional edit scope. The original approval record remains unchanged for evidence checks. An offline preflight rejects directly configured literals that disagree with these targets and gives the patcher one correction attempt before failing without updating the trusted checkout or opening a PR. Expressions, modules, provider defaults and possible primitive type conversions still require the trusted CI plan to verify the result and scope. An offline check that finds no known literal mismatch does not certify a successful remediation.

Mixed remediation decisions use one review/submit flow. Collection adoption displays the complete
live field value and requires an explicit inline approval (`approved_full_fields`). The backend
checks that every displayed decision in that field selects ordinary Terraform adoption, then
binds the approval to the full reviewed field rather than an element preview. Other fields may
still select Restore AWS; restores on the same resource stay held until PR merge and a fresh scan.
Deploy the frontend and backend changes together so this approval is validated by the API.

Patch requests are coordinated per repository/account/region/root/workspace/resource. On ECS,
`MSP_OPERATION_TABLE` selects the shared `msp-platform-operations` DynamoDB registry; ECS refuses
new patch requests without it. Local development uses transactional SQLite records instead.
An identical active decision reuses its operation, while a conflicting decision returns HTTP 409.
Clients may send a stable `request_id` for retries; changing parameters under that ID is rejected.
After a definitive failure, an explicit new attempt uses a new ID. The frontend supplies these IDs.

New scans fence older proposals. Conditional finding updates preserve newer or resolved findings.
Generation leases last five minutes and renew while the worker is active. Uncertain publication
keeps the resource reserved. Retrying the same decision after lease expiry reconciles the existing
branch/PR and replays the exact immutable approval, using a persisted Git bundle if the worker
was replaced before pushing. Human branch changes are never overwritten. Revisions require
review/reapproval; uncertain revisions are held for manual review. The authenticated GET endpoint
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
DynamoDB TTL is used for this data. Apply the bootstrap maintenance permissions before enabling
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
changes; apply the bootstrap IAM additions; provision the operation table and task-role/S3
permissions; then deploy the backend/frontend and sync fresh scans. Coordinated CI reads the
registry before planning and again before the policy verdict. Existing legacy approval records
retain their original CI validation. Do not roll back to an uncoordinated backend while new
operations are active. No infrastructure changes are applied by the local tests.

For local use, start Docker and build the worker image on the daemon that will execute jobs:

```sh
docker build -t msp-terraform-sandbox:1.10.5 msp-platform/sandbox
```

Set `MSP_PATCHER_SANDBOX_BACKEND=docker` in the backend environment. Set `MSP_PATCHER_SANDBOX_IMAGE` if you built the image under a different tag. When running the backend directly it can use a local Docker daemon. A containerized backend can connect to the same private TLS worker used by ECS.

For **ECS Fargate**, leave the two external-worker variables empty to provision a managed worker automatically. The deploy workflow publishes the sandbox image to ECR, creates the TLS bundles in Secrets Manager, and starts a dedicated private EC2 worker. Terraform attaches the worker endpoint and client secret to the ECS task. The workflow then starts a one-off Fargate task that connects over TLS, runs `terraform version` in an isolated sandbox, and cleans it up.

The managed worker is one always-on `t3.medium` with an encrypted disk and private service endpoints. The app runs one coding session at a time. If the default worker subnet overlaps an existing subnet, set `MSP_WORKER_SUBNET_CIDR` to a free range inside the platform VPC. Apply the updated bootstrap IAM policy before deploying with the repository's OIDC role.

The deploy workflow issues new TLS bundles when the current bundles are at least 60 days old. Run the workflow before the certificates expire at 90 days. TLS rotation, sandbox image changes, and AMI updates can replace the single worker, so schedule those redeployments when no patch is running.

For an **external Docker worker**, install the sandbox image on the daemon and restrict its TLS port to the ECS service network. Set both repository variables below for the platform deploy workflow, or pass the corresponding Terraform variables directly.

- `MSP_PATCHER_DOCKER_HOST` with a private endpoint such as `tcp://sandbox.internal:2376`.
- `MSP_PATCHER_DOCKER_TLS_SECRET_ARN` with the ARN of a Secrets Manager secret encrypted by the default `aws/secretsmanager` key. Its JSON object uses `ca.pem`, `cert.pem`, and `key.pem` for the client certificate material.
- `MSP_PATCHER_SANDBOX_IMAGE` if using a custom image tag.

The task execution role reads the client TLS secret and the app container uses it to authenticate to the Docker worker. The worker sandbox receives the working files. The app retains the TLS material and its AWS and GitHub credentials. Scans and investigations can run when the worker is unavailable. [OpenAI sandbox clients](https://openai.github.io/openai-agents-python/sandbox/clients/) · [Fargate container isolation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-security-considerations.html)

## Repository and workspace restores

**Run Drift Scan** and **Sync GitHub** operate on the registered Terraform repositories. In the Drift Inbox, open a finding and choose **Review workspace restore** to select all the resources you want in one workspace plan. An unselected proposed change blocks the request. GitHub Actions generates the full plan, validates the reviewed account, root, revision, state lineage, state serial, and drift, then displays the proposed actions before deployment approval. **Refresh restore status** reads the apply and independent verification jobs before closing findings.

**Restore AWS** supports batching selected findings by workspace. **Update Terraform** opens a PR in the finding's repository. For live-value adoption, CI compares the baseline and candidate plans and requires that only the approved drift fields are reconciled. The currently registered sandbox folders have separate state keys.

For mixed update/restore decisions on different fields of the same resource, only the update selections enter the Terraform adoption targets. The restore is held until that PR is merged and a fresh scan is reviewed, so it preserves the newly adopted configuration. Collection fields (such as security-group lists) require approval of the complete field value; overlapping or ambiguous sub-item decisions are rejected.

## Split sandbox folders inside `AWS-MSP`

The sandbox infrastructure is organized as three independent Terraform stack folders inside `msp-sandbox-infra/stacks/`, each with its own S3 state key under `split-sandbox/` and `msp-split-sandbox` resource prefix:
- `msp-sandbox-infra/stacks/networking/` (`split-sandbox/networking/terraform.tfstate`) — VPC, subnets, IGW, route table, `app-sg`, `rds-sg`
- `msp-sandbox-infra/stacks/ec2/` (`split-sandbox/ec2/terraform.tfstate`) — EC2 instance (with `disable_api_termination = false`), looking up networking by name
- `msp-sandbox-infra/stacks/database/` (`split-sandbox/database/terraform.tfstate`) — RDS subnet group and PostgreSQL instance, looking up networking by name

All workflows live directly under `.github/workflows/` in `TumblerWarren/AWS-MSP`:
1. **Deploy Sandbox Infrastructure** (`deploy-infra.yml`) — choose `networking` first, then `ec2` and/or `database`.
2. **Inject Sandbox Test Drift** (`test-drift.yml`) — choose a supported stack/scenario from the [injection matrix](../msp-sandbox-infra/README.md#inject-sandbox-test-drift), including EC2 `instance-resize`.
3. **Drift Check** (`drift-check.yml`) — scans the selected stack folder (or click **Run Drift Scan** in the UI to dispatch all configured `MSP_TERRAFORM_ROOTS` folders, then **Sync GitHub** to ingest the latest report per folder).
4. **Restore AWS from Terraform** (`restore.yml`) — dispatched per workspace/folder via `expected_root` with full plan gating, private S3 plan checksum verification, `sandbox` environment human approval, and post-apply verification.
5. **Destroy Sandbox Infrastructure** (`destroy-infra.yml`) — destroy `ec2` and `database` before `networking` (includes an ENI safety check on `networking`).
