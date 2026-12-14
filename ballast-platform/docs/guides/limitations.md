# Current Limitations and Unsupported Cases

Every limitation below reflects the implementation on `origin/master`, with the reason and available workaround.

## 1. Per-Engine Limits

| Engine | Limitation / Unsupported Case | Reason | Workaround |
|---|---|---|---|
| **Terraform** | Only `s3` backend; `local`, Terraform Cloud (`cloud`), or other remote backends are blocked. | Ballast reads and fences S3 state lineage/serial and scopes `state-reader` to S3. | Migrate state to an S3 backend (`use_lockfile = true`). |
| **Terraform** | `local-exec`, `remote-exec`, `data "external"`, and unapproved `data "http"` / providers / module sources are blocked. | Arbitrary code execution or unpinned fetches break zero-credential prepare and static safety gates. | Remove provisioners/external data sources or isolate them in an un-onboarded root. |
| **Terraform** | `provider_roles` requires Terraform `>= 1.10.0`. | Ephemeral input variables (`ephemeral = true`) are required so saved-plan bytes stay identical between plan and apply sessions. | Upgrade root `required_version` and binding `terraform_version` to `1.10.5`+ (within the allow-list). |
| **OpenTofu** | Minimum version `1.7.0`; `provider_roles` and `secret_vars` require `>= 1.11.0`. | Earlier releases lack OpenTofu encryption and/or ephemeral provider inputs. | Pin OpenTofu `>= 1.11.0` (e.g. `1.11.14`) via `.opentofu-version`. |
| **OpenTofu** | `encryption { key_provider "external" ... }` is blocked; dynamic `backend` or `module.source` expressions fail closed. | `external` runs an arbitrary binary; unresolvable dynamic expressions break static trust checks. | Use `aws_kms` or `pbkdf2` (via `encryption_passphrase_secret_ref`) and static literal strings. |
| **OpenTofu** | `BALLAST_OPENTOFU_IMAGE` must be set as `ghcr.io/opentofu/opentofu:<version>-minimal@sha256:<64-hex>`. | Enforces digest pinning and CA cert mounting for scratch-based `-minimal` images. | Ballast sets `BALLAST_OPENTOFU_IMAGE` for pinned versions (currently 1.11.14). For any other version, pin a digest yourself and set it at repository scope. |
| **Terragrunt** | Minimum Terragrunt `>= 0.88.0`; `terragrunt.hcl.json` and `stack_generated = true` (`terragrunt stack generate` without committed units) are refused at `prepare()`. | Redesigned `render --format json` / `run` CLI is required; generated units must be materialized for static review. | Generate/commit leaf unit directories and onboard each leaf `terragrunt.hcl`. |
| **Terragrunt** | `dependency` outputs cannot be read using a separate `state_role_arn`; `mock_outputs` is blocked for **Restore AWS**. | Credentialed `terragrunt render --dependency-fetch-output-from-state` scopes `s3:GetObject` using the plan session directly on `dependency_state_keys` (no KMS grant in that policy). | Keep upstream state in the same account (or allow plan role read via bucket policy without SSE-KMS dependency) and ensure upstream state exists before Restore AWS. |
| **Terragrunt** | `run_cmd()`, `before_hook`, `after_hook`, `error_hook`, `extra_arguments`, `sops_decrypt_file()`, `get_aws_*()`, and `get_env()` outside `BALLAST_TERRAGRUNT_ALLOWED_ENV` are blocked; `generate` is limited to `backend.tf`, `provider.tf`, `providers.tf`, `versions.tf`, `terraform.tf` (extendable via `BALLAST_TERRAGRUNT_GENERATE_PATTERNS`). | Prevents arbitrary command execution and file overrides before Terraform AST checks run. | Remove hooks/`run_cmd` and limit `generate` blocks to standard provider/backend files. |
| **Terragrunt** | PR check (`_prepare_tg_pr`) is single-unit only and blocks if a PR touches an unregistered unit or opaque dependency; Restore AWS requires the checked-out commit to equal the reviewed commit. | Multi-unit Terragrunt PR matrix fan-out is not wired in `_prepare_tg_pr`. | Keep PR edits scoped to one onboarded unit, or approve/review per unit. |
| **CloudFormation** | **Update IaC is unavailable** (`HTTP 409` in `orchestrator.decide_update_terraform`). | Stack-bound PR approvals for CloudFormation templates are not yet implemented. | Use **Restore AWS** (if all drifted resources are selected) or update the template manually via your normal PR flow. |
| **CloudFormation** | **Restore AWS is whole-stack only**: every drifted resource in the stack must be selected; `NOT_CHECKED`/`UNSUPPORTED` resources, `ResourceDriftIgnoredProperties`, `Replacement="Conditional"/"True"`, `Action="Dynamic"`, and nested-stack drift block restore. | CloudFormation `DeploymentMode="REVERT_DRIFT"` cannot target individual resources and fails closed on incomplete drift coverage. | Select all drifted resources together, or remediate unsupported/conditional properties manually. |
| **CloudFormation** | Custom `Transform` macros (outside `AWS::Serverless-2016-10-31` and `AWS::LanguageExtensions`), `Fn::ForEach::*`, and `Custom::*` resources emit warnings/blockers; reviewed change sets expire after 24 hours with no built-in sweeper. | Macro expansion and custom resources cannot be safely bounded pre-execution. | Avoid custom macros on Ballast-managed stacks and delete stale `ballast-restore-*` change sets if abandoned. |
| **SAM** | **Update IaC is unavailable** (`HTTP 409`); local `CodeUri`/`ContentUri`/`DefinitionUri` assets requiring `sam build`/`sam package` are rejected. | SAM shares the CloudFormation execution path and runs without build/upload permissions in Ballast. | Publish Lambda/layer artifacts to S3 outside Ballast (or use `InlineCode`) and reference immutable `s3://` URIs. |
| **CDK** | **Update IaC is unavailable** (`HTTP 409`); only Node.js 20 (`node20`) with npm `package-lock.json` v2/v3 (SHA-512 integrity, `registry.npmjs.org` only, no npm workspaces, no `preinstall`/`install`/`postinstall`/`prepare` scripts) is supported. | Untrusted CDK code synthesizes offline (`--network=none`, `cdk synth --no-lookups`). | Pre-populate `cdk.context.json`, commit a clean `package-lock.json`, remove lifecycle scripts, and use Node 20. |
| **CDK** | Every non-ignored change in a repo with CDK targets triggers two synth runs (`base` and `head`) per registered CDK app, and any unregistered `cdk.json` blocks PRs. | Node code can import tracked files anywhere in the repo. | Onboard every CDK app in the repo (or remove unused `cdk.json` files). |
| **Pulumi** | **Update IaC is unavailable** (`HTTP 409`); only `s3` backend + `nodejs` runtime + npm `package-lock.json` (`>= 3.100.0`) are supported (`pulumi_cloud`, Python, Go, .NET, Java, YAML, and `allow_refresh_run_program` are rejected). | AI patcher does not support Pulumi programs yet; non-Node runtimes and Pulumi Cloud are not implemented. | Use S3 DIY backend with Node.js/TypeScript and `awskms://` or runner-managed `passphrase` secrets. |
| **Pulumi** | **Restore AWS defaults off** (`BALLAST_ENABLE_PULUMI_RESTORE=true` opts in) and supports **only in-place tag updates on existing `aws:ec2/instance:Instance` and `aws:ec2/securityGroup:SecurityGroup` resources**. | Apply session policy only maps `ec2:CreateTags`/`ec2:DeleteTags` on exact ARNs; creates, deletes, replaces, non-tag diffs, `.apply()`-hidden resources, and unknown values fail closed. | Opt in with `BALLAST_ENABLE_PULUMI_RESTORE=true` for EC2/SG tag restores; handle other Pulumi drift via **Defer** and manual PRs. |

## 2. Multi-Account and Provider Bindings

- **Root-only provider definitions:** Providers configured with `assume_role` inside a child module cannot be bound in `provider_roles`. Move the `provider` block to the root module and pass `providers = { aws = aws.alias }` into the child module.
- **Role-chaining & hub role rule:** A `provider_roles` entry cannot bind a provider alias to a hub role (`ballast-ci-plan-readonly`) when the runner session is a member role, nor mix a single phase with the runner's own session role. Match the primary session's `plan_role_arn` and `apply_role_arn` or bind a distinct role pair per alias.
- **Management account:** AWS Organizations service-managed StackSets skip the organization management account. Install `ballast-platform/bootstrap/org/roles.json` manually as a single CloudFormation stack there if Ballast needs access to resources or state in the management account.
- **State-reader scope & KMS:** `<prefix>state-reader` defaults to reading `*.tfstate` in any bucket in its account. Narrow it with `StateBucketPrefix` (`state_bucket_prefix`), and list customer-managed KMS key ARNs in `StateKmsKeyArns` plus update the KMS key policy (`kms:Decrypt`, `kms:DescribeKey` via `s3.*.amazonaws.com`).
- **2,048-character STS inline session policy limit:** Scoped session policies (`BALLAST_SCOPED_SESSIONS=1`, Pulumi, CFN/SAM/CDK, and Terragrunt dependency renders) fail closed if the serialized policy exceeds AWS STS's 2,048-character limit.

## 3. Infrastructure, Concurrency, and Runtime Limits

- **Shared single-slot coding sandbox:** The managed EC2 coding worker (`t3.small`, 2 GiB RAM, container limit 1536 MiB) runs **one** container named `ballast-terraform-sandbox-active` at a time (`BALLAST_PATCHER_SINGLE_WORKER_SLOT=true`). Starting a second concurrent **Update IaC** patch fails with `A Terraform coding sandbox is already running. Try again after it completes.` (HTTP 500). Workaround: run Update IaC batches serially or wait for the active patcher run to finish.
- **Fargate Spot interruptions and changing App URL:** `ballast-platform-service` uses `FARGATE_SPOT` (`weight = 1`) with `FARGATE` at `weight = 0` (manual fallback only, no automatic failover on Spot capacity loss) and assigns a public IP on the task ENI. Any restart, redeploy, or `platform-power.yml` `on` cycle assigns a **new public IPv4 address**. Workaround: check the `platform-power.yml` output or ECS task ENI IP after restarts, or attach an ALB/Switch capacity provider weight if static ingress is required.
- **SQLite on EFS single writer:** The platform stores state in `/data/ballast.db` on encrypted EFS with `deployment_minimum_healthy_percent = 0` and `deployment_maximum_percent = 100` so only one ECS task writes at a time. Horizontal scaling (`desired_count > 1`) is unsupported.
- **One repository decision batch at a time:** Ballast blocks submitting a second decision batch for a repository (`HTTP 409`) until all PRs and restores in the active batch complete.
- **Workflow input & discovery limits:** GitHub Actions `workflow_dispatch` caps input payloads (~50 KB for `target` and `consumer_targets`), `BALLAST_MAX_CONSUMER_UNITS` caps PR blast-radius fan-out at `25` units (`max-parallel: 6`), and repository discovery fetches at most `120` files up to `524,288` bytes (`512 KB`) each.

## 4. Bedrock Rate Limits and Model Switching

- **Bedrock `429 Too many requests`:** The default patcher model (`in.moonshotai.kimi-k3.1`) can hit Bedrock throttling (`429`) under concurrent or repeated patch runs.
- **Workaround (no redeploy needed):** Switch the patcher model in the Ballast console under **Settings -> AI model settings** (`IaC patch model`), or via API:
  ```sh
  curl -X PUT http://<app-ip>:8080/api/config/models \
    -H "Authorization: Bearer $BALLAST_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"patcher": "minimax.minimax-m2.5"}'
  ```
  You can also change the deployment default by setting `BALLAST_PATCHER_MODEL_ID` (for example `minimax.minimax-m2.5`) in the `sandbox` environment and redeploying.

## 5. Session and Credential Expiry

- **UI login cookie (`ballast_session`):** Expires after **12 hours**. Re-sign in via the UI to authorize **Restore AWS** (bearer-token-only requests without a browser session cannot write restore authorizations).
- **Restore authorization document (`restore-authorizations/<correlation_id>.json`):** Expires **2 hours** after you select Restore AWS. If a workflow run is delayed past 2 hours, re-select Restore AWS in Ballast to issue a fresh authorization.
- **CloudFormation reviewed change set:** Expires **24 hours** after review.
- **Local AWS SSO profiles:** Operator CLI credentials used during bootstrap or `inject_drift.py` can expire mid-session (`ExpiredTokenException`); refresh the local profile before continuing.

## 6. Supply-Chain Pins and Terraform Version Allow-List

- Per HCSEC-2026-64 ([supply-chain-pins.md](../supply-chain-pins.md)), all GitHub Actions must be pinned to 40-character commit SHAs (`test_supply_chain_pins.py` fails on tag refs), and `terraform init -upgrade` is forbidden.
- **Allowed Terraform versions** (`TERRAFORM_IMAGE_DIGESTS` in `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py`):

  `1.9.8`, `1.10.5`, `1.11.4`, `1.12.2`, `1.13.5`, `1.14.9`, `1.15.9`, `1.16.7`, `1.17.2`

  Any other Terraform version is refused with `Terraform <version> is not a pinned version`.

## 7. Live Verification Status

Each pattern guide ends with its own verification status. Summary as of 14 December 2026:

- **Verified live:** Terraform single root, workspaces and monorepo ([live-acceptance-2026-12-13.md](../validation/live-acceptance-2026-12-13.md), [live-regression-original-repos.md](../validation/live-regression-original-repos.md), [live-terraform-workspaces.md](../validation/live-terraform-workspaces.md)); OpenTofu and Terragrunt ([live-opentofu-terragrunt.md](../validation/live-opentofu-terragrunt.md)); CloudFormation and SAM ([live-cloudformation-sam.md](../validation/live-cloudformation-sam.md)); Terraform multi-account member root, including grouped cross-account Restore and Update IaC ([live-multi-account.md](../validation/live-multi-account.md)).
- **Verified live except Update IaC:** the multi-account monorepo and provider-alias roots in `msp-iac-test-multi` ([live-multi-account-monorepo.md](../validation/live-multi-account-monorepo.md)). Update IaC is not proven there: the shared coding sandbox was busy and the run has to be repeated.
- **No live report yet:** CDK and Pulumi. They rely on unit tests, fake AWS/Docker responses and offline validation (`pulumi-operations.md`). Pulumi's `up --plan --refresh` combination is unverified against a live S3 backend.
- **Refused by design, so never run live:** Update IaC for CloudFormation, SAM, CDK and Pulumi. The Terragrunt multi-unit PR matrix is not wired.
