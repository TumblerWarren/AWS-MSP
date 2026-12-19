# Current Limitations, Boundaries, and Known Gaps

Every limitation and boundary below reflects the implementation on `origin/master` as of the 15 December 2026 acceptance runs (`6846d67`), with the reason and workaround.

---

## 1. Per-Engine Limits

| Engine | Limitation / Unsupported Case | Reason | Workaround |
|---|---|---|---|
| **Terraform** | Only `s3` backend; `local`, Terraform Cloud (`cloud`), or other remote backends are blocked. | Ballast reads and fences S3 state lineage/serial and scopes `state-reader` to S3. | Migrate state to an S3 backend (`use_lockfile = true`). |
| **Terraform** | `local-exec`, `remote-exec`, `data "external"`, and unapproved `data "http"` / providers / module sources are blocked. | Arbitrary code execution or unpinned fetches break zero-credential prepare and static safety gates. | Remove provisioners/external data sources or isolate them in an un-onboarded root. |
| **Terraform** | `provider_roles` requires Terraform `>= 1.10.0`. | Ephemeral input variables (`ephemeral = true`) are required so saved-plan bytes stay identical between plan and apply sessions. | Upgrade root `required_version` and binding `terraform_version` to `1.10.5`+ (within the allow-list). |
| **OpenTofu** | Minimum version `1.7.0`; `provider_roles` and `secret_vars` require `>= 1.11.0`. | Earlier releases lack OpenTofu encryption and/or ephemeral provider inputs. | Pin OpenTofu `>= 1.11.0` (e.g. `1.11.14`) via `.opentofu-version`. |
| **OpenTofu** | `encryption { key_provider "external" ... }` is blocked; dynamic `backend` or `module.source` expressions fail closed. | `external` runs an arbitrary binary; unresolvable dynamic expressions break static trust checks. | Use `aws_kms` or `pbkdf2` (via `encryption_passphrase_secret_ref`) and static literal strings. |
| **OpenTofu** | `BALLAST_OPENTOFU_IMAGE` must be set as `ghcr.io/opentofu/opentofu:<version>-minimal@sha256:<64-hex>`. | Enforces digest pinning and CA cert mounting for scratch-based `-minimal` images. | Ballast sets `BALLAST_OPENTOFU_IMAGE` for pinned versions (currently `1.11.14`). For any other version, pin a digest yourself and set it at repository scope. |
| **Terragrunt** | Minimum Terragrunt `>= 0.88.0`; `terragrunt.hcl.json` and `stack_generated = true` (`terragrunt stack generate` without committed units) are refused at `prepare()`. | Redesigned `render --format json` / `run` CLI is required; generated units must be materialized for static review. | Generate/commit leaf unit directories and onboard each leaf `terragrunt.hcl`. |
| **Terragrunt** | `dependency` outputs cannot be read using a separate `state_role_arn`; `mock_outputs` is blocked for **Restore AWS**. | Credentialed `terragrunt render --dependency-fetch-output-from-state` scopes `s3:GetObject` using the plan session directly on `dependency_state_keys` (no KMS grant in that policy). | Keep upstream state in the same account (or allow plan role read via bucket policy without SSE-KMS dependency) and ensure upstream state exists before Restore AWS. |
| **Terragrunt** | `run_cmd()`, `before_hook`, `after_hook`, `error_hook`, `extra_arguments`, `sops_decrypt_file()`, `get_aws_*()`, and `get_env()` outside `BALLAST_TERRAGRUNT_ALLOWED_ENV` are blocked; `generate` is limited to `backend.tf`, `provider.tf`, `providers.tf`, `versions.tf`, `terraform.tf` (extendable via `BALLAST_TERRAGRUNT_GENERATE_PATTERNS`). | Prevents arbitrary command execution and file overrides before Terraform AST checks run. | Remove hooks/`run_cmd` and limit `generate` blocks to standard provider/backend files. |
| **Terragrunt** | PR check (`_prepare_tg_pr`) is single-unit only and blocks if a PR touches an unregistered unit or opaque dependency; Restore AWS requires the checked-out commit to equal the reviewed commit. | Multi-unit Terragrunt PR matrix fan-out is not wired in `_prepare_tg_pr`. | Keep PR edits scoped to one onboarded unit, or approve/review per unit. |
| **CloudFormation** | **Update IaC is unavailable** (`HTTP 409`: `"Update IaC is unavailable for CloudFormation, SAM and CDK until stack-bound approvals are supported."`). | Stack-bound PR approvals for CloudFormation templates are not implemented. | Use **Restore AWS** (if all drifted resources are selected) or update the template manually via your normal PR flow. |
| **CloudFormation** | **Restore AWS is whole-stack only**: every drifted resource in the stack must be selected; `NOT_CHECKED`/`UNSUPPORTED` resources, `ResourceDriftIgnoredProperties`, `Replacement="Conditional"/"True"`, `Action="Dynamic"`, and nested-stack drift block restore. | CloudFormation `DeploymentMode="REVERT_DRIFT"` cannot target individual resources and fails closed on incomplete drift coverage. | Select all drifted resources together, or remediate unsupported/conditional properties manually. |
| **CloudFormation** | Custom `Transform` macros (outside `AWS::Serverless-2016-10-31` and `AWS::LanguageExtensions`), `Fn::ForEach::*`, and `Custom::*` resources emit warnings/blockers; reviewed change sets expire after 24 hours with no built-in sweeper. | Macro expansion and custom resources cannot be safely bounded pre-execution. | Avoid custom macros on Ballast-managed stacks and delete stale `ballast-restore-*` change sets if abandoned. |
| **SAM** | **Update IaC is unavailable** (`HTTP 409`); local `CodeUri`/`ContentUri`/`DefinitionUri` assets requiring `sam build`/`sam package` are rejected. | SAM shares the CloudFormation execution path and runs without build/upload permissions in Ballast. | Publish Lambda/layer artifacts to S3 outside Ballast (or use `InlineCode`) and reference immutable `s3://` URIs. |
| **CDK** | **Update IaC is unavailable** (`HTTP 409`); only Node.js 20 (`node20`) with npm `package-lock.json` v2/v3 (SHA-512 integrity, `registry.npmjs.org` only, no npm workspaces, no `preinstall`/`install`/`postinstall`/`prepare` scripts) is supported. | Untrusted CDK code synthesizes offline (`--network=none`, `cdk synth --no-lookups`). | Pre-populate `cdk.context.json`, commit a clean `package-lock.json`, remove lifecycle scripts, and use Node 20. |
| **CDK** | Every non-ignored change in a repo with CDK targets triggers two synth runs (`base` and `head`) per registered CDK app, and any unregistered `cdk.json` blocks PRs. | Node code can import tracked files anywhere in the repo. | Onboard every CDK app in the repo (or remove unused `cdk.json` files). |
| **Pulumi** | **Dropped by decision / Partial status.** **Update IaC is unavailable** (`HTTP 409` in code); only `s3` backend + `nodejs` runtime + npm `package-lock.json` (`>= 3.100.0`) are supported (`pulumi_cloud`, Python, Go, .NET, Java, YAML, and `allow_refresh_run_program` are rejected). | AI patcher does not support Pulumi programs; non-Node runtimes and Pulumi Cloud are not implemented; live testing stopped before proving opt-in restore. | Treat Pulumi as partial/unverified. Only Verify (prior to `9df68f2`) and the default Restore refusal were exercised live. |
| **Pulumi** | **Restore AWS defaults off** (`BALLAST_ENABLE_PULUMI_RESTORE=true` opts in) and supports **only in-place tag updates on existing `aws:ec2/instance:Instance` and `aws:ec2/securityGroup:SecurityGroup` resources**. | Apply session policy only maps `ec2:CreateTags`/`ec2:DeleteTags` on exact ARNs; creates, deletes, replaces, non-tag diffs, `.apply()`-hidden resources, and unknown values fail closed. | Keep `BALLAST_ENABLE_PULUMI_RESTORE` unset unless specifically testing EC2/SG tag restores. |

---

## 2. IAM, StackSet, KMS, and Policy Size Boundaries

- **Hub plan role in StackSet (`PlanRoleRepositories`):** `ballast-ci-plan-readonly` (`HubPlanRole`) is administrator-owned inside `ballast-platform/bootstrap/org/roles.json` (no runtime permissions boundary; attaches `ReadOnlyAccess` + scoped inline grants + explicit denies). It trusts **only** repositories matched by the StackSet parameter `PlanRoleRepositories` (plain `owner/repo` and numeric-ID `owner@*/repo@*` at any ref). Leaving `PlanRoleRepositories` empty trusts nobody. Application registration (`BALLAST_TERRAFORM_REPOSITORIES`) never grants AWS IAM trust.
- **Platform CI branch lock (`PlatformBranch`):** `ballast-ci-terraform` only allows OIDC tokens from `PlatformRepository` on `PlatformBranch` (`refs/heads/<PlatformBranch>`, default `master`). Running `deploy-platform-infra.yml` or `destroy-platform-infra.yml` from any other branch fails `AssumeRoleWithWebIdentity`.
- **KMS decrypt via SSM/DynamoDB (and S3 for state) only:**
  - `HubPlanRole` (`ballast-ci-plan-readonly`) allows `kms:Decrypt` **only** when `kms:ViaService` is `ssm.<region>.amazonaws.com` (for reading encrypted-state passphrases under `/ballast/iac-secrets/<owner>/<repo>/<name>`) or `dynamodb.<region>.amazonaws.com` (for reading `ballast-platform-operations`). Direct KMS decryption is denied/ungranted.
  - `StateReader` (`<prefix>state-reader`) allows `kms:Decrypt` and `kms:DescribeKey` **only** for keys listed in `StateKmsKeyArns` and **only** when `kms:ViaService` matches `s3.*.amazonaws.com` (and the KMS key policy must also allow `<prefix>state-reader`).
  - `MemberInvestigator` explicitly denies `kms:Decrypt`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, and `s3:GetObject*`.
- **Per-repository passphrase path rule:** Passphrases for OpenTofu (`pbkdf2`), Terragrunt on OpenTofu, or Pulumi must be stored in SSM at `/ballast/iac-secrets/<owner>/<repo>/<name>` (all lowercase, exactly one level below `<repo>`). Binding approval refuses any other path, and each run's inline session policy denies `ssm:GetParameter` outside its own repository prefix.
- **6,144-character IAM managed-policy limit (and template size boundaries):**
  - AWS IAM limits managed policies to **6,144 characters** (excluding whitespace). `ballast-platform/scripts/render_ci_permissions.py` splits `ballast-ci-terraform` permissions across `CiPermissions1`, `CiPermissions2`, and `CiPermissions3` managed policies (`<= 6,144` compacted JSON characters each), keeps inline role policies `<= 10,240` characters, and enforces `roles.json <= 51,200` bytes (CloudFormation StackSet upload limit). `test_ci_permissions.py` fails the build if any boundary is exceeded.
  - AWS STS limits packed inline session policies to **2,048 characters**. Scoped sessions (`BALLAST_SCOPED_SESSIONS=1`, Pulumi, CFN/SAM/CDK, Terragrunt dependency renders, and passphrase narrowing) fail closed if the serialized policy exceeds 2,048 characters.
- **Root-only provider definitions:** Providers configured with `assume_role` inside a child module cannot be bound in `provider_roles`. Move the `provider` block to the root module and pass `providers = { aws = aws.alias }` into the child module.
- **Role-chaining & hub role rule:** A `provider_roles` entry cannot bind a provider alias to a hub role (`ballast-ci-plan-readonly`) when the runner session is a member role, nor mix a single phase with the runner's own session role.
- **Management account skipped by StackSets:** AWS Organizations service-managed StackSets skip the organization management account. Deploy `ballast-platform/bootstrap/org/roles.json` manually as a single CloudFormation stack there only if Ballast needs access to resources or state in the management account.

---

## 3. Infrastructure, Concurrency, and Runtime Limits

- **Shared single-slot coding sandbox:** The managed EC2 coding worker (`t3.small`, 2 GiB RAM, container limit 1536 MiB) runs **one** container (`ballast-terraform-sandbox-active`) at a time (`BALLAST_PATCHER_SINGLE_WORKER_SLOT=true`). Starting a second concurrent **Update IaC** patch fails with `HTTP 500: A Terraform coding sandbox is already running. Try again after it completes.` Run Update IaC batches serially.
- **Fargate Spot and changing App URL:** `ballast-platform-service` uses `FARGATE_SPOT` (`weight = 1`, with `FARGATE` at `weight = 0` for manual fallback only — no automatic failover on Spot loss) and assigns a public IP on the task ENI. Any task restart, redeploy, or `platform-power.yml` `on` cycle assigns a **new public IPv4 address**.
- **SQLite on EFS single writer:** State persists in `/data/ballast.db` on encrypted EFS with `deployment_minimum_healthy_percent = 0` and `deployment_maximum_percent = 100`. Horizontal scaling (`desired_count > 1`) is unsupported.
- **One repository decision batch at a time:** Ballast blocks submitting a second decision batch for a repository (`HTTP 409`) until all PRs and restores in the active batch finish or the batch is cancelled.
- **Workflow input & discovery limits:** GitHub Actions `workflow_dispatch` caps input payloads (~50 KB for `target` and `consumer_targets`), `BALLAST_MAX_CONSUMER_UNITS` caps PR blast-radius fan-out at `25` units (`max-parallel: 6`), and repository discovery fetches at most `120` files up to `524,288` bytes (`512 KB`) each.

---

## 4. Session Expiry and Bedrock Throttling

- **UI login cookie (`ballast_session`):** Expires after **12 hours**. Re-sign in via the UI to authorize **Restore AWS** (bearer-token-only requests without a browser session cannot write restore authorizations).
- **Restore authorization document (`restore-authorizations/<correlation_id>.json`):** Expires **2 hours** after you select Restore AWS.
- **CloudFormation reviewed change set:** Expires **24 hours** after review (no automatic sweeper).
- **Local AWS SSO profiles:** Operator CLI credentials expire periodically (often ~1–2 hours); refresh before running `roles.json` CLI commands or helper scripts.
- **Bedrock `429 Too many requests`:** The default patcher model (`in.moonshotai.kimi-k3.1`) can hit Bedrock throttling (`429`). Switch to `minimax.minimax-m2.5` via **Settings -> AI models**, `PUT /api/config/models`, or `BALLAST_PATCHER_MODEL_ID`.

---

## 5. Known Gaps

1. **`rerun-gate` returns `HTTP 409` after an infra-caused policy-gate failure:** If `ballast-pr-check.yml` fails due to an infrastructure/IAM issue (not a code change), calling `POST /api/remediations/{id}/rerun-gate` for an unchanged `(head_sha, base_sha)` returns `HTTP 409: Immutable approval record already exists with different terms.` and leaves the DynamoDB operation phase at `revision_review_required`. **Recovery:** Click **Cancel batch** on **Repository decisions** (or `POST /api/repositories/{owner}/{repo}/decisions/{batch_id}/cancel`), close the PR, run **Scan now**, and resubmit decisions.
2. **Pulumi remains partial / dropped by decision:** Pulumi is not verified end-to-end on the fresh install; opt-in tag Restore (`BALLAST_ENABLE_PULUMI_RESTORE=true`) and Update IaC refusal (`HTTP 409`) were not proven live.
3. **Update IaC refused for CloudFormation, SAM, CDK, and Pulumi:** Refused cleanly (`HTTP 409`) until stack-bound approvals are supported.
4. **Terragrunt PR checks are single-unit only:** `_prepare_tg_pr` blocks if a PR touches multiple Terragrunt units or opaque dependencies.
5. **Restore `AWS_ROLE_ARN` fallback (`e64faae`):** `ballast-restore.yml` still falls back to repository variable `AWS_ROLE_ARN` when `AWS_CI_APPLY_ROLE_ARN` is unset; keep `AWS_ROLE_ARN` set accurately and confirm this behavior matches your team's policy.
6. **Out-of-band detection is Terraform and OpenTofu only.** Adopt into IaC and the state-ahead-of-code Update IaC refuse CloudFormation, SAM, CDK, Pulumi and Terragrunt targets (`HTTP 409`), and only root-module addresses without an index are supported. CloudFormation, SAM, CDK and Pulumi scans send no managed inventory.
7. **Discovery needs a recent complete inventory.** An account is skipped until every target in it has a complete inventory from a trusted scan in the last 48 hours. A new target gives no unmanaged findings until it has been scanned once.
8. **Live listing also returns IAM roles** that no repository manages (for example a deploy role used by test repositories). They show as high-severity findings. CDK bootstrap roles, service-linked roles and Ballast's own resources are excluded. Ignore the rest or add an exclude pattern.
9. **Adopt output depends on the coding model.** The gate and static checks verify the result (one import, one resource, additive-only plan changes), but a different model can write different code.
10. **Change source is limited by CloudTrail.** `LookupEvents` covers management events for 90 days, can lag 5 to 15 minutes, and cannot name who wrote a state file (no S3 data events). Ballast retries a "none" result for 24 hours.
11. **Restore AWS needs a signed-in engineer session.** A scripted API-token call can plan a restore but cannot authorize the apply; the apply stays skipped at `plan_ready`.
12. **A scan during or just after an apply can fail once** with `Terraform state changed during drift scan`. Rescan.

---

## 6. Supply-Chain Pins and Terraform Version Allow-List

- Per HCSEC-2026-64 ([supply-chain-pins.md](../supply-chain-pins.md)), all GitHub Actions must be pinned to 40-character commit SHAs (`test_supply_chain_pins.py` fails on tag refs), and `terraform init -upgrade` is forbidden.
- **Allowed Terraform versions** (`TERRAFORM_IMAGE_DIGESTS` in `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py`):

  `1.9.8`, `1.10.5`, `1.11.4`, `1.12.2`, `1.13.5`, `1.14.9`, `1.15.9`, `1.16.7`, `1.17.2`

  Any other Terraform version is refused with `Terraform <version> is not a pinned version`.

---

## 7. Live Verification Status (15 December 2026, Master `6846d67`)

- **Verified live (full A–F loop):**
  - Terraform single root (`msp-iac-compute-security`), workspaces (`msp-iac-edge-platform`), and monorepo (`msp-iac-microservices-monorepo`): [ballast-original-repos.md](../validation/ballast-original-repos.md)
  - Terraform multi-account member root & multi-account monorepo (`msp-iac-test-member` PRs #10, #11; `msp-iac-test-multi` PRs #7, #8, #9; `ballast-member-investigator` in hub and member): [ballast-multi-account.md](../validation/ballast-multi-account.md)
  - OpenTofu (`msp-iac-test-opentofu`) and Terragrunt (`msp-iac-test-terragrunt`): [ballast-opentofu-terragrunt.md](../validation/ballast-opentofu-terragrunt.md)
- **Verified live (A, C, D, F + Update IaC `HTTP 409` refusal):**
  - CloudFormation (`cloudformation/`), SAM (`sam/`), and CDK (`msp-iac-test-cdk`): [ballast-cfn-sam-cdk.md](../validation/ballast-cfn-sam-cdk.md), [live-pulumi-cdk.md](../validation/live-pulumi-cdk.md)
- **Partial / dropped by decision (not verified end-to-end):**
  - Pulumi (`msp-iac-test-pulumi`): [live-pulumi-cdk.md](../validation/live-pulumi-cdk.md), [STATUS-AND-RESUME.md](../STATUS-AND-RESUME.md)

## 8. Live Verification Status for Out-of-Band Detection (19 December 2026, branch `feature/out-of-band-discovery`)

- **Verified live (Terraform root in the hub account):** change source for a CLI-made bucket, CLI security-group change and local `terraform apply`; `outside_pipeline` and `pipeline` state classifications; state ahead of code and its Update IaC PR; unmanaged discovery with a live Cloud Control source, existence checks on deletion and automatic attribution retry; Adopt into IaC through the gate, apply and `adopted` resolution; the cleanup PR; the platform destroy workflow after the permission fix. Report: [out-of-band-live-test.md](../validation/out-of-band-live-test.md).
- **Tests only (not run live):** Resource Explorer existence checks, the coverage rule, Ignore, the gate rejection cases, other engines and the member account.
- **Not tested:** the new UI screens in a browser, and Restore AWS through a signed-in session.
