# Migration to Ballast

The source directory is renamed with `git mv` to `ballast-platform/`. This is a coordinated replacement, with no old environment names, workflow aliases, or package compatibility layer. Do not run the new destroy workflow against the old platform: use the pre-rename revision to destroy it.

## Data and external names

Repository names `TumblerWarren/AWS-MSP` and `msp-iac-*` remain unchanged; repository selection is configurable. The unrelated Terraform built-in `trimspace` and AWS service `SimSpace` also retain their names. Historical reports in `docs/validation/` retain their original text. `output/`, `tmp/`, and `tools/` are outside this rename.

Live state buckets `msp-sandbox-tfstate-<account>` and `msp-tfstate-<account>` must stay in place. Keep `TF_STATE_BUCKET` and bootstrap `state_bucket_name` set to the actual existing bucket, including for bootstrap plans. The new-install default is `ballast-tfstate-<account>`. Never accept a plan that replaces a live state bucket. No state migration is performed by this change.

Platform resource names change, including DynamoDB, EFS, secrets, ECR and report buckets. Export required platform records, credentials, reports and EFS data before destroying anything; new resources do not automatically contain that data. S3 bucket versioning can make destruction fail: archive contents and decide retention explicitly. Re-onboarding rebuilds configuration, not historical records. Keep customer IaC state and deployed resources intact.

## Ordered live-install procedure

1. **Management account 685900399250, region ap-south-1:** deploy a new service-managed `ballast-organization-roles` StackSet using `ballast-platform/bootstrap/org/roles.json`, with CAPABILITY_NAMED_IAM. Parameters (all explicitly):

   | Parameter | Value |
   | --- | --- |
   | HubAccountId | `135443845882` |
   | OrganizationId | `o-g1ewf4fzkl` |
   | RolePrefix | `ballast-` |
   | HubBackendRoleName | `ballast-platform-task-role` |
   | StateBucketPrefix | empty string (covers both existing and new bucket prefixes) |
   | StateKmsKeyArns | empty string for SSE-S3/AWS-managed encryption; if live state uses customer keys, supply their actual comma-separated ARNs instead |

   Target accounts **135443845882 and 334741109785**, under organization root `r-vfyq` (account filter INTERSECTION), ap-south-1. Confirm both instances succeed. No live KMS inventory is available in this repository; verify encryption and key policies before relying on the empty KMS list.

   Deploy `ballast-iac-test-deploy` using `ballast-platform/bootstrap/org/iac-test-deploy.json`, same management account, targets and region. Parameters: `HubAccountId=135443845882`, `GitHubOwner=TumblerWarren`, `RepositoryPattern=msp-iac-test-*`, `RoleName=ballast-iac-test-deploy`, **`CreateSharedResources=false`**. The existing member OIDC provider and state bucket must not be recreated. New accounts without those shared resources use true. Existing pipelines continue using old roles until their role ARN is changed.

2. **Admin bootstrap in hub account 135443845882:** preserve the bootstrap Terraform state and explicitly pin `state_bucket_name` to its existing bucket. Keep `msp-ci-terraform` working until the old destroy finishes. Back up bootstrap state (`terraform state pull`) in a secure location. From `ballast-platform/bootstrap/`, with the existing bootstrap backend initialized, remove only the old role and inline policy from Terraform management using `terraform state rm aws_iam_role_policy.ci_terraform aws_iam_role.ci_terraform` (this does not delete either AWS object). With `ballast-platform/bootstrap/terraform.tfvars.example` and the explicit existing `state_bucket_name`, review and apply the plan to create `ballast-ci-terraform` and its policy alongside the now separately managed old identity. The plan must leave the state bucket and OIDC provider unchanged. Keep the old role's trust/policy export for cleanup after migration. Reuse the existing GitHub OIDC provider; import it into the bootstrap state if it is not already tracked, never create a duplicate. The old hand-edited trust is not automatically inherited. Audience is `sts.amazonaws.com`; the complete subject list is:

   - `repo:TumblerWarren/AWS-MSP:*`
   - `repo:TumblerWarren@*/AWS-MSP@*:*`
   - `repo:TumblerWarren/msp-iac-compute-security:ref:refs/heads/main`
   - `repo:TumblerWarren@*/msp-iac-compute-security@*:ref:refs/heads/main`
   - `repo:TumblerWarren/msp-iac-edge-platform:ref:refs/heads/main`
   - `repo:TumblerWarren@*/msp-iac-edge-platform@*:ref:refs/heads/main`
   - `repo:TumblerWarren/msp-iac-microservices-monorepo:ref:refs/heads/main`
   - `repo:TumblerWarren@*/msp-iac-microservices-monorepo@*:ref:refs/heads/main`

   Do not switch `AWS_CI_ROLE_ARN` yet: retain access for the old destroy workflow. After step 4 destruction, set AWS-MSP's variable (and secret if present) `AWS_CI_ROLE_ARN=arn:aws:iam::135443845882:role/ballast-ci-terraform`. If `AWS_CI_APPLY_ROLE_ARN` exists as a variable or secret and is the platform bootstrap identity, change it too to `arn:aws:iam::135443845882:role/ballast-ci-terraform`; it takes precedence over `AWS_CI_ROLE_ARN` in the destroy workflow. Check environment-level `sandbox` secrets/variables as well, since they can override repository settings. Set `AWS_CI_PLAN_ROLE_ARN=arn:aws:iam::135443845882:role/ballast-ci-plan-readonly` when the new platform creates it. Preserve `TF_STATE_BUCKET` and `AWS_REGION=ap-south-1`. IaC test repositories' `AWS_ROLE_ARN` / `AWS_CI_APPLY_ROLE_ARN` must reference their account's `ballast-iac-test-deploy` after validating that role.

3. **AWS-MSP Actions settings:** copy each configured variable to its new name, then remove the old name after the old-platform destroy in step 4. Keep a secure copy for that destroy run. Unset optional variables remain unset. Replace role ARN values/prefixes, table/report names and sandbox image names with their new deployed values; do not blindly copy old resource references. The complete workflow repository-variable mapping is:

   | Old | New |
   | --- | --- |
   | `MSP_ALLOWED_UI_CIDRS` | `BALLAST_ALLOWED_UI_CIDRS` |
   | `MSP_APPROVED_APPLY_ROLES` | `BALLAST_APPROVED_APPLY_ROLES` |
   | `MSP_APPROVED_MODULE_NAMESPACES` | `BALLAST_APPROVED_MODULE_NAMESPACES` |
   | `MSP_APPROVED_MODULE_SOURCES` | `BALLAST_APPROVED_MODULE_SOURCES` |
   | `MSP_APPROVED_PLAN_ROLES` | `BALLAST_APPROVED_PLAN_ROLES` |
   | `MSP_APPROVED_ROLES` | `BALLAST_APPROVED_ROLES` |
   | `MSP_APPROVED_SECRET_PREFIXES` | `BALLAST_APPROVED_SECRET_PREFIXES` |
   | `MSP_CDK_NODE20_IMAGE` | `BALLAST_CDK_NODE20_IMAGE` |
   | `MSP_CDK_REGISTRY_NETWORK` | `BALLAST_CDK_REGISTRY_NETWORK` |
   | `MSP_CDK_REGISTRY_PROXY` | `BALLAST_CDK_REGISTRY_PROXY` |
   | `MSP_CDK_RUNNER` | `BALLAST_CDK_RUNNER` |
   | `MSP_DRIFT_REPORT_BUCKET` | `BALLAST_DRIFT_REPORT_BUCKET` |
   | `MSP_ENABLE_PULUMI_RESTORE` | `BALLAST_ENABLE_PULUMI_RESTORE` |
   | `MSP_ENABLE_RESTORE` | `BALLAST_ENABLE_RESTORE` |
   | `MSP_MAX_CONSUMER_UNITS` | `BALLAST_MAX_CONSUMER_UNITS` |
   | `MSP_OPENTOFU_IMAGE` | `BALLAST_OPENTOFU_IMAGE` |
   | `MSP_OPERATION_TABLE` | `BALLAST_OPERATION_TABLE` |
   | `MSP_ORGANIZATION_ID` | `BALLAST_ORGANIZATION_ID` |
   | `MSP_PATCHER_BEDROCK_REGION` | `BALLAST_PATCHER_BEDROCK_REGION` |
   | `MSP_PATCHER_DOCKER_HOST` | `BALLAST_PATCHER_DOCKER_HOST` |
   | `MSP_PATCHER_DOCKER_TLS_SECRET_ARN` | `BALLAST_PATCHER_DOCKER_TLS_SECRET_ARN` |
   | `MSP_PATCHER_MODEL_ID` | `BALLAST_PATCHER_MODEL_ID` |
   | `MSP_PATCHER_SANDBOX_IMAGE` | `BALLAST_PATCHER_SANDBOX_IMAGE` |
   | `MSP_PULUMI_APPROVED_VERSIONS` | `BALLAST_PULUMI_APPROVED_VERSIONS` |
   | `MSP_PULUMI_EGRESS_NETWORK` | `BALLAST_PULUMI_EGRESS_NETWORK` |
   | `MSP_PULUMI_EGRESS_PROXY` | `BALLAST_PULUMI_EGRESS_PROXY` |
   | `MSP_PULUMI_IMAGE` | `BALLAST_PULUMI_IMAGE` |
   | `MSP_PULUMI_PLUGIN_DIR` | `BALLAST_PULUMI_PLUGIN_DIR` |
   | `MSP_PULUMI_REGISTRY_NETWORK` | `BALLAST_PULUMI_REGISTRY_NETWORK` |
   | `MSP_PULUMI_REGISTRY_PROXY` | `BALLAST_PULUMI_REGISTRY_PROXY` |
   | `MSP_PULUMI_RUNNER` | `BALLAST_PULUMI_RUNNER` |
   | `MSP_ROLE_PREFIX` | `BALLAST_ROLE_PREFIX` |
   | `MSP_SANDBOX_OFFLINE_ONLY` | `BALLAST_SANDBOX_OFFLINE_ONLY` |
   | `MSP_SCOPED_SESSIONS` | `BALLAST_SCOPED_SESSIONS` |
   | `MSP_TERRAFORM_REPOSITORIES` | `BALLAST_TERRAFORM_REPOSITORIES` |
   | `MSP_TERRAGRUNT_ALLOWED_ENV` | `BALLAST_TERRAGRUNT_ALLOWED_ENV` |
   | `MSP_TERRAGRUNT_EGRESS_NETWORK` | `BALLAST_TERRAGRUNT_EGRESS_NETWORK` |
   | `MSP_TERRAGRUNT_EGRESS_PROXY` | `BALLAST_TERRAGRUNT_EGRESS_PROXY` |
   | `MSP_TERRAGRUNT_GENERATE_PATTERNS` | `BALLAST_TERRAGRUNT_GENERATE_PATTERNS` |
   | `MSP_TERRAGRUNT_IMAGE` | `BALLAST_TERRAGRUNT_IMAGE` |
   | `MSP_WORKER_SUBNET_CIDR` | `BALLAST_WORKER_SUBNET_CIDR` |

   | `MSP_HUB_ACCOUNT_ID` | `BALLAST_HUB_ACCOUNT_ID` |

   Rename configured repository secrets too (retain their old names until old destroy completes):

   - `MSP_AGENT_TOKEN` ? `BALLAST_AGENT_TOKEN`
   - `MSP_API_TOKEN` ? `BALLAST_API_TOKEN`
   - `MSP_CHECKS_TOKEN` ? `BALLAST_CHECKS_TOKEN`
   - `MSP_GITHUB_PAT` ? `BALLAST_GITHUB_PAT`
   - `MSP_MODULE_GIT_TOKENS` ? `BALLAST_MODULE_GIT_TOKENS`
   - `MSP_MODULE_REGISTRY_TOKENS` ? `BALLAST_MODULE_REGISTRY_TOKENS`
   - `MSP_ONBOARDING_READ_TOKEN` ? `BALLAST_ONBOARDING_READ_TOKEN`

   Update every other configured `MSP_` application setting to `BALLAST_` as well, including local .env and deployment overrides. `BALLAST_ROLE_PREFIX=ballast-`, `BALLAST_ORGANIZATION_ID=o-g1ewf4fzkl`. Tokens retain their secret values; API and agent tokens must remain distinct.

4. **Replace platform:** pause scans, patching, restore and onboarding; complete or cancel in-flight runs. Back up persistent platform data. Run `destroy-platform-infra.yml` from the pre-rename revision with the old CI role/settings and original backend bucket/key; review its destruction scope. Then switch the CI ARN and settings as above and run `deploy-platform-infra.yml` from this revision with hosting enabled. Keep the same backend bucket/key so Terraform tracks the intended platform state. Bootstrap state is separate and must not be destroyed. Check the new service, UI ingress and tokens, and restore any required application data deliberately. There is downtime between destroy and successful deploy. Old callers and role references cannot use the renamed contracts.

5. **Re-onboard repositories:** approve/install the new PRs, which install `ballast-*.yml` callers; delete the old caller files in that same PR before merging; Ballast sets `BALLAST_*` repo variables itself. Remove obsolete callers rather than running both sets. Validate `AWS_CI_PLAN_ROLE_ARN`, the repo's own apply-role ARN, state bindings and the unchanged state-bucket names. Move passphrase values securely to `/ballast/iac-secrets/<owner>/<repo>/<name>` and update approved prefixes and bindings before verify/restore. Do not expose passphrases in logs. Test each engine and repository before enabling schedules. Until this is done, old callers, old SSM paths and old role references fail against the new platform.

6. **Retire old identities last:** after successful plan, investigation, verify and authorized restore checks through the new roles, delete old role StackSet instances and then the old `msp-organization-roles` and `msp-iac-test-deploy` StackSets. Before deleting the old test-deploy StackSet, update its old template's `GitHubOidcProvider` and `StateBucket` with `DeletionPolicy: Retain` (and `UpdateReplacePolicy: Retain`), and verify that update completes; these are shared live resources. Keep them under a separate admin lifecycle or import them into a dedicated bootstrap stack. Delete the old test-role instances without deleting the retained shared provider/buckets. Remove the old bootstrap CI role only after no workflow uses it. Never delete live state buckets or the shared GitHub OIDC provider during cleanup.

## Local validation (2026-12-14)

- Backend: `uv sync`, then `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider`: **1532 passed, 2 skipped** (282.16s), including all six supply-chain pin tests.
- Frontend: `npx tsc -b`, `npm run lint`, `npx vite build`: passed; restored tracked `tsconfig.tsbuildinfo`.
- Parsed all eight workflow YAML files successfully.
- Both StackSet templates passed cfn-lint in `python:3.12-slim`.
- `infra`, `bootstrap`, `bootstrap/org`: backend-disabled initialization, `terraform validate` and `terraform fmt -check` passed using the requested Terraform 1.10.5 digest-pinned container.
- Old-name audit: only the exceptions documented above; supply-chain pins preserved. No AWS/GitHub calls, push or deployment performed.
