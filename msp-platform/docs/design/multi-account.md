# Multi-account targets and central state

Decision (product owner, 2026-12-11): onboarding must work for repositories that deploy into
several AWS accounts and keep state in a separate state account, without per-account or
per-bucket manual setup. An administrator does one setup step per AWS Organization; MSP
derives everything else from the repository and standard role names.

The five hard blocks in `engine-adapters.md` still apply. In particular the plan, drift and
PR phases only ever hold read-only sessions, in every account they touch.

## Accounts

- **Hub account**: where MSP runs. It owns the GitHub OIDC provider and the existing roles
  `msp-ci-plan-readonly` and `msp-ci-apply` (`msp-platform/bootstrap/`). Its ID is
  `MSP_HUB_ACCOUNT_ID` (falls back to the bootstrap account).
- **Member account**: any account a target's resources live in.
- **State account**: any account that owns a state bucket (and its KMS key and lock table).

One account can be all three; the current single-account setup is the case where the hub,
member and state account are the same, and it must keep working unchanged.

## Standard roles (hub-and-spoke)

GitHub OIDC is trusted only in the hub. Workflows assume the hub role through OIDC, then chain
(`sts:AssumeRole`) into member and state roles. Role chaining caps a session at one hour.

| Role | Lives in | Trusted principal | Permissions |
|---|---|---|---|
| `msp-member-plan` | every member account | hub `msp-ci-plan-readonly` | `ReadOnlyAccess` (same as the hub plan role) |
| `msp-member-apply` | every member account | hub `msp-ci-apply` | same as the hub apply role; restore scope is enforced by the gate, not IAM |
| `msp-state-reader` | every state account | hub `msp-ci-plan-readonly` and `msp-member-plan` in the organization | `s3:ListBucket`, `s3:GetObject`, `s3:GetObjectVersion` on the account's state buckets; `kms:Decrypt` via S3; `dynamodb:GetItem`/`DescribeTable` on lock tables |
| `msp-state-writer` | every state account | hub `msp-ci-apply` and `msp-member-apply` in the organization | reader permissions plus `s3:PutObject` on state keys, `s3:PutObject`/`s3:DeleteObject` on `*.tflock`, `kms:Encrypt`/`GenerateDataKey` via S3, `dynamodb:PutItem`/`DeleteItem` on lock tables |

Trust conditions: with Organizations, `aws:PrincipalOrgID` plus an `aws:PrincipalArn` match on
the role names; without Organizations, the explicit hub account ID. The role name prefix is
configurable (`MSP_ROLE_PREFIX`, default `msp-`).

Because the state roles live in the same account as the bucket, **no bucket policy changes are
needed**. A bucket policy or KMS key policy that explicitly denies them still wins.

Derived ARNs (the UI pre-fills these; the engineer only overrides):

- plan role: hub `msp-ci-plan-readonly` when `account_id == hub`, else
  `arn:aws:iam::<account_id>:role/msp-member-plan`
- apply role: hub `msp-ci-apply` when `account_id == hub`, else `.../msp-member-apply`
- state reader/writer: empty when `state_account_id` equals the account whose session reads the
  state; else `arn:aws:iam::<state_account_id>:role/msp-state-reader` / `msp-state-writer`

## Binding fields

Existing: `account_id`, `region`, `plan_role_arn`, `apply_role_arn`, `state_bucket`,
`state_key`, `workspace_key_prefix`. New, all optional:

- `state_region`: region of the state bucket. Defaults to `region`. The backend region no
  longer has to equal the resource region.
- `state_account_id`: owner of the state bucket. Defaults to `account_id`.
- `state_role_arn`: role the backend assumes in plan, drift, PR and verify phases.
- `state_apply_role_arn`: role the backend assumes in the restore apply phase.
- `provider_roles`: for roots that deploy into several accounts.
  `{"<provider config key>": {"account_id", "region"?, "plan_role_arn", "apply_role_arn"}}`,
  keyed by the provider config key Terraform uses (`aws`, `aws.shared`, `module.x:aws.y`).

The repository's own backend `role_arn` / `assume_role` / `profile` and provider
`assume_role.role_arn` are read as hints only. MSP always runs with its bound roles: the runner
passes `-backend-config` for the state role and writes a generated provider override file that
sets each provider's `assume_role.role_arn` to the bound plan role (plan phases) or apply role
(restore). This keeps plan sessions read-only even when the repository points at a deploy role.
A difference between the repository's role and the bound role is a warning, not a block.

## Findings

Each finding carries the account of the resource it describes: the account of the provider
configuration the resource uses (`configuration` section of the plan JSON), falling back to
the account in the resource ARN, then the target `account_id`. Ownership-conflict checks,
restore scoping, the investigator's CloudTrail lookups and the UI group by that account.

## Onboarding

1. Once per organization, an administrator deploys the StackSet in
   `msp-platform/bootstrap/org/` from the management account (or a delegated administrator)
   to the organization or chosen OUs with auto-deployment on. It creates the member roles in
   every account and the state roles in accounts flagged as state accounts. Without
   Organizations, MSP shows a per-account CloudFormation quick-create link for the same template.
2. Discovery infers `account_id`, `state_account_id`, `state_region` and `provider_roles`
   accounts from CI role ARNs, provider `allowed_account_ids` / `assume_role`, backend role and
   region settings, and tfvars, and derives role ARNs from the standard names.
3. "Verify all" verifies every discovered root in parallel. A missing role maps to
   "Account <id> has no MSP role. Deploy the MSP StackSet to it" with the quick-create link.

## Work split

- **A. Central state**: `state_region`, `state_account_id`, `state_role_arn`,
  `state_apply_role_arn` through binding validation, runner `init` arguments, session
  policies, Terragrunt, compatibility rules, discovery hints and the binding form.
- **B. Multi-account roots**: `provider_roles`, generated provider override per phase,
  per-resource account on findings, account-aware ownership/restore checks and UI grouping.
- **C. Organization setup kit**: CloudFormation templates and StackSet module under
  `msp-platform/bootstrap/org/`, hub role `sts:AssumeRole` permissions, quick-create links,
  prerequisite checks, and AccessDenied-to-guidance error mapping.
- **D. Inference and Verify all** (after A): account inference, derived role ARNs and bulk verify.

### A implementation note: saved-plan backend credentials

Terraform 1.10 loads the backend configuration embedded in the saved plan during apply
(`Meta.BackendForLocalPlan`). Re-initializing with a writer `assume_role.role_arn` cannot
replace the reader ARN in that plan. A bound state role therefore uses the fixed MSP-owned
`msp-state` backend profile and runner-supplied `AWS_CONFIG_FILE=/source/.msp-state-config`.
The runner writes a non-secret AWS profile with `credential_source=Environment` and the
bound reader ARN for read commands, or the writer ARN for the saved-plan apply command;
it removes the file after each command. Repository profiles and backend role settings are
replaced in the projection. This uses the SDK's standard role chaining without changing
saved-plan bytes, and works with the older supported S3 backend versions as well.
### B implementation note: provider roles and saved plans

The runner writes two generated files into the projection root, never into the repository, so the PR gate's
diff and static checks never see them:

- `zzzz_msp_provider_roles.tf` declares one ephemeral role variable per assumed provider config and holds a
  base `provider` block for bound configs the repository does not declare.
- `zzzz_msp_bound_providers_override.tf` is a Terraform override file. It replaces the `assume_role` of
  each bound provider block the repository does declare. Terraform rejects an override block without a base
  block, which is why the variables live in the first file.

The role is an ephemeral input (`TF_VAR_msp_role_<hash>`), so Terraform never writes it into the saved plan.
The files are byte-identical in every phase. Each command passes the bound plan role, except the restore apply
step, which passes the bound apply role. This is the saved-plan answer for providers (item A used a fixed named
profile for the backend, which the plan embeds). It needs Terraform >= 1.10 or OpenTofu >= 1.11; older engines
refuse `provider_roles` instead of falling back to an identity that could change between plan and apply.

A provider bound to exactly the role the runner session already holds (the target's `plan_role_arn` and
`apply_role_arn`, which is the hub's `msp-ci-plan-readonly` and `msp-ci-apply` for a hub-account target)
gets no `assume_role` block. A role cannot assume itself and the hub roles trust only GitHub OIDC. The projection
strips the repository's `assume_role` for that provider and the provider uses the session. A binding that names
a hub role for a member-account session, or names the session role for only one phase, is refused with a
message, because the saved plan carries one configuration for both phases. Scoped session policies never allow
`sts:AssumeRole` on the session's own roles.

A repository provider that sets `assume_role` and has no `provider_roles` entry is refused rather than
guessed. A repository role that differs from the bound role is a compatibility warning.

Findings: `configuration.root_module` and `module_calls` give each resource address its provider config key
(Terraform 1.10 already resolves module-passed providers to the root key). The key maps to `provider_roles`.
The ARN account is the fallback for multi-account bindings only; single-account bindings keep the target account
and region, so their findings and binding hash do not change. The restore authorization lists the target account
and every `provider_roles` account. The ownership-conflict check compares account, region and state lineage of
every selected finding, not only the first.

### B review decisions

- **Reserved names.** `msp_role_*` variables carry bound provider roles. Variable files (including `terraform.tfvars` and
  `*.auto.tfvars`), `provider_variables`, `secret_vars` and root `variable` blocks may not use the prefix. Repository
  files may not use the `zzzz_msp_` prefix MSP gives its generated files, so a file can't pose as MSP's and skip the
  provider checks, in verify, scans or the PR gate.
- **Investigation.** Plan roles are never used to investigate, because they read state and secrets. The backend
  always assumes `<prefix>member-investigator` in the finding's own account, **including the account MSP runs
  in**. It is deployed with `bootstrap/org/readonly-role.json` (ReadOnlyAccess plus CloudTrail read; secrets,
  parameters, KMS decrypt and S3 object reads denied) and trusts only the hub backend role. If the role isn't
  there, the investigation fails with "Account <id> has no msp-member-investigator role MSP can assume". The hub's
  `msp-investigator-readonly` and `MSP_INVESTIGATOR_ROLE_ARN` remain only for findings without a real account ID
  (the offline demo). Enable the backend's permission to assume the role with `member_investigator_enabled` in infra.
- **Resource account.** The ARN fallback applies only when a resource's provider config can't be resolved, and only to
  accounts the binding knows. A resolved but unbound provider runs in the target account even when the resource points
  at another account.
- **member-apply** gets IAM writes only with a permissions boundary (see bootstrap/org/README.md).

### D implementation note: proposals and bulk verification

Discovery extracts account IDs from CI identities, provider account constraints and role ARNs,
Terraform input defaults and selected variable files. State account hints come from backend
roles and account IDs embedded in bucket names; backend regions remain separate state-region
hints. Conflicting account evidence remains visible as needs-input provenance. Repository roles
are never proposed as execution roles. Multi-account provider proposals carry standard role
names, while single-account roots omit the provider role map and same-account state roles.

Candidate roles use MSP_HUB_ACCOUNT_ID (falling back to the target account) and MSP_ROLE_PREFIX.
Derived fields carry `derived from standard role names` provenance. Approval still activates a
binding; inference and verification do not approve candidates.

`POST /api/onboarding/targets/verify-all` accepts `{ "repo": "owner/name" }` under the existing
onboarding authentication. It concurrently starts approved and failed targets through the
single-target verifier, returns each target's status, and leaves already-verifying targets
running under their existing verification nonce. The onboarding page polls those same targets
and displays existing mapped failures and account setup links alongside every row.
