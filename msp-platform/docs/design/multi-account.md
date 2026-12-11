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
