# CloudFormation, SAM and CDK target setup

Bind one existing stack per target: account, region, stack name, template path
(or CDK app directory), and preferably the exact stack ARN. The runner resolves
the ARN and rejects a changed stack identity, status, template or parameter
snapshot between review and apply. Non-Terraform targets use the central runner.

## IAM roles

Create separate plan and apply roles in the target account. Trust the onboarded repository GitHub Actions OIDC identity. Read-only jobs use
`ballast-onboarding`; restore apply uses no environment and the default-branch subject
already trusted by the repository deploy role. The engineer's Restore AWS selection
in Ballast is the authorization. Add the roles to
Ballast's approved plan/apply role configuration.

The plan role needs, on the bound stack ARN:

- `cloudformation:DescribeStacks`, `GetTemplate`, `ListStackResources`,
  `DetectStackDrift`, `DetectStackResourceDrift`, `DescribeStackResourceDrifts`,
  `CreateChangeSet`, `DescribeChangeSet`, and `DeleteChangeSet`.
- `cloudformation:DescribeStackDriftDetectionStatus` on `*` (this polling API
  has no resource-level permission).
- Read-only service actions for the stack's resource types. The adapter's
  `session_policy()` emits the supported map; declare `engine_config.resource_types`
  so drift/restore sessions include the necessary reads. Unknown types need
  explicit implementation of their read permissions before use.
- For SAM, `CreateChangeSet` on the regional AWS transform ARN
  `arn:aws:cloudformation:REGION:aws:transform/Serverless-2016-10-31`;
  LanguageExtensions similarly uses `transform/LanguageExtensions`. Use the
  partition appropriate to the region.

The apply role needs the same stack observation and service read actions, plus
`cloudformation:DescribeChangeSet` and `ExecuteChangeSet` on the bound stack.
Its session policy limits change set names to `ballast-restore-*`. It does not grant
direct resource mutation or `iam:PassRole`.

For restore, the stack must already have a deployed CloudFormation service role,
bound as `engine_config.stack_role_arn`, distinct from the Ballast roles. Trust
`cloudformation.amazonaws.com` and give this service role only the resource
mutation permissions needed by that stack. Ballast never changes or passes this role.
Plan sessions explicitly deny stack create/update/delete, rollback, stack-policy
changes, ExecuteChangeSet, and PassRole. Session policies intersect with role
policies; they cannot supply permissions missing from the roles.

The central report role separately needs private S3 report/receipt storage and
the existing operation-record permissions; target roles need no Terraform state
bucket access.

## CDK runner

Only locked npm projects on Node.js 20 are currently implemented. Other runtime
bindings report unsupported compatibility. Configure `BALLAST_CDK_NODE20_IMAGE` as a
digest-pinned image and preload it on the runner: Docker uses `--pull=never`.
Set `BALLAST_CDK_RUNNER` to a runner with Docker and that image.

Use either `BALLAST_SANDBOX_OFFLINE_ONLY=true` with a baked `/opt/ballast/npm-cache`, or
configure `BALLAST_CDK_REGISTRY_NETWORK` and `BALLAST_CDK_REGISTRY_PROXY`. The Docker
network must be internal and connected only to the allow-listed registry proxy;
the operator must enforce the proxy's upstream allow-list. Install uses pinned
tarballs with SHA-512 integrity and `npm ci --ignore-scripts`. Synthesis always
uses `--network=none`, `env -i`, no AWS environment or credential mounts, and
`cdk synth --no-lookups`. All required lookups must be cached in `cdk.context.json`.

## CDK consumers

A CDK app is Node code that can read any tracked file, import code owned by another app, and follow workspace
links. Ownership by directory therefore does not say which apps a change affects. For a change to any path
other than ignored directories (`node_modules`, `cdk.out`, `.git` and similar), `CdkAdapter.consumers()`
returns every registered CDK app as a candidate with the reason `CDK_ASSEMBLY_COMPARE_REASON`.
`resolve_blast_radius` then synthesizes each candidate on the base and head revisions and keeps only the stacks
whose templates differ. Documentation-only paths are no longer exempt.

- The comparison callback returns `(app path, stack key)` pairs, so two apps that define the same stack name in the
  same account and region are matched separately. A bare stack key is still accepted from older callbacks and
  matches every candidate with that key.
- If the callback is missing, or any app cannot be synthesized or compared at either revision, every candidate
  is a consumer and the result carries an opaque dependency that blocks the PR.
- A CDK app that is detected in the tree (or whose `cdk.json` is deleted in the PR) but not onboarded is
  reported as an unregistered consumer for every change, even if none of its files changed, because its imports
  cannot be ruled out. Onboard it or remove it.
- A changed stack that no registered unit covers is reported as unregistered with its app.

The cost is two synthesis runs per registered app on any PR in a repository that has CDK targets.

## Boundaries

Restore only supports whole-stack, fully checked drift, using `REVERT_DRIFT`.
Partial selection, ignored properties, conditional replacement, nested-stack
restore and incomplete drift coverage block. SAM local builds and asset
publishing are unsupported; publish assets outside Ballast and retain their inputs.
CFN/SAM/CDK attribute adoption and import workflows are not implemented.

Reviewed change sets expire in Ballast after 24 hours. Failed previews and rejected
reviews are deleted immediately; abandoned successful reviews must be deleted
by an operator or external sweeper (no scheduled sweeper is included).
Tests use fake AWS responses and captured Docker commands; production use still
requires an AWS integration run and a live isolated CDK synthesis run.
