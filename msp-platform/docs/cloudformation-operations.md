# CloudFormation, SAM and CDK target setup

Bind one existing stack per target: account, region, stack name, template path
(or CDK app directory), and preferably the exact stack ARN. The runner resolves
the ARN and rejects a changed stack identity, status, template or parameter
snapshot between review and apply. Non-Terraform targets use the central runner.

## IAM roles

Create separate plan and apply roles in the target account. Trust the central
GitHub Actions OIDC identity with the approved repository and environment subject;
the apply job uses the human-approved `sandbox` environment. Add the roles to
MSP's approved plan/apply role configuration.

The plan role needs, on the bound stack ARN:

- `cloudformation:DescribeStacks`, `GetTemplate`, `ListStackResources`,
  `DetectStackDrift`, `DescribeStackResourceDrifts`, `CreateChangeSet`,
  `DescribeChangeSet`, and `DeleteChangeSet`.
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
Its session policy limits change set names to `msp-restore-*`. It does not grant
direct resource mutation or `iam:PassRole`.

For restore, the stack must already have a deployed CloudFormation service role,
bound as `engine_config.stack_role_arn`, distinct from the MSP roles. Trust
`cloudformation.amazonaws.com` and give this service role only the resource
mutation permissions needed by that stack. MSP never changes or passes this role.
Plan sessions explicitly deny stack create/update/delete, rollback, stack-policy
changes, ExecuteChangeSet, and PassRole. Session policies intersect with role
policies; they cannot supply permissions missing from the roles.

The central report role separately needs private S3 report/receipt storage and
the existing operation-record permissions; target roles need no Terraform state
bucket access.

## CDK runner

Only locked npm projects on Node.js 20 are currently implemented. Other runtime
bindings report unsupported compatibility. Configure `MSP_CDK_NODE20_IMAGE` as a
digest-pinned image and preload it on the runner: Docker uses `--pull=never`.
Set `MSP_CDK_RUNNER` to a runner with Docker and that image.

Use either `MSP_SANDBOX_OFFLINE_ONLY=true` with a baked `/opt/msp/npm-cache`, or
configure `MSP_CDK_REGISTRY_NETWORK` and `MSP_CDK_REGISTRY_PROXY`. The Docker
network must be internal and connected only to the allow-listed registry proxy;
the operator must enforce the proxy's upstream allow-list. Install uses pinned
tarballs with SHA-512 integrity and `npm ci --ignore-scripts`. Synthesis always
uses `--network=none`, `env -i`, no AWS environment or credential mounts, and
`cdk synth --no-lookups`. All required lookups must be cached in `cdk.context.json`.

## Boundaries

Restore only supports whole-stack, fully checked drift, using `REVERT_DRIFT`.
Partial selection, ignored properties, conditional replacement, nested-stack
restore and incomplete drift coverage block. SAM local builds and asset
publishing are unsupported; publish assets outside MSP and retain their inputs.
CFN/SAM/CDK attribute adoption and import workflows are not implemented.

Reviewed change sets expire in MSP after 24 hours. Failed previews and rejected
reviews are deleted immediately; abandoned successful reviews must be deleted
by an operator or external sweeper (no scheduled sweeper is included).
Tests use fake AWS responses and captured Docker commands; production use still
requires an AWS integration run and a live isolated CDK synthesis run.
