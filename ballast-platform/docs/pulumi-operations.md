# Pulumi target setup

Ballast onboards one Pulumi stack per target: a project directory plus a stack name.
Pulumi runs only on the central runner. This release supports S3 state backends
with AWS KMS (or runner-managed passphrase) secrets, and `nodejs` projects installed
with npm. Design reference: `design/engine-adapters.md` section 3.6.

## What runs where

| Step | Executes the Pulumi program? | Credentials |
|---|---|---|
| Drift scan: `pulumi refresh --preview-only --json` | No. Refresh reads providers from checkpointed state and never passes `--run-program`. | Plan role |
| Onboarding verification, restore verification | No (same refresh preview, plus `stack export`) | Plan role |
| Dependency install (`npm ci --ignore-scripts`) | No | None. No AWS or Pulumi variables, internal network to an allow-listed registry proxy only |
| Update IaC gate: `pulumi preview --refresh --json --diff` on base and head | Yes, in a read-only container | Plan role, egress through the proxy |
| Restore plan: `pulumi preview --refresh --save-plan` | Yes | Plan role |
| Restore apply preflight: `pulumi preview --refresh --json` (no `--save-plan`) | Yes | A separate read-only plan-role session obtained inside the adapter. The apply session is never given to this run |
| Restore apply: `pulumi up --plan --refresh` | Yes | Apply role, narrowed to the reviewed operations (see Apply session policy). Default-branch commit, after the runner verified the engineer's restore authorization against the gated plan. Pulumi restore also needs `BALLAST_ENABLE_PULUMI_RESTORE` |

The AI patcher is not enabled for Pulumi. Keep `pulumi` out of `BALLAST_PATCHER_ENABLED_ENGINES`.

## Binding (`engine_config`)

| Field | Required | Notes |
|---|---|---|
| `project_path` | yes | Must equal the target path (directory with `Pulumi.yaml`) |
| `project_name` | yes | `name:` in `Pulumi.yaml`. Needed to scope the state object `.pulumi/stacks/<project>/<stack>.json`. Design 5.4 lists the other fields; this one is added because the IAM scope depends on it |
| `stack_name` | yes | Matches `Pulumi.<stack>.yaml` |
| `backend_type` | yes | `s3`. `pulumi_cloud` is accepted as a value but rejected with a fix hint until supported |
| `backend_url` | yes | `s3://bucket[/prefix]?region=<bucket region>`. No endpoint, profile or credential options |
| `secrets_provider` | yes | `awskms://<key ARN, key ID or alias>?region=<r>` or `passphrase` |
| `kms_key_arn` | for alias/key-ID KMS | Decrypt is granted on this key only. Must be in the target account |
| `passphrase_secret_ref` | for `passphrase` | Secrets Manager ARN or SSM path under `BALLAST_APPROVED_SECRET_PREFIXES` |
| `pulumi_version` | yes | Exact `3.x.y`, at least 3.100.0. The runner image must report the same version |
| `runtime` | yes | `nodejs`. `python`, `go`, `dotnet`, `java` and `yaml` are rejected |
| `resource_types` | recommended | Pulumi tokens (`aws:ec2/instance:Instance`) used to build read permissions. Discovery pre-fills them from `aws.<module>.<Resource>` usage |

Not supported: `pulumi_token_secret_ref` and `allow_refresh_run_program` (rejected). Passphrase
secrets without `passphrase_secret_ref` are rejected.

## IAM

Plan role session policy (`session_policy(unit, "drift"|"preview"|"verify")`):

- `s3:GetObject` on the stack's state object and `.pulumi/meta.yaml` only; `s3:ListBucket` limited by prefix.
- `kms:Decrypt` and `kms:DescribeKey` on the secrets key only (none for passphrase).
- Read actions for `resource_types` plus any state types supplied by the caller. Secret values
  (`secretsmanager:GetSecretValue`, SSM parameters) are never granted.
- Explicit deny of S3 `GetObject` outside the state objects, and of S3 writes, `kms:Encrypt`,
  `kms:GenerateDataKey*` and `iam:PassRole`.

There is no generic apply policy. `session_policy(unit, "apply")` raises. See "Apply session policy" below.

Sessions must fit STS's 2048-character inline policy limit. Oversized policies fail closed. The apply
policy fails with a message that names its packed size and the limit.
The runner fetches a passphrase with its own session (`passphrase_session_policy`), never the
program container's session.

## Runner configuration (GitHub variables)

| Variable | Purpose |
|---|---|
| `BALLAST_PULUMI_IMAGE` | Digest-pinned image with the pinned Pulumi CLI, Node 20/npm and `/opt/ballast/npm-cache` for offline mode |
| `BALLAST_PULUMI_PLUGIN_DIR` | Absolute host path of pre-installed provider plugins (for example `resource-aws-v6.x`), mounted read-only |
| `BALLAST_PULUMI_REGISTRY_NETWORK`, `BALLAST_PULUMI_REGISTRY_PROXY` | Internal Docker network and npm registry proxy for the install stage |
| `BALLAST_PULUMI_EGRESS_NETWORK`, `BALLAST_PULUMI_EGRESS_PROXY` | Internal Docker network and proxy for credentialed containers |
| `BALLAST_SANDBOX_OFFLINE_ONLY` | `true` installs from the baked npm cache with `--network=none` |
| `BALLAST_PULUMI_APPROVED_VERSIONS` | Optional comma list that `pulumi_version` must be in |
| `BALLAST_PULUMI_RUNNER` | Optional self-hosted runner label with Docker and the networks above |
| `BALLAST_ENABLE_PULUMI_RESTORE` | `true` enables Restore AWS. Default `false` |

Both networks must be Docker `--internal`; the adapter checks this (see "Readiness checks"). The egress proxy must allow only
the hosts from `adapter.egress_allowlist(unit)`: `*.<region>.amazonaws.com`, `sts.<region>…`,
the state bucket host, `kms.<region>…` and the global IAM and Route 53 endpoints. The list is also
attached as the `ballast.egress-allow` container label. Ballast does not configure the proxy for you.

Credentialed containers get `--cap-drop=ALL`, `--read-only`, no-new-privileges, CPU, memory and
PID limits, a tmpfs `/tmp`, a read-only source mount, `AWS_EC2_METADATA_DISABLED=true`, and AWS keys
and the passphrase passed by variable name so values never appear on a command line.

## Readiness checks

`PulumiAdapter.check_egress_readiness()` (module function `ballast_adapters.pulumi.check_egress_readiness`)
verifies, before any credentialed container starts, that `BALLAST_PULUMI_EGRESS_NETWORK` names a Docker network
with `Internal=true` and that `BALLAST_PULUMI_EGRESS_PROXY` is a well-formed proxy URL. A missing variable, a
network that is not internal, and any failure to inspect the network (Docker missing, timeout) raise
`ValueError`. The runner should call it before it obtains target credentials. `_docker_runner` calls it again
on every run.

`BALLAST_SANDBOX_OFFLINE_ONLY=true` is the only way to skip the check, and only when neither egress variable is
set. The container then runs with `--network=none` and cannot reach AWS. If either egress variable is set, it is
still verified in offline mode.

The check proves the network is internal and the proxy is configured. It cannot prove that the proxy enforces
the allow-list or that no other container is attached to the network. Test those with flow tests on the runner.

## Restore AWS

Disabled by default. When `BALLAST_ENABLE_PULUMI_RESTORE=true`:

1. `preview(mode="restore")` writes `restore.plan.json` and returns a `ReviewedArtifact` bound to the plan
   SHA-256, the state checkpoint identity (backend and stack, manifest time, SHA-256 of the exported
   checkpoint), the `ChangeSet` signature (which covers every operation and every refresh drift entry) and the
   `apply_operations` that the apply session policy is built from. The preview fails if any operation has no
   permission mapping or the policy exceeds the STS limit, so an unmappable plan never reaches review.
2. `apply_reviewed` checks the plan hash, the stack checkpoint and the apply policy mapping. It then runs a
   non-writing `pulumi preview --refresh` under a read-only plan session and requires the same `ChangeSet`
   signature and the same operations as the review. Only then does it run
   `up --plan --refresh --skip-preview --yes` with the apply session. Any mismatch stops before `up`.
3. `verify` re-runs the refresh preview with `--expect-no-changes` and reports drift that remains.

### State writes during apply

Apply never runs `pulumi refresh --yes`. Previously it exported the raw checkpoint into the job output
directory, committed a stack-wide refresh, and only then checked and applied the plan. A failed check or update
left the refreshed state committed, and the raw checkpoint stayed on disk.

Now the refresh happens inside the one `up` session. The preflight signature includes every refresh drift
entry in the stack, so the refresh can record only drift that was reviewed and approved, not unrelated live
drift. No checkpoint is written to disk. The saved plan is copied into a private per-attempt temporary
directory (mode 0700) that is removed on success and failure. If `up` fails, `apply_reviewed` re-reads the
checkpoint and the error says whether it changed (`The Pulumi checkpoint changed before the failure, so the
update may be partial`) or not. A changed checkpoint means a refresh or earlier step was committed; run a fresh
drift scan before retrying. A race between the preflight and `up` could still record drift that appeared in
between. The saved plan limits what `up` may change, not what the refresh may record.

Whether this Pulumi version accepts `--refresh` together with `--plan`, and enforces the plan after the
refresh, is unverified against a live backend. If it refuses, apply fails closed and writes nothing.

### Apply session policy

The runner obtains the apply session from
`PulumiAdapter.apply_session_policy_from_receipt(unit, receipt_bytes, expected_sha256)`. Call it only after the engineer's restore authorization was verified and matched to the gated plan whose
bytes these are. It rebuilds the policy from the saved plan and
`apply_operations` inside the receipt, and rejects an expired receipt, a plan whose digest differs from the
receipt, and a malformed receipt.

The policy grants only:

- State and KMS: read and write for this stack's checkpoint (`<prefix>/stacks/<project>/<stack>.json*`),
  backups, history and locks, plus the secrets key.
- Read actions for the reviewed resource types, limited to the unit's region.
- `ec2:CreateTags` and `ec2:DeleteTags` on the exact ARN of each reviewed instance or security group, with
  `aws:TagKeys` limited to the reviewed keys and `aws:RequestTag/<key>` equal to the reviewed value.

Every step in the saved plan is checked. `same` and `read` steps need nothing. The `pulumi:pulumi:Stack`
component update needs nothing. Anything else is rejected, including create, delete, replace, updates to any
other resource type, updates that change anything other than `tags` or `tagsAll`, an unknown or mismatched
resource ID, and a plan step without a matching reviewed operation. **Pulumi restore therefore supports
in-place tag corrections on `aws:ec2/instance:Instance` and `aws:ec2/securityGroup:SecurityGroup` only.**
Earlier versions also allowed any update on the bound services (`<service>:*`), which let the program do
anything the apply role allowed. To support another resource type, add an entry that maps its reviewed
attributes to exact IAM actions and a known ARN. Do not widen an existing entry.

The program still runs inside the apply container, so it can make direct AWS calls. The session policy confines
those calls to the reviewed resources and actions. The effective permissions are the intersection with the apply
role, and the apply role must itself be least-privilege.

The preflight preview calls `assume_plan_session`, which needs GitHub Actions OIDC variables and the plan role
in the apply job.

Plans are validated per batch, so a mid-run mismatch can stop after earlier batches applied.
Resources whose values are unknown until apply make the plan non-applyable, so restore is blocked.
Targeted restore passes `--target <urn>` for URNs belonging to this stack and project only.
Keep Pulumi CLI versions pinned: `--plan` has had upstream regressions.

## Limits

- Only the supplied tree is inspected for blast radius. Relative imports from the program entry are
  followed; dynamic `require`/`import` is reported as an opaque dependency and blocks the PR.
- Bot PRs cannot change `Pulumi.yaml`, `package.json`, the lockfile, the stack's secrets provider or
  encryption salt, and cannot add `ignoreChanges`, `retainOnDelete`, `protect: false`, process spawning,
  direct network or SDK calls, `process.env` reads or dynamic providers.
- Stack config keys that replace credentials or endpoints (`aws:accessKey`, `aws:assumeRole*`,
  `aws:endpoints`, …) block the unit.
- Secret values appear as `[secret]` in previews, so a secret-only change is visible only through the
  plan hash and checkpoint digest.
- Attribute adoption is unsupported.
- Pulumi Cloud, Python, Go, .NET, Java and YAML projects, and cross-account KMS keys are not supported.
- JSON shapes and the exact S3 keys the CLI reads follow Pulumi 3.1xx behavior as documented. Verify them
  against your pinned version before enabling restore.
