# Pulumi target setup

MSP onboards one Pulumi stack per target: a project directory plus a stack name.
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
| Restore apply: `pulumi refresh --yes` then `pulumi up --plan` | `up` only | Apply role, default-branch commit after human approval |

The AI patcher is not enabled for Pulumi. Keep `pulumi` out of `MSP_PATCHER_ENABLED_ENGINES`.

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
| `passphrase_secret_ref` | for `passphrase` | Secrets Manager ARN or SSM path under `MSP_APPROVED_SECRET_PREFIXES` |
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

Apply role session policy adds state writes (stack JSON, backups, history, locks), KMS encrypt, and
`<service>:*` for the services of the bound types. Deny covers `role/msp-*`. The apply role itself
still needs to be least-privilege; a session policy can only narrow it.

Sessions must fit STS's 2048-character inline policy limit. Oversized policies fail closed.
The runner fetches a passphrase with its own session (`passphrase_session_policy`), never the
program container's session.

## Runner configuration (GitHub variables)

| Variable | Purpose |
|---|---|
| `MSP_PULUMI_IMAGE` | Digest-pinned image with the pinned Pulumi CLI, Node 20/npm and `/opt/msp/npm-cache` for offline mode |
| `MSP_PULUMI_PLUGIN_DIR` | Absolute host path of pre-installed provider plugins (for example `resource-aws-v6.x`), mounted read-only |
| `MSP_PULUMI_REGISTRY_NETWORK`, `MSP_PULUMI_REGISTRY_PROXY` | Internal Docker network and npm registry proxy for the install stage |
| `MSP_PULUMI_EGRESS_NETWORK`, `MSP_PULUMI_EGRESS_PROXY` | Internal Docker network and proxy for credentialed containers |
| `MSP_SANDBOX_OFFLINE_ONLY` | `true` installs from the baked npm cache with `--network=none` |
| `MSP_PULUMI_APPROVED_VERSIONS` | Optional comma list that `pulumi_version` must be in |
| `MSP_PULUMI_RUNNER` | Optional self-hosted runner label with Docker and the networks above |
| `MSP_ENABLE_PULUMI_RESTORE` | `true` enables Restore AWS. Default `false` |

Both networks must be Docker `--internal`; the adapter checks this. The egress proxy must allow only
the hosts from `adapter.egress_allowlist(unit)`: `*.<region>.amazonaws.com`, `sts.<region>…`,
the state bucket host, `kms.<region>…` and the global IAM and Route 53 endpoints. The list is also
attached as the `msp.egress-allow` container label. MSP does not configure the proxy for you.

Credentialed containers get `--cap-drop=ALL`, `--read-only`, no-new-privileges, CPU, memory and
PID limits, a tmpfs `/tmp`, a read-only source mount, `AWS_EC2_METADATA_DISABLED=true`, and AWS keys
and the passphrase passed by variable name so values never appear on a command line.

## Restore AWS

Disabled by default. When `MSP_ENABLE_PULUMI_RESTORE=true`:

1. `preview(mode="restore")` writes `restore.plan.json` and returns a `ReviewedArtifact` bound to the plan
   SHA-256, the state checkpoint identity (backend and stack, manifest time, SHA-256 of the exported
   checkpoint), the `ChangeSet` signature, and per-resource digests of the refreshed state.
2. `apply_reviewed` verifies the plan hash and checkpoint, re-previews and compares the signature, writes
   `pre-apply-checkpoint.json` to the job output directory, runs `refresh --yes`, checks the refreshed
   resources against the reviewed digests, then runs `up --plan`. Any mismatch stops before `up`.
3. `verify` re-runs the refresh preview with `--expect-no-changes` and reports drift that remains.

Pulumi does not allow `--refresh` with `--plan`, so the refresh and the plan run as separate steps.
A failure after `refresh --yes` leaves the refreshed state in the backend; use the checkpoint backup.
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
