# Terragrunt operations (Phase 7)

The Terragrunt adapter (`ballast_adapters/terragrunt.py`) onboards one **leaf `terragrunt.hcl` unit** per target, 1:1 with one
Terraform/OpenTofu state object. It runs only on the central runner and composes the Terraform/OpenTofu adapter
(`HclPlanAdapter`) instead of re-implementing planning, applying or the HCL trust rules.

Terragrunt CLI reference used (the docs moved to `docs.terragrunt.com`):
[render](https://docs.terragrunt.com/reference/cli/commands/render),
[run](https://docs.terragrunt.com/reference/cli/commands/run),
[dag graph](https://docs.terragrunt.com/reference/cli/commands/dag/graph),
[CLI redesign](https://docs.terragrunt.com/migrate/cli-redesign/).

## How a unit is validated and executed

| Stage | Credentials | What runs | Output |
|---|---|---|---|
| 1. Static scan | none | Python parses `terragrunt.hcl` and every file reached through `include`, `read_terragrunt_config`, `find_in_parent_folders` | findings (hard blocks below) |
| 2. Render | none, `--network=none` | `terragrunt render --format json` for the unit and each upstream unit | rendered structure, inputs, upstream state keys |
| 3. Materialise | none, network for `terraform.source` only | `terragrunt run --download-dir ... -- init -backend=false` | Terraform directory (source plus `generate` files) |
| 4. Terraform validation | none | `HclPlanAdapter.prepare()` on a link-free copy of that directory | projection, provider/module/assume_role/secret rules, one S3 backend that matches the binding |
| 5. Resolve (units with `dependency`) | scoped session: S3 `GetObject` on the unit state and the exact `dependency_state_keys` | `terragrunt render --format json --dependency-fetch-output-from-state` | real upstream outputs as inputs. Upstream units are never run |
| 6. Plan / apply / verify | scoped sessions as for Terraform/OpenTofu | `HclPlanAdapter` on the rendered root with `terraform`/`tofu` | `ChangeSet`, saved plan |

Terragrunt never plans or applies. It renders (stages 2, 3, 5). The saved `.tfplan` is bound exactly as for Terraform:
SHA-256, state lineage and serial, fresh-plan signature, dependency and secret version digests.

### Rendered config digest

`rendered_config_sha256` is the SHA-256 of the rendered structure (everything except `inputs` and upstream outputs), the
resolved inputs and the hash of every projected file. It is stored in `StateSnapshot.state_digest` (so it feeds the
operation revision), in `ReviewedArtifact.metadata`, and, for Restore AWS, in the `rendered_sha` job output. At apply
the job re-renders from a fresh checkout and refuses to apply when the digest differs. A change to an upstream output,
an included file, the source module or the generated files therefore requires a new review.

## Binding fields

Common fields are the same as every engine. `engine_config` for Terragrunt:

| Field | Required | Meaning |
|---|---|---|
| `underlying_engine` | yes | `opentofu` (>= 1.7.0) or `terraform` (>= 1.5.0) |
| `underlying_version` | yes | exact `x.y.z` |
| `terragrunt_version` | yes | exact `x.y.z`, >= 0.88.0 (redesigned CLI) |
| `state_bucket`, `state_key` | yes | the unit's resolved state object; must equal the rendered backend |
| `dependency_state_keys[]` | if the unit has `dependency` blocks | exact upstream state objects (`key`, `s3://bucket/key` or `{bucket,key}`); each becomes an exact S3 `GetObject` in the session policy |
| `allowed_assume_roles[]` | no | provider `assume_role` allow-list (same rules as Terraform) |
| `secret_var_refs{}` | no | `{"var": "ssm:/path"}` or `{"var": "secretsmanager:<arn>"}`, checked against `BALLAST_APPROVED_SECRET_PREFIXES` |
| `stack_generated` | no | reserved. Accepted, but execution is refused (see limits) |
| `encryption_kms_key_arn`, `encryption_passphrase_secret_ref` | no, `opentofu` only | the same OpenTofu encryption pins as the standalone OpenTofu adapter. They are passed to the inner unit, so the rendered module must contain exactly one enforced state and plan `encryption` block that uses them, and the saved plan must be an encrypted envelope. Rejected when `underlying_engine` is `terraform` |
| `allowed_regions[]`, `allowed_assume_role_accounts[]`, `provider_variables{}` | no | passed to the HCL rules for multi-region and cross-account providers |

## Hard blocks

Reported at onboarding by `compatibility()` and enforced again by `prepare()`:

- `run_cmd()`, `sops_decrypt_file()`, every `get_aws_*()` function, and `get_env()` for names outside `BALLAST_TERRAGRUNT_ALLOWED_ENV`.
- `before_hook`, `after_hook`, `error_hook`, `extra_arguments`, `engine` blocks, `download_dir`, a `terraform_binary` other than the bound engine.
- `generate` and `remote_state.generate` paths other than `backend.tf`, `provider.tf`, `providers.tf`, `versions.tf`, `terraform.tf` (extend with `BALLAST_TERRAGRUNT_GENERATE_PATTERNS`, comma-separated globs; always a plain `*.tf` name, never an override file). The generated content then has to pass the Terraform rules (providers, `assume_role` allow-list, backend match).
- Remote `terraform.source` that is not `git::https://host/org/repo.git//sub?ref=<40-hex commit>` or `tfr://...?version=<exact>`, or that is outside `BALLAST_APPROVED_MODULE_SOURCES`. Tags, branches and ranges are "unpinned".
- `iam_role` that is not the unit's plan/apply role or an `allowed_assume_roles` entry.
- `dependency` whose upstream state key is not in `dependency_state_keys` (checked statically where the key is literal, and always on the rendered upstream unit). Broken or dynamic `config_path`, `include` and `read_terragrunt_config` paths fail closed.
- `mock_outputs` for **Restore AWS**: allowed for drift and update PRs (compatibility shows a warning), blocked at restore prepare and again at preview/apply. Restore also requires real upstream outputs from the resolved render.
- JSON configs (`terragrunt.hcl.json`), unknown top-level blocks, `terragrunt.stack.hcl` without a committed unit.

## Operator setup

1. Build or choose a Terragrunt image that also contains the `tofu`/`terraform` binary at `underlying_version`, and pin it by digest. Set the repository variable
   `BALLAST_TERRAGRUNT_IMAGE=<repository>[:tag]@sha256:<digest>`. A tag without a digest is refused. The runner invokes it with `--entrypoint terragrunt`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, and `--network=none` for every render that does not download a source.
2. Set `BALLAST_APPROVED_MODULE_SOURCES` (hosts/orgs for remote `terraform.source` and modules) and, for `secret_var_refs`, `BALLAST_APPROVED_SECRET_PREFIXES`.
3. Optional repository variables: `BALLAST_TERRAGRUNT_ALLOWED_ENV`, `BALLAST_TERRAGRUNT_GENERATE_PATTERNS`. `BALLAST_OPENTOFU_IMAGE` is still required for OpenTofu units.
4. Onboard units from discovery. The binding form shows the fields above. Fill `dependency_state_keys` from the upstream units' resolved state keys (render them with `terragrunt render` locally if unsure).
5. The workflows `ballast-verify.yml`, `ballast-drift.yml` and `ballast-restore.yml` already accept `engine=terragrunt` and now export the Terragrunt variables.

## Dependency render session and network

The credentialed `terragrunt render --dependency-fetch-output-from-state` is the only Terragrunt command that
receives AWS credentials. It gets its own session, never the ordinary plan session:

- The adapter calls `assume_plan_session` with a policy of `s3:GetObject` on exactly the upstream state objects
  that the credential-free prepare step rendered and matched against `dependency_state_keys`. It fails if there
  is no such evidence. The policy is limited to 2048 characters. It has no KMS access, so an upstream state
  bucket encrypted with SSE-KMS needs a bucket policy that lets the plan role read it, or the render fails.
- The container mounts the projection read-only, uses `--read-only`, `--cap-drop=ALL`, a tmpfs `/tmp` and
  `TG_DOWNLOAD_DIR=/tmp/tg-download`, passes the key names (not values) on the command line, and sets the proxy
  variables. Only a `render` with `--dependency-fetch-output-from-state` is accepted when credentials are present.
  Failure output is replaced with a fixed message.
- It runs on `BALLAST_TERRAGRUNT_EGRESS_NETWORK` with `BALLAST_TERRAGRUNT_EGRESS_PROXY`. `TerragruntAdapter.check_egress_readiness()`
  verifies that the network is Docker `--internal`, that the proxy is a well-formed URL, and that Docker can be
  inspected. Anything else raises `ValueError`. `BALLAST_SANDBOX_OFFLINE_ONLY=true` skips the check only when neither
  egress variable is set (the container then has no network and cannot read state). If either is set, it is
  still verified. The runner should call the method before it obtains credentials.

The check proves the network is internal and the proxy is configured. It does not prove the proxy enforces an
allow-list. Test forbidden destinations, unexpected peers and access to other state objects on the runner.

## Restore authorization

The unit directory (`live/prod/app`) is not necessarily the module root. Terragrunt renders the unit into a
downloaded module, so the S3 backend, the saved plan and the encryption block live under `inner_root`. The runner
must not search the outer unit directory. Call:

```python
root, inner_target = adapter.restore_authorization_context(unit, projection)
```

`projection` is the prepared projection directory (`ballast-restore-apply-projection` in the restore workflow).
The method re-checks that the preparation belongs to this unit and underlying engine and that the projection
files still match the prepared manifest, then returns the real module root `Path` and the inner target dict
(engine `opentofu` or `terraform`, `root` set to the module root, the encryption pins when present). Use both
for everything that authorizes a restore:

- `build_apply_session_policy(inner_target, review["operations"], backend=restore_backend_config(root))`
- `check_saved_plan_encryption(saved_plan, inner_target)` before upload, and again before apply. With the outer
  `terragrunt` target the check is skipped, which is how an unencrypted plan used to pass.

The adapter itself still compares the rendered config SHA before the inner apply. The runner should add that
SHA (`rendered_sha`) to the reviewed plan manifest next to the dependency and secret-version digests.

## Consumers (Phase 4 input)

`TerragruntAdapter.consumers()` maps changed paths to leaf units through include, `read_terragrunt_config`, local `terraform.source`
modules (including transitive `module` sources), the unit's own directory, and `dependency`/`dependencies` edges (dependents of a
changed unit are included). Both base and head trees are read, so deleted shared files still map to their consumers. Dynamic
paths, unresolved includes and broken dependencies are returned as `opaque_dependencies`. Set `adapter.dag_graph` to the DOT text
of a zero-credential `terragrunt dag graph` run to cross-check the static graph; any difference is reported as opaque.

## Limits and failure modes

- Units generated by `terragrunt stack generate` (`stack_generated=true`) are accepted by `validate_binding()` but refused at `prepare()`. Commit or generate the units and onboard each unit directory.
- Restore AWS requires the reviewed commit to be the checked-out commit (no approved-revision re-plan).
- Update-IaC PRs: `central_runner.py pr-prepare` supports one registered unit per run and blocks when the change reaches an unregistered unit or an opaque dependency. The fan-out matrix across all affected units belongs to Phase 4 and is not part of this phase. `ballast-pr-check.yml` was not touched, so it does not export `BALLAST_TERRAGRUNT_IMAGE` yet.
- Units without `terraform.source` run Terraform in the unit directory; relative `module` sources that leave that directory are rejected by the projection rules.
- The render JSON shape is read defensively (`terraform.source`, `remote_state`, `generate`, `dependency`, `inputs`, `iam_role`). Check it against your pinned Terragrunt version before the first production run, because the fakes in the test suite encode the documented shape, not captured output.
- `--dependency-fetch-output-from-state` supports the S3 backend only, which matches the S3-only state support.
