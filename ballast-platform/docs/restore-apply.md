# Repository restore apply

Restore uses verified central targets. Onboard and verify older targets with the central runner before requesting a restore. Retire external restore workflows that still have deployment privileges.

Restore AWS has one human checkpoint: the engineer selects **Restore AWS** in Ballast. The selection is the authorization. After it, Ballast plans, runs the deterministic policy gate, applies and verifies without another approval. There is no post-plan receipt, no apply review screen and no GitHub environment reviewer.

## How the selection authorizes the apply

1. The engineer signs in to Ballast and selects **Restore AWS** for one or more findings. Only a signed-in session can do this. The agent token and a plain API bearer token are refused: a bearer token without a session still starts a plan, but Ballast issues no authorization and the workflow cannot apply.
2. The backend writes the authorization document to `restore-authorizations/<correlation_id>.json` in the approvals bucket (`BALLAST_DRIFT_REPORT_BUCKET`). The write is create-only (`If-None-Match: *`) and server-side encrypted. It is the same trust model as the PR approval records: only the backend role can write the prefix, and the runner can only read it. There is no shared secret. The backend dispatches `ballast-restore.yml` with two inputs for the authorization: the correlation ID and the document's SHA-256 (`authorization_sha256`). The document binds the selecting engineer (`decided_by`), the finding fingerprint(s), the exact resource addresses, the drift hash, the commit, the target and binding identity (a digest of the dispatched target JSON, which carries the reviewed identity), the state lineage and serial, the engine, the correlation ID and the targeted flag. It expires after two hours.
3. Before the runner checks out or plans anything, the plan job assumes the central plan role with a session policy limited to that one object, fetches the document, requires its SHA-256 to equal the dispatch input, and requires the expiry, the correlation ID, the target digest, the commit, the state lineage and serial and the addresses to match the dispatch. Any fetch error, a missing object or a mismatch fails the run. The credentials of this fetch never enter the job environment, so the candidate checkout and dependency preparation still run without AWS credentials.
4. The plan job plans and runs the policy gate. The apply job downloads the reviewed plan and, before it assumes any apply credential, fetches and hashes the document again and checks the gated plan against it: it may only change authorized addresses (it may leave an already restored address unchanged), its drift hash must equal the authorized one, its state lineage and serial must equal the authorized ones, and the downloaded plan file must match its recorded digest. The gate rejects deletes, replacements and operations outside the selected addresses. An observed missing resource can be re-created when its address is selected.
5. The apply role receives an operation-scoped session policy where provided by the adapter. When an HCL operation has no mapping, the runner reports a warning and uses the bound apply role's permissions for that run. Apply, then post-apply verification, run without another step.

If the engineer's authorization is missing, tampered with, expired or bound to something else, the run stops and nothing is applied. The engineer selects **Restore AWS** again. A new selection writes a new authorization under a new correlation ID. An old one cannot be reused for a different plan, commit or state, and it cannot be overwritten.

## Who can write the authorization

| Principal | `approvals/*` and `restore-authorizations/*` |
| --- | --- |
| Ballast backend role (`platform_task`, plus any role in `approval_writer_principal_arns`) | `s3:PutObject` with `If-None-Match: *` (write-once). No delete. |
| Hub plan role (`bootstrap/org/roles.json`) | `s3:GetObject` only. |
| Everyone else | Denied by the bucket policy. |

The drift report bucket policy (`infra/drift-reports.tf`) denies `s3:PutObject`, `s3:PutObjectAcl` and `s3:PutObjectVersionAcl` on both prefixes to every principal whose `aws:PrincipalArn` is not in the writer allow-list: the platform task role plus the `approval_writer_principal_arns` variable of the `infra/` stack. A second statement denies `s3:DeleteObject` and `s3:DeleteObjectVersion` on both prefixes to everyone except the platform role that runs the destroy workflow (`ballast-ci-terraform`). Deleting a record cannot authorize anything; it only makes the gate or the restore stop. The backend role can never delete records. Records also expire through a 14 day lifecycle rule. Whoever can change the bucket policy (`s3:PutBucketPolicy`, held by the infrastructure deploy role) can change these rules, so protect that role like the backend role.

## Provision the worker

1. Set `BALLAST_DRIFT_REPORT_BUCKET` consistently on the backend and the worker. Deploy the `infra/` stack so the backend role can write `restore-authorizations/*` and the bucket policy is in place. If the backend runs outside ECS (local, Docker Compose, another account), list its IAM **role** ARN in `approval_writer_principal_arns` and give that role `s3:PutObject` with `s3:if-none-match: *` on `approvals/*` and `restore-authorizations/*`. Apply `infra/` so the hub plan role can read both prefixes. Without an approvals bucket the backend still prepares a plan but writes no authorization, so restore stops after the plan.
2. Dispatch Restore from the repository default branch. Apply declares no GitHub environment, so its OIDC subject is `repo:OWNER/REPO:ref:refs/heads/BRANCH`, matching the repository pipeline's existing apply-role trust (or its configured ID subject form). No additional trust edit or environment approval is needed. Keep `ballast-onboarding` on read-only jobs. Set restore apply variables, including `BALLAST_ENABLE_RESTORE`, at repository scope.
3. Set the worker's dedicated central plan role in the `AWS_CI_PLAN_ROLE_ARN` Actions variable. Give that role access to read and store reviewed objects under `restore-plans/`. The platform infra module grants `s3:GetObject` on `restore-plans/*`, `approvals/*` and `restore-authorizations/*` in the drift report bucket. The workflow narrows each session to one prefix or object. The target apply role needs permissions for the exact workspace state and its configured lock and approved AWS write actions. The workflow intersects those permissions with a session policy. AWS STS limits an inline session policy to 2,048 characters. Plan, drift and verify use the target read-only role by default. The authorization fetch keeps its exact-object policy independently of the plan setting.
4. `BALLAST_ENABLE_RESTORE` is an operator kill switch. Leave the worker Actions variable unset (or `true`) and restore apply is enabled whenever a valid authorization exists. Set it to `false`, `0`, `no`, `off` or `disabled` to stop all restore applies at once: the workflow still plans and gates but does not apply. Pulumi restore stays behind its own engine switch, `BALLAST_ENABLE_PULUMI_RESTORE`.

### Destroying the platform

The destroy workflow (`destroy-platform-infra.yml`) empties the whole drift report bucket, including `approvals/*` and `restore-authorizations/*`, and then destroys the platform stack, so nothing keeps costing money. Only the destroy roles may delete those two prefixes; no CI role may write them.

### Migrating from the shared secret

`BALLAST_RESTORE_RECEIPT_KEY` is gone. Remove it from the backend secret configuration and delete the worker repository secret. The backend ignores a leftover value. A dispatch that still carries the old `authorization` input is not accepted by the new workflow, so deploy the backend and the worker workflow together. In-flight restores started before the change stop after the plan.

Check `GET /api/onboarding/prerequisites`. `restore_apply_ready` requires an approvals bucket that the backend can write the authorization prefix of (the check writes one create-only marker object, `restore-authorizations/_write-check.json`), a distinct agent token, the dedicated plan role Actions variable, and a kill switch that is not engaged. Each capability is reported as its own check. The backend needs GitHub Actions read access to inspect the worker.

## Restore a finding

1. Sync a fresh central drift scan. For CloudFormation, SAM, and CDK, select all drifted resources in the stack.
2. Select **Restore AWS** in Ballast while signed in. The status in Ballast follows the linked GitHub Actions run: planning, gating, applying, verifying, then done or failed. The gated plan is visible in the run summary if you want to look. Nothing waits for you.
3. A failed gate, a changed state or a failed verify leaves the finding open and shows the failing step. Fix the cause, sync a fresh scan and select again.

OpenTofu bindings that pin a KMS key or passphrase require a pinned state method and a pinned plan method, each with `enforced = true`. The compatibility report checks them separately. The runner checks the saved plan's encrypted format before upload. [OpenTofu encrypted plan implementation](https://github.com/opentofu/opentofu/blob/main/internal/encryption/plan.go)

The restore dispatch and authorization document bind the reviewed target ID, binding hash, engine, workspace or stack, state locator, and state identity. If a binding or state has changed, sync a fresh central scan and select again. Requests created before this identity was recorded require a fresh scan and a new restore.

Post-apply verification checks the selected resources for drift and pending operations, including imports, moves, and forgets. Output changes block verification across the workspace or stack. CloudFormation, SAM, and CDK also require the rest of the stack to be clean.
