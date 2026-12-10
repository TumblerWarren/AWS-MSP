# Central restore apply

Restore uses verified central targets. Onboard and verify older targets with the central runner before requesting a restore. Retire external restore workflows that still have deployment privileges.

Restore AWS has one human checkpoint: the engineer selects **Restore AWS** in MSP. The selection is the authorization. After it, MSP plans, runs the deterministic policy gate, applies and verifies without another approval. There is no post-plan receipt, no apply review screen and no GitHub environment reviewer.

## How the selection authorizes the apply

1. The engineer signs in to MSP and selects **Restore AWS** for one or more findings. Only a signed-in session can do this. The agent token and a plain API bearer token are refused: a bearer token without a session still starts a plan, but MSP issues no authorization and the workflow cannot apply.
2. The backend signs a restore authorization (HMAC-SHA256, key `MSP_RESTORE_RECEIPT_KEY`) and passes it to `central-restore.yml` as the `authorization` dispatch input. It binds the selecting engineer, the finding fingerprint(s), the exact resource addresses, the drift hash, the commit, the target and binding identity (a digest of the dispatched target JSON, which carries the reviewed identity), the state lineage and serial, the engine, the correlation ID and the targeted flag. It expires after two hours.
3. Before the runner checks out or plans anything, the plan job verifies the signature, the expiry and that every dispatch input matches the signed values. A mismatch fails the run.
4. The plan job plans and runs the policy gate. The apply job downloads the reviewed plan and, before it assumes any apply credential, verifies the authorization again and checks the gated plan against it: it may only change authorized addresses (it may leave an already restored address unchanged), its drift hash must equal the authorized one, its state lineage and serial must equal the authorized ones, and the downloaded plan file must match its recorded digest. The plan may not touch an address the engineer did not select.
5. The apply role is assumed with a session policy narrowed to the reviewed operations. Apply, then post-apply verification, run without another step.

If the signed-in engineer's authorization is missing, forged, expired or bound to something else, the run stops and nothing is applied. The engineer selects **Restore AWS** again. A new selection issues a new authorization. An old one cannot be reused for a different plan, commit or state.

## Provision the worker

1. Generate a random signing secret with at least 32 bytes of entropy. Set it as `MSP_RESTORE_RECEIPT_KEY` in the backend secret configuration and as a repository secret of the worker repository. The plan job and the apply job both read it, so a repository secret is required. An environment secret on `sandbox` is not visible to the plan job. Rotate the two values together. Without a key of at least 32 characters, the backend still prepares a plan but issues no authorization, so restore stops after the plan.
2. Keep the `sandbox` environment in the worker repository. The apply role's OIDC trust matches the `environment:sandbox` subject claim (see the bootstrap module), so the apply job still declares `environment: sandbox`. The environment needs no required reviewers and MSP no longer checks for them. Restrict its deployments to the trusted default branch.
3. Set `MSP_DRIFT_REPORT_BUCKET` consistently on the backend and worker. Set the worker's dedicated central plan role in the `AWS_CI_PLAN_ROLE_ARN` secret. Give that role access to read and store reviewed objects under `restore-plans/`. The bootstrap module grants exactly `s3:GetObject` on `restore-plans/*` and `approvals/*` in the drift report bucket. The target apply role needs permissions for the exact workspace state and its configured lock and approved AWS write actions. The workflow intersects those permissions with a session policy. For HCL, an unmapped resource operation or a policy over 2048 characters blocks apply.
4. `MSP_ENABLE_RESTORE` is an operator kill switch. Leave the worker Actions variable unset (or `true`) and restore apply is enabled whenever a valid authorization exists. Set it to `false`, `0`, `no`, `off` or `disabled` to stop all restore applies at once: the workflow still plans and gates but does not apply. Pulumi restore stays behind its own engine switch, `MSP_ENABLE_PULUMI_RESTORE`.

Check `GET /api/onboarding/prerequisites`. `restore_apply_ready` requires the signing key on the backend, a distinct agent token, the verification key as a worker secret, the dedicated plan role secret, and a kill switch that is not engaged. Each capability is reported as its own check. The backend needs GitHub Actions read access to inspect them.

## Restore a finding

1. Sync a fresh central drift scan. For CloudFormation, SAM, and CDK, select all drifted resources in the stack.
2. Select **Restore AWS** in MSP while signed in. The status in MSP follows the linked GitHub Actions run: planning, gating, applying, verifying, then done or failed. The gated plan is visible in the run summary if you want to look. Nothing waits for you.
3. A failed gate, a changed state or a failed verify leaves the finding open and shows the failing step. Fix the cause, sync a fresh scan and select again.

OpenTofu bindings that pin a KMS key or passphrase require a pinned state method and a pinned plan method, each with `enforced = true`. The compatibility report checks them separately. The runner checks the saved plan's encrypted format before upload. [OpenTofu encrypted plan implementation](https://github.com/opentofu/opentofu/blob/main/internal/encryption/plan.go)

The restore dispatch and signed authorization bind the reviewed target ID, binding hash, engine, workspace or stack, state locator, and state identity. If a binding or state has changed, sync a fresh central scan and select again. Requests created before this identity was recorded require a fresh scan and a new restore.

Post-apply verification checks the selected resources for drift and pending operations, including imports, moves, and forgets. Output changes block verification across the workspace or stack. CloudFormation, SAM, and CDK also require the rest of the stack to be clean.
