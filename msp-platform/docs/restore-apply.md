# Central restore apply

Restore uses verified central targets. Onboard and verify older targets with the central runner before requesting a restore. Retire external restore workflows that still have deployment privileges.

## Provision the worker

1. Configure required reviewers for the worker repository's `sandbox` environment and restrict its deployments to the trusted default branch. Check `GET /api/onboarding/prerequisites` for `restore_required_reviewers` and `restore_apply_ready`. The backend needs GitHub Actions read access to verify protection. Confirm this before enabling apply. [GitHub environments API](https://docs.github.com/en/rest/deployments/environments#get-an-environment)
2. Generate a random signing secret with at least 32 bytes of entropy. Inject its text value as `MSP_RESTORE_RECEIPT_KEY` into the backend secret configuration and into the worker's `sandbox` environment secrets. Rotate the two values together. Keep the secret scoped to the backend and this environment.
3. Set `MSP_DRIFT_REPORT_BUCKET` consistently on the backend and worker. The backend needs conditional S3 writes under `approvals/restore/`. Set the worker's dedicated central plan role in the `AWS_CI_PLAN_ROLE_ARN` secret. Give that role access to read the receipt prefix and read and store reviewed objects under `restore-plans/`. The target apply role needs permissions for the exact workspace state and its configured lock and approved AWS write actions. The workflow intersects those permissions with a session policy. For HCL, an unmapped resource operation or a policy over 2048 characters blocks apply.
4. Set the worker repository Actions variable `MSP_ENABLE_RESTORE` to lowercase `true` when apply is ready. An unset variable or any other value runs the workflow in plan-only mode.

## Approve a restore

1. Prepare the restore in MSP and inspect the gated plan in the linked GitHub Actions run. For CloudFormation, SAM, and CDK, select all drifted resources in the stack.
2. While the apply job is waiting for the `sandbox` reviewer, sign in to MSP with an engineer account. Refresh the restore status, choose **Load apply review**, verify the revision and plan digest, and choose **Approve apply**. The API uses `GET /api/remediations/{id}/apply-review` and `POST /api/remediations/{id}/approve-apply` with the returned `reviewed_manifest_sha` and an engineer session cookie.
3. Complete the GitHub deployment review. The worker verifies the signed receipt and the downloaded artifact digest before assuming the target apply role. The receipt binds the exact dispatch inputs, target, revision, artifact, GitHub run and attempt. It expires after 45 minutes. Cancel any still-waiting attempt and request a fresh plan after expiry, a changed plan, or a failed attempt. A previous receipt cannot authorize a rerun.

OpenTofu bindings that pin a KMS key or passphrase require a pinned state method and a pinned plan method, each with `enforced = true`. The compatibility report checks them separately. The runner checks the saved plan's encrypted format before upload. [OpenTofu encrypted plan implementation](https://github.com/opentofu/opentofu/blob/main/internal/encryption/plan.go)

A PR that merges at a different head or base from its approval is recorded as `unexpected_merge`. Its operation remains open for manual reconciliation. PR status invalidation on base movement (H3) and full state identity in dedicated PR approval lanes (M4) remain deferred to Phase 4.
