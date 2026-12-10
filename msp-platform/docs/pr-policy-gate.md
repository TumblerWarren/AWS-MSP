# MSP Policy Gate on target repositories

Require the **MSP Policy Gate** status check and enable **Require branches to be up to date before merging** on every target branch. A commit status lives on the PR head, so strict branch protection is what prevents merging after the target base advances again. If your repository uses a merge queue, the queue must require a gate that evaluates the exact queued merge tree. The central PR workflow evaluates an open PR's head and base and does not publish a check on a synthetic merge-group commit.

The onboarding prerequisites check reports whether classic branch protection requires `MSP Policy Gate` with strict status checks. Use `GET /api/onboarding/prerequisites?target_repo=OWNER/REPO&target_branch=BRANCH` to inspect one target. If GitHub denies access or the protection API does not expose your configuration, the check reports **Unverified** as a warning. Confirm the rule directly in GitHub before relying on the gate.

## Review a PR

1. Sync a central drift scan for the target and every affected onboarded consumer. A scan can supply a consumer's binding and state evidence even when it has no findings.
2. Review and open the remediation PR. Its immutable record pins the head and base and includes a `reviewed_identity` for the target. Each collateral entry carries the same fields under `unit_identity.reviewed_identity`. The fields are `target_id`, `binding_hash`, `engine`, `workspace`, `state_locator`, and `state` with `lineage`, `serial`, and `digest`. Terraform and OpenTofu use lineage and serial. CloudFormation, SAM, CDK, Pulumi, and Terragrunt also require a digest. Terragrunt checks its rendered digest against the reviewed PR base.
3. Check the aggregate result for the reviewed base. The commit status description carries the full base SHA. The aggregate artifact records the reviewed head and base plus the base observed at publication.
4. If the base moves, bring the PR branch up to date, inspect the live revisions, and reapprove so MSP runs the gate again. Review any collateral changes for the new revision. If the binding or state changed, or the record predates the identity fields, sync a fresh central scan and start a new review.

If a PR merges at a different head or base from its approval, MSP records `unexpected_merge` and leaves the operation open for manual reconciliation.

## How the gate decides

The workflow runs four jobs. `approval` resolves the open PR and downloads the immutable approval record with the central read role. It never checks out the target repository. `prepare` and every `plan-and-gate` job compare their copy with the record's SHA-256. `prepare` builds the matrix from the record: it plans every environment in `registered_consumers_snapshot`, and it blocks if the dispatched consumer inventory cannot supply one of them or if the PR now reaches an environment the record does not list. Changing the onboarded inventory therefore needs a new review.

`aggregate-gate` allows a PR only when all of these hold:

- `needs.plan-and-gate.result` is `success`. Result files from a failed, cancelled or skipped matrix never count.
- Each unit has exactly one artifact named `msp-unit-<unit id>-<run attempt>` from the current run attempt. Its verdict carries the run ID, attempt, head and base, and its `unit-outcome.json` records that the job and gate steps succeeded.
- The record in the approval artifact is the one `prepare` planned against, and the matrix covers exactly its units.

Rerun all jobs of a run. A rerun of only the failed jobs leaves earlier attempts' artifacts unusable, so the gate blocks. Results are structured and tied to the run, but they are not cryptographically signed. A compromised worker could still write them.

Restore readiness (`restore_apply_ready`) needs the reviewers check plus a receipt key on the backend and in the worker's `sandbox` environment, a distinct `MSP_AGENT_TOKEN`, the dedicated `AWS_CI_PLAN_ROLE_ARN` secret and `MSP_ENABLE_RESTORE=true`. Authenticated callers see each capability as its own check.