# MSP Policy Gate on target repositories

Require the **MSP Policy Gate** status check and enable **Require branches to be up to date before merging** on every target branch. A commit status lives on the PR head, so strict branch protection is what prevents merging after the target base advances again. If your repository uses a merge queue, the queue must require a gate that evaluates the exact queued merge tree. The central PR workflow evaluates an open PR's head and base and does not publish a check on a synthetic merge-group commit.

Also require **at least one approving pull request review** before merging. Reviewing the PR in GitHub is the engineer's second and last checkpoint for an Update IaC change. MSP adds no other approval step.

The onboarding prerequisites report two checks for each target branch. One reports whether classic branch protection requires `MSP Policy Gate` with strict status checks. The other (`merge_review_required`) reports whether branch protection requires the `MSP Policy Gate` check and an approving review. Each warns with a fix hint when the rule is missing or the branch is unprotected. Use `GET /api/onboarding/prerequisites?target_repo=OWNER/REPO&target_branch=BRANCH` to inspect one target. If GitHub denies access or the protection API does not expose your configuration, the check reports **Unverified** as a warning. Confirm the rule directly in GitHub before relying on the gate.

## What the PR shows

`central-pr-plan.yml` plans every affected environment and publishes the result in three places:

- A check run named **MSP Policy Gate** (needs `checks: write`). Its summary starts with **Needs your review**: risky changes, other environments affected by the PR, and every create, delete and replace. Then it has one section per environment with the resource changes table (address, type, action, changed attributes) and that environment's gate checks. Values are redacted: sensitive attributes show as `(sensitive)` and unknown values as `(known after apply)`.
- A commit status with the same name, `MSP Policy Gate`, so branch protection that predates check runs keeps working.
- One PR comment with the same report. MSP updates that comment on each run instead of adding a new one.

A GitHub Actions `GITHUB_TOKEN` cannot create check runs on a repository other than the one running the workflow. For a target repository that differs from the MSP worker repository, set the worker secret `MSP_CHECKS_TOKEN` to a GitHub App installation token with **Checks: write** on the target repository. Without it the workflow warns and the commit status carries the result.

Items under **Needs your review** never block the PR. They are the things the reviewer should read before merging: high-risk changes (security groups opened to the world, IAM and policy changes, deletion protection removed and similar), companion updates to resources outside the selected scope, changes to Terraform outputs, creates, deletes and replacements, and any change planned in an environment you did not select. If the change is not acceptable, ask the agent in MSP to revise the PR. The gate then runs again for the new head.

## Review a PR

1. Sync a central drift scan for the target and every affected onboarded consumer. A scan can supply a consumer's binding and state evidence even when it has no findings.
2. Review and open the remediation PR. Its immutable record pins the head and base and includes a `reviewed_identity` for the target. Each collateral entry carries the same fields under `unit_identity.reviewed_identity`. The fields are `target_id`, `binding_hash`, `engine`, `workspace`, `state_locator`, and `state` with `lineage`, `serial`, and `digest`. Terraform and OpenTofu use lineage and serial. CloudFormation, SAM, CDK, Pulumi, and Terragrunt also require a digest. Terragrunt checks its rendered digest against the reviewed PR base.
3. Check the aggregate result for the reviewed base. The commit status description carries the full base SHA. The aggregate artifact records the reviewed head and base plus the base observed at publication.
4. If the base moves, bring the PR branch up to date and choose **Re-run policy gate** in MSP so the gate plans the live head and base again. Re-running is not an approval. Review the new report in GitHub. If the binding or state changed, or the record predates the identity fields, sync a fresh central scan and start a new review.

If a PR merges at a different head or base from the one the gate evaluated, MSP records `unexpected_merge` and leaves the operation open for manual reconciliation.

## What blocks the PR

Only hard-safety violations return **fail** and block the merge. Nothing a human clicks can override them:

- Plan errors or incomplete plans, in any environment.
- Stale evidence, a moved base, or a head that differs from the one evaluated.
- An affected environment that is not onboarded, or more affected environments than `MSP_MAX_CONSUMER_UNITS`.
- Deleting or replacing a protected resource type.
- Changes to MSP's own trust and IAM controls (self-tamper).
- Static security violations: provisioners, unapproved module or provider sources, suppressed drift (`ignore_changes`), and similar.
- Containment failures: reading outside the repository projection, unapproved assume-role or secret references, and similar.
- Creates, deletes and stateful replacements in the selected environment that the engineer's selection does not describe, and a PR that leaves a selected resource still drifting. The selection (adoption imports, typed creates and replaces) is recorded when the PR is opened. It is checkpoint 1, not a separate approval.

An engineer chooses the reconciliation direction in MSP. Agents cannot choose a direction or merge.

## How the gate decides

The workflow runs four jobs. `approval` resolves the open PR and downloads the immutable approval record with the central read role. It never checks out the target repository. `prepare` and every `plan-and-gate` job compare their copy with the record's SHA-256. `prepare` builds the matrix from the record: it plans every environment in `registered_consumers_snapshot`, and it blocks if the dispatched consumer inventory cannot supply one of them or if the PR now reaches an environment the record does not list. Changing the onboarded inventory therefore needs a new review.

`aggregate-gate` allows a PR only when all of these hold:

- `needs.plan-and-gate.result` is `success`. Result files from a failed, cancelled or skipped matrix never count.
- Each unit has exactly one artifact named `msp-unit-<unit id>-<run attempt>` from the current run attempt. Its verdict carries the run ID, attempt, head and base, and its `unit-outcome.json` records that the job and gate steps succeeded.
- The record in the approval artifact is the one `prepare` planned against, and the matrix covers exactly its units.

Rerun all jobs of a run. A rerun of only the failed jobs leaves earlier attempts' artifacts unusable, so the gate blocks. Results are structured and tied to the run, but they are not cryptographically signed. A compromised worker could still write them.

Restore readiness (`restore_apply_ready`) needs an approvals bucket the backend can write the authorization prefix of, a distinct `MSP_AGENT_TOKEN`, the dedicated `AWS_CI_PLAN_ROLE_ARN` secret and a `MSP_ENABLE_RESTORE` kill switch that is not engaged. See [Central restore apply](restore-apply.md). Authenticated callers see each capability as its own check.