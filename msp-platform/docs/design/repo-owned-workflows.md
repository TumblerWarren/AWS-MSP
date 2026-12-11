# Workflows run in each IaC repository

Decision (product owner, 2026-12-11): MSP runs no GitHub Actions for an IaC repository from its own
repository. Every scan, PR check, verify and restore runs as a workflow in that IaC repository. The MSP
backend dispatches those workflows and reads their reports. Supersedes the "central runner" model in
engine-adapters.md and multi-account.md; the five hard blocks and the two human checkpoints are unchanged.

## How the hard blocks survive

MSP trusts IaC repository maintainers as it trusts their own CI. The five hard blocks and two human
checkpoints are guarantees of MSP's published workflow code. A maintainer can edit a caller or run other CI;
MSP does not try to protect the account from that maintainer.

- MSP publishes `msp-verify.yml`, `msp-drift.yml`, `msp-pr-check.yml` and `msp-restore.yml` as reusable
  `workflow_call` workflows. Their jobs check out MSP at the called workflow's own commit.
- On approval, onboarding opens an installation PR (`msp/install-workflows-<sha12>`) with thin dispatch
  callers pinned to `MSP_WORKFLOWS_REF`. No caller inherits secrets. Missing caller files block Verify.
  Edited callers, including a different pin, produce a warning, never a hard block.
- IAM trusts onboarded repository `sub` matches. Apply also requires `environment:sandbox`. There is no
  `job_workflow_ref` IAM condition and no OIDC subject customization API call.
- Reports remain redacted and uploaded to the hub reports bucket; approvals remain in the hub approvals
  bucket. Backend report validation still checks run ID, revision, target binding and reviewed identity.
  Repository maintainers are trusted with CI report production as with workflow execution.

## Analysis access

The MSP backend (ECS task role in the hub) needs read-only access in every account an onboarded
repository manages, for investigation (CloudTrail, describe calls). It assumes:

- `msp-investigator-readonly` in the hub account;
- `<prefix>member-investigator` in every other account a target touches: the target's `account_id`, its
  `state_account_id`, and every `provider_roles` account. bootstrap/org deploys it in every member account
  with the same denies as the hub role (secrets, parameters, KMS decrypt, S3 object reads), trusting only the
  hub backend role.

Agents get these sessions only through the read-only MCP tools, as today.

## GitHub access MSP needs per IaC repository

`contents: write`, `pull_requests: write`, `actions: write` (dispatch, read runs and artifacts),
`workflows: write` (install the callers by PR), `checks: write` (PR check result).
## Implementation and manual setup

`MSP_WORKFLOW_MODE=central` is the compatibility default. `repo` routes Verify, drift, PR checks,
restore, run status and artifacts to the target repository and bound branch. Existing binding hashes and
`runner: central` records are unchanged: that field identifies the MSP runner protocol, not its location.

The checkout identity comes from GitHub's OIDC `job_workflow_sha` and `job_workflow_ref` claims, read with
`core.getIDToken` before checking out any code. `github.workflow_sha` describes the caller and is not used.
The token is never logged or persisted. See [GitHub's OIDC claim reference](https://docs.github.com/en/actions/reference/security/oidc)
and [reusable workflow OIDC documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
AWS supports standard subject/audience conditions, not arbitrary GitHub custom claims. This design deliberately
uses normal repository subjects; no customized subject is required.

1. Publish the reusable workflows, allow their use from each IaC repository in GitHub Actions settings,
   and make MSP's source readable by `actions/checkout` (public source, or a suitable environment checkout token).
2. In hub bootstrap set `onboarded_github_repositories = ["owner/infra", ...]` (the existing
   `additional_github_repositories` also works), with `github_repo` naming MSP. Apply the bootstrap manually.
   `platform_github_repo` remains an optional additional trusted platform repository. OIDC plan trust is
   `repo:owner/infra:*`; apply trust is `repo:owner/infra:environment:sandbox`.
3. Deploy bootstrap/org to each target, provider and state account. Members trust the hub plan/apply roles
   through STS role chaining; they do not need direct GitHub OIDC trust. State accounts need the state reader
   and writer roles and exact state bucket names. The guarded `MemberInvestigator` role trusts the hub backend.
   Infra `member_investigator_enabled` now defaults to true; configure `organization_id` to scope that permission.
   Approval-prefix delete denies and teardown permissions remain intact.
4. In every IaC repository create `msp-onboarding` and `sandbox` GitHub environments. No required reviewers
   are needed for restore: the engineer's selection authorizes it. Only restore apply runs in `sandbox`.
   Copy the existing runner variables (approved role/module allowlists, engine images, reports/approvals
   bucket names and AWS region). Put `AWS_CI_PLAN_ROLE_ARN`, `AWS_CI_APPLY_ROLE_ARN` in Actions variables;
   these are identifiers, not credentials. Optional module registry and GitHub tokens belong in environment
   secrets, not `secrets: inherit`. Plan roles remain read-only; apply uses only the saved, gated plan.
5. Configure the backend GitHub token for each repository: contents, pull requests, actions, workflows,
   checks write; commit statuses additionally need statuses write (App) or repo scope (classic PAT).
   GitHub does not always reveal fine-grained token permissions. Prerequisites shows guidance, never a block.
6. Set `MSP_WORKFLOWS_REF` to a published 40-character MSP commit SHA and `MSP_WORKFLOW_MODE=repo`.
   Approve targets and merge their install PRs. Workflows dispatched through the API must also exist on the
   repository default branch; merge installation there as well when the target branch differs.
   Run Verify, scan, review a PR check and exercise a restore. No live AWS/GitHub validation is part of tests.
7. On a new MSP release, change `MSP_WORKFLOWS_REF`. Prerequisites warns about older callers and offers the
   install/update API: `POST /api/onboarding/workflow-install/<target-id>`. Review and merge the new PR.
   Roll back routing with `MSP_WORKFLOW_MODE=central`; the original dispatch workflows remain available.

Prerequisites includes per-repository installation and per-account investigator evidence. Verify proves plan
access, not investigator access; unknown investigator access is guidance only. Successful live investigation
records role evidence for its account. Agents continue to receive tools rather than credential values.
