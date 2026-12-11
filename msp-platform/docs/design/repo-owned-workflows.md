# Workflows run in each IaC repository

Decision (product owner, 2026-12-11): MSP runs no GitHub Actions for an IaC repository from its own
repository. Every scan, PR check, verify and restore runs as a workflow in that IaC repository. The MSP
backend dispatches those workflows and reads their reports. Supersedes the "central runner" model in
engine-adapters.md and multi-account.md; the five hard blocks and the two human checkpoints are unchanged.

## How the hard blocks survive

A workflow file inside the IaC repository can be edited by its maintainers. MSP's guarantees (agents never
get credentials, restore applies only the saved gated plan, only the selected resources, no delete or
replace) must not depend on that file's content. So:

- **The logic stays in MSP.** MSP publishes reusable workflows (`on: workflow_call`) from the MSP repository:
  `msp-verify.yml`, `msp-drift.yml`, `msp-pr-check.yml`, `msp-restore.yml`. They check out MSP's own code at
  the workflow's own pinned commit, never the caller's copy.
- **The IaC repository holds thin callers.** Onboarding installs `.github/workflows/msp-*.yml` that only
  `uses: <msp-repo>/.github/workflows/msp-<name>.yml@<full commit SHA>` with `workflow_dispatch` inputs and
  `secrets: inherit` disabled. MSP installs them through a PR in the IaC repository (the engineer merges it,
  the same review step as any MSP PR). Verify access fails with a clear message if the callers are missing,
  changed, or pinned to another commit.
- **AWS trusts only MSP's code.** Every MSP role's OIDC trust requires the `job_workflow_ref` of the MSP
  reusable workflow at an approved ref, not just the repository. A repository can run its own workflows,
  but they can't assume MSP's roles. The apply role (`msp-ci-apply`, `msp-member-apply`, `msp-state-writer`)
  is trusted only for `msp-restore.yml`'s apply job; plan roles for the read-only workflows. If AWS doesn't
  accept `job_workflow_ref` as a condition key directly, MSP sets each onboarded repository's OIDC subject
  claim template to include `repo`, `context` and `job_workflow_ref`, and matches on `sub`.
- **Reports and approvals stay in the MSP hub.** Workflows in the IaC repository upload redacted reports to
  the MSP reports bucket and read restore authorizations from the approvals bucket, through the same hub
  roles, so the backend never trusts artifacts the repository could forge.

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
`workflows: write` (install the callers by PR), `checks: write` (PR check result). Repository admin only if
MSP sets the OIDC subject template itself; otherwise onboarding shows the one API call to run.
