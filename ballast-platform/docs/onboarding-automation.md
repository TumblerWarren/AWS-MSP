# Onboarding automation

What Ballast does for a repository after the engineer approves a binding, and what stays with the engineer. The trust model does not change: two human checkpoints (the Restore/Update/Defer choice and the PR merge), Ballast read-only in AWS, AWS changes only in the IaC repository's own GitHub Actions, no credentials or state for agents.

## Administrator-owned AWS trust

Add each repository to the StackSet parameter `PlanRoleRepositories` unless an existing wildcard covers it. Empty trusts no repositories. The StackSet creates the hub-only plan role with `ReadOnlyAccess` and scoped inline permissions, without the platform runtime boundary. `BALLAST_TERRAFORM_REPOSITORIES` remains application registration only.

## Repository Actions variables

After approval (and after every binding edit) Ballast writes Actions variables in the IaC repository through the GitHub API. It only writes variables, never secrets. Values come from the approved binding or from the pinned image table, nothing else.

| Variable | Value | Set when |
|---|---|---|
| `AWS_CI_PLAN_ROLE_ARN` | The hub plan role `ballast-ci-plan-readonly` in `BALLAST_HUB_ACCOUNT_ID` (or the hub role a binding already uses) | Always |
| `BALLAST_APPROVED_PLAN_ROLES` | JSON list: the hub role, every target `plan_role_arn`, every provider alias `plan_role_arn` | More than one plan role |
| `BALLAST_APPROVED_APPLY_ROLES` | JSON list of the apply roles the engineer entered | More than one plan role and at least one apply role |
| `BALLAST_APPROVED_SECRET_PREFIXES` | `ssm:/ballast/iac-secrets/<owner>/<repo>/`, the repository's own namespace | A binding references a passphrase or secret in that namespace |
| `BALLAST_OPENTOFU_IMAGE`, `BALLAST_TERRAGRUNT_IMAGE`, `BALLAST_PULUMI_IMAGE`, `BALLAST_CDK_NODE20_IMAGE` | A digest-pinned image from `app/services/engine_images.py` | The repository has a matching engine and version |

A variable that already holds a different value is never overwritten. Ballast shows a conflict with both values and a retry button. Two exceptions, both shown in the checklist:

- The existing value already allows every role Ballast needs (a longer list, or `*`): Ballast keeps it.
- Ballast wrote that exact value earlier and nobody changed it since: Ballast updates it when a later binding in the same repository needs more roles.

If no pinned image exists for the bound engine version, Ballast sets nothing and the checklist asks the engineer to set a digest-pinned image. Images are pinned by digest and were published before 25 November 2026 (see [supply-chain-pins.md](supply-chain-pins.md)).

## Prefilled binding fields

- Apply role: found in the repository's own deploy workflow (`role-to-assume`, or the repository variable it references, such as `AWS_ROLE_ARN`) or in a provider `assume_role` block. It is a suggestion. The engineer must tick a confirmation before approval; the server refuses an unconfirmed inferred role.
- Provider alias accounts and plan roles come from the HCL. Inferred provider apply roles follow the same confirmation.
- Secrets (`secrets.X`) are never read.

## Workflow callers

When upgrading an MSP installation, the install PR removes the four old `msp-*` callers in the same commit that adds their `ballast-*` replacements. Retrying refreshes an already-open installer PR. Repository deploy workflows are preserved.

Approval and workflow installation also remove legacy repository Actions variables whose names start with `MSP_`, recording the removed names on the target and in the checklist. The exact old `AWS_CI_PLAN_ROLE_ARN` value `arn:aws:iam::<hub>:role/msp-ci-plan-readonly` is replaced with the approved hub Ballast plan role. Other values remain conflicts; customer apply-role variables and secrets are never removed.

Callers pin the reusable workflows to the last commit that changed `.github/workflows/ballast-*.yml`, `ballast-platform/scripts`, `ballast-platform/packages` or `workflow_contracts.json` (`scripts/workflows_pin.py`), not to the deployed commit. A deploy that changes none of them needs no install PR. Missing callers still block Verify. An edited or outdated caller is a warning; the checklist says which.

## Encrypted-state passphrases

OpenTofu (and Terragrunt on OpenTofu) and Pulumi passphrases are read from SSM at `/ballast/iac-secrets/<owner>/<repo>/<name>`, lowercase, one level below the repository path. Binding approval refuses any other path. The plan role may read `/ballast/iac-secrets/*`; each run's session policy denies `ssm:GetParameter` outside its own repository path, so a repository cannot read another's passphrase. Create the parameter as a SecureString before Verify.

## Checklist

`GET /api/onboarding/checklist?repo=owner/repo` returns the steps shown in the Repositories page: repository access, workflows installed, variables set, roles reachable, Verify and first scan (plus the passphrase step for encrypted-state engines). Each step has a status, what Ballast did, the one action left and a retry (`POST /api/onboarding/variables`, workflow install, Verify, scan).

## Reconciliation the app does itself

These used to need a manual step. Each is now automatic or explains itself.

- **Verify results.** A background watcher (every 15 seconds, like the scan and restore watchers) reads finished `ballast-verify.yml` runs and moves `verifying` targets to `verified` or `verification_failed`. `POST /api/onboarding/targets/refresh-repository` still works and uses the same code.
- **Variables step.** Every checklist read compares the repository's current Actions variables with the approved bindings, read-only. It never writes. Each item shows `unchanged` (the exact value), `kept` (a longer role list or `*` that already allows everything needed), `conflict` (a different value Ballast will not overwrite), `missing` or `outdated` (Ballast sets it on retry), or `needs_input`. If GitHub cannot be read, the step shows Ballast's last recorded result.
- **Re-approving an approved target.** When the branch head moved and the files under the target's root (outside `.github/`) are unchanged, approving the earlier candidate rebinds to the current head itself, with no new discovery. A changed root returns HTTP 409 `root_changed` and says to review and rebind. If the head has not moved the answer is 409 with a pointer to editing the binding. Apply-role confirmation, binding validation and compatibility still run against the new head.
- **Publication lease.** If another worker holds a live lease on a repository publication, the batch keeps its status and waits. It is not shown as `waiting_error` and does not count against the three bounded lane retries. The lease holder finishes, or its lease expires and the next tick recovers.
