# Onboarding automation

What MSP does for a repository after the engineer approves a binding, and what stays with the engineer. The trust model does not change: two human checkpoints (the Restore/Update/Defer choice and the PR merge), MSP read-only in AWS, AWS changes only in the IaC repository's own GitHub Actions, no credentials or state for agents.

## Repository Actions variables

After approval (and after every binding edit) MSP writes Actions variables in the IaC repository through the GitHub API. It only writes variables, never secrets. Values come from the approved binding or from the pinned image table, nothing else.

| Variable | Value | Set when |
|---|---|---|
| `AWS_CI_PLAN_ROLE_ARN` | The hub plan role `msp-ci-plan-readonly` in `MSP_HUB_ACCOUNT_ID` (or the hub role a binding already uses) | Always |
| `MSP_APPROVED_PLAN_ROLES` | JSON list: the hub role, every target `plan_role_arn`, every provider alias `plan_role_arn` | More than one plan role |
| `MSP_APPROVED_APPLY_ROLES` | JSON list of the apply roles the engineer entered | More than one plan role and at least one apply role |
| `MSP_OPENTOFU_IMAGE`, `MSP_TERRAGRUNT_IMAGE`, `MSP_PULUMI_IMAGE`, `MSP_CDK_NODE20_IMAGE` | A digest-pinned image from `app/services/engine_images.py` | The repository has a matching engine and version |

A variable that already holds a different value is never overwritten. MSP shows a conflict with both values and a retry button. Two exceptions, both shown in the checklist:

- The existing value already allows every role MSP needs (a longer list, or `*`): MSP keeps it.
- MSP wrote that exact value earlier and nobody changed it since: MSP updates it when a later binding in the same repository needs more roles.

If no pinned image exists for the bound engine version, MSP sets nothing and the checklist asks the engineer to set a digest-pinned image. Images are pinned by digest and were published before 25 November 2026 (see [supply-chain-pins.md](supply-chain-pins.md)).

## Prefilled binding fields

- Apply role: found in the repository's own deploy workflow (`role-to-assume`, or the repository variable it references, such as `AWS_ROLE_ARN`) or in a provider `assume_role` block. It is a suggestion. The engineer must tick a confirmation before approval; the server refuses an unconfirmed inferred role.
- Provider alias accounts and plan roles come from the HCL. Inferred provider apply roles follow the same confirmation.
- Secrets (`secrets.X`) are never read.

## Workflow callers

Callers pin the reusable workflows to the last commit that changed `.github/workflows/msp-*.yml`, `msp-platform/scripts`, `msp-platform/packages` or `workflow_contracts.json` (`scripts/workflows_pin.py`), not to the deployed commit. A deploy that changes none of them needs no install PR. Missing callers still block Verify. An edited or outdated caller is a warning; the checklist says which.

## Encrypted-state passphrases

OpenTofu (and Terragrunt on OpenTofu) and Pulumi passphrases are read from SSM at `/msp/iac-secrets/<owner>/<repo>/<name>`, lowercase, one level below the repository path. Binding approval refuses any other path. The plan role may read `/msp/iac-secrets/*`; each run's session policy denies `ssm:GetParameter` outside its own repository path, so a repository cannot read another's passphrase. Create the parameter as a SecureString before Verify.

## Checklist

`GET /api/onboarding/checklist?repo=owner/repo` returns the steps shown in the Repositories page: repository access, workflows installed, variables set, roles reachable, Verify and first scan (plus the passphrase step for encrypted-state engines). Each step has a status, what MSP did, the one action left and a retry (`POST /api/onboarding/variables`, workflow install, Verify, scan).
