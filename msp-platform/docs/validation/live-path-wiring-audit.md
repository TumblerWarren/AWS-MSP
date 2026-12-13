# Static live-path wiring audit

Scope: platform deploy, onboarding/caller installation, verify/drift/PR/restore reusable workflows, hub/member/state/investigator role chain, and onboarding UI. No AWS or GitHub API calls, deployment, push, or live acceptance claims.

## Fixed defects

| Location | Live failure | Fix |
| --- | --- | --- |
| `backend/app/services/repo_workflows.py:14` | The input-name regex dropped `authorization_sha256`, so Restore could not receive the engineer authorization digest. | Include digits; compare forwarded inputs against every reusable workflow input in tests. |
| `backend/app/services/repo_workflows.py:20` | Thin callers forwarded no repository secrets, breaking private MSP checkout, private dependency fetches, and configured token/role access. | Inherit caller secrets. The hub plan role itself now comes only from an Actions variable. |
| `.github/workflows/msp-verify.yml:158` (and drift/PR/restore member steps) | Chained AssumeRole requests include session tags by default, but StackSet member trusts authorize only AssumeRole. | Skip session tagging on these calls. |
| `packages/msp_adapters/msp_adapters/runner_credentials.py:105` | Adapter-created secondary-provider and restore-preflight sessions attempted web identity directly against member roles that trust only the hub IAM role. | Obtain a hub OIDC session, then AssumeRole into the member with the scoped policy. All reusable workflows supply the hub variable to adapters. |
| `infra/main.tf:271` | ECS omitted the hub account, role prefix and organization. Onboarding could propose a nonexistent hub plan role in a member account and custom-prefix investigation/setup would use the wrong names. | Supply all three backend settings; deploy forwards organization and prefix variables. |
| `infra/main.tf:213`, `.github/workflows/deploy-platform-infra.yml:47` | ECS had no agent credential, so preparation invocations and restore readiness could never work. Missing GitHub PAT silently became the literal `unset`. | Wire the agent secret through Terraform, Secrets Manager, execution-role access and ECS; require a distinct agent token and PAT for hosting before any deploy steps. |
| `scripts/deploy_aws.ps1:64` | Bootstrap requested `ci_plan_role_arn`, an output removed when the plan role moved to platform infra. The script aborted after bootstrap. | Derive the standard ARN from the verified caller account and describe it as an Actions variable created by platform deploy. |
| `.github/workflows/msp-*.yml`, `backend/app/services/onboarding_prerequisites.py` | Retired plan-role secret fallbacks and prerequisite guidance disagreed with the variable-only setup; an unused secret could falsely satisfy allow-list readiness. Restore comments/docs attributed the repository apply trust to the deleted MSP bootstrap apply role. | Remove secret declarations/references, recognize the plan variable, and document repository-owned apply trust. Restore apply now uses no environment and reuses the default-branch subject already trusted by the repository deploy role; read-only jobs retain msp-onboarding. |
| `packages/msp_adapters/msp_adapters/hcl_base.py:1053,1498,782` | Partial `backend.hcl` options were copied but never supplied to init. Lock/encryption configuration was lost, and the restore session policy missed backend-file lock/KMS requirements. | Sanitize the copied file, use `-backend-config=backend.hcl` before authoritative binding overrides, and merge its options into restore policy configuration. Repository credentials/endpoints are excluded. |
| `backend/app/services/repo_workflows.py:43`, `frontend/src/components/onboarding/OnboardingPanels.tsx:47` | After page reload the install banner lost the existing PR link. | Pass the persisted URL through prerequisite results and render it before another install click. |
| `backend/app/services/github_client.py:49` | If PR creation failed after the branch commit, retry tried to create an existing ref and failed with 422. | Refresh the dedicated install branch when it already exists. |
| `backend/app/services/repo_workflows.py:54` | Installation could return a closed/merged PR as something to merge when callers were still absent or different. | Reconcile a new branch/PR bound to the current target head; a repeatedly rejected attempt reports an explicit reopen/retry error. |

## Checked boundaries and limitations

- All deploy `-target` addresses, `TF_VAR_*` variables and explicit `-var` names resolve to declared infra resources/variables.
- The pinned workflow checkout resolves `job_workflow_sha` and checks out that SHA from the reusable workflow repository. Caller input definitions and forwarded inputs match published workflows, including the restore digest.
- The StackSet defines MemberPlan, StateReader and MemberInvestigator. Hub plan/member/state names and the backend task principal `msp-platform-task-role` line up. The hub trust supports plain and ID subjects. Existing frontend defaults propose only read roles and leave repository apply roles to the engineer.
- Historical removal-ledger references and negative-test fixtures remain as evidence of removed roles/workflows, rather than runnable configuration. Current setup documentation was corrected; no removed workflow or role was reinstated.
- Live access, actual configured repository variables/secrets, private-repository reusable-workflow access settings, AWS role/bucket existence, and real plan/apply behavior cannot be verified offline. Those remain the live checks in `docs/GOAL.md`.

## Validation

- `cd msp-platform/backend; uv sync`: passed.
- `.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider`: **1280 passed, 2 skipped**, 452.91 seconds. Baseline was 1270 passed, 2 skipped; ten regression tests added.
- Frontend `npx tsc -b`, `npm run lint`, `npx vite build`: passed. Restored `tsconfig.tsbuildinfo` afterward.
- All `.github/workflows/*.yml` parsed; Git Bash `bash -n` passed for 87 workflow shell steps after substituting GitHub expressions with placeholders.
- Docker `hashicorp/terraform:1.10.5`, `--entrypoint sh`: backend-disabled init and `terraform validate` passed in both `msp-platform/infra` and `msp-platform/bootstrap`. Infra `terraform fmt -check` also passed.
- `git diff --check`: passed.

The first full backend pass had one stale comment assertion failure (1269 passed, 2 skipped). Corrected the comment; the final complete run above is clean. Focused regressions also caught and corrected two test/implementation mistakes before the final run.

Branch: `t3/audit-live-path-wiring`. Changes committed locally only; final commit SHA is provided in the handoff.
