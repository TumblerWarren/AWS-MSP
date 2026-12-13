# Pause status and resume guide

Snapshot: 14 December 2026. Source master: `43f3000`. This is a pause record, not a claim that the full product is done.
No AWS calls were made for this report. GitHub was read only. Run status can change after this snapshot.
Pass means the cited historical test passed. Partial means some steps passed or final evidence is missing. Not started means no live acceptance evidence was found.

## GOAL checks

| Check | Status | Evidence and remaining scope |
|---|---|---|
| 1 Deploy | Pass | [Deploy 49167794562](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49167794562) succeeded. Earlier image/ref checks are in [GOAL](GOAL.md). Repeat after resume. |
| 2 Roles | Partial | Original hub trust passed. Member access later progressed to successful Verify. Org-root coverage and every trust subject still need a final audit. See [GOAL](GOAL.md) and member runs below. |
| 3 Repo deploys | Pass | Original three repos passed their own plan/apply workflows. [Acceptance](validation/live-acceptance-2026-12-13.md). Redeploy all destroyed fixtures. |
| 4 Onboarding | Pass | All five original targets verified and installer PRs merged. [Acceptance](validation/live-acceptance-2026-12-13.md). New engines remain partial. |
| 5 No false drift | Pass | Five original targets had zero findings. [Acceptance](validation/live-acceptance-2026-12-13.md). Repeat on current master and all new engines. |
| 6 Restore AWS | Pass | Original compute/orders/payments restore and clean rescans passed. [Acceptance](validation/live-acceptance-2026-12-13.md). Workspace restore also passed below. |
| 7 Update IaC | Pass | Compute, edge and separate orders/payments PRs passed gates, merged, and rescanned clean. [Acceptance](validation/live-acceptance-2026-12-13.md). |
| 8 Defer | Pass | Deferred findings survived independent actions. [Workspace report](validation/live-terraform-workspaces.md) includes cleanup. |
| 9 Investigation | Pass | Investigator AssumeRole CloudTrail event and investigation trace recorded in [acceptance](validation/live-acceptance-2026-12-13.md). |
| 10 Multi-account | Partial | Earlier access blocker was overcome enough to deploy, Verify and scan member roots. Full checks 4?7 are not yet evidenced. See area table. |
| 11 Docs | Partial | [Removal ledger](validation/no-msp-write-roles.md), [wiring audit](validation/live-path-wiring-audit.md), [bootstrap audit](validation/bootstrap-docs-sync.md). New guides remain unmerged; decisions below need reconciliation. |
| 12 Tests | Partial | [Safety review](validation/live-test-safety-review-2026-12-14.md): 1312 passed, 2 skipped. [Workspace report](validation/live-terraform-workspaces.md): 1322 passed, 2 skipped and eight YAML parses. Frontend checks passed earlier. No combined full-suite receipt at current `43f3000` was found. |

These are historical passes across commits. GOAL requires one clean master deployment with no manual fix-ups; that final acceptance remains open.

## Tested areas and next tests

A?F mean own deploy, onboarding/Verify, clean scan, Restore AWS, Update IaC, and Defer. The [engine brief](C:/Users/sdsan/.msp-agent/ENGINE-TEST-BRIEF.md) defines them.
A successful Actions run alone does not prove zero findings or a complete A?F loop.

| Area | Status | Evidence | Left after redeploy and re-onboarding |
|---|---|---|---|
| Terraform single root | Pass | `msp-iac-compute-security`, `envs/prod`; [acceptance](validation/live-acceptance-2026-12-13.md) | Repeat baseline and smoke restore/adoption on final master. Test broader EC2/security-group scenarios separately. |
| Terraform workspaces | Pass | Edge `.` prod/staging; [workspace acceptance](validation/live-terraform-workspaces.md), including isolation, mixed batch, D?F and clean cleanup | Repeat after empty-database onboarding. |
| Terraform monorepo | Pass | Orders/payments; `pr_group=root`; [acceptance](validation/live-acceptance-2026-12-13.md) | Repeat baseline and grouped PR regression on final master. |
| Multi-account | Partial | `msp-iac-test-member`: [Verify 49167394699](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49167394699), [scan 49167781605](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49167781605), [scan 49167778585](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49167778585) succeeded | Check scan contents; finish D?F for member and two-account provider roots. Prove cross-account isolation and clean rescans. |
| Multi-account monorepo | Partial | `msp-iac-test-multi`: three roots; [restore 49166859335](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49166859335) and scans succeeded | Record which root restored and its clean rescan. Finish all-root D?F, shared provider aliases and per-root PR grouping. Retest dictionary-binding adoption fix `43f3000`. |
| OpenTofu | Partial | Deploy succeeded; [Verify 49167693595](https://github.com/TumblerWarren/msp-iac-test-opentofu/actions/runs/49167693595) succeeded after earlier failures | C?F remain unproven. Recreate encrypted-state passphrase dependency before apply; do not replace the passphrase for retained state. |
| Terragrunt | Partial | Both units verified; [scan 49167707046](https://github.com/TumblerWarren/msp-iac-test-terragrunt/actions/runs/49167707046) and [49167709620](https://github.com/TumblerWarren/msp-iac-test-terragrunt/actions/runs/49167709620) succeeded | Confirm zero findings; complete D?F, dependency ordering, patching and clean rescans per unit. |
| CloudFormation | Partial | Fixture `cloudformation/template.yaml`; [deploy 49164632791](https://github.com/TumblerWarren/msp-iac-test-cloudformation/actions/runs/49164632791) succeeded | B?F. Whole-stack Restore only; confirm unsupported Update IaC refuses clearly. |
| SAM | Partial | Fixture `sam/template.yaml`; [deploy 49168042121](https://github.com/TumblerWarren/msp-iac-test-cloudformation/actions/runs/49168042121) succeeded after config-path repair | B?F, supported InlineCode path, whole-stack restore, explicit Update IaC refusal. |
| CDK | Partial | [Verify 49166240389](https://github.com/TumblerWarren/msp-iac-test-cdk/actions/runs/49166240389) and [scan 49167401667](https://github.com/TumblerWarren/msp-iac-test-cdk/actions/runs/49167401667) succeeded | Confirm scan contents; D?F and Update IaC refusal. Check bootstrap remnants before bootstrap. |
| Pulumi | Partial | [deploy 49164593279](https://github.com/TumblerWarren/msp-iac-test-pulumi/actions/runs/49164593279) succeeded; [Verify 49167367447](https://github.com/TumblerWarren/msp-iac-test-pulumi/actions/runs/49167367447) failed | Diagnose Verify first. Then C?F, opt-in supported EC2/SG tag restore, refusal of non-tag restore and Update IaC. |

No area is marked not started: each has fixture or live deployment evidence. Several individual acceptance steps have not started or lack receipts.
Local clone READMEs describe fixtures, not final acceptance. The original clones are stale: the monorepo README still names `release`; tested deployment and resume use remote `main`. Refresh clones before using them.

## Fixes shipped during testing

Commit links point to AWS-MSP. Configuration changes without a code commit are identified separately.

| Commit | Fix |
|---|---|
| [296c17f](https://github.com/TumblerWarren/AWS-MSP/commit/296c17f) | Persist SQLite on EFS across ordinary redeploys. Teardown deletes that volume. |
| [fd88439](https://github.com/TumblerWarren/AWS-MSP/commit/fd88439) | Keep variable files when CI saves a plan without an extension. |
| [84871c3](https://github.com/TumblerWarren/AWS-MSP/commit/84871c3) | Fetch candidate history so installer merges do not break ancestry checks. |
| [d323fc1](https://github.com/TumblerWarren/AWS-MSP/commit/d323fc1) | Fix bootstrap OIDC subject forms and deployment guidance. |
| [faede9f](https://github.com/TumblerWarren/AWS-MSP/commit/faede9f) | Persist repository deferrals without blocking later findings. |
| [ae79709](https://github.com/TumblerWarren/AWS-MSP/commit/ae79709) | Recognize reusable caller job prefixes in restore status. |
| [9bb32ee](https://github.com/TumblerWarren/AWS-MSP/commit/9bb32ee) | Refresh moved revisions before publishing patches; recover restore-only batches. |
| [67bcff6](https://github.com/TumblerWarren/AWS-MSP/commit/67bcff6) | Reuse repository deploy OIDC identity for restore apply. |
| [e838ec7](https://github.com/TumblerWarren/AWS-MSP/commit/e838ec7) | Pass AWS CLI JSON through a private temporary file. |
| [e37fb66](https://github.com/TumblerWarren/AWS-MSP/commit/e37fb66), [68e3037](https://github.com/TumblerWarren/AWS-MSP/commit/68e3037) | Scope restore verification and accept targeted incomplete plans. |
| [a409077](https://github.com/TumblerWarren/AWS-MSP/commit/a409077) | Require positive selected-instance evidence; reject omitted/deferred selected resources. See safety review. |
| [6089f83](https://github.com/TumblerWarren/AWS-MSP/commit/6089f83) | Permit CloudFormation preview change sets and persist non-HCL unit workspace. |
| [4e94f98](https://github.com/TumblerWarren/AWS-MSP/commit/4e94f98) | Enable test deploy-role chaining across provider accounts. `85007ef` added the test-only identity template. |
| [4e9155f](https://github.com/TumblerWarren/AWS-MSP/commit/4e9155f) | Fix Pulumi/CDK onboarding, sandbox proxy, secret access and Update IaC refusal. |
| [b8af6fa](https://github.com/TumblerWarren/AWS-MSP/commit/b8af6fa) | Fix OpenTofu minimal-image TLS/detection and Terragrunt render, egress and patching. |
| [e64faae](https://github.com/TumblerWarren/AWS-MSP/commit/e64faae) | Approve chained member plan roles; add repository AWS_ROLE_ARN restore fallback. Decision needed below. |
| [db2ae77](https://github.com/TumblerWarren/AWS-MSP/commit/db2ae77) | Add plan-role access to SSM `/msp/iac-secrets` passphrases. Decision needed below. |
| [43f3000](https://github.com/TumblerWarren/AWS-MSP/commit/43f3000) | Fix repository adoption preparation for dictionary target bindings. |

The live PAT mismatch was corrected in configuration; no secret is recorded here. MiniMax completed adoption after Kimi throttling. Serial patching avoided the shared sandbox contention error.

## User decisions still open

| Decision | Current behavior and choice needed |
|---|---|
| Apply-role source | `e64faae` falls back to repository `AWS_ROLE_ARN` during restore. This conflicts with the earlier decision that the engineer enters the apply role and it is never derived. Decide whether to retain this fallback or require the explicit binding end to end. Audit tests and guides against that choice. |
| Plan role and secrets | `db2ae77` permits reading SSM `/msp/iac-secrets` for encrypted IaC state. Decide whether that scope and prefix are accepted. Keep values runner-only; never send secrets or state to agents. |
| Ballast rename | Product title uses Ballast; repo, settings, roles and workflows still use MSP. Choose display/docs-only rename or a separate migration of technical identifiers. |
| Patcher default | Deployment still defaults to `in.moonshotai.kimi-k3.1`. Live runs hit 429; `minimax.minimax-m2.5` succeeded. Choose `MSP_PATCHER_MODEL_ID` before redeploy. Database model preferences will be lost. |
| Multi-account allow-lists | `MSP_APPROVED_PLAN_ROLES` and `MSP_APPROVED_APPLY_ROLES` are manually maintained repository variables. Decide whether to retain this setup or improve onboarding. Include every approved provider alias role; preserve the engineer's apply-role choice. |

## Teardown on 14 December 2026

The [teardown brief](C:/Users/sdsan/.msp-agent/TEARDOWN-BRIEF.md) requested deletion of platform and test workloads.
At this snapshot, no account teardown reports were present. `C:\Users\sdsan\.msp-agent\teardown-*.md` may still be in progress.
Do not treat a successful destroy workflow as a complete account inventory.

| Scope | GitHub evidence at snapshot | Interpretation |
|---|---|---|
| Compute | Destroy [49168376932](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49168376932) succeeded | Terraform workload destroy completed. |
| Edge prod/staging | [49168382781](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49168382781), [49168388754](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49168388754) succeeded | Both destroy dispatches completed. |
| Orders/payments | [49168394941](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49168394941), [49168401047](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49168401047) succeeded | Both destroy dispatches completed. |
| Member/two-accounts | [49168407098](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49168407098), [49168413229](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49168413229) succeeded | Both destroy dispatches completed. |
| Multi-account monorepo | [49168419432](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49168419432), [49168425383](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49168425383), [49168431183](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49168431183) succeeded | Three root destroy runs completed. |
| OpenTofu/Terragrunt | [49168443066](https://github.com/TumblerWarren/msp-iac-test-opentofu/actions/runs/49168443066), [49168448903](https://github.com/TumblerWarren/msp-iac-test-terragrunt/actions/runs/49168448903) succeeded | Engine destroy jobs completed. |
| CloudFormation/SAM | [49168436945](https://github.com/TumblerWarren/msp-iac-test-cloudformation/actions/runs/49168436945) destroy job succeeded | Run was still in progress on first read; job succeeded on follow-up. |
| CDK/Pulumi | [49168460561](https://github.com/TumblerWarren/msp-iac-test-cdk/actions/runs/49168460561), [49168454518](https://github.com/TumblerWarren/msp-iac-test-pulumi/actions/runs/49168454518) succeeded | Destroy jobs completed. CDKToolkit sweep remains unconfirmed. |
| Platform | [49168538713](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49168538713) failed at ?Empty the Terraform-managed drift report bucket? | Full platform deletion is unconfirmed. Read account reports before resume. |

Platform teardown targets ECS, ECR, EFS/database, coding-worker EC2, VPC endpoints, DynamoDB operations, report bucket, platform secrets and logs. It also removes Terraform-managed `msp-ci-plan-readonly`; platform deployment recreates it. This is the specific platform-role exception to the general IAM retention instruction.
Resume must assume the EFS app database is deleted. Old onboarding, findings, decisions and model preferences cannot be reused. Platform failure means residual billable resources still need confirmation from the teardown owners.

| Kept by instruction | Resume significance |
|---|---|
| All other IAM: roles, policies, users, OIDC providers, instance profiles | Retain deploy and member trust; do not rebuild IAM blindly. |
| StackSet stacks and all their resources | Keep member roles, test deploy identities, and member state bucket `msp-tfstate-334741109785`. |
| Hub state bucket `msp-sandbox-tfstate-135443845882` and contents | Retained state is required for resume. It can still incur small storage costs. |
| Anything containing `kiro`; AWS defaults/managed resources | Excluded from teardown. |
| GitHub repositories, variables and secrets | Retained; validate access and values without logging secrets. |
| AWS-MSP repository settings | Retained, including Actions and reusable workflow access settings. |

## Resume in this order

1. Read the final account teardown reports first. Resolve their failures and residual inventory. Refresh AWS sessions for hub `135443845882` and member `334741109785` in the private credentials/config files. Confirm both identities and expiry. Obtain org-admin access if StackSet verification needs it. Do not commit credentials.
2. Resolve the five user decisions above. Pull master. Check retained AWS-MSP sandbox variables/secrets, restricted UI CIDRs and deploy identity. Run **Deploy Platform AWS Infrastructure**, `.github/workflows/deploy-platform-infra.yml`, ref `master`, input `host_on_aws_fargate=true`. Wait for success and ECS health. Confirm image SHA and `MSP_WORKFLOWS_REF` match the deployed commit. This recreates `msp-ci-plan-readonly`. Record the new task public IP.
3. Refresh each IaC clone from remote `main`. Preserve local work. Re-apply each repository through its own deploy workflow, using the matrix below. Inspect retained state and secret dependencies first. Recreate deleted SSM passphrase parameters using the original secret values for encrypted state. Check CDK bootstrap before running bootstrap. Do not use MSP to deploy fixtures.
4. Sign in to the new app. Onboarding starts empty because the EFS database was deleted. Rediscover each repo/root/workspace, enter the repository apply role explicitly, bind state and provider read roles, approve, and request workflow installation. Restore image pins, secret references, allow-lists and root grouping from reviewed configuration.
5. Review and merge the workflow install PRs in each IaC repo. Ensure all four callers reference the deployed master SHA. Run Verify for every root and workspace. Do not merge old installer PRs blindly.
6. Apply clean baselines and scan every target. Require zero findings before injection. Continue the remaining A?F steps in the area table. Run Update IaC serially because the shared sandbox has one slot. Record run IDs, PRs, findings, refusals, and clean rescans in validation reports. Clean up every injected drift through the repository pipeline.
7. Run the full backend suite, frontend type check/lint/build, and workflow YAML/pin checks on final master. Reconcile docs and all twelve GOAL checks against that exact deployment.

| Repository | Own workflow and apply targets on `main` |
|---|---|
| `msp-iac-compute-security` | `terraform-deploy.yml`, `action=apply`, `envs/prod` / prod |
| `msp-iac-edge-platform` | `terraform-deploy.yml`, `action=apply`, environment `prod`, then `staging` |
| `msp-iac-microservices-monorepo` | `terraform-deploy.yml`, `action=apply`, `stack=orders`, then `stack=payments` |
| `msp-iac-test-member` | `deploy.yml`, `action=apply`, `stack=member`, then `stack=two-accounts` |
| `msp-iac-test-multi` | `deploy.yml`, `action=apply`, root `stacks/hub-app`, `stacks/member-app`, then `stacks/shared` |
| `msp-iac-test-opentofu` | `deploy.yml`, `action=apply`; restore passphrase dependency first |
| `msp-iac-test-terragrunt` | `deploy.yml`, `action=apply`; network before dependent app |
| `msp-iac-test-cloudformation` | `deploy.yml`, `action=apply`; CloudFormation and SAM units |
| `msp-iac-test-cdk` | `deploy.yml`, `action=bootstrap` only if needed, then `action=apply` |
| `msp-iac-test-pulumi` | `deploy.yml`, `action=apply`, stack `dev`; restore secrets dependency first |

Use current remote workflow input definitions for selector field names. Local clones and old installer refs can lag master.
Keep the trust constraints: two human checkpoints; MSP read-only customer AWS access; changes only through the repo pipeline; agents receive no credentials or state.

## Remaining work

- Finish teardown evidence and account inventories. Confirm EFS deletion, platform leftovers, CDKToolkit and any undeleted resources.
- Finish multi-account and engine acceptance from the area table. Publish missing per-area A?F reports.
- Retest `43f3000` adoption and selected-instance restore verification on the final deployed master.
- Decide role fallback, SSM secret scope, rename scope, model default and manual multi-account allow-lists.
- Review the unmerged [user-guide branch](https://github.com/TumblerWarren/AWS-MSP/tree/t3/write-msp-user-guides/msp-platform/docs/guides). Its local name is `t3/write-msp-user-guides`. It includes install, onboarding, limitations, troubleshooting and eleven pattern guides. This report does not merge it. Update its older multi-account/live-status claims before merging.
- Align MVP, PROJECT-VIEW, design docs and guides with decisions and current code. Preserve historical receipts as history.
- Prove all GOAL checks from one clean master push without manual fix-ups. Record commit, deployment and complete validation results.

## Report validation

Requested doc-scanning backend command: `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider -k doc` from `msp-platform/backend`.
Result: **18 passed, 1308 deselected** in 40.01 seconds. This was a documentation-only check, not a fresh full-suite run.
Only this report and the link at the top of GOAL.md are included in the report commit.
