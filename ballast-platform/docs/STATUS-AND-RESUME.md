# Status and resume guide

## Out-of-band detection (20 December 2026, branch `feature/out-of-band-discovery`, [PR #12](https://github.com/TumblerWarren/AWS-MSP/pull/12))

**State: built, tested, open for review, not merged. Nothing is deployed.** The sandbox platform and the test infrastructure were destroyed after the last live test. The hub holds only the state and CDK buckets and the free StackSet roles. The UI allow-list variable `BALLAST_ALLOWED_UI_CIDRS` is back to its original value.

What the branch adds: change-source attribution, state written outside the pipeline, State ahead of code findings, unmanaged-resource discovery (Cloud Control by default, with an existence check for Resource Explorer candidates and a 24-hour attribution retry), Adopt into IaC with an automatic cleanup PR, new gate rules (`ADOPT_*`, `CODIFY_STATE_*`, `ADOPT_CLEANUP_*`), and CI permission template `2026-12-19.2`. Backend suite: 2207 passed, 2 skipped. Live results, defects found and what was not covered: [out-of-band-live-test.md](validation/out-of-band-live-test.md). Operator guide: [unmanaged-and-out-of-band.md](guides/unmanaged-and-out-of-band.md). Design: [design/out-of-band-changes.md](design/out-of-band-changes.md).

Before merging PR #12:
1. Set the StackSet `MSP-ReadOnly` parameter `PlatformBranch` back to `master`. It currently trusts `feature/out-of-band-discovery` so the platform could be deployed from the branch for testing. The StackSet is already on template `2026-12-19.2`.
2. Merge the PR.
3. Redeploy once from `master` and run **Destroy Platform AWS Infrastructure** as a smoke test. The `DetachNetworkInterface` fix was verified on the branch only.

To resume testing later: update the StackSet if `template_version` changed, add your IP to `BALLAST_ALLOWED_UI_CIDRS`, run **Deploy Platform AWS Infrastructure** from the branch (`host_on_aws_fargate=true`), apply the test repository through its own deploy workflow, request workflow installation for each target if the workflow pin moved (`BALLAST_WORKFLOWS_REF` follows the last commit that changed `scripts/` or `packages/`), merge the install PRs, Verify and rescan. Then restore the allow-list and destroy everything.

Not yet done:
- Open the new UI screens in a browser (kind badges and filter, Run discovery, Change source card, Adopt and Ignore panel, state notices and history, ignore list).
- Complete **Restore AWS** through a signed-in console session. A scripted call can only plan; the apply needs an engineer session.
- Run the Resource Explorer existence check, the discovery coverage rule, Ignore, the member account and non-Terraform engines against live AWS. They are covered by tests only.

Known follow-ups:
- `msp-ci-terraform`-style deploy roles that no onboarded repository manages show up as high-severity unmanaged findings. Ignore them or add an exclude pattern. A default policy for them has not been decided.
- The cleanup PR gate shows `STALE_EVIDENCE` as a harmless review item.


## Final acceptance (15 December 2026, fresh Ballast install, master `6846d67`)

All areas passed A to F on the fresh install: the three original Terraform repositories, OpenTofu, Terragrunt, CloudFormation, SAM, CDK (Update IaC refused cleanly for CFN/SAM/CDK) and multi-account. The last open test, multi-account Update IaC, passed: `msp-iac-test-multi` PRs #7, #8 and #9 (one per root, gate runs 49497532776, 49497551017, 49497569942) merged serially, each rescan resolved its finding while deferred findings stayed deferred, and `msp-iac-test-member` PRs #10 and #11 cover both roots. Final `deploy.yml` apply on all five roots, AWS readback matched IaC, and final scans show zero open findings ([report](validation/ballast-multi-account.md)). Pulumi was dropped by decision and stays partial (not verified). Full backend suite on master: **1558 passed, 2 skipped**.

Follow-ups:
- Re-running the gate after an infrastructure-caused policy-gate failure returns HTTP 409 "Immutable approval record already exists with different terms". Recovery today is cancel the batch and resubmit.
- Raise the SSO PowerUserAccess session duration (sessions last about 2 hours, long tests need refreshes).
- A new IaC repository needs its pattern added to the StackSet parameter `PlanRoleRepositories` before the hub plan role trusts it. Each new CI permission needs a template_version bump and a StackSet update.
- Open decisions: keep explicit repository list versus owner wildcard for the plan role; keep the restore `AWS_ROLE_ARN` fallback (`e64faae`).
- Housekeeping: delete branch `pre-ballast`, remove old `msp-*` StackSet instances and the `msp-ci-terraform` trust, rotate the OpenCode provider API key, revoke the temporary GitHub token and AWS sessions.

The older sections below are history from before the final run. Where they list Update IaC for the multi-account monorepo, CDK, or the rename as open, this section supersedes them.

Current installation (15 December 2026): the StackSet now owns the hub plan role. Set PlanRoleRepositories to explicit repositories or reviewed wildcards (this install: TumblerWarren/msp-iac-*,TumblerWarren/AWS-MSP); empty trusts nobody. Existing Terraform-owned roles require the [ordered ownership transfer](MIGRATION-TO-BALLAST.md#hub-plan-role-ownership-transfer-2026-12-15): deploy deletion first, then update the StackSet. The runtime boundary remains unchanged. Application registration does not control IAM trust.

Deploy the single `bootstrap/org/roles.json` StackSet, take hub outputs `CiRoleArn` and `StateBucketName` into `AWS_CI_ROLE_ARN` and `TF_STATE_BUCKET`, then run Deploy Platform. The StackSet creates `ballast-ci-terraform`; hub Terraform bootstrap and the separate CI-role workflow are removed. For hub 135443845882 reuse the existing OIDC provider and msp-sandbox-tfstate-135443845882 bucket (both creation flags false). See [installation](guides/install-platform.md). The hub CI role uses generated scoped grants (no AdministratorAccess); all infra roles require the StackSet runtime boundary. The deploy preflight checks release permissions; see [permission maintenance](permissions.md).

StackSet consolidation local validation (2026-12-14): `uv sync`; full backend suite **1538 passed, 2 skipped** (443.48s), including supply-chain pins; final permission-contract suite **6 passed**. Terraform `infra` and optional `bootstrap/org` wrapper: fmt-check and validate passed in the digest-pinned 1.10.5 container. Both StackSet templates passed cfn-lint in python:3.12-slim. All eight workflow YAML files parsed. The original member-role resources and test-only iac-test-deploy.json remain unchanged. No AWS/GitHub API calls, push or deployment performed.


Snapshot: 14 December 2026, after live validation on master `31adf37` plus the scan persistence and batch settle fixes
described below. No AWS calls were made to write this update. It was written from the reports in
[validation/](validation/) and the code on master. Run status can change after this snapshot.
Pass means the cited test passed. Partial means some steps passed or final evidence is missing. Not started means no live
acceptance evidence was found.

## GOAL checks

| Check | Status | Evidence and remaining scope |
|---|---|---|
| 1 Deploy | Pass | Deploys [49253178742](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49253178742) (`04683bc`) and [49270861937](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49270861937) (`8caccf4`) succeeded. `BALLAST_WORKFLOWS_REF` is the last commit that changed the reusable workflows, not the deployed commit (`9df68f2`). |
| 2 Roles | Partial | Hub trust and member roles in 334741109785 work (Verify, scans, investigation). A final read-only audit of org-root StackSet coverage and every trust subject is still open. |
| 3 Repo deploys | Pass | Every fixture repository ran its own plan/apply. See the area table. |
| 4 Onboarding | Pass | All original targets verified again on a recreated database. [Regression](validation/live-regression-original-repos.md), [acceptance](validation/live-acceptance-2026-12-13.md). |
| 5 No false drift | Pass | Zero findings after clean applies. Same reports. |
| 6 Restore AWS | Pass | Original repositories, workspaces, member accounts and OpenTofu, Terragrunt, CloudFormation and SAM restores passed with clean rescans. |
| 7 Update IaC | Pass | Original repositories, workspaces, member root, OpenTofu and Terragrunt PRs passed gates, merged and rescanned clean. |
| 8 Defer | Pass | Deferred findings survived scans and independent actions. [Workspace report](validation/live-terraform-workspaces.md). |
| 9 Investigation | Pass | Investigator AssumeRole in 135443845882 and in member account 334741109785 ([report](validation/live-multi-account.md)). |
| 10 Multi-account | Pass | Single-repository member root passed onboarding, baseline, Restore, grouped cross-account Restore, Update IaC and Defer ([report](validation/live-multi-account.md)). The multi-account monorepo passed everything except Update IaC ([report](validation/live-multi-account-monorepo.md)). |
| 11 Docs | Pass for guides | User guides merged and brought up to date with master and the reports. [Removal ledger](validation/no-ballast-write-roles.md), [wiring audit](validation/live-path-wiring-audit.md), [bootstrap audit](validation/bootstrap-docs-sync.md). MVP, PROJECT-VIEW and design docs were not re-audited here. |
| 12 Tests | Pass | Full backend suite on the commit that adds the fixes below: see "Test receipt" at the end. Frontend was not touched by this update. |

GOAL still asks for one clean master push with no manual fix-ups. The checks passed on several commits. That final
single-deployment acceptance is open.

## Tested areas

A to F mean own deploy, onboarding/Verify, clean scan, Restore AWS, Update IaC, and Defer. The [engine brief](C:/Users/sdsan/.ballast-agent/ENGINE-TEST-BRIEF.md) defines them.
A successful Actions run alone does not prove zero findings or a complete A to F loop.

| Area | Status | Report |
|---|---|---|
| Terraform single root | Pass | [acceptance](validation/live-acceptance-2026-12-13.md), [regression](validation/live-regression-original-repos.md) |
| Terraform workspaces | Pass | [workspaces](validation/live-terraform-workspaces.md): isolation, mixed batch, D to F, clean cleanup |
| Terraform monorepo | Pass | [acceptance](validation/live-acceptance-2026-12-13.md), [regression](validation/live-regression-original-repos.md): `pr_group=root`, separate PRs |
| Multi-account (single repository) | Pass | [live-multi-account.md](validation/live-multi-account.md). Separate Update IaC on `stacks/two-accounts` is not claimed. |
| Multi-account monorepo | Pass except Update IaC | [live-multi-account-monorepo.md](validation/live-multi-account-monorepo.md). Update IaC was blocked by a busy shared sandbox and has to be repeated. |
| OpenTofu | Pass | [live-opentofu-terragrunt.md](validation/live-opentofu-terragrunt.md) |
| Terragrunt | Pass | [live-opentofu-terragrunt.md](validation/live-opentofu-terragrunt.md) |
| CloudFormation | Pass | [live-cloudformation-sam.md](validation/live-cloudformation-sam.md). Update IaC refused cleanly (unsupported). |
| SAM | Pass | [live-cloudformation-sam.md](validation/live-cloudformation-sam.md), two consecutive restores. Update IaC refused cleanly. |
| CDK | Pass | [live-pulumi-cdk.md](validation/live-pulumi-cdk.md): Verify, scans, Restore AWS (run 49263913532), Update IaC refusal (HTTP 409), Defer and cleanup. |
| Pulumi | Partial | [live-pulumi-cdk.md](validation/live-pulumi-cdk.md): Verify passed (run 49278466179) and the default Restore refusal is confirmed. Tag-only Restore and the Update IaC refusal are not proven. Testing stopped by decision with `BALLAST_ENABLE_PULUMI_RESTORE` unset. |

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
| [e64faae](https://github.com/TumblerWarren/AWS-MSP/commit/e64faae) | Approve chained member plan roles; add repository AWS_ROLE_ARN restore fallback. |
| [db2ae77](https://github.com/TumblerWarren/AWS-MSP/commit/db2ae77) | Add plan-role access to SSM `/ballast/iac-secrets` passphrases. |
| [43f3000](https://github.com/TumblerWarren/AWS-MSP/commit/43f3000) | Fix repository adoption preparation for dictionary target bindings. |
| [f1e7013](https://github.com/TumblerWarren/AWS-MSP/commit/f1e7013) | Group repository restores by verified state target. |
| [a8e5875](https://github.com/TumblerWarren/AWS-MSP/commit/a8e5875) | Fix Update IaC adoption approval for typed scan evidence. |
| [8caccf4](https://github.com/TumblerWarren/AWS-MSP/commit/8caccf4) | Recover stale repository decision lanes and allow batch cancellation. |
| [535378e](https://github.com/TumblerWarren/AWS-MSP/commit/535378e) | Remove the slot container a stopped platform task left behind, then retry once. |
| [bff4fcd](https://github.com/TumblerWarren/AWS-MSP/commit/bff4fcd), [69f275d](https://github.com/TumblerWarren/AWS-MSP/commit/69f275d), [ef38b8e](https://github.com/TumblerWarren/AWS-MSP/commit/ef38b8e) | A complete CloudFormation/SAM drift scan resolves findings whose resource is in sync, including string and timestamp serials. |
| [9df68f2](https://github.com/TumblerWarren/AWS-MSP/commit/9df68f2) | Onboarding automation: repository variables, prefilled apply roles and images, checklist, per-repository passphrase paths, stable workflow pin. See [onboarding-automation.md](onboarding-automation.md). |
| This update | Scans are stored in the database, so `GET /api/scans/{id}` survives an app restart. The watcher settles `waiting_restore` batches whose restores finished and no longer stops when PR sync fails. |

The live PAT mismatch was corrected in configuration; no secret is recorded here.

## Decisions

| Decision | State |
|---|---|
| Apply-role source | Resolved by `9df68f2`. Ballast suggests the apply role from the repository's deploy workflow or provider `assume_role`, and the engineer must tick a confirmation before approval. The server refuses an unconfirmed inferred role. The `e64faae` restore fallback to repository `AWS_ROLE_ARN` still exists in the workflows; confirm it is wanted. |
| Plan role and secrets | Resolved by `9df68f2`. The plan role may read `/ballast/iac-secrets/*`, and each run's session policy denies `ssm:GetParameter` outside `/ballast/iac-secrets/<owner>/<repo>/`. Binding approval refuses other paths. |
| Ballast rename | Open. Product title uses Ballast. Repository, settings, roles and workflows keep the Ballast names for now. Choose a display-only rename or a separate migration of technical identifiers. |
| Patcher default | Open. Deployment still defaults to `in.moonshotai.kimi-k3.1`, which hit 429 in live runs. `minimax.minimax-m2.5` succeeded. Choose `BALLAST_PATCHER_MODEL_ID` before the next redeploy. Database model preferences are lost on a database reset. |
| Multi-account allow-lists | Resolved by `9df68f2`. Ballast sets `BALLAST_APPROVED_PLAN_ROLES` and `BALLAST_APPROVED_APPLY_ROLES` after approval, including every provider alias role. A differing existing value is shown as a conflict and never overwritten. |

## Teardown history

On 14 December the platform and test workloads were destroyed, then recreated for the resumed live runs, which used a new
database. Destroy dispatches for every fixture repository succeeded. The platform destroy
[49168538713](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49168538713) failed once at emptying the drift report
bucket; `0ee3fcf` fixed that and `04683bc` made destroy tolerate already-removed worker endpoints. The later platform deploys
above succeeded. This update did not inspect AWS, so the current account inventory is unconfirmed: read the latest
`C:\Users\sdsan\.ballast-agent\teardown-*.md` reports and check the account before assuming anything is running or removed.

Kept by instruction: all IAM other than the Terraform-managed `ballast-ci-plan-readonly`, StackSet stacks and their
resources (including member state bucket `ballast-tfstate-334741109785`), hub state bucket `ballast-tfstate-135443845882`
and its contents, anything containing `kiro`, AWS defaults, GitHub repositories, variables and secrets, and the AWS-MSP
repository settings. That historical deployment recreated `ballast-ci-plan-readonly`; current releases create it through the StackSet instead.

## Resume in this order

1. Confirm the platform and account state (see Teardown history). Refresh AWS sessions for hub `135443845882` and member
   `334741109785` in the private credentials files. Do not commit credentials.
2. Choose the open decisions above. Pull master. Run **Deploy Platform AWS Infrastructure**
   (`.github/workflows/deploy-platform-infra.yml`, ref `master`, `host_on_aws_fargate=true`). Confirm ECS runs the deployed
   image. `BALLAST_WORKFLOWS_REF` is the last workflow-changing commit, so it can differ from the image commit.
3. Re-apply each fixture through its own deploy workflow (table below). Recreate deleted SSM passphrase parameters at
   `/ballast/iac-secrets/<owner>/<repo>/<name>` with the original values for encrypted state. Check CDK bootstrap before
   running it. Do not use Ballast to deploy fixtures.
4. Sign in to the new app. Rediscover each repository, review the prefilled apply role (tick the confirmation), approve
   and request workflow installation. Ballast then sets the repository variables itself. Follow the checklist for conflicts
   and for engines with no pinned image.
5. Merge the install PRs. A platform deploy that changes no reusable workflow needs none. Run Verify for every root.
6. Finish the open areas: Update IaC for the multi-account monorepo, and the full A to F loop for CDK and Pulumi. Run
   Update IaC serially because the shared sandbox has one slot. Record run IDs, PRs, findings, refusals and clean rescans in
   validation reports, and clean up injected drift through the repository pipeline.
7. Run the full backend suite, frontend type check, lint and build, and the workflow YAML and pin checks on final master.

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
Keep the trust constraints: two human checkpoints; Ballast read-only customer AWS access; changes only through the repository
pipeline; agents receive no credentials or state.

## Remaining work

- Repeat Update IaC on the `msp-iac-test-multi` roots when the shared sandbox is free, and add a separate Update IaC loop
  for `stacks/two-accounts`.
- Run and report CDK and Pulumi A to F. Diagnose the Pulumi Verify failure against current master first.
- Final read-only audit of org-root StackSet coverage (check 2) and the current account inventory after teardown.
- Decide the rename scope, the patcher default, and whether the restore apply-role fallback from `e64faae` stays.
- Re-audit MVP, PROJECT-VIEW and the design docs against current code. Preserve historical receipts as history.
- Prove all GOAL checks from one clean master push without manual fix-ups, and record commit, deployment and validation
  results.

## Test receipt

Backend, from `ballast-platform/backend`: `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider` on the commit that adds scan persistence and the batch settle fix: **1520 passed, 2 skipped** in 386 seconds. Frontend was not touched.
