[Pause status and resume guide](STATUS-AND-RESUME.md) ? current handoff and remaining work.

# Goal: a complete, working product (Ballast, working name Ballast)

The product is done when every check below passes on the real AWS org and the three real IaC repos, from a clean push
of `master`, with no manual fix-ups between steps. Until then, the work is not finished.

## Constraints that do not change

- Two human checkpoints only: the engineer's Restore AWS / Update IaC / Defer choice, and the PR merge review.
- Ballast has read-only AWS access. AWS changes run only in the IaC repo's own GitHub Actions with the repo's own role.
- Agents never get credentials or state.

## Acceptance checks

1. **Deploy.** "Deploy Platform AWS Infrastructure" on `master` succeeds on the first run. ECS runs the image of that
   commit, and `BALLAST_WORKFLOWS_REF` equals the last commit that changed the reusable workflows (`scripts/workflows_pin.py`).
   It is not the deployed commit, so a deploy that changes no workflow needs no install PR.
2. **Roles.** The StackSet `ballast-member-roles` is deployed to the org root. `ballast-member-plan`, `ballast-state-reader` and
   `ballast-member-investigator` exist in 135443845882 and 334741109785. `ballast-ci-plan-readonly` trusts the AWS-MSP repo
   and all three IaC repos (plain and ID subject forms).
3. **Repo deploys.** Each IaC repo's "Terraform deploy" workflow runs plan and apply on `main` without errors.
4. **Onboarding.** For each repo: the workflow install PR opens and is merged, and Verify passes for every root.
5. **No false drift.** A scan right after a clean apply reports zero findings.
6. **Restore AWS.** Inject drift (`scripts/inject_drift.py`), scan, pick Restore AWS: the repo's `ballast-restore` run
   fixes AWS, and a rescan is clean.
7. **Update IaC.** Inject drift, pick Update IaC: a PR opens, `ballast-pr-check` passes, merging it makes a rescan clean.
   `pr_group=root` gives one PR per root.
8. **Defer.** A deferred finding stays deferred and blocks nothing else.
9. **Investigation.** An AI investigation of a finding in 135443845882 runs through `ballast-member-investigator`.
10. **Multi-account.** One root deployed into 334741109785 passes checks 4 to 7.
11. **Docs.** `MVP.md`, `PROJECT-VIEW.md` and `design/*.md` match the code. No doc names a removed role or setting.
12. **Tests.** Backend tests, frontend type check, lint, build and the workflow YAML checks pass.

## Progress log

Record each check as it passes, with the commit and the run or evidence link.

### Status on 15 December 2026 (final acceptance, master `6846d67`)

All 12 checks pass on a fresh Ballast install. The last open item, multi-account Update IaC, passed: one PR per root in `msp-iac-test-multi` (#7, #8, #9) and both roots of `msp-iac-test-member` (#10, #11), serial merges, clean rescans, deferred findings kept, and a clean end state with zero open findings ([report](validation/ballast-multi-account.md)). Pulumi was dropped by decision and stays partial. Backend suite: 1558 passed, 2 skipped. Follow-ups are listed in [STATUS-AND-RESUME.md](STATUS-AND-RESUME.md).

### Status on 14 December 2026 (latest first; older entries below are history)

Every check has passed on live AWS and GitHub except where a report says otherwise. Reports are in
[validation/](validation/); the area-by-area table is in [STATUS-AND-RESUME.md](STATUS-AND-RESUME.md).

- Check 12 (tests): backend suite passed on the commit that adds scan persistence and the `waiting_restore` settle fix
  (1520 passed, 2 skipped). Two backend defects found in live runs are fixed with
  regression tests:
  - Scans were kept only in memory, so an app restart or ECS redeploy made `GET /api/scans/{id}` return 404 for scans
    whose GitHub run had succeeded (`scan-8cf2714a`, `scan-5be3aae9` in
    [live-opentofu-terragrunt.md](validation/live-opentofu-terragrunt.md)). Scans are now stored in the `scanrecord`
    table, loaded on a lookup miss, and saved after every poll.
  - Repository batches labelled `waiting_restore` stayed in that state after their restore runs finished, for two
    reasons: the watcher skipped batches whose repository lane was already released, and a failing PR sync stopped the
    advance step. The watcher now settles such batches (completed, or `needs_decisions` when a restore failed or its
    record is gone) and no longer lets a PR sync error block it.
- Onboarding automation (`9df68f2`, [onboarding-automation.md](onboarding-automation.md)): after approval Ballast sets
  `AWS_CI_PLAN_ROLE_ARN`, `BALLAST_APPROVED_PLAN_ROLES`, `BALLAST_APPROVED_APPLY_ROLES` and the pinned engine image variables in the
  IaC repository (a differing existing value is a conflict, never overwritten). Apply roles are prefilled and need a
  confirmation tick. A checklist tracks each step. Passphrases live at `/ballast/iac-secrets/<owner>/<repo>/<name>`.
  `BALLAST_WORKFLOWS_REF` is the last workflow-changing commit, not the deployed commit. The manually maintained allow-lists
  are gone.
- Check 11 (docs): user guides merged in `ballast-platform/docs/guides/` and updated to match master, with each pattern marked
  verified live where its report passed.
- Check 10 (multi-account) passed for a single repository root in member account 334741109785
  ([live-multi-account.md](validation/live-multi-account.md)): onboarding and Verify, clean baselines, Restore AWS,
  grouped cross-account Restore in one run (49272258076), Update IaC (PR 8, gate 49274491365, merged, clean scans) and
  Defer. The multi-account monorepo `msp-iac-test-multi` passed apply, Verify, baselines, Restore, Defer and clean
  rescans; its Update IaC is not proven because the shared coding sandbox was busy
  ([live-multi-account-monorepo.md](validation/live-multi-account-monorepo.md)).
- Check 9 (investigation) passed again in the member account: `inv_43823b98b8` assumed `ballast-member-investigator` in
  334741109785 (CloudTrail event `482b9e56-a00f-30c9-b30f-ab83060ffb45`).
- Checks 4 to 8 re-passed on a recreated database for the original repositories
  ([live-regression-original-repos.md](validation/live-regression-original-repos.md)) and for Terraform workspaces
  ([live-terraform-workspaces.md](validation/live-terraform-workspaces.md)).
- Engine areas ([validation/](validation/)): OpenTofu and Terragrunt A to F passed
  ([live-opentofu-terragrunt.md](validation/live-opentofu-terragrunt.md)). CloudFormation and SAM passed, with Update IaC
  refused cleanly ([live-cloudformation-sam.md](validation/live-cloudformation-sam.md)). CDK and Pulumi have no live
  report: the last recorded state is a successful Verify and scan for CDK, and a Pulumi Verify that failed and was
  followed by several Pulumi fixes on master. They are the open item.
- Check 1: platform deploys on 14 December succeeded
  ([49253178742](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49253178742) on `04683bc`,
  [49270861937](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49270861937) on `8caccf4`). Since `9df68f2` the
  workflow ref follows the last workflow-changing commit.
- Check 2: member roles reached in 334741109785 through Verify, scans and investigation in the member-account runs above.
  The org-root StackSet coverage still needs a final read-only audit.

### History

- 2026-12-13 check 6 passed on `68e30378134d4953d6d49f85bed33ac569083a59`:
  - Monorepo `stacks/orders` billing queue `fnd_01fdac4edc` restored (`VisibilityTimeout` 240 -> 90) in
    [49149188712](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149188712);
    clean rescan `scan-2a555ecd` ([49149665904](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149665904),
    only deferred `fnd_955d9f4c13` present).
  - Monorepo `stacks/payments` log group `fnd_b3de041dc0` restored (retention 90 -> 30) in
    [49149192091](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149192091);
    clean rescan `scan-f45c51da` ([49149672061](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149672061),
    zero findings).
  - Compute `envs/prod` log group `fnd_573626c1c8` restored (retention 90 -> 14) with Plan, Apply, and Verify all
    passing in [49154100325](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49154100325);
    clean rescan `scan-ac58509b` ([49154582580](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49154582580),
    zero findings).
- 2026-12-13 check 7 passed on `68e30378134d4953d6d49f85bed33ac569083a59`:
  - Edge PR [4](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/4) merged (`fb11a345`), clean rescans
    [49145459282](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49145459282) and 49145462192.
  - Monorepo `pr_group=root` opened separate PRs from batch `b1ce05bc55f64a3dbe795cee8a7abf8e`:
    `stacks/orders` queue `fnd_b4c27c4b84` -> [PR 8](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/8)
    (gate [49156588305](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49156588305),
    merged `d176e37a`, clean rescan `scan-3774d0fb` / 49157367428) and `stacks/payments` log group `fnd_6df1633e5e` ->
    [PR 9](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/9)
    (gate [49156600894](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49156600894),
    merged `6f91ec5e`, clean rescan `scan-c525eab1` / 49157374099).
  - Compute `envs/prod` log group `fnd_5f3f3f363a` ->
    [PR 9](https://github.com/TumblerWarren/msp-iac-compute-security/pull/9)
    (gate [49156942185](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49156942185),
    merged `ee6ff05c`, clean rescan `scan-30b2bbde` / 49157370977).
- 2026-12-13 check 8 passed: orders log finding `fnd_955d9f4c13` (deferred in batch `ae245c9ca31f4ecda4380855e6c787e2`)
  remained `deferred` across repeated scans (`49149665904`, `49154759101`, `49157367428`), Restore AWS
  (`49149188712`, `49149192091`), and Update IaC PRs (`#8`, `#9`), and did not block any other work.
- 2026-12-13 resumed: pushed `9bb32eeee6cd62b5c5f251f0bd005ffc15c7d978` after backend
  1298 passed, 2 skipped and eight workflow YAML/pin checks. Deployment
  [49145022209](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49145022209) succeeded.
- 2026-12-13 check 7 edge passed: policy run 49143967122 succeeded; reviewed and merged
  [edge PR 4](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/4) at merge `fb11a345f3b6ed9af778de53678d8ebdff904785`.
  Post-merge scans prod [49145459282](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49145459282)
  and staging 49145462192 completed with zero findings. Compute and monorepo adoption remain pending.

- 2026-12-13 check 1 passed: deploy run 49137446211 on `296c17f` succeeded; ECS runs that commit; database now on EFS.
- 2026-12-13 check 2 partly: StackSet roles exist in 135443845882; `ballast-ci-plan-readonly` trusts AWS-MSP and the three
  repos in both subject forms. 334741109785 not yet checked.
- 2026-12-13 check 3 passed: plan and apply succeeded for orders, payments, compute-security prod and edge prod
  (monorepo runs 49136657714, 49136660526; compute 49136663378; edge 49136666001).
- Supply chain: Terraform, providers and actions pinned to pre-incident releases (`bf6ae93`, `supply-chain-pins.md`).
- 2026-12-13 live acceptance setup: deploy run [49138699139](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49138699139)
  passed on `b46d876b10235e5927cd5b832d4d4bba8b28c3b4` after updating BALLAST_GITHUB_PAT to the supplied PAT.
  The previously deployed token returned HTTP 403 for Actions variables and could not install workflow callers.
  Installed and merged compute-security PR 2, edge-platform PR 1 and microservices-monorepo PR 1.
- 2026-12-13 check 12 passed locally with the saved-plan discovery regression fix: backend 1287 passed, 2 skipped;
  frontend TypeScript, ESLint and Vite build passed; all 7 workflow YAML files parsed successfully.
- 2026-12-13 check 4 partial: Verify passed for compute-security prod (49139434262), edge prod (49139434177),
  orders (49139434272) and payments (49139434907). Edge staging had empty state; its normal Terraform apply
  succeeded in run 49139453962, then verification was retried.
- 2026-12-13 check 4 passed on workflow commit `b46d876b10235e5927cd5b832d4d4bba8b28c3b4`: edge staging
  Verify retry [49140084087](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49140084087)
  succeeded, completing verification of all five targets. Installation PRs:
  [compute 2](https://github.com/TumblerWarren/msp-iac-compute-security/pull/2),
  [edge 1](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/1),
  [monorepo 1](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/1).
- 2026-12-13 check 5 blocked by a workflow bug, not a drift finding: clean scans 49139662167, 49139664824,
  49139667427 and 49139670091 failed because shallow candidate checkouts could not prove ancestry after
  the required workflow-install merge. Fetch full history for drift and restore candidate checkouts.
- 2026-12-13 check 10 access blocked: the hub PowerUser session cannot assume member-plan, state-reader or
  member-investigator in 334741109785 (STS AccessDenied). StackSet ballast-member-roles is absent from this account
  in ap-south-1 and us-east-1; it is not a delegated StackSets administrator. Organization-admin access is
  needed to verify/deploy member roles, and member-account deploy access is needed for a real test root.
- 2026-12-13 check 5 passed on `84871c32d9ee766c33f0b0d144840971fb11dbe8`: all five baseline scans
  completed with zero findings. Orders 49141123308, payments 49141134882, compute prod 49141131953,
  edge prod 49141126239, edge staging 49141129080. Updated callers merged through compute PR 3,
  edge PR 2 and monorepo PR 2. Platform deployment 49140531288 succeeded.
- 2026-12-13 Defer bug reproduced live: repository batch ae245c9ca31f4ecda4380855e6c787e2 recorded
  drift_deferred for orders finding fnd_955d9f4c13 without marking it deferred; it remained open/investigated.
  Fix marks fully deferred findings deferred and omits them from later repository decision requirements.
  Validation: backend 1291 passed, 2 skipped, including deferral persistence and new-finding independence tests.
- 2026-12-13 check 9 passed on `84871c3`: orders finding fnd_955d9f4c13, investigation inv_238a22a60a,
  trace trc_31126eef10 completed through strands-bedrock-mcp with AWS API and CloudTrail MCP servers.
  CloudTrail AssumeRole event 33d344a8-f667-4e85-bcf6-9ce44b6ee161 at 17:36:31 UTC confirms the platform
  task assumed arn:aws:iam::135443845882:role/ballast-member-investigator successfully.
- 2026-12-13 Restore acceptance found caller-prefixed GitHub job names (`ballast / ...`) were not recognized
  when reading restore status. Normalize the caller prefix before classifying plan/apply/verify outcomes.
  Ten targeted status tests pass, covering both bare and prefixed names. Initial bearer-only restore runs
  were intentionally plan-only; retries use an authenticated engineer session to issue apply authorization.
- 2026-12-13 check 6 blocked by existing apply-role trust: authorized restore retries compute 49142276571,
  edge 49142281660 and payments 49142288135 passed plan/gate but failed assuming ballast-ci-terraform in the
  sandbox apply environment. Read-only IAM inspection confirms the role trusts these IaC repositories only
  with ref:refs/heads/main subjects, not environment:sandbox. The lead subsequently chose to remove the
  restore apply environment so it reuses the repository deploy identity. No IAM trust edit is required.
  Read-only jobs retain ballast-onboarding. No IAM role was changed by hand.
- 2026-12-13 check 12 passed after integrating remote bootstrap/docs/cost changes and the caller-job status fix:
  backend 1296 passed, 2 skipped; all 8 workflow YAML files parsed. Frontend was unchanged since its passing checks.
- 2026-12-13 live loop stopped as instructed when the supplied hub session returned ExpiredTokenException.
  Refresh profile hub in C:\Users\sdsan\.ballast-agent\credentials before resuming AWS verification or injection.
  Check 7 partial: edge adoption PR [4](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/4),
  head 39276ce5f38b68e297860ef38c83a30abff1f3a4; policy run 49143967122 was running at handoff. Not merged.
  Compute adoption returned HTTP 500 again after its fresh scan; its latest cause needs inspection with a fresh session.
  Checks 7 and 8 remain incomplete. Injected retention=90 remains in compute, edge prod, orders and payments;
  orders billing SQS VisibilityTimeout=240 also remains. No AWS resource was deleted.
- 2026-12-13 local follow-up fixes: detect branch movement before publishing a repository decision and refresh
  unchanged drift automatically; recover interrupted restore-only batches without assuming patch updates exist.
  Backend 1298 passed, 2 skipped; all 8 workflow YAML files parsed. These follow-ups are committed locally but
  not deployed: the last pushed/deployed master is 37d25b158e2c25310ceeaf8fbbc2977265fe8b57,
  deployment [49142785392](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49142785392) succeeded.
