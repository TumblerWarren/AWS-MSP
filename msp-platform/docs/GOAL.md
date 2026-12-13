# Goal: a complete, working product (Ballast, working name MSP)

The product is done when every check below passes on the real AWS org and the three real IaC repos, from a clean push
of `master`, with no manual fix-ups between steps. Until then, the work is not finished.

## Constraints that do not change

- Two human checkpoints only: the engineer's Restore AWS / Update IaC / Defer choice, and the PR merge review.
- MSP has read-only AWS access. AWS changes run only in the IaC repo's own GitHub Actions with the repo's own role.
- Agents never get credentials or state.

## Acceptance checks

1. **Deploy.** "Deploy Platform AWS Infrastructure" on `master` succeeds on the first run. ECS runs the image of that
   commit, and `MSP_WORKFLOWS_REF` equals that commit.
2. **Roles.** The StackSet `msp-member-roles` is deployed to the org root. `msp-member-plan`, `msp-state-reader` and
   `msp-member-investigator` exist in 135443845882 and 334741109785. `msp-ci-plan-readonly` trusts the AWS-MSP repo
   and all three IaC repos (plain and ID subject forms).
3. **Repo deploys.** Each IaC repo's "Terraform deploy" workflow runs plan and apply on `main` without errors.
4. **Onboarding.** For each repo: the workflow install PR opens and is merged, and Verify passes for every root.
5. **No false drift.** A scan right after a clean apply reports zero findings.
6. **Restore AWS.** Inject drift (`scripts/inject_drift.py`), scan, pick Restore AWS: the repo's `msp-restore` run
   fixes AWS, and a rescan is clean.
7. **Update IaC.** Inject drift, pick Update IaC: a PR opens, `msp-pr-check` passes, merging it makes a rescan clean.
   `pr_group=root` gives one PR per root.
8. **Defer.** A deferred finding stays deferred and blocks nothing else.
9. **Investigation.** An AI investigation of a finding in 135443845882 runs through `msp-member-investigator`.
10. **Multi-account.** One root deployed into 334741109785 passes checks 4 to 7.
11. **Docs.** `MVP.md`, `PROJECT-VIEW.md` and `design/*.md` match the code. No doc names a removed role or setting.
12. **Tests.** Backend tests, frontend type check, lint, build and the workflow YAML checks pass.

## Progress log

Record each check as it passes, with the commit and the run or evidence link.

- 2026-12-13 check 1 passed: deploy run 49137446211 on `296c17f` succeeded; ECS runs that commit; database now on EFS.
- 2026-12-13 check 2 partly: StackSet roles exist in 135443845882; `msp-ci-plan-readonly` trusts AWS-MSP and the three
  repos in both subject forms. 334741109785 not yet checked.
- 2026-12-13 check 3 passed: plan and apply succeeded for orders, payments, compute-security prod and edge prod
  (monorepo runs 49136657714, 49136660526; compute 49136663378; edge 49136666001).
- Supply chain: Terraform, providers and actions pinned to pre-incident releases (`bf6ae93`, `supply-chain-pins.md`).
- 2026-12-13 live acceptance setup: deploy run [49138699139](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49138699139)
  passed on `b46d876b10235e5927cd5b832d4d4bba8b28c3b4` after updating MSP_GITHUB_PAT to the supplied PAT.
  The previously deployed token returned HTTP 403 for Actions variables and could not install workflow callers.
  Installed and merged compute-security PR 2, edge-platform PR 1 and microservices-monorepo PR 1.
- 2026-12-13 check 12 passed locally with the saved-plan discovery regression fix: backend 1287 passed, 2 skipped;
  frontend TypeScript, ESLint and Vite build passed; all 7 workflow YAML files parsed successfully.
