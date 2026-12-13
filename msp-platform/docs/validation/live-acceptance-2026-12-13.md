# Live acceptance handoff: 13 December 2026

Stopped when the supplied hub session expired, as instructed. Refresh profile `hub` in
`C:\Users\sdsan\.msp-agent\credentials`; do not send credentials in chat.

## Results

| Check | Result | Evidence |
|---|---|---|
| 4 Onboarding | Pass | All five targets verified. Compute 49139434262; edge prod 49139434177; edge staging 49140084087; orders 49139434272; payments 49139434907. |
| 5 No false drift | Pass | Zero findings: compute 49141131953; edge prod 49141126239; edge staging 49141129080; orders 49141123308; payments 49141134882. Workflow commit `84871c32d9ee766c33f0b0d144840971fb11dbe8`. |
| 6 Restore AWS | Blocked | Authorized runs compute 49142276571, edge 49142281660, payments 49142288135 passed plan/gate, then failed OIDC assumption of the repository apply role. |
| 7 Update IaC | Incomplete | [Edge PR 4](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/4), head `39276ce5f38b68e297860ef38c83a30abff1f3a4`; policy run 49143967122 running at handoff; unmerged. Compute returned HTTP 500 on its retry; latest cause uninspected because the hub session expired. Monorepo adoption not submitted. |
| 8 Defer | Incomplete | Live deferral bug reproduced for `fnd_955d9f4c13`; fix deployed, but live persistence and independence checks remain to run. |
| 9 Investigation | Pass | Orders `fnd_955d9f4c13`, investigation `inv_238a22a60a`, trace `trc_31126eef10`. CloudTrail AssumeRole event `33d344a8-f667-4e85-bcf6-9ce44b6ee161`, 17:36:31 UTC, confirms successful use of `arn:aws:iam::135443845882:role/msp-member-investigator` by the ECS task. |
| 10 Multi-account | Blocked | Hub PowerUser session cannot assume any of the three member roles in 334741109785. StackSet not found in this account in ap-south-1/us-east-1; this account is not a delegated StackSets administrator. |

## Fixes and configuration

| Change | Cause | Commit/evidence |
|---|---|---|
| Retain variable files for extensionless saved plans | CI inference recognized only `.tfplan`/`.plan`, while the real repos use `tfplan`; discovery produced duplicate candidates. | `fd88439791c405c9834c4b1b4a49cbf31606ff99`; `packages/msp_adapters/msp_adapters/ci_inference.py` |
| Fetch full candidate history in drift and restore | Shallow checkout could not prove ancestry after the required installer PR merge. | `84871c32d9ee766c33f0b0d144840971fb11dbe8`; `.github/workflows/msp-drift.yml`, `msp-restore.yml` |
| Persist repository deferrals and omit them from later required decisions | Repository batches wrote a remediation/audit but left the finding open. | `faede9f`; `backend/app/services/repository_decisions.py` |
| Recognize reusable caller job names | GitHub names jobs `msp / ...`; status parsing expected bare names. | `ae79709`; `backend/app/services/orchestrator.py` |
| Refresh stale branch evidence before patching; recover restore-only batches | Installer merges advanced HEAD; patch preparation raised HTTP 500. Restore-only recovery assumed an `updates` key. | Local follow-up commit containing this report; `repository_decisions.py` and regression tests. Not deployed. |
| Update deployment GitHub secret | Deployed PAT differed from supplied PAT and returned HTTP 403 for Actions variables. | Updated `MSP_GITHUB_PAT`; deploy 49138699139 succeeded. No secret values logged. |
| Bind the existing repository apply role | Restore binding needs the pipeline's own role. | All bindings use `msp-ci-terraform`; each repo now has `AWS_CI_APPLY_ROLE_ARN` pointing to that existing role. No IAM policy changed. |

Last pushed/deployed master: `37d25b158e2c25310ceeaf8fbbc2977265fe8b57`; successful deployment
[49142785392](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49142785392).
The local follow-up commit has not been pushed or deployed because the live loop stopped on session expiry.

Backend: **1298 passed, 2 skipped** on the final local code. All eight workflow YAML files parsed.
Frontend TypeScript, ESLint and Vite build passed; frontend code was unchanged throughout.
Existing changes in `output/`, `tmp/` and `tools/` were neither staged nor committed.

Latest installer PRs, all merged: [compute 4](https://github.com/TumblerWarren/msp-iac-compute-security/pull/4),
[edge 3](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/3),
[monorepo 3](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/3).

## Resume requirements and remaining state

1. Refresh the hub AWS session in the private credentials file.
2. For Restore AWS, an IAM administrator must authorize the three IaC repos' sandbox environment subjects on
   their existing apply role: `repo:TumblerWarren/REPO:environment:sandbox` and
   `repo:TumblerWarren@*/REPO@*:environment:sandbox`. Restrict the sandbox environments to main, with no
   required reviewers. Current role trust permits only main branch subjects. No role was patched by hand.
3. For check 10, provide organization-admin visibility to verify/deploy the member StackSet and a member-account
   deployment session/role for a real root in 334741109785. Account access is insufficient to finish it now.
4. Inspect the latest compute HTTP 500. Push/deploy the local follow-up fix, then merge refreshed caller installers.
5. Finish edge PR 4's policy gate/review/merge and rescan. Complete compute and monorepo Update IaC.
6. Monorepo test plan: defer the orders log finding, adopt orders queue drift and payments log drift; confirm
   `pr_group=root` creates separate root PRs and deferred orders drift does not block the other work.

Injected changes still present: log retention **90 days** at `/msp/msp-sec-app/prod/app`,
`/msp/msp-edge/prod/ingest`, `/msp/microservices/msp-ms-orders-prod` and
`/msp/microservices/msp-ms-payments-prod`; orders billing queue visibility timeout **240 seconds**.
Edge staging remains untouched and clean. No resources were deleted.

Finding IDs: compute `fnd_45a5f8a455`; edge `fnd_948e352bb9`; payments `fnd_b3de041dc0`;
orders log `fnd_955d9f4c13`; orders billing queue `fnd_01fdac4edc`.

Private helper scripts and request/response receipts are under `C:\Users\sdsan\.msp-agent`.
GitHub PR tools lacked host credentials; REST with the supplied PAT was used instead, and PRs were linked in T3.
