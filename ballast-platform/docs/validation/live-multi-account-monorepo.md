# Live multi-account monorepo validation: 14 December 2026

Repository: `TumblerWarren/msp-iac-test-multi`. Resume uses a new app database after teardown. Historical receipts below are separate from this run.

## Resume results

Platform deploy [49253178742](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49253178742) succeeded on `04683bcf346ce090f3ad8f67d2b1e64af26f413f`; ECS reached steady state. All three roots were rediscovered, approved with explicit apply roles and `pr_group=root`, then verified. Installer [PR 3](https://github.com/TumblerWarren/msp-iac-test-multi/pull/3) changed only four workflow SHA references and merged as `640673964411e28db8e1423e0000e130e350225e`.

All run IDs in the next table are in the fixture repository.

| Root | Account | Apply (success) | Verify (success) | Clean baseline (zero findings) |
|---|---|---|---|---|
| stacks/hub-app | 135443845882 | 49253457559 | 49254632215 | 49255064809 / scan-3e734410 |
| stacks/member-app | 334741109785 | 49253461843 | 49254622797 | 49255059833 / scan-7b0812f4 |
| stacks/shared | Both | 49253466322 | 49254613754 | 49255054101 / scan-a4cc1bfa |

Shared provider bindings: `aws` uses hub `msp-ci-plan-readonly` and hub `msp-iac-test-deploy`; `aws.member` uses member `msp-member-plan` and member `msp-iac-test-deploy`. Both account ARNs remain explicitly listed in `MSP_APPROVED_PLAN_ROLES` and `MSP_APPROVED_APPLY_ROLES`. No IAM edits were made.

## Mixed repository batch

Injected only log retention 7 -> 14. Drift scans 49255433269 (hub), 49255428238 (member), and 49255422241 (shared) each found exactly the intended resource/account. Batch `3bedffe14ff045558fd7216f96a859c0` selected:

- Restore hub `fnd_f59fa93b8f`: [49255780192](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49255780192) passed; rescan 49256612873 / scan-1023b81b found zero findings.
- Update IaC member `fnd_a8122cb15c`: interrupted during patch preparation by shared platform redeployment. No adoption PR was published.
- Defer shared member `fnd_d379dd223d`: preserved through hub restore; shared rescan 49256599995 still detected the drift without blocking restore.

Shared platform deployment [49255414994](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49255414994) on `ff3d7247eba7592d22ed3f132f94f30cc3745820` replaced the ECS task during the synchronous patch request, then failed coding-sandbox readiness. After publication-lease expiry, the batch recovered to `needs_decisions`, preserving the successful hub restore. Repeated Update IaC retries returned HTTP 500; CloudWatch confirms `RuntimeError: A Terraform coding sandbox is already running. Try again after it completes.` No new dictionary-binding exception occurred. Worker inspection through SSM failed with `InvalidInstanceId`; no container was deleted and no other agent's work was stopped.

E remains blocked by sandbox availability: no member adoption PR, policy gate, merge or post-adoption clean scan is claimed. The historical fix `43f3000` is deployed, but a successful end-to-end adoption regression is still required. No MSP code changes were made in this resume.

## Cleanup and member-provider restore

Submitted batch `161dd50e3bc14ae6a3648cc9b98421cc` selecting shared member Restore and deferring the remaining member-app finding. Shared restore [49257333431](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49257333431) passed Plan, Apply and Verify. Member-app cleanup apply 49257368106 also passed. CloudTrail event `a5cc7a1c-d450-4f7a-a352-12ddd27abf7c` at 09:46:37 UTC attributes shared member retention restoration to `arn:aws:iam::334741109785:role/msp-iac-test-deploy`; hub event `19ab4d7a-8430-4b1d-b55b-5986f787589d` at 09:38:00 UTC attributes hub restoration to its hub deploy role.

Final scans all completed successfully with **zero findings**: shared 49257986645 / scan-869ec887; member-app 49257992159 / scan-9495cce9; hub-app 49257997684 / scan-e059d447. All three injected findings are resolved. Stacks remain deployed and clean. Docs validation: `pytest -q -p no:cacheprovider -k doc`: **18 passed, 1308 deselected**.

A later platform rollout 49257290680 replaced the task again during cleanup; refreshing the endpoint and retrying the scan succeeded. No adoption was attempted after cleanup: E must be repeated when the shared sandbox is available.

## Historical acceptance evidence (before teardown)

All Actions run IDs below belong to `TumblerWarren/msp-iac-test-multi`.

| Check | hub-app | member-app | shared |
|---|---|---|---|
| A Repository apply | 49164566856 passed | 49164570259 passed | 49164573149 passed, both accounts |
| B Verify | 49165056670 passed | 49165050739 passed | 49165045228 passed |
| C Zero-finding baseline | 49165207970 | 49165205365 | 49165202025 |
| D Restore AWS | 49165634202 passed | 49165630807 passed | 49165627703 passed, member resource |
| D Post-restore scan | 49166134404, log resolved | 49166131659, log resolved | 49166128929, member log resolved |
| E Update IaC | Pending | Mixed batch hit exception below | Pending |
| F Deferred queue persists | `fnd_0f98d07645` | `fnd_6f277b8a06` | `fnd_7de0a09dca` |

Initial discovery needed an explicit Terraform 1.10.5 input because the deploy workflow invokes a digest-pinned container through a shell function rather than a setup action. App approval retained exactly three roots and all provider bindings. Installer [PR 1](https://github.com/TumblerWarren/msp-iac-test-multi/pull/1) merged at `df9447a`. Member verification initially failed in 49164747730 because the repository only allowed the hub plan ARN. Configuring `MSP_APPROVED_PLAN_ROLES` and `MSP_APPROVED_APPLY_ROLES` with both accounts resolved it; no wildcard role allowlist was used.

D/F batch `ac2f48d5f2f74849976e16d0790901c8` completed. Each root had a log restored (retention 14 -> 7) while a queue (visibility 90 vs IaC 30) was deferred. Restored log finding IDs: hub `fnd_b613f3db1a`, member `fnd_459e2689f1`, shared member `fnd_4dd34c6ce0`. The three queues stayed deferred through rescans and did not block any restore.

CloudTrail confirms hub log restore event `744b31db-d0ae-40e0-8340-b9b71adb2f78` at 21:25:18 UTC uses hub `msp-iac-test-deploy/msp-restore-apply-49165634202`. Shared member log restore event `e509cd4a-d8b7-4bc3-9e57-7407ed2352fc` at 21:25:14 UTC uses member `msp-iac-test-deploy`. The hub event `51b27dd3-3e75-347a-a78b-060120d8a6f5` at 21:25:12 records the shared restore session assuming member `msp-iac-test-deploy`. This proves both member-account attribution and actual member-role mutation, not just a successful hub workflow.

The requested mixed batch `0cc515cfa89d4790ad0b223e69aac1db` selected hub log Restore AWS (`fnd_c8ede82c6d`), member log Update IaC (`fnd_0617c50cc1`), and shared member log Defer (`fnd_e87752a3a2`). The existing deferred queues were correctly omitted from required choices. Hub restore 49166859335 launched independently; Update IaC failed with the exception below. This is historical pre-teardown evidence; those database decisions no longer exist.


## Onboarding checklist and Update IaC (platform deploy 49322943352, master 31adf37)

**Onboarding checklist, variables.** Before re-approval, `GET /api/onboarding/checklist?repo=` reported `variables_set` = `pending` ("MSP has not set the variables yet") although the three variables were already on the repo (set by hand on 13 Dec; left untouched). Re-approving a binding first needed a fresh discover (HTTP 409 "Select the current discovery candidate before approving"), and shared needed `apply_role_confirmed=true` (HTTP 422, the member apply role is inferred from the provider `assume_role`). After re-approval of all three roots the checklist reported `variables_set` = `done`: "Already correct: AWS_CI_PLAN_ROLE_ARN, MSP_APPROVED_PLAN_ROLES, MSP_APPROVED_APPLY_ROLES", each item `unchanged` ("Already set to this value."). So MSP reported **kept** (no set, no conflict) and did not write the variables. The discover also leaves the previous shared target row (779f467e) next to the new candidate until verified.

The checklist also showed `workflows_installed` = `warning` (callers at 04683bcf346c, reusable workflows now 31adf3744c14). Re-approval opened install [PR 4](https://github.com/TumblerWarren/msp-iac-test-multi/pull/4), merged. Verify runs 49325292987 (shared), 49325306095 (member-app), 49325319561 (hub-app) succeeded, but targets stayed `verifying` ("Waiting for the central verification workflow") until `POST /api/onboarding/targets/refresh-repository`, then all `verified`. Then `first_scan` = `action_needed` until a scan ran; after clean baseline scans (scan-4455a618 shared, scan-48b5c5e4 member-app, scan-a3af623b hub-app; zero findings) the checklist was `complete: true`.

**Mixed batch f70d40e267514d12a7e4ffe5507007de.** Log retention 7 -> 14 injected in all three roots; drift scans scan-dce45c32/9d9a8f02/08fffacf found fnd_bb5b9080a6 (hub-app), fnd_a2e659fb80 (member-app), fnd_21cce16661 (shared member log). Decisions: hub-app restore_aws, member-app terraform_pr (`pr_group=root`), shared defer.
- Restore hub: run 49329673690 passed (plan gate, apply, verify).
- Update IaC member-app: [PR 5](https://github.com/TumblerWarren/msp-iac-test-multi/pull/5), one file (`stacks/member-app/main.tf`, retention 7 -> 14). Central PR Policy Gate 49330164003 (msp-pr-check) passed; merged as 7ac5e1e. **E now passes**: the sandbox bug is fixed. The batch briefly showed `waiting_error` with "Repository publication is already owned by another worker" and recovered by itself, then went `waiting_pr` and `completed` after merge.
- Defer shared fnd_21cce16661: stayed open and did not block the others. Rescans scan-92433d05, scan-35171935, scan-b6ccdc30: hub-app and member-app zero findings; shared still showed the deferred finding.
- Cleanup: batch ac56d878aa90454daeb89a5d7f9e0170 restored the shared member log (run 49331472009 passed).

**Final state.** Rescans scan-ed2c4fc1, scan-f977c68b, scan-76b6cc9d (runs 49332438980, 49332445563, 49332452833) completed with zero findings; no unresolved findings. AWS matches IaC (member-app IaC now keeps retention 14, a harmless change made by the adoption test; hub-app and shared restored to 7). Stacks stay deployed. No MSP code changes in this run.
