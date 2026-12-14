# Live Terraform workspace acceptance

Repository: `TumblerWarren/msp-iac-edge-platform`; root `.`; Terraform 1.10.5;
workspaces `prod` and `staging`; S3 workspace prefix `msp-edge-env`.
Run date: 14 December 2026 IST (GitHub receipts use 13 December UTC).
Only this repository and its resources are in scope.

Checks C-F, staging/prod isolation, and one repository decision batch spanning both workspaces passed.
A/B reused the existing repository deployment and verified onboarding; no re-onboarding was needed.
Final scans are clean in both workspaces; no test drift remains. No MSP fixes were needed.

| Check | Result | Evidence |
|---|---|---|
| A repository deploy | Pass, existing and fresh cleanup apply | 49139453962; 49166009127 |
| B onboarding | Existing verified targets reused | Prod 4b70bc09fe570d44feb9f22c752f1d71; staging 61b903928b72fe350bf817bd678f760c |
| C clean apply | Pass | Initial and final scans: zero findings in both workspaces |
| D Restore AWS | Pass | 49162829313; clean rescan 49163209383 |
| E Update IaC | Pass | PR 10; gate 49164326314; clean scans 49164789083 / 49164793144 |
| F Defer | Pass | Deferred log survives scan and independent queue restore 49165493439 |
| Workspace isolation | Pass | Staging-only finding 49162580593; prod zero 49162577974 |
| One repository batch / workspace restores | Pass | 09a2ee905c5e4b1fbb86f868bad0a8cd: prod 49164118243, staging 49164121394 |

## Evidence collected

- Staging already deployed via its own `terraform-deploy.yml`, action `apply`, environment `staging`:
  [49139453962](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49139453962), success.
- Verified targets: prod `4b70bc09fe570d44feb9f22c752f1d71`, staging `61b903928b72fe350bf817bd678f760c`.
- C, clean baseline: prod `scan-461fbcb5`, [49162349314](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49162349314),
  and staging `scan-567dd953`, [49162352042](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49162352042),
  both completed with zero findings. AWS retention readback: staging 7 days, prod 90 days (previous adopted value).
- Workspace isolation: injected only `/msp/msp-edge/staging/ingest` retention 7 -> 90.
  Staging `scan-73780c92`, [49162580593](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49162580593),
  produced only staging finding `fnd_60ba68925d` at `aws_cloudwatch_log_group.edge`.
  Prod `scan-bc04a566`, [49162577974](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49162577974),
  still completed with zero findings. Identical Terraform addresses did not alias across workspaces.
- D, Restore AWS: authenticated engineer selection submitted batch `9b716a2a92534d6682f36841f69e0d11`,
  remediation `rem_8eaae19291`, [49162829313](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49162829313).
  Plan, Apply and Verify succeeded; clean rescan recorded below.

## Combined decision batch

After the shared platform deployment, workflow refresh [PR 9](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/9)
was reviewed (four SHA reference updates only) and merged as `b7d4dc007fbe14a365ce423377c34cd0796b15a7`.
The batch ran with platform callers pinned to `4e94f98acf57fa9855e4589a56bc3978c3640e39`.
A scan that completed during app replacement lost its in-memory poll record; fresh scans were dispatched.

- D completed: restore 49162829313 passed Plan, Apply and Verify. Staging post-restore scan `scan-083f67c8`,
  [49163209383](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49163209383), zero findings.
- Injected queue visibility timeout 180 in both workspaces (expected prod 120, staging 60), and staging retention 90.
- Prod scan `scan-a8859aca` / [49163897054](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49163897054):
  finding `fnd_47f6a7cd2c`. Staging `scan-8a355471` /
  [49163899766](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49163899766):
  log `fnd_27414498b4` and queue `fnd_7692ddf725`.
- One repository batch `09a2ee905c5e4b1fbb86f868bad0a8cd` chose staging log Update IaC, both queues Restore AWS.
  MSP automatically refreshed prod evidence after the caller merge.
- Separate restore runs from that batch: prod `rem_853e7a9856`,
  [49164118243](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49164118243);
  staging `rem_8a8bfc353a`, [49164121394](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49164121394).
- E: [PR 10](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/10), head
  `bc50c021cfbcd1f71a25f6cff9099a0a6ac12f27`, changes staging retention 7 -> 90 and only alignment whitespace in main.tf.
  Policy run [49164326314](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49164326314).

## Completed Update IaC and grouped restores

Both queue restores passed Plan, Apply and Verify. The PR gate passed for both environments;
its posted report explicitly states **prod: no change**, **staging: 1 cleared**, with no resource operations.
`CONFIGURATION_REVIEW` disclosed state changes from the concurrent approved restores; these were reviewed.
PR 10 was reviewed and merged at `8dac5634d59b96b158cfc5ea00201fc9264a1548`.
Both AWS log groups now match 90-day retention in their respective tfvars.

Post-merge clean scans: prod `scan-d3cb1441`,
[49164789083](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49164789083), and
staging `scan-7f332221`, [49164793144](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49164793144),
both completed with zero findings. The combined repository batch is `completed`.

## Defer

Injected staging retention 90 -> 30. Scan `scan-de38f8c2`,
[49165013558](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49165013558), produced
`fnd_47a9b93f32`. Defer batch `9ce1f8540cfe4f7eac1a19eb4c4c6466` completed.
A new staging queue timeout drift (60 -> 180) was then injected to test that deferral persists
without blocking a separate restore.

The next scan `scan-2bb73a1c`,
[49165198787](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49165198787), ingested two findings:
the original log remained **deferred**, while new queue finding `fnd_06d55af9f7` remained actionable.
The repository decisions view required only the queue. Independent restore batch
`70c672f81dd540e39ad27a6d423ce847`, remediation `rem_05babc7230`, dispatched
[49165493439](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49165493439)
without requiring a new decision on the deferred log.
All three restore jobs succeeded. After completion, the log was still `deferred` and its live retention
was still 30 days: restoring the queue did not change the deferred resource.

## Final cleanup

After the next shared deployment, workflow refresh
[PR 11](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/11) was reviewed (only four SHA reference changes)
and merged as `20fcd1e83e2843b23f3ed96b50514b7f4d2cb8eb`.
Current callers reference platform `4e9155fb252091fe72c65899a6c1de31818ba643`.
Repository-owned `terraform-deploy.yml`, action `apply`, environment `staging`,
[49166009127](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49166009127)
successfully reconciled the deferred test retention to the merged 90-day value without deleting stacks.
Final AWS readback: prod retention 90 days / queue visibility 120 seconds;
staging retention 90 days / queue visibility 60 seconds.

Final scans: prod `scan-061ae24d`,
[49166185443](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49166185443), and
staging `scan-8caace43`, [49166188018](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49166188018),
both completed with **zero findings**. Repository decisions contain no remaining actionable findings;
all acceptance batches are `completed`. The deferred log finding is now `resolved` after cleanup.
No other repository was mutated, and no stacks were destroyed.

## Platform validation

No MSP code fixes were needed. Backend validation passed on platform master `4e94f98acf57fa9855e4589a56bc3978c3640e39`
(1303 passed, 2 skipped), then `4e9155fb252091fe72c65899a6c1de31818ba643`
(1316 passed, 2 skipped), and finally integrated master `e64faaefa2bb9adc89aacc754740b3e5962d4816`
(1321 passed, 2 skipped). After a concurrent master push rejected report publication, rebased and reran:
**1322 passed, 2 skipped** (380.26 seconds), including the new SSM policy regression.
All eight workflow YAML files parsed.
Frontend unchanged. Private receipt files stay outside the repository in `.msp-agent/ws-*.json`.
