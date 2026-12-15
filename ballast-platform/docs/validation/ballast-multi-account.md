# Ballast multi-account acceptance ? 15 December 2026

Validation in progress against the fresh Ballast installation on master `1fcb5eb`. Region `ap-south-1`; hub `135443845882`, SNS-Test member `334741109785`. Historical reports are not counted as this run's acceptance.

## Repository apply (A)

All five roots applied successfully through their repository's own `deploy.yml`, ref `main`. Stacks remain deployed.

| Repository | Root | Successful apply run |
|---|---|---|
| msp-iac-test-member | stacks/member | [49464931147](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49464931147) |
| msp-iac-test-member | stacks/two-accounts | [49464934234](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49464934234) |
| msp-iac-test-multi | stacks/hub-app | [49464937563](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49464937563) |
| msp-iac-test-multi | stacks/member-app | [49464940669](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49464940669) |
| msp-iac-test-multi | stacks/shared | [49464943619](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49464943619) |

AWS readback through separate hub/member profiles confirmed log retention matches committed IaC: member root 90 days; both two-account logs 14; hub-app 7; member-app 14; both shared logs 7. These are post-apply observations, not Ballast zero-finding scans.

## Onboarding (B): installer migration passed; boundary blocks two roots

Both repositories were discovered through the app; all five roots approved with confirmed existing `msp-iac-test-deploy` apply roles, Ballast read-only plan roles, `pr_group=root`, and separate hub/member provider bindings where applicable. The member root uses the member state bucket `msp-tfstate-334741109785` and `ballast-state-reader`.

Approval initially opened [member PR 9](https://github.com/TumblerWarren/msp-iac-test-member/pull/9) and [multi PR 6](https://github.com/TumblerWarren/msp-iac-test-multi/pull/6) with additions only. After the original-repos agent's product fix `e51dbe0` and successful platform [deployment 49466442717](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49466442717), one product workflow-install call per repository refreshed these existing PRs. Reviewed head trees contain four `ballast-*.yml` callers and no `msp-*.yml` callers; GitHub represents the delete/add pairs as four renames. Member head `372bf096b47ee2a226db4d6e1cd459ec559883c6` merged at `ab3bf6f3f63cbf89c310243f8c597d36f4ef8002`; multi head `65f4f76477a07bea41624164fe20b9b5fbd43b26` merged at `4ec3dfa1278fe3b42876c6938a18827e11975962`. No duplicate PR was opened.

Ballast automatically migrated the exact old `AWS_CI_PLAN_ROLE_ARN` to `ballast-ci-plan-readonly`, removed both legacy `MSP_APPROVED_*` variables, and wrote explicit hub/member `BALLAST_APPROVED_PLAN_ROLES` / `BALLAST_APPROVED_APPLY_ROLES`. Both apply roles remain the repositories' existing `msp-iac-test-deploy` identities. No variables were edited by hand. Both checklists show workflow installation and variables done.

| Root | Initial Verify run | Result |
|---|---|---|
| stacks/member | [49467419984](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49467419984) | Passed |
| stacks/two-accounts | [49467425742](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49467425742) | Passed |
| stacks/member-app | [49467447001](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49467447001) | Passed |
| stacks/hub-app | [49467451365](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49467451365) | Failed: permissions boundary denies `sqs:GetQueueAttributes` |
| stacks/shared | [49467438538](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49467438538) | Failed: plan, credential-bearing container diagnostics suppressed |

The app watcher imported Verify results automatically. At the lead's request all scans, drift injection, restores and Update IaC are paused until the boundary fix is live. The original-repos agent owns that fix; this agent made no IAM or permission-template changes. No scans have run and no drift has been injected.

## Baseline scans (C), Restore AWS (D), Investigation, and Defer (F)

After the permissions-boundary fix went live, all five targets passed Verify and recorded clean baseline scans (`0` findings):

- `msp-iac-test-member` `stacks/member`: `scan-aa09ca5b` ([49472709852](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49472709852))
- `msp-iac-test-member` `stacks/two-accounts`: `scan-1a00ef7a` ([49472714058](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49472714058))
- `msp-iac-test-multi` `stacks/shared`: `scan-35d380be` ([49472718222](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49472718222))
- `msp-iac-test-multi` `stacks/member-app`: `scan-39fac006` ([49472722962](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49472722962))
- `msp-iac-test-multi` `stacks/hub-app`: `scan-f8226a6d` ([49472727075](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49472727075))

Restore AWS (D) and Investigation:

- `msp-iac-test-multi` batch `04a91c29611e4f078d92530038932e68` (`completed`): `stacks/shared` `rem_ed30fb554d` (`fnd_1b583af2c9`, `fnd_d71a6ed3e6`, run [49475237915](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475237915)), `stacks/member-app` `rem_2c74fd70a8` (`fnd_f2d8d65c5c`, run [49475242755](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475242755)), `stacks/hub-app` `rem_53a206fc14` (`fnd_73daafbe52`, run [49475247769](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475247769)); clean rescans `scan-85e1be6d` ([49475880249](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475880249)), `scan-cd1b9780` ([49475883849](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475883849)), `scan-9725a1ca` ([49475888032](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49475888032)).
- `msp-iac-test-member` `stacks/member`: `rem_fc4288fc77` (`fnd_b8e56ef030`, run [49477181841](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49477181841)); clean rescan `scan-caaaaf7a` ([49477833125](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49477833125)).
- `msp-iac-test-member` `stacks/two-accounts`: batch `51acb36f2b654adc8c45c5a413fbb4ea` (`completed`), `rem_e0e303b9be` (`fnd_114e3606a2` + `fnd_db611fc6f6`, run [49480751814](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49480751814)) restored both accounts in one run with CloudTrail attribution confirmed in hub and member; clean rescan `scan-fceb82d8` ([49481372044](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49481372044)).
- Investigation `inv_81ee78bbe1` on member-account finding `fnd_db611fc6f6` (`stacks/two-accounts`, `/msp/msp-test-two-accounts/prod/member`) completed.

Defer (F) on SQS queue `visibility_timeout_seconds` (`-> 90`):

- `msp-iac-test-multi` batch `87793120c039480c9c2acd4f2523216f` (`completed`) deferred `fnd_104c31c718` (`stacks/shared`, `rem_09811af444`), `fnd_26e1d2d117` (`stacks/member-app`, `rem_d78fe15d45`), and `fnd_de6029a5ca` (`stacks/hub-app`, `rem_57c3f26a65`).
- `msp-iac-test-member` deferred `fnd_c7e3370481` (`stacks/member`, `rem_c607ce34cf`) and `fnd_e0e87a4fbd` (`stacks/two-accounts`, batch `75b6b82262694166bb78ac5c44c40569`, `rem_07f0ce10e2`), persisting across `scan-ec99d407` ([49481793312](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49481793312)).

## Update IaC (E)

Executed against platform `51f7b64` (deploy run [49491491849](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49491491849)) with CloudWatch log group retention drifted to `30` days across all five roots (`aws_cloudwatch_log_group`), while the five SQS findings from F remained `deferred`. One PR per root was opened and merged sequentially; deferred SQS findings stayed `deferred` on every post-merge rescan.

### `TumblerWarren/msp-iac-test-member` (batch `11e1f50ed3c94dd5b0be25d543b11317`)

| Root | Findings | Remediation | PR | Gate run | Merge SHA | Verify run | Post-merge rescan |
|---|---|---|---|---|---|---|---|
| `stacks/member` | `fnd_2711dfeeb1` (`90 -> 30`, `stacks/member/prod.tfvars`) | `rem_680e064d6c` | [#10](https://github.com/TumblerWarren/msp-iac-test-member/pull/10) | [49495029343](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495029343) | `1fe4051fec5f9f3fe125ccba0ee8c637eee8ea5f` | [49495825984](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495825984) | `scan-df174a51` ([49495915344](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495915344)): `fnd_2711dfeeb1` `resolved`; `fnd_c7e3370481` `deferred` |
| `stacks/two-accounts` | `fnd_26453c4318`, `fnd_360f34af13` (`14 -> 30`, `stacks/two-accounts/prod.tfvars`) | `rem_22517a231a` | [#11](https://github.com/TumblerWarren/msp-iac-test-member/pull/11) | [49495049650](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495049650) | `5f866be12cba98365cdd8d4969b39ef4d30b34ca` | [49495893818](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495893818) | `scan-4df37899` ([49495919594](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49495919594)): both `resolved`; `fnd_e0e87a4fbd` `deferred` |

### `TumblerWarren/msp-iac-test-multi` (batch `c1f4cdc5c7e94889a41ee038520f04d9`)

An earlier batch `e3a21e7d410a4f6ea4b3c4407aaa88c4` (`waiting_error`) was cancelled and resubmitted after the `51f7b64` patcher fix. Batch `c1f4cdc5c7e94889a41ee038520f04d9` opened one PR per root, merged serially (`stacks/shared`, then `stacks/member-app`, then `stacks/hub-app`) with no duplicate PRs and no stale gate failures:

| Root | Findings | Remediation | PR | Gate run | Merge SHA | Verify run | Post-merge rescan |
|---|---|---|---|---|---|---|---|
| `stacks/shared` | `fnd_38a6407ffa` (`.app`), `fnd_d0486f695c` (`.member`) (`7 -> 30`, `stacks/shared/main.tf`) | `rem_830fa2130f` | [#7](https://github.com/TumblerWarren/msp-iac-test-multi/pull/7) | [49497532776](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49497532776) | `86c8f5e54c8ba701ef059574360d0cb1084f862c` | [49499583590](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49499583590) | `scan-06ec32cf` ([49499797257](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49499797257)): both `resolved`; `fnd_104c31c718` `deferred` |
| `stacks/member-app` | `fnd_28a2431c58` (`14 -> 30`, `stacks/member-app/main.tf`) | `rem_629cc01906` | [#8](https://github.com/TumblerWarren/msp-iac-test-multi/pull/8) | [49497551017](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49497551017) | `017c8a4d70d2748436ff544d8008dbccecc0ec02` | [49500230697](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49500230697) | `scan-e292fe2b` ([49500445104](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49500445104)): `fnd_28a2431c58` `resolved`; `fnd_26e1d2d117` `deferred` |
| `stacks/hub-app` | `fnd_2547d52ef8` (`7 -> 30`, `stacks/hub-app/main.tf`) | `rem_fbffa9cf30` | [#9](https://github.com/TumblerWarren/msp-iac-test-multi/pull/9) | [49497569942](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49497569942) | `7d02aba04ec453e20ab2057c754f9d2de7f68cf1` | [49500790649](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49500790649) | `scan-c2ab7ab0` ([49500983884](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49500983884)): `fnd_2547d52ef8` `resolved`; `fnd_de6029a5ca` `deferred` |

## End clean

Ran `deploy.yml` (`action=apply`, `ref=main`) across all five roots to clear the remaining deferred SQS drift and verify AWS matches IaC, followed by final scans of every root:

| Repository | Root | Final `deploy.yml` apply run | Final scan ID & run | Findings |
|---|---|---|---|---|
| `msp-iac-test-member` | `stacks/member` | [49501290061](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49501290061) | `scan-30199e3a` ([49501781258](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49501781258)) | `0` (`0` open decisions) |
| `msp-iac-test-member` | `stacks/two-accounts` | [49501300750](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49501300750) | `scan-decc55b7` ([49501786211](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49501786211)) | `0` (`0` open decisions) |
| `msp-iac-test-multi` | `stacks/shared` | [49501280971](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501280971) | `scan-8bcca9fa` ([49501791689](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501791689)) | `0` (`0` open decisions) |
| `msp-iac-test-multi` | `stacks/member-app` | [49501271541](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501271541) | `scan-b6a02f0b` ([49501796845](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501796845)) | `0` (`0` open decisions) |
| `msp-iac-test-multi` | `stacks/hub-app` | [49501261928](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501261928) | `scan-b4f8392f` ([49501801377](https://github.com/TumblerWarren/msp-iac-test-multi/actions/runs/49501801377)) | `0` (`0` open decisions) |

Direct AWS readback (`hub` `135443845882` and `member` `334741109785`, region `ap-south-1`) matches `main` across all five roots: all CloudWatch log groups at `retentionInDays = 30`, `msp-test-member-prod-events` and `msp-test-two-accounts-prod-member` at `VisibilityTimeout = 60`, and `msp-test-multi-hub-app`, `msp-test-multi-shared`, `msp-test-multi-member-app`, and `msp-test-multi-shared-member` at `VisibilityTimeout = 30`.

Private request/response receipts remain under `C:/Users/sdsan/.msp-agent/ballast-multi-evidence/`; no credentials or raw state are included in this report. No product code changes or IAM changes were made by this agent.

## Validation checks

- Documentation checks: `19 passed, 1541 deselected` (`cd ballast-platform/backend; .\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider -k doc`). No test workflow or scan remains running.
