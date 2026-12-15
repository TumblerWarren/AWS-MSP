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

## Remaining acceptance

B: retry the failed Verify roots after the lead reports "boundary live", then complete both checklists after baseline scans.
C: clean baseline scans on every root.
D: inject and restore every root; both provider-alias roots must restore both accounts in one run per state target; collect CloudTrail attribution in both accounts.
Investigation: investigate a member-account finding and confirm `ballast-member-investigator` in member-profile CloudTrail.
E: one Update IaC PR per root, serialize shared sandbox work, passing Ballast PR gate, merge and clean scan.
F: defer a finding in every root, show persistence without blocking another action, then restore remaining drift and finish with zero findings.

Private request/response receipts are under `C:/Users/sdsan/.msp-agent/ballast-multi-evidence/`; no credentials or raw state are included in this report. No product code changes or IAM changes made by this agent.

## Checkpoint validation

Documentation checks: 19 passed, 1531 deselected (`pytest -q -p no:cacheprovider -k doc`). This is a blocked checkpoint, not completed A-F acceptance. No test workflow or scan remains running.
