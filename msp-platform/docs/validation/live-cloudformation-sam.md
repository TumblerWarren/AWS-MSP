# Live validation: CloudFormation and SAM (msp-iac-test-cloudformation)

Repo: TumblerWarren/msp-iac-test-cloudformation (units `cloudformation/` stack msp-iac-test-cfn, `sam/` stack msp-iac-test-sam), hub account 135443845882, ap-south-1. Date: 14 Dec 2026.

Status: PARTIAL. Everything below passed except the second consecutive SAM restore in this round, which is blocked because the temporary AWS SSO session expired (see "Open"). Update this file once a fresh session is available.

## MSP fixes exercised

| Commit | Purpose |
| --- | --- |
| 6089f83, e646ae9, 8732edd, 10ac9d1 | CloudFormation/SAM restore and refusal fixes from earlier rounds |
| d0b10af | Transformed (SAM) restore passes the exact deployed Original template, Transform included. Before it, REVERT_DRIFT with UsePreviousTemplate promoted the processed template to Original and the second SAM restore failed closed. |

Platform deploy 49280041584 (master d0b10af) was live for the first restore. A later deploy (run 49296485915, head 6d34c41, started by another agent) finished during this round.

## Results

| Check | Result | Evidence |
| --- | --- | --- |
| A deploy from main | Pass | fixture re-applied at repo commit e2e3aaf, apply run 49278300038 |
| C fresh baseline zero | Pass | clean scans after the apply |
| D Restore AWS (CFN) | Pass in an earlier round | first CloudFormation restore plan/apply/verify |
| D Restore AWS (SAM), first | Pass in an earlier round | plan/apply/verify |
| D SAM restore #1 this round (after d0b10af) | Pass | drift injected (Lambda Timeout 10 to 25, Description changed), scan 49295469229 (finding fnd_bee73f7d74), batch 75ec1f861d2944d5bf27e3955b5e2ce1, restore run 49296365867 success, AWS Timeout back to 10 and Description restored, rescans 49296835501 and 49297797015 report 0 findings, fnd_bee73f7d74 resolved |
| D SAM restore #2 consecutive | Blocked | needs fresh drift injection, hub SSO token expired (ExpiredToken) |
| E Update IaC | Refused 409 for both units | clean refusal, engine unsupported |
| F independent deferrals | Pass | SAM HandlerLogGroup fnd_8d86e94d1f stays deferred while the SAM function finding was restored |

## Observations

1. The deferred SAM log group finding (fnd_8d86e94d1f) is matched by identity, so re-injecting log retention drift does not create a new finding. I reset retention to 7 myself and used Lambda drift for this round. The deferred finding stays `deferred` while the live value matches IaC.
2. Stale open finding fnd_ba8fbecbd3 (cloudformation AppLogGroup, RetentionInDays 14 to 30) is bound to the old commit 085925a and a `plan_ready` remediation rem_1d4a9d2ddd from before the fixture re-apply. Live retention is 7 (matches IaC) and CFN scan scan-333f4d9d found 0 drifts, yet the finding stays `open`. It blocks decisions because the batch API requires every open item to be decided (HTTP 422 "Decide every open drift item"), so it was swept into batch 75ec1f86 and its restore failed closed correctly (run 49296355291, "CloudFormation restore requires the reviewed commit"). Candidate MSP bug: a clean scan should resolve or supersede open findings with no current drift, or the decision requirement should ignore findings with no drift on the latest scan. Not fixed in this round.
3. A platform deploy by another agent restarted the app mid-round; scan status polling returned connection errors until the service was stable, and in-memory scan status for scan-2ee66a2a was lost.

## Open

- Second consecutive SAM restore (inject, scan, restore, clean rescan) needs a fresh SSO session for profile `hub`.
- Clean up stale finding fnd_ba8fbecbd3 (or fix per observation 2), then final clean scans of both units.
- Final state now: SAM stack matches IaC (rescan 0 findings), CFN stack matches IaC live (retention 7), no injected drift left.
