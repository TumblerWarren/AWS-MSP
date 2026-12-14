# Live validation: CloudFormation and SAM (msp-iac-test-cloudformation)

Repo: TumblerWarren/msp-iac-test-cloudformation (units `cloudformation/` stack msp-iac-test-cfn, `sam/` stack msp-iac-test-sam), hub account 135443845882, ap-south-1. Date: 14 Dec 2026.

Status: PASS. Checks A, C, D (CloudFormation and SAM, two consecutive SAM restores), F pass. E (Update IaC) is refused cleanly because the engine does not support it. Both stacks match IaC with no injected drift, and final scans of both units report 0 findings.

## MSP fixes exercised

| Commit | Purpose |
| --- | --- |
| 6089f83, e646ae9, 8732edd, 10ac9d1 | CloudFormation/SAM restore and refusal fixes from earlier rounds |
| d0b10af | Transformed (SAM) restore passes the exact deployed Original template, Transform included, so REVERT_DRIFT with UsePreviousTemplate does not promote the processed template to Original. |
| bff4fcd | A clean central scan resolves findings whose state serial is a timestamp. The resolver required an `int` serial (Terraform); CloudFormation serials are the stack `LastUpdatedTime` ISO string, so no CloudFormation finding could ever be resolved by a scan. New `_serial_not_after` compares ints, or timezone-aware ISO timestamps. |
| 69f275d | A complete CloudFormation/SAM drift scan resolves findings whose resource is in sync. CloudFormation drift detection emits entries only for drifted resources, so an in-sync resource has no `no-op` row and the Terraform "clean resource" set was always empty. A complete scan with no unchecked resources and no drift entry for the finding's address is now the clean evidence. |
| ef38b8e | CloudFormation/SAM scan evidence is routed through the typed resolution path (`meta.engine` in cloudformation/sam). Before it, only multi-account Terraform scans (`provider_roles_bound`) reached that path, so 69f275d had no effect on a CloudFormation scan. |

Regression tests in `backend/tests/test_provider_roles.py`: `test_typed_multi_account_scan_resolves_adopted_resource` is now parametrized over int and timestamp serials. `test_complete_cloudformation_drift_scan_resolves_in_sync_finding` covers clean (resolved), unchecked resources (stays open) and still-drifted (stays open). The string-serial case fails without bff4fcd. Full backend suite: 1410 passed, 2 skipped.

Platform deploys: 49300312720 (bff4fcd), 49302686261 (69f275d), 49305883430 (ef38b8e, the build that resolved the stale finding). After each deploy I merged the refreshed install PR in this repo (#7, #8, #9).

## Results

| Check | Result | Evidence |
| --- | --- | --- |
| A deploy from main | Pass | fixture re-applied at repo commit e2e3aaf, apply run 49278300038. Two later applies (49309560304 no-op, 49310015118 after a SAM function description change, see Observation 4) |
| C fresh baseline zero | Pass | clean scans after the apply |
| D Restore AWS (CFN) | Pass in an earlier round | first CloudFormation restore plan/apply/verify |
| D Restore AWS (SAM), first, earlier round | Pass | plan/apply/verify |
| D SAM restore after d0b10af | Pass | scan 49295469229 (fnd_bee73f7d74), restore run 49296365867, rescans clean |
| D SAM restore, consecutive #1 | Pass | Lambda Timeout 10 to 25 and Description drift injected with `inject_drift.py --scenario sam-lambda`, scan scan-cdeeb017 (fnd_e1f4a29954), restore run 49314643488 (plan, apply, verify all success), Lambda back to Timeout 10 and the repo Description, Original template still carries the SAM Transform |
| D SAM restore, consecutive #2 | Pass | same injection again, scan scan-b253ed43 (fnd_e1f4a29954), restore run 49315591208 (plan, apply, verify success), rescan scan-f3b32d26 reports 0 findings, finding resolved |
| E Update IaC | Refused 409 for both units | clean refusal, engine unsupported |
| F independent deferrals | Pass | SAM HandlerLogGroup fnd_8d86e94d1f stayed deferred while the SAM function finding was restored. It resolved on its own at the final clean scan once live retention matched IaC (7 days). |
| Stale finding fnd_ba8fbecbd3 | Fixed | clean CloudFormation scan scan-cf9200b2 (on ef38b8e) moved it to `resolved` without a restore |
| Final clean scans | Pass | SAM scan-f3b32d26: 0 findings. CloudFormation scan-30d521b7: 0 findings. All three findings above are `resolved`. |

## Observations

1. Root cause of the stale finding (fnd_ba8fbecbd3, AppLogGroup): three independent gaps, all fixed above. (a) The resolver compared `state_serial` as an int and CloudFormation serials are timestamp strings. (b) The clean-resource set is built from `no-op` rows with a provider id, and a CloudFormation drift scan has none for in-sync resources. (c) The typed resolution branch was only entered when `provider_roles_bound` was set, which CloudFormation targets do not have, so their scans fell through to a path that needs Terraform-style `resource_drift`. Terraform behaviour is unchanged.
2. Restore authorization needs an engineer session. A restore decision posted with only the API bearer token dispatched `msp-restore.yml` with an empty `authorization_sha256`, so the workflow stopped after the plan (Apply and Verify "skipped", remediation `plan_ready`, run 49310785182). Logging in through `/api/auth/login` and re-posting the decision (batch a67ae1cb) applied and verified. This is the documented checkpoint behaviour, not a bug.
3. d0b10af is confirmed on a stack with a Transform. An earlier run (49307561417) failed closed with "Restore requires the exact deployed CloudFormation template and parameters" because the SAM stack's stored Original template had already been replaced by the processed template (no Transform, `AWS::Lambda::Function`). The change happened in the 13:24 UTC restore (run 49296365867). I did not establish why that run took the UsePreviousTemplate path even though d0b10af was deployed. The likely cause is that the repo's installed `msp-restore.yml` still pinned a platform ref from before d0b10af. A throwaway SQS stack with `Transform: AWS::Serverless-2016-10-31` showed the mechanism: a REVERT_DRIFT change set with `UsePreviousTemplate` makes `get-template --template-stage Original` lose the Transform, and one with `TemplateBody` keeps it. The probe stack was deleted. After a normal apply restored the Original template, two consecutive restores kept it intact. After any MSP deploy that changes the restore code, merge the refreshed install PR before the next restore, since the repo's `msp-restore.yml` pins the platform ref.
4. A stack-level Description change alone produces an empty change set, so the repo deploy workflow is a no-op for it. To re-store the SAM Original template I changed the SAM function `Description` to "Tiny MSP SAM test function v2" (repo main 0b53756 and the following commit) and applied. IaC and AWS match.
5. Resolving by scan also resolves a deferred finding once the live value matches IaC (fnd_8d86e94d1f). This follows the Terraform resolver, which resolves any non-resolved finding.
6. A platform deploy by another agent restarts the app and the in-memory scan status is lost. Polling errors during that window are transient.

## Open

Nothing blocking. Update IaC stays unsupported for CloudFormation and SAM by design.
