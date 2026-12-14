# Single-repository member-account live validation

14 December 2026. In progress; not a complete A-F pass yet.

Repository: `TumblerWarren/msp-iac-test-member`, roots `stacks/member` and `stacks/two-accounts`, region `ap-south-1`.
Member account `334741109785`; hub `135443845882`.

## Resume evidence

- A: both own deploy applies succeeded on main: member [49253507250](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49253507250), two-account [49253511531](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49253511531).
- B: fresh discovery and approval in the new database; explicit deploy apply roles, member-plan chained through hub CI plan role, member state-reader. Two-account provider aliases have separate hub/member read and apply bindings. Workflow installation [PR 3](https://github.com/TumblerWarren/msp-iac-test-member/pull/3) merged (`43728b9`), refreshed after platform deployment by [PR 4](https://github.com/TumblerWarren/msp-iac-test-member/pull/4) (`bb43018`). Verify member [49254605760](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49254605760), two-account [49254615433](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49254615433) succeeded. App refresh-repository imports completed verification.
- C: baseline member `scan-6f36f750` / [49254927746](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49254927746), two-account `scan-4a26bf51` / [49254934520](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49254934520): zero findings each.
- Injected three log retentions 14 -> 90, plus member queue visibility 60 -> 180 using the repository script and profile member (hub profile for hub resource only). Scans [49255341177](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49255341177) and [49255346521](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49255346521) found exactly four changes, with correct resource-account attribution.
- D member log `fnd_f3c10f5db1`: Restore AWS [49256389168](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49256389168) passed plan/apply/verify. Rescan `scan-fed5071f` / [49257201842](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49257201842) reports only queue drift, confirming log cleanup.

## Investigation

Member-alias log finding `fnd_d1b2b0c706` is attributed to `334741109785`. Investigation `inv_43823b98b8` completed with `strands-bedrock-mcp`, model `apac.amazon.nova-pro-v1:0`, AWS API and CloudTrail MCP servers. It identified the injected PutRetentionPolicy event `e28ad1d5-7b6b-41e0-bd98-0ed271cf41ec`.

CloudTrail queried with profile **member** confirms successful AssumeRole into `arn:aws:iam::334741109785:role/msp-member-investigator`: event `482b9e56-a00f-30c9-b30f-ab83060ffb45`, 2026-12-14 09:35:06 UTC, ap-south-1, no error. This proves investigation used the resource account, despite the root's hub account binding.

## Issues and remaining work

Mixed batch `3e1facf232a942bf9ecc48e44f82d416` selected three restores plus queue defer. Two restores started, then the second same-state provider-account finding raised HTTP 409 (existing workspace restore). The batch did not apply deferral. Root cause: restore grouping includes resource account/region instead of canonical verified target identity; lead owns fix and live regression remains required.

Initial hub restore [49256394986](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49256394986) failed approved apply-role validation. Repository lacked MSP_APPROVED_PLAN_ROLES / MSP_APPROVED_APPLY_ROLES. Configured explicit approved hub/member plan and deploy role lists; no IAM changed. Targeted hub retry [49257704538](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49257704538) passed plan/apply/verify; readback retention 14. The non-targeted single-finding endpoint correctly refused the unrelated member change (blast radius).

E, F, grouped restore regression and final clean scans remain outstanding. Private request/response receipts are in `C:/Users/sdsan/.msp-agent/member-resume-*` and scan result files. No credentials/state are included here.

## Additional resume evidence

- F: queue `fnd_a6020cada1` deferred through `/api/findings/.../reconcile`, remained deferred through scans `scan-625de827` / [49258511603](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49258511603) and the new log finding `fnd_60a7b46e1a`; omitted from subsequent required decisions. No complete Update IaC loop yet.
- E blocked reproducibly: fresh member and two-account scans [49258511603](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49258511603) / [49258517988](https://github.com/TumblerWarren/msp-iac-test-member/actions/runs/49258517988) were ingested, then repository Update IaC returned 409 `Sync a fresh drift scan before approving Terraform adoption`. Stored evidence is typed ChangeSet (`unit`, `drift_entries`, `redacted`); `_approved_adoptions` still inspects legacy `resource_drift` / `msp_redacted`. Reported to lead for fix.
- Restore grouping fix `f1e7013` shipped by lead's agent. Dispatched [49259095543](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49259095543) when previous deployment completed; live regression pending.
- Documentation-only validation: `pytest -q -p no:cacheprovider -k doc`: 18 passed, 1308 deselected.
