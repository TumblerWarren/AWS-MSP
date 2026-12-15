# Ballast validation: CloudFormation, SAM, CDK

Repos: TumblerWarren/msp-iac-test-cloudformation (cloudformation/ and sam/ units) and TumblerWarren/msp-iac-test-cdk. Platform from master 970142b. Run date 2026-12-15.

| Check | CloudFormation | SAM | CDK |
|---|---|---|---|
| A deploy, B onboarding, install PRs, C clean scan | done earlier (scan-010bc785) | done earlier (scan-3a054de7) | done earlier (scan-9d959429) |
| D inject, scan, Restore AWS, clean rescan | 3 findings (scan-b5550f6d), restore run 49475801475 success, rescan scan-20935703: 0 | two restores in a row, below | 2 findings (scan-f082eccb), restore run 49476643925 success, rescan scan-488667a2: 0 |
| E Update IaC refused | refused 409 (scan-f0aa6222, 3 findings) | refused 409 (scan-b4023aaf, 2 findings) | refused 409 (scan-2bb10864, 2 findings) |
| F defer | deferred (fnd_a3db727e12), stays deferred on rescan scan-8bce0e4b, scan-125edf69 | deferred (fnd_ae92eb5747) | deferred (fnd_ba7eadfeb4), rescans scan-b42fae8e |

## SAM two restores in a row
Drift injected with `inject_drift.py --scenario sam-all` (Lambda Timeout and Description, log retention).
1. scan-c1aa4539 (2 findings), restore run 49474636889 success, rescan scan-2b05b321: 0 findings.
2. scan-2792eac7 (2 findings), restore run 49475195083 success, rescan scan-be229793: 0 findings.

Restores go through the repository decisions route (whole stack, every drifted item selected), which dispatches the central restore workflow with a reviewed drift-aware change set.

## Defer and cleanup
Repository decisions require every open item in the repo to be decided in one submission, so the CFN and SAM deferrals were submitted together. Deferred drift was then restored with the per-finding restore route. Final scans: CFN scan-a00920f4, SAM scan-f8346591, CDK scan-9bc6b0dd, all 0 findings. AWS matches IaC; stacks remain deployed.

## Blocked
- Nothing blocked.
- ExpiredToken on the earlier sam-all injection was fixed by the credential refresh; no product bug found.


## E: Update IaC refusal (platform 0e01790)
Drift injected (cfn-all, sam-all, CDK both), scanned, then POST /api/findings/{id}/remediate/update-terraform for every open finding (CFN fnd_99ac79daf6, fnd_ae40b063bb, fnd_f50671bd93; SAM fnd_f90970bfd9, fnd_c60e42ea82; CDK fnd_e64df7e640, fnd_a1a27d8cc0). All 7 returned HTTP 409: "Update IaC is unavailable for CloudFormation, SAM and CDK until stack-bound approvals are supported." No coding sandbox used, no PR opened. Drift restored through the repository decisions route: CFN/SAM restore run 49480648751 success, CDK restore run 49480661923 success. Final scans: CFN scan-1f13539c, SAM scan-6aa0ed42, CDK scan-bcb074a1, all 0 findings.
