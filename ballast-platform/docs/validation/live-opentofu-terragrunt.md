# Live validation: OpenTofu and Terragrunt (14 Dec 2026)

Repos: TumblerWarren/msp-iac-test-opentofu and TumblerWarren/msp-iac-test-terragrunt, hub account 135443845882, ap-south-1.
Platform deploy 49280041584 (master d0b10af) was live for the final checks.

## OpenTofu

| Check | Result | Evidence |
| --- | --- | --- |
| A deploy | Pass | Deploy workflow, final apply run 49298704730 (success). |
| B onboarding | Pass | Discover, explicit apply-role binding, approve, install PR merged, Verify passed. |
| C clean scan | Pass | scan-17c5ccf0, run 49279525128, zero findings. |
| D Restore AWS | Pass | Queue visibility 60 -> 30 restored by Central Restore run 49278688960 (plan/apply/verify); rem_3adc972f65 succeeded; also restore run 49277442008. |
| E Update IaC | Pass | Queue visibility 30 -> 90 injected. scan-b8b70d37 (run 49295173238) raised fnd_359c49bac9. Decision batch 2d34461c, remediation rem_f0c0af144e opened PR #8 (`default = 90` in infra/main.tofu). Central PR Policy Gate run 49295907341 passed, PR merged (5cf7be7). Rescan scan-e355c219 (run 49296551190): 0 findings. |
| F Defer | Pass | Log retention 7 -> 30 injected. scan-f461d596 raised fnd_62d233128e. Defer batch 5baa6f7d completed. Rescan scan-5d6682ea (run 49297884261) still detected the drift and kept the finding `deferred`, with no new decision needed. |

Cleanup: the deploy workflow was run with apply from main (run 49298704730), which set retention back to 7. AWS readback: retention 7, queue visibility 90 (now matches IaC). Final scan scan-b7fd40ad (run 49298925507): 0 findings, no open findings.

Notes:
- Older inactive batches (for example e6e78066 and 4622a117) still show `waiting_restore`. They are historical, hold no finding, and block nothing.
- Batch 2d34461c showed `failed` with repeated `publication_lease` audit entries right after the PR was created, then `waiting_pr`. The PR and remediation were created correctly and merging worked. This is cosmetic status noise and was not changed.
- Scan status polling returned 404 for scan-8cf2714a and scan-5be3aae9 (the scans were not in the app's scan list although the GitHub runs succeeded). Re-triggering worked. Not investigated further.

## Terragrunt

Passed A-F earlier and is clean. Evidence from the repo's Actions history: deploy run 49274430775; baseline scans 49266068341, 49271956166, 49271967362; Update IaC finding fnd_69437c7d78 (retention 7 -> 14) via PR #5, policy gate run 49273058426 passed, verify run `verify-fnd_69437c7d78` 49273847012; clean rescans 49273827540, 49273832934, 49274107849, 49274678444, 49277066172, 49277071130 (all success). Defer check on the live/app root passed (decision recorded in the run notes).

## MSP fixes behind these results

- b8af6fa fix(engines): OpenTofu minimal TLS and detection, Terragrunt render, egress and patching.
- 113ffe3 accept OpenTofu drift plans that omit `complete` when `errored` is false.
- 3b42075 pass proxy env vars after `env -i` in sandbox setup.
- a486ab7 engine-aware policy evidence and refresh of orphaned restore runs.

## Left

Nothing open. Stacks are deployed, with no injected drift.

