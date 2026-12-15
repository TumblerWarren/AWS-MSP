# Ballast validation: OpenTofu and Terragrunt (15 Dec 2026)

Repos: TumblerWarren/msp-iac-test-opentofu (root `infra`) and TumblerWarren/msp-iac-test-terragrunt (`live/app`, `live/network`). Platform deployed from master 0e01790. Region ap-south-1, hub 135443845882.

Checks A to D and F were completed earlier in this campaign (evidence in `C:\Users\sdsan\.msp-agent\ballast-ot-20261215`). This document records E and the clean end state.

## Product fixes in this campaign
- e80f9d4 and d55d4a7 (found during A to D/F of these two engines; see commit messages).

## E: Update IaC (keep live value in IaC)
Injected drift: SQS queue `visibility_timeout_seconds` set to 120 in both repos.

| | OpenTofu | Terragrunt |
|---|---|---|
| Finding | fnd_3500c373a4 (aws_sqs_queue.events, infra) | fnd_ff039c026b (aws_sqs_queue.events, live/network) |
| Engineer choice | `keep_in_terraform` (Update IaC) via POST /api/repositories/.../decisions | same |
| Batch | fa78ef76101547e3b836f5927803b8b3 | b36c174541b642e1944cb14e688f34cf |
| Remediation | rem_f2d79dd883 | rem_443ddedaea |
| PR | https://github.com/TumblerWarren/msp-iac-test-opentofu/pull/11 | https://github.com/TumblerWarren/msp-iac-test-terragrunt/pull/10 |
| Change | `infra/main.tofu` default 90 to 120 | `live/network/terragrunt.hcl` 30 to 120 |
| Policy gate run | 49486089509, success | 49487106083, success |
| Merge | squash, 0a38953 | squash, merged |
| Rescan | scan-ab7c556f: no open findings (the deferred log finding stays deferred) | scan-3c9adb06 (live/network): 0 findings |

Note: the first Terragrunt rescan (scan-d2f1c97c) targeted `live/app` by mistake and still showed the live/network finding; the correct target scan-3c9adb06 was clean.

## End clean
Leftover drift was the deferred log group retention (30 live vs IaC value). Each repo's own deploy workflow ran `apply` on main: OpenTofu run 49488207401 (success), Terragrunt run 49488210894 (success). Readback: OpenTofu log group retention 7, Terragrunt 14 (IaC values); both queues at visibility 120 (IaC).

Final scans, all 0 findings and no open decisions: scan-7f4f7aee (opentofu infra), scan-b23bd6ef (terragrunt live/app), scan-1287776b (terragrunt live/network).

## Blocked
Nothing.
