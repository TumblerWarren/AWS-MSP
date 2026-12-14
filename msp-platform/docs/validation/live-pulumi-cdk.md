# Live validation: CDK and Pulumi (13 and 14 December 2026)

Repositories: `TumblerWarren/msp-iac-test-cdk` and `TumblerWarren/msp-iac-test-pulumi`, hub account 135443845882, ap-south-1. All run IDs below belong to the repository named in the section, and times are UTC.

Sources: the platform `git log`, the read-only GitHub REST Actions history of both repositories (runs, jobs, and the logs of failed jobs), and the notes the earlier test agent recorded during the run. Where a statement rests only on those notes, this report says so. The notes cover API calls, decisions and cleanup that leave no Actions run behind.

## Summary

| Engine | Result | Proven | Not proven |
| --- | --- | --- | --- |
| CDK | Pass | Onboarding and Verify, scans, Restore AWS through the CloudFormation path, Update IaC refusal (HTTP 409), Defer persisting, cleanup | Nothing outstanding for the tested scenarios |
| Pulumi | Partial. Testing stopped by decision | Verify (after fixes), default Restore refusal | Tag-only Restore, the Update IaC refusal. `MSP_ENABLE_PULUMI_RESTORE` was left unset |

## CDK

Stack `msp-iac-test-cdk` (SQS queue `msp-test-cdk-queue`, log group `/msp/test-cdk/app`).

| Check | Result | Evidence |
| --- | --- | --- |
| Deploy | Pass | CDK deploy runs 49164397806, 49164653408, 49168460561 (13 Dec) and 49254368778, 49277361467 (14 Dec), all success. |
| Onboarding and Verify | Pass | Verify 49166240389 (13 Dec) and 49257431387 (14 Dec, new database), both success. |
| Scans | Pass | Central Drift Check runs succeeded: 49167401667 (13 Dec); 49258236295, 49259227032 and 49260167092 (14 Dec). The zero-finding result itself is not in the Actions history. |
| Restore AWS | Pass | Central Restore 49263913532: Plan and policy gate, Apply, and Verify jobs all success. The restore went through CloudFormation `REVERT_DRIFT` change sets, as the CDK pattern describes. Rescans 49265089273 and 49266170250 completed. |
| Update IaC | Refused as designed | Earlier agent notes: the decision returned HTTP 409 for CDK. No PR was opened. No Actions run exists for this, since the refusal happens in the app. |
| Defer | Pass | Earlier agent notes: the deferred finding persisted across rescans and did not block the restore. |
| Cleanup | Pass | Earlier agent notes: the injected drift was restored. Restore 49278886878 also succeeded (plan, apply and verify jobs), followed by scan 49279582810. The notes do not say which scenario that restore belonged to. |

Failed restores on the way, all fixed on master before the passing runs, not retried unchanged:

- 49261865250: the apply job failed with `AccessDenied` on `cloudformation:DescribeChangeSet` for `msp-iac-test-deploy`. The passing restore 49263913532 ran about ten minutes later on a different repository head (`db0c315`).
- 49278403109: the plan job failed with `CloudFormation restore requires the reviewed commit.`

Scope: Restore AWS replaces the whole stack drift. Update IaC stays unavailable for CDK. See the [CDK pattern](../guides/patterns/cdk.md).

## Pulumi

Stack `dev` of project `msp-iac-test-pulumi`, S3 backend `s3://msp-sandbox-tfstate-135443845882/msp-iac-test-pulumi?region=ap-south-1`, passphrase secrets in SSM.

### Verify

| Run | Result | Cause (from the failed job log) | Fix on master |
| --- | --- | --- | --- |
| 49166234167, 49167367447 (13 Dec) | failure | Verify failed. Never diagnosed on 13 Dec. | See below |
| 49257420991 (14 Dec) | failure | `Pulumi stack failed (exit 1)` | `ff3d724` scoped session policy and SSM KMS decrypt |
| 49263704241 | failure | `.pulumi/meta.yaml` read: S3 `GetObject` exceeded the retry limit, `request send failed` | `97970cf` writable `/tmp/pulumi-home` tmpfs and secret-scrubbed stderr |
| 49266160130 | failure | `save stack config: open /source/Pulumi.dev.yaml: read-only file system` | `4e3a818` copy the stack config to a writable container-local source copy |
| **49278466179** | **success** | | Verify passed after `ff3d724`, `97970cf` and `4e3a818` |

The mapping of fix to run for 49257420991 and 49263704241 follows the commit messages. Only 49266160130 states its cause in the log in the same words as its fix.

Clean scans followed: 49278857028 and 49279209384 completed.

### Restore AWS

- **Default refusal confirmed.** With `MSP_ENABLE_PULUMI_RESTORE` unset, Pulumi Restore AWS is refused. Run 49300545508 failed in the plan job with `Pulumi Restore AWS is not supported for this engine yet` for the security group `app-sg`.
- **Tag-only Restore not proven.** `MSP_ENABLE_PULUMI_RESTORE` was never set. The Actions history has 14 Central Restore runs (49279576978 through 49319791618). Thirteen failed. Run 49310973231 ended `success`, but its Apply and Verify jobs were skipped, so it applied nothing and is not evidence of a restore. The apply failures that reached the apply job:
  - 49312002065: `error: user: Current requires cgo or $USER set in environment` (fixed by `bf3ab21`).
  - 49319791618: `Pulumi up failed ... because no session policy allows the logs:DescribeLogGroups action` (fixed by `31adf37`, which grants read actions for every stack resource type to the restore apply session).
  - Other fixes made along the way: `6d34c41`, `40e1df9`, `6bd38e7`, `4ba1cc7`, `7f86643`. No restore ran after `31adf37`, so none of these fixes is confirmed live.
- **Update IaC refusal not proven.** The refusal was not exercised before testing stopped. The pattern guide states HTTP 409 from the code, not from a live run.

Testing stopped by decision with Pulumi Restore unproven. This is an open item, not a pass.

### Final state and the per-repository passphrase path

The last two Central Drift Checks (49325196732 and 49325364110, 15:42 and 15:43) failed in the step `Validate target binding and session policy`. The log of 49325196732 shows the cause: `The passphrase must be an SSM parameter named /msp/iac-secrets/tumblerwarren/msp-iac-test-pulumi/<name>, one level below your repository path.` The test repository's binding still names the pre-existing parameter `/msp/iac-secrets/msp-iac-test-pulumi-passphrase`, which master now refuses (`9df68f2`, per-repository passphrase paths). To scan the repository again, create the parameter under the new path and rebind. This is expected behavior of the new rule, not a regression.

## `db2ae77` and passphrase scope

`db2ae77` (14 Dec) added two statements to the hub plan role `msp-ci-plan-readonly` (`infra/ci_plan_role.tf`):

- `ssm:GetParameter` on `parameter/msp/iac-secrets/*` in the hub account and region.
- `kms:Decrypt` on any key in that account and region, only when called through SSM (`kms:ViaService = ssm.<region>.amazonaws.com`), so a SecureString can be read.

On its own, that role could read every passphrase under `/msp/iac-secrets/`. That is no longer the effective scope, because passphrases are per repository (`9df68f2`, the same day):

- Binding approval accepts only `/msp/iac-secrets/<owner>/<repo>/<name>` (lowercase, one level below the repository path).
- Each run's session policy denies `ssm:GetParameter` outside that run's own repository path, so a repository cannot read another's passphrase through the shared plan role.
- `db2ae77` therefore only sets the ceiling. The per-run session policy narrows it. The KMS grant is not limited to one key, so it relies on the SSM condition and on the session policy to restrict which parameter the run can decrypt.

The Verify success 49278466179 predates `9df68f2`, and its binding named the old parameter path.

## Next steps

- Pulumi: create the passphrase under `/msp/iac-secrets/tumblerwarren/msp-iac-test-pulumi/<name>`, rebind, scan, then set `MSP_ENABLE_PULUMI_RESTORE=true` on a test repository and run the tag-only Restore with a tag drift on `app-sg`, then confirm the Update IaC refusal.
- Make no claim of Pulumi Restore support in production use until those runs pass.
