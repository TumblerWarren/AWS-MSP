# Ballast original Terraform repositories: fresh-install acceptance

Date: 15 December 2026. Area: compute/security, edge prod and staging, and orders/payments monorepo. Started against platform `1fcb5eb` and a fresh database. Stacks remain deployed.

## A: Repository-owned deployment

All applies ran from `main` through each repository's own `terraform-deploy.yml`, using its existing `msp-ci-terraform` role.

| Target | Successful run |
| --- | --- |
| compute `envs/prod`, default workspace | [49464981902](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49464981902) |
| edge `.`, prod workspace | [49464985009](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49464985009) |
| edge `.`, staging workspace | [49464988075](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49464988075) |
| monorepo `stacks/orders` | [49464992010](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49464992010) |
| monorepo `stacks/payments` | [49464995553](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49464995553) |

Direct AWS readback after apply: compute log retention 30; edge prod 30, staging 90; orders 14; payments 30 days. Edge queue timeouts prod 120 and staging 60 seconds. Orders billing 240, fulfillment 120; payments fraud 45 and ledger 120 seconds.

## B: Fresh onboarding and migration defects

Discovery found all five units. The engineer confirmed the inferred existing apply role `arn:aws:iam::135443845882:role/msp-ci-terraform` on every binding. Edge uses `workspace_key_prefix=msp-edge-env`; both monorepo roots use `pr_group=root`.

The first approval automatically opened [compute #17](https://github.com/TumblerWarren/msp-iac-compute-security/pull/17), [edge #18](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/18), and [monorepo #17](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/17). Their initial diffs added four `ballast-*` callers but deleted none of the four obsolete `msp-*` callers. The product also reported a variable conflict because `AWS_CI_PLAN_ROLE_ARN` still named the old `msp-ci-plan-readonly` role.

Product corrections under test:

- Install commits delete only the four replaced legacy callers, preserving customer deploy workflows. Existing open installer PR branches are refreshed on retry.
- Approval/install variable synchronization removes `MSP_*` repository Actions variables, records removed names, and migrates only the exact old hub plan-role ARN in the approved hub account. Custom values remain conflicts. Customer apply-role variables and secrets are preserved.
- Checklist reads remain read-only. Cleanup failures remain visible with retry.

No callers or managed variables were repaired manually.

## C: Baseline scans and D/F (Restore AWS and Defer)

All five targets passed onboarding Verify (`compute` [49472661143](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49472661143), `monorepo` [49472692212](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49472692212); edge `prod` `4b70bc09fe570d44feb9f22c752f1d71` and `staging` `61b903928b72fe350bf817bd678f760c` verified) and initial clean baseline scans (`compute` [49473007336](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49473007336), `edge` [49473011384](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49473011384) and [49473015695](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49473015695), `monorepo` [49473019569](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49473019569) and [49473023606](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49473023606)).

Targeted Restore AWS (`D`) and Defer (`F`) runs succeeded across all three repositories on deployed `0e01790` (with StackSet `2026-12-15.2` live):

- **Compute (`envs/prod`)**: Restore `rem_fbccd0ecae` (`fnd_345d448fad`) passed in [49474877366](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49474877366); CPU alarm threshold drift (`fnd_37d3b558af`, `aws_cloudwatch_metric_alarm.cpu_high` 75 -> 80) was deferred (`rem_eee9611696`, `deferred`), while log group drift (`fnd_079b0e48f4`, `aws_cloudwatch_log_group.app` 30 -> 90) remained open for Update IaC.
- **Edge (`prod` and `staging` workspace isolation)**: Staging-only drift scans confirmed isolation between `prod` and `staging` workspaces (`49474599757`, `49474603924`, `49474895760`, `49475857688`, `49475861610`). Combined workspace batch `47ed69211d08406da9d4d1a81dc64e0f` restored both `prod` (`rem_2695d4b669`, `fnd_25f410fc7f`, [49475126905](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49475126905)) and `staging` (`rem_f442501513`, `fnd_1620bb39d7`, [49475131744](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49475131744)) cleanly.
- **Monorepo (`stacks/orders` and `stacks/payments`)**: Restore `rem_4effd36c3a` (`fnd_be75510ac5`) passed in [49474887847](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49474887847). Mixed batch `39909bd6ea4648e1a8beb55f4213a4a6` restored `orders` billing queue (`rem_2f6a3bc1c9`, `fnd_9d705454a6`, [49476623044](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49476623044)), deferred `orders` log retention (`rem_57243d6245`, `fnd_b03962944c`, 14 -> 30), and opened [monorepo #19](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/19) (`rem_98a97abacc`, `fnd_20b0b3ebac`, `stacks/payments/prod.tfvars` `log_retention_days` 30 -> 90).

## E: Update IaC (serial sandbox slots 1–3)

### Slot 1: `msp-iac-microservices-monorepo`

- **PR #19 gate recovery check**: [monorepo #19](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/19) initial gate [49476977703](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49476977703) failed prior to StackSet `2026-12-15.2` (`kms:Decrypt` via DynamoDB). Calling `POST /api/remediations/rem_98a97abacc/rerun-gate` returned HTTP 409 (`Immutable approval record already exists with different terms.`) and left the DynamoDB operation phase at `revision_review_required`, causing a GitHub workflow rerun of `49476977703` to fail with `ValueError: Operation is stale, superseded or does not match the approved PR revision.`
- **Recovery via cancel + redo**: Cancelled batch `39909bd6ea4648e1a8beb55f4213a4a6` (`POST /api/repositories/TumblerWarren/msp-iac-microservices-monorepo/decisions/39909bd6ea4648e1a8beb55f4213a4a6/cancel`), closed PR #19, and ran fresh scans (`stacks/orders` `scan-8bac8aaa` [49481197717](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49481197717), `stacks/payments` `scan-fb6effde` [49481201784](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49481201784)), confirming `fnd_b03962944c` remained `deferred` and `fnd_20b0b3ebac` (`stacks/payments`) was ready.
- **New batch `48448e7dde9844fc99d12c8f283e907c`**: Opened [monorepo #20](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/20) (`rem_b923bbf163`, only `stacks/payments/prod.tfvars` `log_retention_days = 30` -> `90`). Policy gate [49481792665](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49481792665) passed. Merged at `42c0e49c5d442c67e10d18130612334cef75fbaf`.
- **Post-merge rescans**: `stacks/payments` `scan-9ecfd842` ([49482739992](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49482739992)) returned **0 findings** (`fnd_20b0b3ebac` `resolved`); `stacks/orders` `scan-e3bebda2` ([49482743983](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49482743983)) returned 1 finding with `fnd_b03962944c` still `deferred`.

### Slot 2: `msp-iac-compute-security`

- Submitted Update IaC batch `a2949b4749b34441a8bc0520d4f42003` for `fnd_079b0e48f4` (`aws_cloudwatch_log_group.app`, 30 -> 90).
- Opened [compute #19](https://github.com/TumblerWarren/msp-iac-compute-security/pull/19) (`rem_78b5d01ade`, only `envs/prod/prod.tfvars` `log_retention_days = 30` -> `90`).
- Policy gate [49483311937](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49483311937) passed. Merged at `363d69bacbbc3baa9af0eace3c3b6dc23215179f`.
- Post-merge rescan `scan-d3467650` ([49483765273](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49483765273)): `fnd_079b0e48f4` `resolved`; deferred `fnd_37d3b558af` remained `deferred` (`0` open decisions).

### Slot 3: `msp-iac-edge-platform` (workspace-scoped: `prod` and `staging`)

- Injected workspace-scoped retention drift: `/msp/msp-edge/prod/ingest` (30 -> 90) and `/msp/msp-edge/staging/ingest` (90 -> 30).
- Scanned `prod` (`scan-b4d418e4`, [49483994695](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49483994695) -> `fnd_c10d3d85fa`) and `staging` (`scan-6f147d86`, [49483998960](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49483998960) -> `fnd_d3cbb42b1d`).
- Submitted combined Update IaC batch `c9ec8a17dfa9464a82bff8b52cc29d1c`. Opened [edge #20](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/20) (`rem_4873ec2fe2`, `prod.tfvars` `30` -> `90` and `staging.tfvars` `90` -> `30`).
- Policy gate [49484842652](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49484842652) passed for both `prod` and `staging`. Merged at `3660de17db805895df893032c4c73451964ab9e7`.
- Post-merge rescans: `prod` `scan-47fd921c` ([49485348330](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49485348330)) and `staging` `scan-c933fa51` ([49485352563](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49485352563)) both returned **0 findings** (`fnd_c10d3d85fa` and `fnd_d3cbb42b1d` `resolved`).

## Final cleanup and AWS readback

Released the shared coding sandbox slot to the lead thread after slot 3. Removed leftover deferred drift through each affected root's own `terraform-deploy.yml` apply on `main` and rescanned clean:

- `msp-iac-compute-security` `envs/prod`: apply [49485628815](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49485628815), final rescan `scan-ab611ffb` ([49485808636](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49485808636)): **0 findings**.
- `msp-iac-microservices-monorepo` `stacks/orders`: apply [49485632312](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49485632312), final rescan `scan-c108a0c7` ([49485812665](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49485812665)): **0 findings**.
- `msp-iac-microservices-monorepo` `stacks/payments` and `msp-iac-edge-platform` (`prod`, `staging`): already clean (`0` findings) from post-PR rescans above.

Direct AWS readback confirms all stacks remain deployed and match IaC (`0` non-resolved findings across all 5 targets):

- CloudWatch log retention: `/msp/microservices/msp-ms-orders-prod` `14`, `/msp/microservices/msp-ms-payments-prod` `90`, `/msp/msp-edge/prod/ingest` `90`, `/msp/msp-edge/staging/ingest` `30`, `/msp/msp-sec-app/prod/app` `90`.
- CloudWatch alarm `msp-sec-app-prod-high-cpu` threshold: `75.0`.

## Product observation

- `POST /api/remediations/{id}/rerun-gate` (`orchestrator.py:rerun_pr_gate`) increments/mutates operation metadata on the existing DynamoDB operation (`_approval_owner` / `operation_revision`), causing `_write_s3_approval_record` to raise HTTP 409 (`Immutable approval record already exists with different terms.`) when re-running a gate for an unchanged `(head_sha, base_sha)` without an existing `reapproval` artifact, and `_approval_owner` leaves the DynamoDB operation phase in `revision_review_required`. Not modified in this pass; recovered via batch cancellation and resubmission.
