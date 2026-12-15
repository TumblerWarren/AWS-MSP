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

No callers or managed variables were repaired manually. Verify, baseline scans and D-F will run after the product fix is deployed; they are not yet claimed here.
