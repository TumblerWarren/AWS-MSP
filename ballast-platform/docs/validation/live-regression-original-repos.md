# Original Terraform repositories: live regression, 14 December 2026

Completed on deployed `8caccf4`; the final results below supersede the interim smoke notes. Initial platform deployment [49253178742](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49253178742)
passed on `04683bcf346ce090f3ad8f67d2b1e64af26f413f`, which includes repository adoption fix `43f3000`
and selected-instance restore verification fix `a409077`. ECS reached steady state with one running task.
The database was recreated; all five targets were discovered and approved from scratch.

All bindings explicitly use apply role `arn:aws:iam::135443845882:role/msp-ci-terraform`, plan role
`arn:aws:iam::135443845882:role/msp-ci-plan-readonly`, region `ap-south-1`, and `pr_group=root`.
Edge uses workspace prefix `msp-edge-env`; orders, payments and compute use workspace `default`.

| Repository / root / workspace | Own apply on main | Verify |
|---|---|---|
| compute-security / envs/prod / default | [49253565004](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49253565004) passed | [49254800525](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49254800525) passed |
| edge-platform / . / prod | [49253569464](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49253569464) passed | [49254800298](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49254800298) passed |
| edge-platform / . / staging | [49253574156](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49253574156) passed | [49254800485](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49254800485) passed |
| microservices-monorepo / stacks/orders / default | [49253578472](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49253578472) passed | [49254800446](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49254800446) passed |
| microservices-monorepo / stacks/payments / default | [49253582435](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49253582435) passed | [49254800419](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49254800419) passed |

Workflow installer PRs reviewed and merged: [compute #10](https://github.com/TumblerWarren/msp-iac-compute-security/pull/10),
[edge #12](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/12),
[monorepo #10](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/10).
Each changed only the four reusable workflow references to the deployed commit.

## Clean baseline

All five scans completed with **zero findings** before injection:

| Target | Correlation | Run |
|---|---|---|
| orders | scan-99e2bfaf | [49255301349](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49255301349) |
| edge prod | scan-e2d45adb | [49255306447](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49255306447) |
| edge staging | scan-031b47d5 | [49255311294](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49255311294) |
| compute | scan-222f0d72 | [49255316860](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49255316860) |
| payments | scan-4d7d02f2 | [49255322080](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49255322080) |

## Smoke round

All three restores passed Plan, Apply, and Verify, exercising `a409077`'s positive selected-resource verification:

| Repository | Selected finding | Restore run |
|---|---|---|
| compute | `fnd_08557d4843`, log retention 30 -> 90 | [49257167790](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49257167790) |
| edge prod | `fnd_3930b282d9`, ingest queue visibility 180 -> 120 | [49257643414](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49257643414) |
| orders | `fnd_911e52bc09`, billing queue visibility 300 -> 240 | [49257660315](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49257660315) |

The attempted compute instance-tag restore (`fnd_0018ced21d`) was correctly refused with HTTP 409:
`Restore would replace resources. aws_instance.app`. Its finding had only `tags.Owner` drift, but the planned
restore actions were delete/create. The fixture's dynamic AMI means this refusal must not be bypassed.

Pending adoption: compute CPU threshold 75 -> 80 (`fnd_52e66200c4`), edge prod log retention 90 -> 30
(`fnd_2089a609ec`), orders log retention 30 -> 14 (`fnd_9e8179a0bf`), payments log retention 90 -> 30
(`fnd_6689bdab69`). Every patch attempt currently fails with `A Terraform coding sandbox is already running`.
No adoption PR has yet been published; `43f3000` live acceptance remains pending.

Compute instance-tag finding and edge staging log finding (`fnd_4ca88eb109`, 90 -> 14) were explicitly deferred
through `/api/findings/{id}/reconcile`. Payments queue tag finding `fnd_406fbf8b79` is selected for deferral,
but the active monorepo batch currently blocks the finding action. Batch dispatch attempts that failed during
patch preparation did not persist their later deferrals; they are not counted as successful deferrals.

## Shared rollout interruptions

Smoke scans initially passed in GitHub but lost in-memory tracking when another agent redeployed ECS before
ingestion. They were repeated. Installer refs were refreshed and reviewed after each rollout:
compute [#11](https://github.com/TumblerWarren/msp-iac-compute-security/pull/11) and
[#12](https://github.com/TumblerWarren/msp-iac-compute-security/pull/12), edge
[#13](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/13) and
[#14](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/14), monorepo
[#11](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/11) and
[#12](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/12), all merged.
Current callers reference `e646ae9ac1d95d4462b1e71993f503450f8f0b9a`.
Platform deployments [49255414994](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49255414994) and
[49257290680](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49257290680) failed sandbox readiness.
The shared worker blocker was reported to the coordinating thread; no other agent's container was removed.

This is an interim report. Injected drift still exists while adoption and cleanup are being completed.

Post-restore scans confirmed the selected restored resources no longer drifted: compute
[49259981623](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49259981623), edge prod
[49259970810](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49259970810), orders
[49259966228](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49259966228).
Compute and edge staging deferrals remained `deferred` after these scans (staging scan
[49259976091](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49259976091)).
Counts still include pending adoption/deferred drift; these are not whole-target clean rescans.

The lead diagnosed an orphaned `msp-terraform-sandbox-active` container left by an ECS restart and pushed
`535378e`. The typed-plan adoption repair is separately owned. Updates are paused until one coordinated deploy
contains both fixes; no competing deploy was dispatched by this agent.

## Resumed completion, 14 December

Deployment [49270861937](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49270861937)
passed on `8caccf48142c13aa7917bac94d1ebc1a014a64e3`; ECS task definition 74 reached steady state.
Refreshed workflow PRs compute #16, edge #16 and monorepo #14 were reviewed (only four caller SHA changes)
and merged. No platform deploy was dispatched by this agent.

The old monorepo batch `a393398a25464df28f33c3ec685f6fff` recovered to `needs_decisions`, releasing
its repository lock; cancellation was unnecessary. Its old evidence had changed, so fresh scans and new
decisions were submitted. New batch `fd8348abf38f47d995bd838574f2ac8e` reached `failed` after three
bounded shared-sandbox contention retries. Once the slot was available, replacement batch
`dd36c119df594b31b38e7d95ca1df5d0` published separate PRs for orders and payments.

| Adoption | Finding | Merged PR | Successful policy gate |
|---|---|---|---|
| compute log retention 90 to 30 | `fnd_f49412f43a` | [#15](https://github.com/TumblerWarren/msp-iac-compute-security/pull/15) | [49264422346](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49264422346) |
| edge prod log retention 90 to 30 | `fnd_04396c2fba` | [#17](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/17) | [49272720471](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49272720471) |
| orders log retention 30 to 14 | `fnd_052e1203cb` | [#15](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/15) | [49273945587](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49273945587) |
| payments log retention 90 to 30 | `fnd_c14b4567e6` | [#16](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/16) | [49273967482](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49273967482) |

Every adoption diff changes only the selected root's tfvars log-retention value. Compute's post-merge
scan `scan-1fb875c6` completed with zero findings. Payments queue finding `fnd_8f4cc7c149` was explicitly
deferred through its finding reconcile endpoint; it remained `deferred` after scan
[49274231471](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49274231471)
while the two adoption PRs proceeded independently. Earlier compute and staging deferral evidence remains above.

Cleanup applies on main passed for compute
[49273440444](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49273440444), edge prod
[49273445161](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49273445161) and staging
[49273449025](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49273449025).
Subsequent scans returned zero findings: compute
[49274226596](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49274226596), edge prod
[49274214842](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49274214842), staging
[49274220346](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49274220346).

Monorepo cleanup applies on main passed for orders
[49274678250](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49274678250)
and payments [49274682060](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49274682060).
Batch `dd36c119df594b31b38e7d95ca1df5d0` reached `completed` after both merges.

### Final clean scans

All five completed, ingested their results, and reported **zero findings**, including deferred drift.
Stacks remain deployed. Cleanup used only each repository's own `terraform-deploy.yml` apply on main.

| Target | Final scan correlation | Successful run |
|---|---|---|
| orders | `scan-9dbdeddc` | [49274944275](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49274944275) |
| edge prod | `scan-44aeda7a` | [49274949603](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49274949603) |
| edge staging | `scan-93b41de1` | [49274955279](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49274955279) |
| compute | `scan-04d7a1ad` | [49274960568](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49274960568) |
| payments | `scan-ff3b5cd2` | [49274965473](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49274965473) |

A-F are complete for the three repositories: own applies, fresh onboarding/Verify, clean baseline,
successful Restore AWS, gated and merged Update IaC (separate monorepo roots), persistent Defer and clean cleanup.
The compute replacement refusal above remains a safety success, not a successful instance restore.
Docs-only verification: `pytest -q -p no:cacheprovider -k doc` passed (18 tests, 1387 deselected).
Optional direct AWS readback failed with `ExpiredTokenException`; final cleanliness is evidenced by the
repository-owned read-only plans and app ingestion, not by that failed readback. No direct AWS cleanup was attempted.
The lead announced a forthcoming OpenTofu engine-hash rollout; no newer platform run existed at this checkpoint.
Its installer refresh and post-rollout scans remain a separate deployment follow-up.
