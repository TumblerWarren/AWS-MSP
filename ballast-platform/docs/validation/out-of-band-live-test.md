# Out-of-band detection: live test report

Date: 18 to 20 December 2026. Branch: `feature/out-of-band-discovery` ([PR #12](https://github.com/TumblerWarren/AWS-MSP/pull/12)). Feature design: [out-of-band-changes.md](../design/out-of-band-changes.md). Operator guide: [unmanaged-and-out-of-band.md](../guides/unmanaged-and-out-of-band.md).

Environment: the existing sandbox (hub account `135443845882`, member `334741109785`, management `685900399250`, region `ap-south-1`), a Terraform root (`msp-iac-compute-security`, `envs/prod`), and a platform deployed fresh from the branch for each round. Everything was destroyed after each round. Evidence (run logs, PRs, gate artifacts, API dumps) is kept outside the repository.

## Result summary

| Area | Status |
|---|---|
| Fresh onboarding, Verify, baseline scan | Verified live (three platform builds) |
| Change source (CLI bucket, CLI security group, local `terraform apply`) | Verified live |
| AI investigation uses the change-source facts | Verified live |
| State notices (`outside_pipeline`, `pipeline`, `baseline`, `unchanged`) | Verified live |
| State ahead of code finding, Update IaC (codify), gate, resolution | Verified live |
| Unmanaged discovery, exclusions, candidate ranking | Verified live |
| Adopt into IaC through the gate, apply and `adopted` resolution | Verified live (after one defect fix) |
| Automatic import-block cleanup PR and its gate | Verified live |
| Cloud Control live listing, deletion resolution, attribution retry | Verified live |
| Platform destroy workflow after the permission fix | Verified live |
| Resource Explorer existence check, coverage rule, Ignore, gate reject cases, other engines, member account | Tests only |
| New UI screens | Built, type-checked, linted, not opened in a browser |
| Restore AWS through a signed-in session | Not completed (plan only) |

Backend suite at the end: 2207 passed, 2 skipped (baseline 1558).

## Round 1: platform from the branch (commits up to `867f0db`)

1. **Onboarding.** Discover, approve, install PR #20, Verify and a baseline scan on a fresh database. Baseline: 0 findings, state observation `baseline` (serial 28).
2. **Discovery, first run.** Resource Explorer listed 29 resources, 10 managed, and 9 unmanaged. All 9 were false positives: the platform's own security groups, log group and volume, a managed instance's root volume, a VPC's default security group, and the state bucket. **Fixed** in `e8f6889` (exclusions by `Project` tag and `/ecs/ballast-` path, attached volumes, default security groups looked up through EC2, state buckets of onboarded targets). A rerun reported 0 unmanaged and resolved the 9 findings as excluded.
3. **Change source.** A bucket created with the AWS CLI appeared as an unmanaged finding with the right target at score 5. Change source read "Changed by `.../OrganizationAccountAccessRole/manual-oob-test` using `aws-cli/2.36.2` through the AWS SDK or CLI, not the repository pipeline" once CloudTrail delivered the event.
4. **Security group.** An SSH ingress rule opened to `0.0.0.0/0` with the CLI raised a critical finding. Change source named the session. The investigation named the actor, `AuthorizeSecurityGroupIngress` and recommended Restore.
5. **Restore AWS.** Submitted with the API token. The plan job passed and the apply job was skipped: the app writes the restore authorization only for a signed-in engineer session. By design. Not completed.
6. **Adopt, first attempt (PR #21).** The coding agent wrote exactly one `import` and one `resource` block. The gate **blocked** it: `ADOPT_EXCLUSIVE`, `IMPORT_WITH_UPDATE` and `STALE_EVIDENCE`. A local reproduction of the plan (Terraform 1.10.5 in Docker) showed one in-place update on the imported bucket: `force_destroy` null to false (a Terraform-only flag), `tags` additions that already exist in AWS, and `tags_all.ManagedBy` from the provider default tags. The strict "pure import" rule would block nearly every real import. **Fixed** in `e941264`: additive-only changes to an allow-listed attribute set pass, anything else still fails closed, and `ADOPT_ADDITIVE_ONLY` lists what the first apply adds.
7. **Adopt, second attempt (PR #23).** The gate allowed it. Merged, applied through the repository's deploy workflow. The next scan classified the state change as `pipeline` (serial 29).
8. **Teardown.** The test infrastructure destroyed cleanly. The platform destroy workflow failed on `ec2:DetachNetworkInterface` (see round 2). Leftovers were deleted by hand.

## Round 2: permissions, state outside the pipeline, cleanup PR (commits up to `28557b1`)

- **Local apply.** `terraform apply` from a checkout with one extra resource, under the `OrganizationAccountAccessRole` session `engineer-local-apply`. The next scan raised `outside_pipeline` (serial 33 to 34, window with no GitHub run) and a high-severity `state_ahead_of_code` finding. Change source: "using `terraform/1.10.5` from a workstation". Options: Update IaC and Defer only.
- **Codify.** Update IaC (PR #24): the agent wrote the missing `aws_cloudwatch_log_group` block. The gate allowed it (`CODIFY_STATE_NOOP`, `CODIFY_STATE_EXCLUSIVE`). After merge the finding resolved and the notice cleared.
- **Adopt and cleanup.** A second hand-made bucket: Adopt PR #26 allowed on the first try, applied, finding resolved as `adopted`, and cleanup PR #27 (removing only the `import` block) opened by discovery, allowed by `ADOPT_CLEANUP_NOOP` and `ADOPT_CLEANUP_EXCLUSIVE`, and merged. `STALE_EVIDENCE` showed as a review item on the cleanup PR (the cleanup record carries no live-drift evidence). Harmless.
- **Destroy failure, root cause.** The platform destroy workflow failed twice at `ec2:DetachNetworkInterface`. The action was granted but under a `Project` resource-tag condition, and the Terraform provider sends the request against an untyped `arn:aws:ec2:<region>:<account>:*/*` resource. No tag condition and no typed ARN can match it. Template `2026-12-19.1` (typed ARNs) did not help. **Fixed** in template `2026-12-19.2`: the grant is account and region scoped with no tag condition.
- **Stale index entry.** Resource Explorer still listed a subnet from the previously destroyed copy of the test infrastructure and raised a false unmanaged finding. State and a direct EC2 describe confirmed it did not exist. Fixed in round 3.

## Round 3: lag fixes and the permission fix (commits up to `1f660ae`)

| Test | Result |
|---|---|
| A new bucket is found with no index delay | Created and discovered inside one 21-second run, source `cloud-control` |
| Attribution fills in without a manual refresh | First run stored "none". The next run, about 3.5 minutes after creation, stored "found" (`aws-cli/2.36.2`, session `lagtest`) with a `change_attributed` audit event |
| A deleted bucket resolves immediately | Resolved as `resource_gone` 16 seconds after deletion |
| Platform destroy workflow | Completed successfully with template `2026-12-19.2` |

While testing, I first checked the wrong finding (an IAM role) and wrongly concluded that the retry had failed. Rechecking the bucket's own finding showed it had worked. The mistake was in the test, not the code.

Live listing returned six IAM roles that Resource Explorer never returned: the five CDK bootstrap roles and `msp-ci-terraform`. The bootstrap roles are now excluded by default (`cdk_bootstrap_role`, `1f660ae`). `msp-ci-terraform` is a real role that no onboarded repository manages and stays a finding.

## Defects found by live testing

| Defect | Found | Fix |
|---|---|---|
| Discovery false positives on platform resources, default security groups, attached volumes and the state bucket | Round 1 | `e8f6889` |
| `ADOPT_EXCLUSIVE` blocked every real import | Round 1 | `e941264` |
| Platform destroy denied `ec2:DetachNetworkInterface` (tag condition on an untyped resource) | Rounds 1 and 2 | Template `2026-12-19.2` |
| Adopt left the `import` block in the repository, breaking later scans after a delete | Round 1 | Automatic cleanup PR (`d39dcce`) |
| Resource Explorer lag: stale entries and delayed new resources | Round 2 | Cloud Control default, existence check, attribution retry (`34e9d4a`) |
| CDK bootstrap roles flagged once IAM roles became visible | Round 3 | `1f660ae` |

## Not covered

- The new UI screens were never opened in a browser. They build, type-check and lint, and a render check with sample data passed in the implementing task.
- Restore AWS was not completed through a signed-in session.
- Only a Terraform root in the hub account was tested live. The member account, OpenTofu, Terragrunt and the CloudFormation, SAM, CDK and Pulumi engines were covered by tests only.
- The Resource Explorer path and its existence check ran only against stub clients.
- The `ADOPT_*`, `CODIFY_STATE_*` and `ADOPT_CLEANUP_*` rejection cases are covered by unit tests. Live runs exercised the accept paths and the one strict block.
