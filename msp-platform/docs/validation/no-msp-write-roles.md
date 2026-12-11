# Removal and validation record

Scope: MSP writes GitHub branches/PRs/dispatches and its own report, approval and operations storage. Customer AWS writes run only in the IaC repository's existing pipeline. No live AWS or GitHub operations were used for validation.

## Removed surfaces and evidence

| Removal | Evidence / retained replacement |
|---|---|
| `msp-ci-apply`, its attached policy, apply OIDC trust document and output | `bootstrap/main.tf` contains no `ci_apply` resource or `create_apply_role`; `msp-ci-terraform` stays for MSP platform deployment/teardown; the deleted role was also removed from the teardown exception list. |
| `MemberApply`, `StateWriter`, permissions-boundary inputs and conditions | `roles.json` defines exactly MemberPlan, StateReader and MemberInvestigator. `test_org_template_has_exactly_three_read_only_roles` validates every Allow. |
| RoleSet/read_only_only/MSP_ROLE_SET; IsStateAccount/StateBucketNames/LockTableNames; bucket-name rules and second StackSet instance | `rg` over backend/app and bootstrap finds none. The module has one instance resource targeting `target_ids`, with auto-deployment enabled. Global StateBucketPrefix and StateKmsKeyArns replace account-specific inputs. |
| `readonly-role.json` and its sync test | Deleted; one `roles.json` now serves the root-targeted StackSet and management-account manual exception. |
| Derived target/provider apply roles and state writer defaults | `_derive_candidate_roles` and `derivedRoles` derive only read-only roles. No standard apply name is proposed. Existing engineer bindings survive rediscovery. |
| `state_apply_role_arn` binding/API/form/payload/session-policy support | `rg` over runtime backend/adapters/frontend finds no such field. Restore uses its repository apply session for backend access. A saved plan's reader profile is resolved from that session without a writer role hop. |
| MSP_WORKFLOW_MODE, central dispatch branches and workflow aliases | Runtime has no workflow_mode or workflow_aliases. All MSP workflow clients use the target repository and branch. `runner: central` remains a protocol identifier to preserve existing single-account hashes. |
| central-drift-check.yml, central-pr-plan.yml, central-restore.yml, verify-target.yml | Deleted. The four reusable msp workflows remain, calling central_runner.py/verify_target.py. Caller installation remains a branch/PR operation. |
| deploy-target-repo.yml | Deleted; each IaC repository's terraform-deploy.yml owns its deployment. |
| msp-investigator-readonly role, trust/guardrail policies, output and task-role permission | Removed from infra. Backend task-role guard allows only its own storage, Bedrock, logs and member-investigator assumptions. |
| MSP_INVESTIGATOR_ROLE_ARN, config API/model fields and credentials-page controls | Runtime search finds none. `investigator_role_for` returns only the finding account's member-investigator; offline demo findings get no AWS tools. |
| GitHubClient.create_commit_status / create_issue_comment | Pre-removal `rg` found only their definitions. GitHub Actions' own gate publication code remains. |
| copy_config.pin_pending | Only callers forwarded a value; the parameter was never read. Removed parameter/forwarding and a duplicate test call. |
| `_sensitive_digests_by_address`, `_configurations`, `_adopted_in_config`, `bound_secrets`, `before_digests`, `_canonical_restore_json`, `_ws_check_unused` | Vulture 60% findings plus repository-wide reference searches found no runtime/test/workflow callers. Removed only these verified unused private functions/alias. |
| root test_pulumi_runner.py | Its lone test has the same AST as the existing backend test (`same test AST: True`). Nothing was missing to migrate; duplicate stray file deleted. |

FastAPI route handlers, test fixtures and `sandbox/Dockerfile` remain. Vulture at 100% reports nothing; 60% findings were reviewed rather than blindly deleted (route handlers, model fields, adapter interfaces and compatibility exports have framework/dynamic callers).

## Deliberately retained

- `scripts/deploy_aws.ps1`: bootstraps MSP's own state/OIDC/platform roles. Removed its obsolete apply-role output instructions.
- `scripts/destroy.ps1`: tears down MSP's own infra/bootstrap; removed its obsolete investigator state-bucket input.
- `cleanup-operation-artifacts.yml`: has a schedule and workflow_dispatch trigger and invokes operation_cleanup.py. Platform deploy/destroy workflows remain.
- The five hard blocks, two human checkpoints, repository-level decisions, restore authorization/saved-plan gate and the pinned single-account binding hashes remain.
- `DenyApprovalPrefixDeletesExceptTeardown` and teardown behavior remain intact; the exception now names only the retained platform deployment role.

## Test inventory

Eight tests solely asserting removed roles, modes, bucket-name rules or the standalone template were deleted from test_account_setup.py: member_apply_can_write_same_account_state; member_apply_has_no_state_bucket_statements_without_bucket_names; member_apply_iam_writes_need_a_boundary_and_spare_msp_roles; readonly_role_set_deploys_only_the_investigator; readonly_role_set_reports_only_the_investigator_and_links_it; standalone_readonly_template_stays_in_sync_with_the_stackset_template; state_buckets_must_be_explicit; state_permissions_stay_in_account. Two central/repo parametrizations now test repository execution only; denied-role cases no longer include deleted write roles. New guards also verify hub-to-member read-only sign-in and direct apply sign-in. New guards cover backend permissions and negative mutation cases, the exact three-role template, both bucket-prefix renderings, and Restore availability. The master baseline was 1258 passed, 2 skipped.

## Validation

Final results recorded below after the full run.
