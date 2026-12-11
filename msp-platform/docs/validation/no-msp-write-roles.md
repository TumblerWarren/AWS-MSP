# Removal and validation record

Scope: MSP writes GitHub branches/PRs/dispatches and its own report, approval and operations storage. Customer AWS writes run only in the IaC repository's existing pipeline. No live AWS or GitHub operations were used for validation.

## Removed surfaces and evidence

| Removal | Evidence / retained replacement |
|---|---|
| `msp-ci-apply`, its attached policy, apply OIDC trust document/output and unused enable_multi_account opt-in | `bootstrap/main.tf` contains no `ci_apply` resource or `create_apply_role`; `msp-ci-terraform` stays for MSP platform deployment/teardown; the deleted role was also removed from the teardown exception list. |
| `MemberApply`, `StateWriter`, permissions-boundary inputs and conditions | `roles.json` defines exactly MemberPlan, StateReader and MemberInvestigator. `test_org_template_has_exactly_three_read_only_roles` validates every Allow. |
| RoleSet/read_only_only/MSP_ROLE_SET; IsStateAccount/StateBucketNames/LockTableNames; bucket-name rules and second StackSet instance | `rg` over backend/app and bootstrap finds none. The module has one instance resource targeting `target_ids`, with auto-deployment enabled. Global StateBucketPrefix and StateKmsKeyArns replace account-specific inputs. |
| `readonly-role.json` and its sync test | Deleted; one `roles.json` now serves the root-targeted StackSet and management-account manual exception. |
| Derived target/provider apply roles and state writer defaults | `_derive_candidate_roles` and `derivedRoles` derive only read-only roles. No standard apply name is proposed. Existing engineer bindings survive rediscovery. |
| `state_apply_role_arn` binding/API/form/payload/session-policy support | `rg` over runtime backend/adapters/frontend finds no such field. Restore uses its repository apply session for backend access. A saved plan's reader profile uses a non-secret credential process to read that same session without a writer role hop. |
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

Eight tests solely asserting removed roles, modes, bucket-name rules or the standalone template were deleted from test_account_setup.py: member_apply_can_write_same_account_state; member_apply_has_no_state_bucket_statements_without_bucket_names; member_apply_iam_writes_need_a_boundary_and_spare_msp_roles; readonly_role_set_deploys_only_the_investigator; readonly_role_set_reports_only_the_investigator_and_links_it; standalone_readonly_template_stays_in_sync_with_the_stackset_template; state_buckets_must_be_explicit; state_permissions_stay_in_account. Two central/repo parametrizations now test repository execution only; denied-role cases no longer include deleted write roles. New guards also verify hub-to-member read-only sign-in and direct apply sign-in. New guards cover backend permissions and negative mutation cases, the exact three-role template, both bucket-prefix renderings, and Restore availability. The master baseline was 1258 passed, 2 skipped. The deleted tests' private `_member_apply_statements` helper had no callers outside those removed tests and was removed with them.

## Validation

Commands (PowerShell, from the stated directory):

```powershell
# msp-platform/backend
uv sync
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
# msp-platform/frontend
npm ci
npx tsc -b
npm run lint
npx vite build
npx tsc --noUnusedLocals --noUnusedParameters --noEmit -p tsconfig.json
# root
git checkout -- msp-platform/frontend/tsconfig.tsbuildinfo
python -c "import yaml,glob; fs=glob.glob('.github/workflows/*.yml'); [yaml.safe_load(open(f,encoding='utf-8')) for f in fs]; print(len(fs),'ok')"
git diff --check master...HEAD
```

Docker checks (from root):

```powershell
docker run --rm --entrypoint sh -v "${PWD}/msp-platform/bootstrap/org:/work" -w /work hashicorp/terraform:1.10.5 -c "terraform fmt -check && terraform init -backend=false -input=false >/dev/null && terraform validate"
docker run --rm --entrypoint sh -v "${PWD}/msp-platform/bootstrap:/work" -w /work hashicorp/terraform:1.10.5 -c "terraform fmt -check && terraform init -backend=false -input=false >/dev/null && terraform validate"
docker run --rm -v "${PWD}/msp-platform/bootstrap/org:/work" -w /work python:3.12-slim sh -c "pip install -q cfn-lint && cfn-lint roles.json"
```

Both Terraform checks: `Success! The configuration is valid.` CloudFormation lint: exit 0, no diagnostics. Workflow YAML: `7 ok`. Frontend: TypeScript and ESLint exit 0; `✓ built in 15.47s` (Vite); unused-local/parameter check exit 0. `npm ci`: added 181 packages, audited 188, 0 vulnerabilities. Frontend onboarding regression tests: 5 passed. Focused workflow/Restore/IAM checks after the read-only hub-chain fix: `217 passed in 65.69s (0:01:05)`.

Vulture: `uvx vulture msp-platform/backend/app msp-platform/packages msp-platform/scripts --min-confidence 100` exits 0 with no findings. The same command at `--min-confidence 60` was reviewed manually for non-route functions; reflected/framework/exported interfaces were retained. No new subagents or live AWS/GitHub checks were used.

Final backend output:

```text
Resolved 80 packages in 3ms
Checked 77 packages in 11ms
1262 passed, 2 skipped in 280.40s (0:04:40)
```

Twelve obsolete collected cases were removed (eight dedicated tests plus four deleted-mode/write-role parameter cases), and sixteen guard/session cases were added: net +4 passing cases from the master baseline. The two baseline skips remain. The single-account binding-hash pin tests pass unchanged. The state/provider/Restore availability checks also passed: `52 passed in 20.92s`.

Git diff whitespace check: no output. No work remains open other than live deployment/exercise, excluded by the no-live-calls instruction.

A network-disabled Docker probe with Terraform 1.10.5 and fake credentials verified the real saved-plan backend profile: the SDK resolved the current apply credentials and reached only the fake `127.0.0.1:9` S3 endpoint (expected connection refused). The previous environment-only profile was rejected by Terraform; the credential-process regression test now executes the profile command and checks the current-session JSON and file cleanup. No credentials are stored in the profile.

## Reference-search snapshots

Captured before removal (line numbers refer to the task's pre-removal files):

```text
app/services/github_client.py:213: async def create_commit_status(
app/services/github_client.py:239: async def create_issue_comment(self, issue_number: int, body: str)
# Repository-wide search returned only those two definitions.
msp_adapters/hcl_base.py:887: pin_pending: bool = False
# Search found the parameter, its docstring and forwarding; no read of the value.

msp_policy/drift.py:100: unused function '_sensitive_digests_by_address' (60% confidence)
msp_policy/coverage.py:518: unused function '_configurations' (60% confidence)
msp_policy/adoption.py:280: unused function '_adopted_in_config' (60% confidence)
msp_adapters/_pulumi_inputs.py:120: unused function 'bound_secrets' (60% confidence)
msp_adapters/_pulumi_changes.py:352: unused function 'before_digests' (60% confidence)
scripts/central_runner.py:1537: unused function '_canonical_restore_json' (60% confidence)
scripts/central_runner.py:131: unused import '_ws_check_unused' (90% confidence)
# Follow-up rg searches found only definitions/imports for the removed private names.
```

Deletion inventory (`git diff master --name-only --diff-filter=D`):

```text
.github/workflows/central-drift-check.yml
.github/workflows/central-pr-plan.yml
.github/workflows/central-restore.yml
.github/workflows/deploy-target-repo.yml
.github/workflows/verify-target.yml
msp-platform/bootstrap/org/readonly-role.json
test_pulumi_runner.py
```

Final searches:

```powershell
rg -n 'msp-ci-apply|MemberApply|StateWriter|RoleSet|PermissionsBoundaryArn|IsStateAccount|StateBucketNames|LockTableNames' msp-platform/bootstrap
rg -n 'workflow_mode|workflow_aliases|state_apply_role_arn|investigator_role_arn' msp-platform/backend/app msp-platform/packages/msp_adapters/msp_adapters msp-platform/frontend/src --glob '!*.test.cjs'
```

Both searches produce no matches (rg exit 1). The three-role IAM guard and backend permission guard pass in the full suite. The root Pulumi test comparison printed `same test AST: True`. `cleanup-operation-artifacts.yml` has both `schedule` and `workflow_dispatch`, and line 42 invokes `operation_cleanup.py`.
