# Independent review of live-test fixes

Offline review of `61527e3..origin/master`, through
`4e94f98acf57fa9855e4589a56bc3978c3640e39`. The local worktree starts at
`85007efdf07262886022e33e09fdf11f340a7600`; later commits were inspected with
`git show`, without merging them. No AWS or GitHub calls, fetch, or push.
Authority: GOAL.md constraints and engine-adapters.md's final trust-model
decision: exactly five hard blocks; other risks are information.

| Commit | Verdict | Reason |
| --- | --- | --- |
| 296c17f | ok | Encrypted persistent database volume; no customer mutation identity or agent state mount added. |
| b46d876 | ok | Acceptance log only. |
| fd88439 | ok | Infers variable inputs from extensionless saved CI plans; does not change restore apply. |
| 84871c3 | ok | Full checkout history enables ancestry proof, without bypassing proof. |
| d323fc1 | ok | Adds ID-form OIDC subjects and restricts IaC deploy subjects to main; preserves existing platform deploy identity. Documentation later restored by 18e0303. |
| 18e0303 | ok | Documentation only; final trust-model decision takes precedence over historical design restrictions. |
| 3dc6e3e | ok | Platform power/capacity changes and smaller sandbox limits preserve credential isolation; platform deployment access is distinct from runtime customer access. |
| faede9f | ok | Persists fully deferred findings and excludes them from new decision requirements; does not authorize resources. |
| 7942791 | ok | Merge contains the reviewed cost/bootstrap changes; no additional safety bypass identified. |
| ae79709 | ok | Recognizes reusable caller job prefixes; restore success still needs apply, verification, and overall run success. |
| 37d25b1 | ok | Acceptance log only. |
| 9bb32ee | ok | Detects moved branch and refreshes evidence before publication; restore-only recovery does not create patch authority. |
| 67bcff6 | ok | Uses existing repository deploy trust with no extra human checkpoint. Authorization is checked before obtaining apply credentials; apply still validates and executes saved plan. |
| e838ec7 | ok | Private temporary directory/file keeps OIDC document off argv; subprocess output remains captured and sanitized, context manager removes file on success/failure. |
| e37fb66 | fixed | Targeting verification can omit selected instances. Fixed alongside 68e3037 by requiring positive per-instance evidence. Output-resolution change itself retains pending-address exclusion. |
| 68e3037 | fixed | complete=false plus targeted is insufficient evidence of verification. Selected deferred/omitted instances could previously pass. |
| c9f194b | ok | Acceptance documentation only. |
| 85007ef | concern | Test-only role grants AdministratorAccess to a repository-name pattern. It does not trust the MSP runtime or agent, but compromise of a matching test repo grants account-wide access. Keep confined to disposable test accounts; no new hard block imposed. |
| 6089f83 | ok | Adds drift detection and named preview change-set creation/deletion, without ExecuteChangeSet or PassRole; no workload apply grant. Workspace persistence preserves non-HCL unit identity. |
| 4e94f98 | concern | Extends the test administrator role's reach across accounts, constrained to the exact same role name. Does not grant MSP runtime access, but amplifies the existing test-role compromise radius. |

## Confirmed verification gap and fix

Ordinary selected-resource updates and resource_drift remain unresolved and fail
verification. However, Terraform deferred_changes are not normalized into
resource_changes. A targeted incomplete plan with the selected instance absent
therefore returned an empty unresolved set. The runner accepted it as successful,
and orchestrator restore status could mark that finding resolved without having
checked its live state.

HCL verification now requires each selected instance in a targeted verification
to have exactly one managed, non-deposed, non-state-only no-op row, with equal
known before/after values. A selected deferred entry fails even if a no-op row
also appears. Terraform/OpenTofu and Terragrunt's delegated HCL verifier share
this check. It is deterministic verification, with no added human checkpoint or
new product hard block. No mutation path changed.

The e37fb66 clean.clear() change does not hide reported selected-resource drift:
typed evidence excludes pending addresses; legacy evidence requires live/config
no-op equality and checks any lagging drift's refreshed identity. A pending
operation on the selected resource still excludes it. Output attribution is a
heuristic (outputs cannot reliably be attributed), so allowing resolution beside
unrelated resource operations is weaker output conservatism, not evidence that
an explicitly dirty resource is clean. Restore verification still rejects
changed outputs.

67bcff6 removes environment-scoped deployment restrictions and environment
variables from apply. Repository role trust is now the controlling OIDC boundary;
no new credentials are sent to agents or the MSP runtime. The engineer's bound
authorization, pinned trusted runner, candidate revision, plan digest, state
lineage/serial, dependency/secret digests and fresh-plan comparison remain in
place. The command ultimately applies restore.tfplan, never fresh.tfplan.

Regression coverage exercises clean targeted complete=false, selected update,
live drift, missing/deferred instance, unknown values, duplicate instance and
errored plan, as well as deferred entries beside no-op rows and unrelated
resource updates.

## Validation

- `cd msp-platform/backend; uv sync`: succeeded.
- `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider` on final files:
  **1312 passed, 2 skipped**, 745.96 seconds.
- Focused runner and Terragrunt suites: **120 passed**, 96.26 seconds.
- Focused restore verification: **14 passed**, 14 deselected.
- `git diff --check`: clean.

The first full run loaded an intermediate module before its check was limited
to targeted verification: 1309 passed, 2 skipped, one untargeted adapter contract
failure. Both the focused rerun and the fresh full run above pass on final files.

Branch: `t3/review-live-test-safety-fixes`. The commit containing this report also
contains the fix; its exact SHA is recorded in the handoff. Nothing was pushed.
