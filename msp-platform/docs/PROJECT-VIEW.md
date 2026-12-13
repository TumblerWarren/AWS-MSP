# MSP project view

This file describes the MSP repository. The original overview and measured inventory are retained;
counts below are a snapshot from the original project-view pass, not a fresh inventory. Current engine and IAM
behavior has been checked against the implementation. Live AWS/GitHub behavior is not verified here.

Docs read: `msp-platform/docs/MVP.md`, `README.md`, `msp-platform/README.md`,
`msp-platform/docs/design/engine-adapters.md` (status "Proposed"; read through section 5.2),
`msp-platform/docs/design/multi-account.md`, `msp-platform/docs/design/repo-owned-workflows.md`,
`msp-platform/bootstrap/org/README.md`, `msp-platform/docs/iac-deploy-actions.md`. Also checked against:
`msp-platform/docs/validation/no-msp-write-roles.md`, `msp-platform/bootstrap/main.tf`,
`msp-platform/bootstrap/org/roles.json`, `msp-platform/infra/main.tf`, `msp-platform/backend/app/main.py`, and the
module docstrings in `msp-platform/backend/app` and `msp-platform/packages`.

## 1. What MSP is

MSP finds when AWS no longer matches the infrastructure code in a GitHub repository. It shows the evidence for each
difference. An engineer then chooses one action per item: Restore AWS (change AWS back to the code), Update IaC
(change the code to match AWS), or Defer. After that choice MSP runs on its own. The engineer's review of the pull
request before merging is the only other human step.

The users are engineers who own an IaC repository and its AWS accounts. They make the decisions, review the pull
requests and merge them. Repository maintainers are trusted to run MSP's workflows in their repository, as they are
for their other CI. MSP never changes AWS directly. Every AWS change runs in the IaC repository's own GitHub Actions
pipeline.

Source: `MVP.md` ("What it does", "MSP never changes AWS directly"); `repo-owned-workflows.md`.

## 2. The flow in 8 steps

1. **Onboard.** Discover an IaC repository and branch. MSP reads HCL, tfvars and CI files to propose the root,
   workspace, state location and account. The engineer approves the target, and Verify runs `msp-verify.yml`.
2. **Detect.** `msp-drift.yml` runs a read-only plan per target. Drift is redacted before MSP stores it, and noise
   (values the plan does not act on) is dropped.
3. **Investigate.** An AI agent on Amazon Bedrock explains each drift item with read-only AWS and CloudTrail access.
   It never receives credentials or state.
4. **Decide per repository.** Every drift item in the repository must be Restore, Update or Defer before anything runs.
5. **Update IaC through a PR.** MSP opens one branch and one PR per repository. The agent patches the code, and
   `msp-pr-check.yml` posts the MSP Policy Gate check.
6. **Restore AWS through GitHub Actions.** `msp-restore.yml` plans only the selected resources, checks the plan,
   applies the saved plan and verifies. Restore never deletes or replaces resources.
7. **Verify.** After the PR merges, MSP rescans. The finding resolves when the rescan shows no drift.
8. **Audit.** MSP records who decided what. The trail is served by `GET /api/findings/{finding_id}/audit`.

Source: `MVP.md` ("What it does", "Live demo" steps 5 to 7); `msp-platform/README.md`.

## 3. Architecture diagram

```
  Engineer
     |  decisions, PR review
     v
  MSP console (React)
     |
     v
  MSP backend (FastAPI on ECS, read-only to AWS)  --- calls --->  Bedrock
     |                    ^                                  (investigator, patcher)
     |  dispatches        |  reads drift reports
     |  workflows,        |  and approvals
     |  writes PRs        |
     v                    |
  GitHub Actions in the IaC repository ---- writes reports ----> S3 buckets (hub account)
     |                                                           - drift reports
     |  OIDC into the repository's own roles                     - approvals (write-once,
     v                                                             written by backend)
  AWS accounts
     - read-only plan roles (verify, scan, PR check)
     - repository apply role (used only by Restore AWS)
```

The patcher runs in an isolated sandbox that has no AWS or GitHub credentials.

Source: the idea comes from `MVP.md` ("How it fits together"). Bedrock and sandbox details come from
`msp-platform/README.md` and `engine-adapters.md` (section 2.2).

## 4. Repository map

| Folder | Files | Purpose |
|---|---|---|
| `msp-platform/backend/` | 102 | FastAPI app, investigator and patcher agents, services, and 43 test files in `tests/`. |
| `msp-platform/bootstrap/` | 4 | One-time Terraform (`main.tf`) for MSP's state bucket, GitHub OIDC provider and MSP's CI roles. |
| `msp-platform/bootstrap/org/` | in the 4 above | Terraform, README and `roles.json`: the StackSet template for read-only roles in every account. |
| `msp-platform/docs/` | 21 | Design docs, operations notes, review and validation records, IAM policies for IaC repositories. |
| `msp-platform/frontend/` | 361 | React, TypeScript, Vite and Tailwind console. 36 `.ts` and `.tsx` files under `src/`. |
| `msp-platform/infra/` | 8 | Terraform for the ECS service, ECR, managed worker, operations table and drift report bucket. |
| `msp-platform/packages/` | 50 | `msp_policy` (stdlib-only policy core) and `msp_adapters` (one adapter per IaC engine). |
| `msp-platform/sandbox/` | 1 | `Dockerfile` for the coding sandbox image used by the patcher. |
| `msp-platform/scripts/` | 7 | `central_runner.py`, `verify_target.py`, `deploy_aws.ps1`, `destroy.ps1`, a requirements file, and `demo/`. |
| `.github/workflows/` | 7 | MSP's reusable workflows, platform deploy and destroy, and artifact cleanup. See section 7. |

Counts are files under each folder, excluding `node_modules`, `.venv`, `dist`, `__pycache__` and `.pytest_cache`.

## 5. Backend, frontend and packages

### 5.1 Backend services

Purposes come from module docstrings. `workflow_contracts.json` is a data file that `repo_workflows.py` loads.

| File | Purpose |
|---|---|
| `a2ui_compiler.py` | Deterministic compiler for the decision surface engineers use per item. |
| `account_setup.py` | Account setup links and conservative evidence from trusted Verify receipts. |
| `approval_storage.py` | Shared helpers for the immutable approval records stored in S3. |
| `aws_session.py` | AWS credential and STS helper. Assumes the finding account's member-investigator role. |
| `blast_radius.py` | Approval v2 and the read-only consumer view of cross-environment blast radius. |
| `github_client.py` | Async GitHub REST client for workflows, redacted plan artifacts and PRs. |
| `onboarding.py` | Discovers immutable GitHub trees, evaluates compatibility and manages target bindings. |
| `onboarding_ai.py` | Advisory onboarding notes from a revision-pinned inventory. |
| `onboarding_prerequisites.py` | Checks onboarding prerequisites without exposing credentials or variable values. |
| `onboarding_verification.py` | Binds a central read-only verification result to the exact approved target. |
| `operations.py` | Durable resource claims, revision fencing and immutable publication artifacts. |
| `operation_cleanup.py` | Collects terminal operation blobs and keeps coordination tombstones. Maintenance entry point. |
| `orchestrator.py` | Core orchestration: drift ingestion, agents, policy gate and GitHub CI. |
| `platform_teardown.py` | Prepares explicitly requested platform destruction using Terraform-owned identities. |
| `pr_sync.py` | Refreshes GitHub PR lifecycle separately from live infrastructure verification. |
| `repository_decisions.py` | Repository-wide engineer decisions, saved before any lane is dispatched. |
| `repo_workflows.py` | Renders MSP caller workflows, drift guidance and idempotent installation PRs. |
| `restore_authorization.py` | Writes the write-once restore authorization that a Restore AWS selection represents. |
| `scan_evidence.py` | Normalizes scan evidence before it enters finding storage or review. |

### 5.2 Backend agents

| File | Purpose |
|---|---|
| `investigator.py` | Drift investigation agent: AWS Strands Agents SDK on Bedrock, with the AWS Labs API and CloudTrail MCP servers. |
| `patcher.py` | Terraform patch generation with an OpenAI Agents SDK SandboxAgent on Bedrock. |
| `patcher_sandbox.py` | Disposable Docker sessions for the patcher's SandboxAgent. |
| `patcher_targets.py` | Explicit adoption targets and an offline check for directly configured literals. |
| `patcher_workspace.py` | Transfers sanitized Git workspace files across the sandbox boundary. |
| `bedrock_chat.py` | Bedrock transport for native Agents SDK sandbox tools. |
| `prompt_budget.py` | Conservative UTF-8 byte limits for prompts, independent of a provider's tokenizer. |
| `terraform_inputs.py` | Source-only provenance for Terraform adoption. Runs no Terraform and reads no state. |
| `worker_probe.py` | Checks that the deployed app can run and clean up a coding sandbox. |

### 5.3 Packages

`msp_policy` is the stdlib-only policy core. It is also vendored into IaC repositories and runs in their CI.

- Model and gate: `changeset.py` (engine-neutral ChangeSet and signature), `gate.py` (deterministic policy gate),
  `plan.py` (Terraform plan parsing and attribute diffs), `risk.py` (high-risk changes and control-plane self-tamper
  guards), `resource_types.py` (canonical AWS resource types).
- Evidence and redaction: `redact.py` (keeps sensitive values out of CI output and agents), `drift.py` (drift
  extraction and evidence hashing), `adoption.py` (scoped comparison for adopting live values), `coverage.py`
  (Terraform roots affected by an adoption PR).
- Restore and PR checks: `restore_authorization.py`, `operation.py` (coordinated approval check), `workspace.py`
  (checks on a reviewed restore plan), `static_check.py` (static diff and HCL checks for patch PRs), `pr_report.py`
  (PR check report), `stacks.py` (Terraform stack registry), `compatibility.py` (onboarding report model),
  `blast_radius.py` (cross-environment gating).
- `__main__.py` (CLI for CI jobs) and `__init__.py` (exports).

`msp_adapters` holds the engine adapters. Each engine adapter implements the `EngineAdapter` protocol in `base.py`.

- Protocol and lookup: `base.py` (protocol and shared types), `registry.py` (adapter lookup by engine name).
- Engine adapters: `terraform.py`, `opentofu.py` (both on `hcl_base.py`), `terragrunt.py` (with `_tg_static.py`
  for static analysis and `_tg_exec.py` for hardened execution), `cloudformation.py` (with `_cfn_inputs.py`),
  `sam.py`, `cdk.py`, `pulumi.py` (with `_pulumi_changes.py`, `_pulumi_inputs.py`, `_pulumi_sandbox.py`).
- Onboarding: `detection.py` (engine detection), `ci_inference.py` (hints from checked-in CI), `account_inference.py`
  (account proposals), `account_setup.py` (setup guidance), `blast_radius.py` (units a PR can change),
  `target_payload.py` (target to runner payload).
- Identity and execution: `provider_lock.py` (managed lockfile pins), `provider_roles.py` (bound provider roles),
  `review_identity.py` (binding and state evidence), `runner_credentials.py` (runner-only credentials, kept in
  memory), `session_policy.py` (least-privilege STS session policies), `docker_exec.py` (hardened containers).
- `__init__.py` (exports).

### 5.4 Frontend

Page purposes below come from file names only. The files were not read.

`msp-platform/frontend/src/components/` holds 17 files:

- Findings and decisions: `FindingsPage.tsx`, `FindingDetail.tsx`, `RepositoryPage.tsx`, `RepositoryDecisions.tsx`,
  `RestoreReview.tsx`, `DiffView.tsx`, `A2uiDecisionSurface.tsx`
- Activity and history: `ActivityPage.tsx`, `HistoryPage.tsx`, `ScanProgressBar.tsx`
- Settings and login: `CredentialsPage.tsx`, `ModelSettingsPage.tsx`, `LoginPage.tsx`
- Shell and shared controls: `ConsoleShell.tsx`, `ConsoleUI.tsx`, `ConsoleSelect.tsx`
- Test: `onboarding-D.test.cjs`

### 5.5 API routes

`backend/app/main.py` defines 36 routes with decorators. The onboarding routers add 16 more, mounted with
`include_router`. The 16 come from each router's prefix and decorator, and were not run. Total: 52.

- Auth: `GET /api/auth/session`, `POST /api/auth/login`, `POST /api/auth/logout`
- Health, config and agent: `GET /api/health`, `GET /ping`, `GET /` (console page), `POST /invocations` (agent token),
  `GET /api/config`, `PUT /api/config/models`, `POST /api/config/credentials`
- Findings: `GET /api/findings`, `GET /api/findings/{finding_id}`, `POST /api/findings/{finding_id}/investigate`,
  `POST /api/findings/{finding_id}/reconcile`, `POST /api/findings/{finding_id}/verify`,
  `GET /api/findings/{finding_id}/audit`, `GET /api/findings/{finding_id}/patch-operation`
- Scans: `POST /api/scans/trigger`, `GET /api/scans`, `GET /api/scans/active`, `GET /api/scans/{correlation_id}`,
  `POST /api/scans/sync`, `POST /api/scans/ingest`, `GET /api/traces`
- Remediations: `POST /api/findings/{finding_id}/remediate/restore`,
  `POST /api/findings/{finding_id}/remediate/update-iac`, `POST /api/findings/{finding_id}/remediate/update-terraform`,
  `POST /api/remediations/restore-workspace`, `GET /api/remediations/history`,
  `GET /api/remediations/{remediation_id}/refresh`, `GET /api/remediations/{remediation_id}/pr-status`,
  `POST /api/remediations/{remediation_id}/revise`, `GET /api/remediations/{remediation_id}/consumers`,
  `POST /api/remediations/{remediation_id}/rerun-gate`
- Repositories: `GET /api/repositories/{owner}/{repo}/decisions`, `POST /api/repositories/{owner}/{repo}/decisions`
- Onboarding (from `onboarding.py`, `onboarding_prerequisites.py`, `onboarding_verification.py`):
  `GET /api/onboarding/targets`, `POST /api/onboarding/discover`, `POST /api/onboarding/check-revisions`,
  `POST /api/onboarding/targets/{target_id}/approve`, `PUT /api/onboarding/targets/{target_id}/binding`,
  `POST /api/onboarding/targets/{target_id}/archive`, `.../unarchive`, `.../rebind`,
  `GET /api/onboarding/account-setup`, `GET /api/onboarding/prerequisites`,
  `POST /api/onboarding/workflow-install/{target_id}`, `POST /api/onboarding/targets/verify-all`,
  `POST /api/onboarding/targets/refresh-repository`, `POST /api/onboarding/targets/{target_id}/verify`,
  `.../repin`, `.../refresh`

## 6. AWS side

The platform SQLite database persists on encrypted EFS (`infra/data.tf`), preserving onboarding, findings and decisions across redeploys. Supply-chain pins are documented in [supply-chain-pins.md](supply-chain-pins.md). IaC repositories set `AWS_ROLE_ARN` and `AWS_CI_PLAN_ROLE_ARN` as Actions variables. StackSets skip the management account; install the same role template separately there when needed.

The hub roles are defined in `msp-platform/bootstrap/main.tf`, `msp-platform/infra/ci_plan_role.tf` and `msp-platform/infra/main.tf`. The member roles are
a StackSet in `msp-platform/bootstrap/org/roles.json`. The role prefix defaults to `msp-` and can be changed with
`MSP_ROLE_PREFIX`.

| Role | Where | What it can do (from the docs and code) |
|---|---|---|
| `msp-ci-terraform` | Hub | MSP's own platform role for deploy and teardown. The validation record keeps it for "MSP platform deployment/teardown". Its inline permissions are defined in `bootstrap/main.tf`; this code attaches no `AdministratorAccess` policy. |
| `msp-ci-plan-readonly` | Hub | `ReadOnlyAccess`, read and list on the state bucket, and may assume `msp-member-plan` and `msp-state-reader`. Used as the read-only plan role. Created by platform deploy (`infra/ci_plan_role.tf`), trusting the MSP repo plus every repo in `MSP_TERRAFORM_REPOSITORIES` in both `repo:owner/repo:*` and `repo:owner@*/repo@*:*` subject forms. Also handles state lockfiles and report/plan prefixes. |
| `msp-platform-task-role` | Hub (ECS task) | The backend's runtime role. Per the validation record, it may use only MSP's own storage, Bedrock, logs and `member-investigator` assumptions. The docs do not name it; the name is from `infra/main.tf`. |
| `msp-member-plan` | Every account | `ReadOnlyAccess`. May assume only `msp-state-reader`. Trusts the hub `msp-ci-plan-readonly` role. |
| `msp-state-reader` | Every account | Reads `*.tfstate` objects and lists buckets in its own account. Optional bucket-name prefix and customer KMS key list. No writes, lock files or DynamoDB. |
| `msp-member-investigator` | Every account, hub included | `ReadOnlyAccess` and CloudTrail read. Explicit denies on secrets, parameters, KMS decrypt and S3 object reads. Trusts only the hub backend role. |

The docs state that MSP owns no write role for customer accounts. `multi-account.md` says MSP "owns no customer write
role". `repo-owned-workflows.md` says it "owns no customer write roles". Restore AWS uses the repository's existing
apply role. The engineer enters its ARN, and MSP never creates or assumes it. `msp-ci-terraform` can change MSP's own
infrastructure. That is a platform role, not a customer role.

## 7. GitHub side

MSP's workflows live in `.github/workflows/` in this repository. Purposes come from the docs.

| File | Purpose |
|---|---|
| `msp-verify.yml` | Verifies an approved target with the read-only plan role. Writes a receipt that MSP binds to the target. |
| `msp-drift.yml` | Drift scan for one target. Writes a redacted report to the drift-report S3 bucket. |
| `msp-pr-check.yml` | PR policy gate: prepares, plans each affected unit in a matrix, aggregates verdicts into the MSP Policy Gate check. |
| `msp-restore.yml` | Restore AWS: plans the selected resources, checks the saved plan, applies it with the repository apply role, verifies. |
| `deploy-platform-infra.yml` | Deploys MSP's own AWS infrastructure (ECS, ECR, worker, operations table, report bucket). |
| `destroy-platform-infra.yml` | Tears down MSP's own infrastructure: stops ECS writers, lifts deletion protection on the operations table, empties the report bucket, runs `terraform destroy`. |
| `cleanup-operation-artifacts.yml` | Removes terminal patch artifacts from S3. Runs on a daily schedule and on manual dispatch. |

The reusable `msp-*` workflows call `central_runner.py` and `verify_target.py`. The names identify the runner protocol.

Each IaC repository has its own `terraform-deploy.yml` for `plan`, `apply` and `destroy`. That file is not in this
repository. `iac-deploy-actions.md` describes the three example repositories. Their files were not read.

MSP installs thin caller workflows into each IaC repository through a PR. The callers pin the reusable workflows to
`MSP_WORKFLOWS_REF`, a full 40-character commit SHA. The MSP backend needs GitHub write access to contents, pull
requests, actions, workflows and checks.

## 8. Safety model

The five hard blocks, from `MVP.md`. Everything else is a warning or a "Needs your review" item. Only these stop an action:

1. Agents never get credentials, state or the ability to change anything.
2. Restore applies only the saved plan that passed the check.
3. That plan touches only the resources the engineer selected: no delete, no replace, and the state is unchanged
   since the selection. Re-creating a selected resource that was deleted is allowed.
4. An agent's PR may not add provisioners, `external` or `http` data sources, new providers or new module sources.
5. The PR check result is bound to the PR's head and base commits.

The two human checkpoints, from `msp-platform/README.md` ("exactly two human checkpoints"):

1. The engineer selects Restore AWS, Update IaC or Defer in MSP for each repository decision.
2. For Update IaC, the engineer reviews the PR in GitHub before merging. If unhappy, the engineer asks the agent in
   MSP to revise it.

## 9. Numbers

Measured in this worktree. The test suite was not run.

| Measure | Value | Method |
|---|---|---|
| Commits in history | 201 | `git log --oneline` |
| Tags | `mvp-v0.1.0` | `git tag` |
| Backend test files | 43 | `test_*.py` in `backend/tests` |
| Python lines | 29,282 | `backend/app` and `packages`, excluding paths under `tests` |
| TypeScript lines | 7,779 | `frontend/src`, `.ts` and `.tsx` |
| Workflow files | 7 | `.github/workflows/` |
| API routes | 52 | 36 in `main.py` plus 16 in the onboarding routers, from decorators |
| Adapter modules | 29 `.py` files | `packages/msp_adapters/msp_adapters/` |
| Policy modules | 19 `.py` files | `packages/msp_policy/msp_policy/` |
| Frontend components | 17 files | `frontend/src/components/` |

## 10. Status

This section copies the "Verified and not verified" and "Known limits" parts of `MVP.md`. Each claim was checked
against the other docs. Disagreements are listed after the copied text.

Status line from `MVP.md`: "built, tested locally and run against one real AWS account. It is a working MVP, not a
hardened product."

**Verified (from `MVP.md`).** Automated backend tests, frontend type-check, lint and build, workflow parsing,
Terraform fmt and validate, and CloudFormation lint are recorded in
[the validation record](msp-platform/docs/validation/no-msp-write-roles.md). The single-account binding-hash pins
remain unchanged. That record reports a final backend run of "1262 passed, 2 skipped". I did not re-run it.

**Not verified (from `MVP.md`).**

- No live AWS or GitHub calls were made for the change described in the validation record.
- Installation, organization-wide role deployment, a repository PR check and Restore have not been exercised end to
  end. Do that before relying on the revised deployment.
- Multi-account state and KMS access, and each engine's live pipeline, remain operator validation tasks.

**Known limits (from `MVP.md`).**

- Without the repository pipeline apply role, Restore AWS is unavailable. Update IaC and Defer work normally.
- The repository apply role needs its existing state access; MSP provisions no state writer.
- Terragrunt units with `dependency` blocks and a separate state role are not supported.
- A provider configured inside a child module can't be bound to a role; move it to the root.
- `provider_roles` needs Terraform 1.10+ or OpenTofu 1.11+.
- Pulumi restore only handles tags; CloudFormation, SAM and CDK restore whole stacks only, and Update IaC isn't
  available for them.
- One repository decision batch at a time per repository.
- A PR check plans at most as many units as fit in one workflow input (about 50 KB of target data).
- State and plan evidence is stored redacted, but state files themselves contain secrets; keep state buckets private.
- Costs: ECS Fargate, Bedrock calls and a DynamoDB table. `terraform destroy` in `infra/` and `bootstrap/org/`
  removes everything.

**Earlier documentation disagreements, current resolutions and unverified live evidence.**

| Topic | One doc says | Another doc says | Status |
|---|---|---|---|
| MSP workflow names | Earlier `MVP.md` wording listed removed `central-*` workflows. | No `central-*` file exists. `validation/no-msp-write-roles.md` says `central-drift-check.yml`, `central-pr-plan.yml`, `central-restore.yml` and `verify-target.yml` were deleted. | Fixed: `MVP.md` now lists the reusable `msp-*` workflows. |
| Target repo deploy workflow | Earlier wording implied a local deploy workflow. | `deploy-target-repo.yml` was removed. | Resolved: each IaC repository owns its normal deploy workflow; MSP uses its four reusable `msp-*` workflows. |
| Pulumi restore scope | The original design proposed general restore. | `pulumi.py` and `_pulumi_changes.py` implement tag-only updates on existing EC2 instances/security groups. | Resolved: restore defaults off; opt in with `MSP_ENABLE_PULUMI_RESTORE=true`. S3 backend only; general restore and Pulumi Cloud unsupported. |
| Update IaC for CloudFormation, SAM, CDK | The design describes preview capability. | `orchestrator.decide_update_terraform` rejects this lane until stack-bound approvals exist. | Resolved: Update IaC unavailable; drift and whole-stack restore supported only with all drifted resources selected and complete supported evidence. |
| Engines supported today | The design originally described Terraform only. | Adapters exist for Terraform, OpenTofu, Terragrunt, CloudFormation, SAM, CDK and Pulumi. | Resolved: all seven have adapters, subject to the engine limits here and in the design implementation notes. |
| Terragrunt dependency blocks | The design describes upstream dependency outputs. | `terragrunt.py` requires approved `dependency_state_keys` and rejects dependency output reads with a separate bound state-reader role. | Resolved: approved upstream keys required; separate-role dependency reads unsupported. Restore refuses mock outputs; unsafe hooks/commands and unresolved inputs fail checks. |
| Hub write role | MSP owns no customer write role. | `msp-ci-terraform` deploys/tears down MSP infrastructure using inline bootstrap permissions. | Resolved: platform role only; no AdministratorAccess attachment in bootstrap code. |
| Live run | `MVP.md` status line says it was "run against one real AWS account". | `MVP.md` also says no live calls were made "for this change". | Not a conflict. The doc does not say which run the status refers to. Not verified. |

## 11. How to run

Offline demo (no AWS or GitHub needed), from `MVP.md`:

```powershell
cd msp-platform\scripts\demo
.\run-local-demo.ps1            # prints the URL and sign-in token; Ctrl+C stops it
```

It starts the console with three seeded drifts, at `http://127.0.0.1:8080` per `README.md`. It cannot show Restore,
Update or AI investigation, because those need AWS and GitHub.

Backend tests, from `MVP.md`:

```powershell
cd msp-platform\backend
uv sync
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

`README.md` gives the same suite as `uv run pytest` in `msp-platform\backend`.

Frontend checks, from `validation/no-msp-write-roles.md`:

```powershell
cd msp-platform\frontend
npm ci
npx tsc -b
npm run lint
npx vite build
```

Development servers, from `README.md`: run `uv run uvicorn app.main:app --reload --port 8000` in `msp-platform\backend`,
and `npm run dev` in `msp-platform\frontend`. Open `http://localhost:5173`.
