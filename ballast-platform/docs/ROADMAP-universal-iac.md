# Ballast roadmap: onboard and reconcile any IaC repo

Goal: an engineer connects any AWS IaC repository, Ballast reports what it can safely do with it, then detects drift, investigates, and reconciles it (Restore AWS / Update IaC / Defer) under deterministic policy and human approval.

"Any IaC repo" means, in order of delivery:

| Engine | Drift source | Desired-state preview | Restore AWS | Update IaC |
|---|---|---|---|---|
| Terraform (all common repo shapes) | refresh-only plan | `plan -out` + `show -json` | apply reviewed saved plan | PR + plan gate |
| OpenTofu | same as Terraform (`tofu`) | same | same | same |
| Terragrunt | per-unit Terraform/OpenTofu plan | `terragrunt run-all plan` per unit | per-unit saved plan | PR + per-unit gate |
| CloudFormation, SAM, CDK (synthesized) | `DetectStackDrift` / `DescribeStackResourceDrifts` | change set | engine-specific (design phase decides) | PR + change-set gate |
| Pulumi | `pulumi refresh --preview-only --json` | `pulumi preview --json` | engine-specific (design phase decides) | PR + preview gate |

Out of scope until the above ships: Crossplane, Ansible, non-AWS clouds.

## Invariants (apply to every engine)

Target repositories must enforce up-to-date branches or evaluate the queued merge tree before merging. See [Ballast Policy Gate on target repositories](pr-policy-gate.md).

1. AI investigates and prepares. Deterministic code validates. Humans authorize at exactly two points: choosing a reconciliation direction (Restore AWS, Update IaC, Defer) in Ballast, and reviewing the code change before merging the PR. There are no other approval steps.
2. The policy gate evaluates one engine-neutral change model, never raw engine text.
3. Every gate fails closed on hard-safety violations. Changes that need human judgement (risky but allowed changes, effects on other environments) are surfaced in the PR for the merge review instead of needing a separate approval.
4. What is applied is bound to what was reviewed (plan/change-set hash, commit, state identity).
5. Agents never receive credentials, state contents, or mutation rights. Ballast trusts a target repository as much as its own CI does (see the trust model decision in design/engine-adapters.md).
6. Unsupported repo features are reported at onboarding, not discovered at scan time.

## Phases

### Phase 0: close safety gaps and fix known bugs (parallel)
- 0A Policy gate and central runner: surface companion updates and high-risk changes for the merge review (originally fail-closed; superseded by the autonomy decision, see the design doc); runner/CLI parity on `approved_adoptions`; always block newly added `ignore_changes` in bot PRs; typed `approved_creates`; expand protected types; timeouts on Terraform subprocesses; remove self-comparing stale checks.
- 0B Backend and UI bugs: credentials save wipes blank secrets; client-supplied "clean" verify plan only in explicit demo mode; refuse to run without auth unless an explicit local flag is set; restore run-ID capture, deadline and `lost` state; stuck `revising` operations; PR sync error isolation; SQLite WAL/busy timeout; app-level GitHub error handler.
- 0C Design: engine adapter architecture (see Phase 1). Output is a design doc, no code.

### Phase 1: engine adapter architecture
- `ballast_policy` gains an engine-neutral `ChangeSet` model (resource address, type, provider-native id, action, attribute diffs, sensitivity, replacement reason, state-only ops).
- Engine adapters: `detect(repo) -> units`, `compatibility(unit) -> report`, `drift(unit)`, `preview(unit, revision)`, `apply_reviewed(unit, artifact)`, `verify(unit)`.
- Terraform becomes the first adapter by refactoring `central_runner.py`, keeping behaviour and tests green.
- Central workflows dispatch by engine.

### Phase 2: Terraform/OpenTofu compatibility for real repos
- Provider `assume_role` restricted to allow-listed roles in the target account (multi-account Organizations).
- Version ranges allowed when a committed lockfile pins providers, or when Ballast pins providers at Verify access and stores the lockfile on the binding (see [phase2-hcl-operations.md](phase2-hcl-operations.md)); module version ranges resolved and pinned at plan time.
- Git and private-registry modules from an allow-list, pinned to commit/version, with credentials held by the runner only.
- Copy files referenced by `file()`/`templatefile()` inside the repo into the projection; keep rejecting reads outside it.
- `TF_VAR_*` from SSM/Secrets Manager via an explicit per-target allow-list, never exposed to agents.
- Session policy derived from the resource types in state instead of a fixed 20-service list.
- OpenTofu via engine/image selection.
- `terraform_remote_state` read-only against allow-listed state keys.

### Phase 3: onboarding that works on any repo
- Discovery detects engine and units (Terraform roots, Terragrunt units, CFN/SAM/CDK stacks, Pulumi projects/stacks).
- Compatibility report per unit: which rules pass, which block, and how to fix each.
- Prefill backend/state/region/stack bindings from the repo; one validator shared by API and runner.
- Edit binding, archive targets, carry values across re-discovery, prerequisites checklist, actionable verification errors.

### Phase 4: blast radius across environments
- When a change touches shared code (module, Terragrunt include, CDK construct, Pulumi component), plan every onboarded unit/workspace that consumes it and gate each against its own approval.
- Replace "unregistered root" rejection with "plan all consumers or block".

### Phase 5: CloudFormation/SAM/CDK adapter
### Phase 6: Pulumi adapter
### Phase 7: Terragrunt adapter

### Phase 8: product polish
- UI: split large components, field-level errors, credentials status, consistent terms, status icons, accessible steppers, code splitting, ESLint.
- Backend: split orchestrator, persisted scan/dispatch tracking with sweeper, workflow-contract test, structured logs, CAS writes everywhere.

## Working method
- Each phase item is delegated to a Codex or Antigravity child in its own worktree and branch, then reviewed and merged by the lead.
- Acceptance for every item: backend tests, policy tests, frontend build pass; new behaviour has tests; no gate becomes less strict without an explicit approval path.
