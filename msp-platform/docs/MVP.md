# MSP MVP: AWS IaC drift investigation and reconciliation

MSP finds when AWS no longer matches your infrastructure code, shows the evidence, and lets an engineer choose
**Restore AWS** (change AWS back to the code), **Update IaC** (change the code to match AWS) or **Defer**. After
that choice it runs on its own. The engineer's review of the pull request before merging is the only other human step.

Status: built, tested locally and run against one real AWS account (see [Verified](#verified-and-not-verified)).
It is a working MVP, not a hardened product.

## What it does

| Area | What MVP supports |
|---|---|
| Engines | Terraform and OpenTofu (full), Terragrunt (no `dependency` blocks with central state), CloudFormation, SAM, CDK, Pulumi (restore limited to tags) |
| Onboarding | Discover any GitHub IaC repo and branch; reads HCL, tfvars and the repo's own CI to propose the root, workspace, var files, state location and account; shows where each value came from; **Verify all** checks every target in parallel |
| Detection | Read-only plan per target; drift is redacted before MSP stores it; noise (values the plan doesn't act on) is dropped |
| Investigation | An AI agent (Bedrock) explains the drift using read-only AWS and CloudTrail access. It never receives credentials or state |
| Decisions | One page per repository: every drift item must be Restore, Update or Defer before anything runs |
| Update IaC | One branch and one PR per repository; the agent patches the code; a policy check posts **Needs your review** items and blocks only the hard-safety violations |
| Restore AWS | A saved plan for only the selected resources is checked, applied and verified in GitHub Actions. No deletes or replacements |
| Mixed decisions | Restore on other resources runs at once; a Restore on the same resource as an Update waits for the merge, then rescans and continues |
| Multi-account | Several state files and AWS accounts per repo; central state accounts; one root deploying into several accounts via provider aliases |
| Setup kit | A CloudFormation StackSet puts read-only roles into every account of an organization (or one-click links without Organizations) |

## The five hard blocks

Everything else is a warning or a "Needs your review" item. Only these stop an action:

1. Agents never get credentials, state or the ability to change anything.
2. Restore applies only the saved plan that passed the check.
3. That plan touches only the resources the engineer selected: no delete, no replace, and the state is unchanged
   since the selection. Re-creating a selected resource that was deleted is allowed.
4. An agent's PR may not add provisioners, `external` or `http` data sources, new providers or new module sources.
5. The PR check result is bound to the PR's head and base commits.

Design decisions: [engine adapters and trust model](design/engine-adapters.md), [multi-account](design/multi-account.md),
[workflows in IaC repos](design/repo-owned-workflows.md), [research: 51 real-world scenarios](research/scenario-matrix.md).

## How it fits together

```
 Engineer ── MSP console (React) ── MSP backend (FastAPI on ECS, read-only)
                                     │  dispatches workflows, reads redacted reports
                                     ▼
              GitHub Actions in the IaC repo (or MSP's repo)
              verify · drift scan · PR check · restore (plan → gate → apply → verify)
                                     │  OIDC → roles          │  reports
                                     ▼                        ▼
             AWS accounts (plan/apply roles,            S3 reports + approvals buckets
             state buckets, resources)                  (restore authorizations, write-once)
```

## Demo

### A. Offline demo (2 minutes, no AWS or GitHub)

```powershell
cd msp-platform\scripts\demo
.\run-local-demo.ps1            # prints the URL and sign-in token; Ctrl+C stops it
```

It starts the console with three seeded drifts (a security group opened to the internet, an EC2 tag changed by
hand, an RDS backup retention reduced). Talking points:

1. **Findings list.** Severity, resource, account, repo. The critical one is the open SSH rule.
2. **Open the security-group finding.** Evidence shows exactly what changed, redacted. Point out that this came from
   a plan, not from the AI.
3. **Decision surface.** Restore, keep in Terraform, narrow the CIDR, or defer, per item.
4. **Review repository decisions.** Every item in the repo must be decided before Submit unlocks. Defer all three and
   submit: the batch completes and the audit trail shows who decided what.

The offline demo cannot show Restore, Update or AI investigation, because those need AWS and GitHub.

### B. Live demo (against the real deployment)

Prerequisites: the checklist in [Deploy checklist](#deploy-checklist) is done and the target repo is verified.

1. **Show a clean scan.** *Repositories → Run drift scan.* Findings stay empty (or resolved).
2. **Inject drift by hand,** as someone in the console would:
   `python scripts/inject_drift.py --scenario critical-sg` from `msp-iac-compute-security`.
3. **Scan again.** The new finding appears with a critical severity.
4. **Investigate.** The agent explains the change from CloudTrail and the plan.
5. **Decide.** Choose **Restore AWS** for the security group; **Update IaC** for a tag you want to keep.
6. **Watch it run.** The restore workflow plans, checks, applies and verifies. The Update opens one PR with the
   **MSP Policy Gate** check. Merge it, and the finding resolves after the rescan.
7. **Mixed case.** Choose Restore and Update on the same resource: the restore waits for the merge and continues
   by itself.

## MSP never changes AWS directly

MSP writes only GitHub branches, PRs and workflow dispatches, and its own report, approval and operations storage. It never writes customer AWS resources or state and never assumes a customer apply role. Every AWS change runs in the IaC repository's GitHub Actions pipeline under that repository's own apply role.

## Deploy checklist

1. Apply `bootstrap/` for MSP's state bucket, GitHub OIDC, platform deployment role and read-only plan role.
2. Apply `infra/` for the backend, report/approval storage, operations table and worker.
3. Deploy `bootstrap/org` read-only investigator, plan and state-reader roles in all accounts, including the hub; target the organization root for all present and future member accounts.
4. Set backend authentication, GitHub token, repository and `MSP_WORKFLOWS_REF` to a published MSP SHA. Merge the caller installation PR in each IaC repository.
5. Configure repository GitHub environments and read-only plan roles. Enter the repository's existing apply role only when enabling Restore AWS; the workflow signs in directly with it.
6. Discover, review, approve and verify each target, then scan. Repository decisions, Update IaC PR checks and the saved-plan restore gate retain the five hard blocks and two human checkpoints.

## Verified and not verified

Automated backend tests, frontend type-check/lint/build, workflow parsing, Terraform fmt/validate and CloudFormation lint are recorded in the [validation record](validation/no-msp-write-roles.md). The single-account binding-hash pins remain unchanged.

No live AWS or GitHub calls were made for this change. Exercise installation, organization-wide role deployment, a repository PR check and Restore end to end before relying on the revised deployment. Multi-account state/KMS access and each engine's live pipeline remain operator validation tasks.

## Known limits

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

## Where things are

| Path | What |
|---|---|
| `backend/` | FastAPI app, agents, orchestrator, repository decisions |
| `frontend/` | React console |
| `packages/msp_policy`, `packages/msp_adapters` | Plan parsing, redaction, the hard-block gate; one adapter per IaC engine |
| `scripts/` | The runner used by workflows; `scripts/demo/` for the offline demo |
| `bootstrap/`, `bootstrap/org/`, `infra/` | Terraform for the AWS side and the StackSet |
| `../.github/workflows/` | The reusable `msp-*` workflows that run inside each IaC repo, and MSP's own deploy, destroy and cleanup workflows |
| `docs/design/` | Decisions and designs; `docs/research/` the scenario matrix |

Tests: `cd backend; uv sync; .\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider`.

## Encrypted state

Default S3 encryption needs no KMS configuration. For a customer-managed key, set its ARN in StackSet `StateKmsKeyArns` (Terraform `state_kms_key_arns`; CLI `'ParameterKey=StateKmsKeyArns,ParameterValue="arn1,arn2"'`) and update the StackSet. The key policy must enable account-root IAM policies or explicitly allow `arn:aws:iam::<account>:role/<prefix>state-reader` to `kms:Decrypt`/`kms:DescribeKey`; see the [example key-policy statement](../bootstrap/org/README.md#encrypted-state).

State-reader can read any `*.tfstate` object in any bucket of its own account; state can contain secrets. Set `StateBucketPrefix` (`state_bucket_prefix`) to narrow bucket names, for example `tf-state`; empty matches all buckets. The prefix must match every state bucket you use, and changes require a StackSet update.

### Update IaC PR grouping

Bindings default to `pr_group=repo`, sharing one repository PR. Engineers can approve `pr_group=root` for a root with its own deploy action; CI proposes this with provenance. Workspaces of one root stay together. Patches touching a shared file automatically combine their groups, with an audit/result explanation. Each PR has independent approvals and crash recovery. A held same-resource restore waits only for its group's merge. Every item still requires a decision, restores run per state workspace, and a second repository batch waits until every PR and restore finishes. The five hard blocks and two human checkpoints are unchanged.
