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
| Workflows | Run from MSP's repo (default) or inside each IaC repo through short caller workflows (`MSP_WORKFLOW_MODE=repo`) |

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

## Deploy checklist

Do these once. Values are examples from the dev account.

1. `bootstrap/`: apply with `onboarded_github_repositories`. Creates the state bucket, GitHub OIDC provider and
   the roles `msp-ci-plan-readonly` and `msp-ci-apply`.
2. `infra/`: apply. Creates the ECS service, ECR, reports and approvals buckets, the operations table and
   `msp-investigator-readonly`.
3. Backend settings: `MSP_API_TOKEN`, `MSP_AGENT_TOKEN` (different), `MSP_GITHUB_TOKEN`, `MSP_GITHUB_REPO`.
4. GitHub (MSP repo, and each IaC repo in `repo` mode): environments `msp-onboarding` and `sandbox`; variables
   `AWS_CI_PLAN_ROLE_ARN` and `AWS_CI_APPLY_ROLE_ARN`; the token needs contents, pull requests, actions and workflows.
5. Other AWS accounts: `bootstrap/org` (StackSet). `read_only_only = true` if the repos' own pipeline roles run
   plans and applies.
6. Push `master`, redeploy the backend image, then onboard a repo: *Repositories → Discover → Approve → Verify*.

The full details are in the [README](../README.md), [org setup kit](../bootstrap/org/README.md) and
[restore runbook](restore-apply.md).

## Verified and not verified

Verified:
- Backend: 1,255 automated tests pass. Frontend type-check, lint and build pass. All workflow files parse.
- Terraform `validate` and `fmt` on `bootstrap/org`; `cfn-lint` on the StackSet template.
- A real Terraform 1.10 run confirmed that the role variable is not stored in a saved plan.
- Live, single account: onboarding, verify, drift scan, investigation and the logs of a real deployment.

Not verified (do these before relying on it):
- Restore apply and the PR gate end to end against real AWS and GitHub, in either workflow mode.
- Multi-account and central-state roles in real accounts; the StackSet deployment.
- Repo workflow mode (`MSP_WORKFLOW_MODE=repo`) with real caller workflows.
- Pulumi, CloudFormation, SAM and CDK beyond unit tests.

## Known limits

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
| `../.github/workflows/` | MSP's workflows (`central-*` and the reusable `msp-*`) |
| `docs/design/` | Decisions and designs; `docs/research/` the scenario matrix |

Tests: `cd backend; uv sync; .\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider`.
