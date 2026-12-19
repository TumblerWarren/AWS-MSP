# Ballast MVP: AWS IaC drift investigation and reconciliation

Ballast finds when AWS no longer matches your infrastructure code, shows the evidence, and lets an engineer choose
**Restore AWS** (change AWS back to the code), **Update IaC** (change the code to match AWS) or **Defer**. After
that choice it runs on its own. The engineer's review of the pull request before merging is the only other human step.

Status: built, tested locally and run against one real AWS account (see [Verified](#verified-and-not-verified)).
It is a working MVP, not a hardened product.

## What it does

| Area | What MVP supports |
|---|---|
| Engines | Terraform and OpenTofu (full), Terragrunt (no `dependency` blocks with central state), CloudFormation, SAM, CDK, Pulumi (restore limited to tags) |
| Onboarding | Discover any GitHub IaC repo and branch; reads HCL, tfvars and the repo's own CI to propose the root, workspace, var files, state location and account; shows where each value came from; **Verify all** checks every target in parallel |
| Detection | Read-only plan per target; drift is redacted before Ballast stores it; noise (values the plan doesn't act on) is dropped |
| Investigation | An AI agent (Bedrock) explains the drift using read-only AWS and CloudTrail access. It never receives credentials or state |
| Decisions | One page per repository: every drift item must be Restore, Update or Defer before anything runs |
| Update IaC | One PR per repository by default or approved root group; the agent patches the code; a policy check posts **Needs your review** items and blocks only the hard-safety violations |
| Restore AWS | A saved plan for only the selected resources is checked, applied and verified in GitHub Actions. No deletes or replacements |
| Mixed decisions | Restore on other resources runs at once; a Restore on the same resource as an Update waits for the merge, then rescans and continues |
| Change source | CloudTrail write events for a drifted or unmanaged resource are classified deterministically (pipeline, console, local IaC tool, local SDK/CLI, AWS service). The AI is told the category and may not contradict it |
| State outside the pipeline | Each scan records the state serial and lineage. A change with no workflow run that could have written it raises a notice. A resource in state but not in code becomes a **State ahead of code** finding (Update IaC or Defer only) |
| Unmanaged resources | Discovery lists live resources through Cloud Control with the read-only investigator role, removes managed ones and known exclusions, and raises a finding with ranked repo and root candidates. **Adopt into IaC** opens an `import` PR (Terraform and OpenTofu); **Ignore** records a reason and expiry. A cleanup PR later removes the `import` block |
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
Step-by-step operator and repository pattern guides: [user guides](guides/README.md).

## How it fits together

```text
Engineer -> React -> FastAPI on ECS (SQLite on EFS)
                         | workflow dispatch / redacted reports
                         v
              GitHub Actions in the IaC repository
              verify / drift / PR gate / restore
                         | OIDC          | reports
                         v               v
                    AWS accounts     S3 + DynamoDB
```

## Demo

### A. Offline demo (2 minutes, no AWS or GitHub)

```powershell
cd ballast-platform\scripts\demo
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

Prerequisites: the checklist in [Setup from zero](#setup-from-zero) is done and the target repo is verified.

1. **Show a clean scan.** *Repositories → Run drift scan.* Findings stay empty (or resolved).
2. **Inject drift by hand,** as someone in the console would:
   `python scripts/inject_drift.py --scenario critical-sg` from `msp-iac-compute-security`.
3. **Scan again.** The new finding appears with a critical severity.
4. **Investigate.** The agent explains the change from CloudTrail and the plan.
5. **Decide.** Choose **Restore AWS** for the security group; **Update IaC** for a tag you want to keep.
6. **Watch it run.** The restore workflow plans, checks, applies and verifies. The Update opens one PR with the
   **Ballast Policy Gate** check. Merge it, and the finding resolves after the rescan.
7. **Mixed case.** Choose Restore and Update on the same resource: the restore waits for the merge and continues
   by itself.

## Ballast never changes AWS directly

Ballast writes only GitHub branches, PRs and workflow dispatches, and its own report, approval and operations storage. It never writes customer AWS resources or state and never assumes a customer apply role. Every AWS change runs in the IaC repository's GitHub Actions pipeline under that repository's own apply role.

## Setup from zero

1. Create an AWS Organization with all features, hub and member accounts. Enable CloudFormation StackSets trusted access. Choose a region (default `ap-south-1`), enable the chosen Bedrock models and provide a default VPC/subnets for hosted deployment.
2. Create and populate the Ballast and IaC GitHub repositories. Install Docker, Terraform 1.10.5 and local AWS bootstrap/organization administrator credentials. Keep the committed lockfiles and [supply-chain pins](supply-chain-pins.md).
3. Deploy the single organization StackSet in `bootstrap/org/roles.json`; it creates `ballast-ci-terraform` only in the hub. Reuse existing OIDC/state resources with creation flags false. See [installation guide](guides/install-platform.md). Preserve old Terraform state and never apply or destroy the retired hub bootstrap root.
4. Configure the Ballast repository's `sandbox` environment. Set Actions secret `AWS_CI_ROLE_ARN` from the hub StackSet output. Set variables `TF_STATE_BUCKET`, `AWS_REGION`, `BALLAST_ORGANIZATION_ID`, `BALLAST_TERRAFORM_REPOSITORIES` (JSON map of full repo names to deployment branches, e.g. `{"TumblerWarren/msp-iac-compute-security":"main"}`), and `BALLAST_ALLOWED_UI_CIDRS` (JSON CIDR list). Set the StackSet parameter `PlanRoleRepositories` to the allowed IaC repositories and the platform repository (wildcards allowed). The application repository map does not grant trust. Set secrets `BALLAST_API_TOKEN`, a different `BALLAST_AGENT_TOKEN`, and `BALLAST_GITHUB_PAT` with contents, pull requests, actions, workflows and checks access. Optional `BALLAST_ROLE_PREFIX` defaults to `ballast-`; use it consistently.
5. Run **Deploy Platform AWS Infrastructure** with `host_on_aws_fargate=true`. The StackSet already created the hub `ballast-ci-plan-readonly` role, trusting only `PlanRoleRepositories` in plain and ID forms. Empty trusts nobody. Deploy sets `BALLAST_WORKFLOWS_REF` to its commit and `BALLAST_CENTRAL_RUNNER_REPO` to the Ballast repo. It provisions ECS, the coding worker, S3 reports/approvals, DynamoDB operations and SQLite on encrypted EFS (`infra/data.tf`). Save the service URL and plan-role ARN. Model/worker overrides are optional variables listed in the deploy workflow.
6. The StackSet from step 3 already covers the hub and members. If using the optional Terraform StackSet wrapper, configure `hub_account_id`, `organization_id`, `target_ids` (org root), and `region`. Optional `call_as`, `role_prefix`, `hub_backend_role_name`, `state_bucket_prefix` and `state_kms_key_arns` must match your setup. Deploy member-plan, state-reader and member-investigator in every resource/state account and hub. StackSets skip the management account; install `roles.json` there as a regular stack when needed. Configure customer KMS key policies for state-reader. See [org setup](../bootstrap/org/README.md).
7. Give each IaC repo its own deploy workflow, apply role and state/lock access. Set Actions variables `AWS_ROLE_ARN` (its apply role), `TF_STATE_BUCKET` and optional `AWS_REGION`. Ballast sets `AWS_CI_PLAN_ROLE_ARN`, `BALLAST_APPROVED_PLAN_ROLES`, `BALLAST_APPROVED_APPLY_ROLES` and the engine image variables itself after you approve a binding ([onboarding automation](onboarding-automation.md)). Deploy from the default branch. Configure `ballast-onboarding` for read-only jobs. Restore apply uses no GitHub environment: dispatch from the default branch uses the same branch OIDC subject already trusted by the repository deploy role. No additional trust edit or approval is needed.
8. Sign in with the API token. Discover and approve each root/workspace binding, merge the caller installation PR into target/default branches, enter the repo apply-role ARN for Restore, Verify every target and scan. Require **Ballast Policy Gate**, an up-to-date branch and an approving PR review in branch protection. Check onboarding prerequisites, then exercise Restore and Update IaC. Agent tokens cannot authorize restore.

## Verified and not verified

Automated backend tests, frontend type-check/lint/build, workflow parsing, Terraform fmt/validate and CloudFormation lint are recorded in the [validation record](validation/no-ballast-write-roles.md). The single-account binding-hash pins remain unchanged.

No live AWS or GitHub calls were made for this change. Exercise installation, organization-wide role deployment, a repository PR check and Restore end to end before relying on the revised deployment. Multi-account state/KMS access and each engine's live pipeline remain operator validation tasks.

## Known limits

- Without the repository pipeline apply role, Restore AWS is unavailable. Update IaC and Defer work normally.
- The repository apply role needs its existing state access; Ballast provisions no state writer.

- Terragrunt units with `dependency` blocks and a separate state role are not supported.
- A provider configured inside a child module can't be bound to a role; move it to the root.
- `provider_roles` needs Terraform 1.10+ or OpenTofu 1.11+.
- Pulumi restore defaults off (`BALLAST_ENABLE_PULUMI_RESTORE=true` opts in), requires S3 and only handles tags on existing EC2 instances/security groups; CloudFormation, SAM and CDK restore whole stacks only, and Update IaC isn't
  available for them.
- One repository decision batch at a time per repository.
- A PR check plans at most as many units as fit in one workflow input (about 50 KB of target data).
- State and plan evidence is stored redacted, but state files themselves contain secrets; keep state buckets private.
- Costs include ECS, worker, EFS, S3, Bedrock and DynamoDB. Use platform destroy, then separately remove organization roles and bootstrap resources when retiring deployment.

## Where things are

| Path | What |
|---|---|
| `backend/` | FastAPI app, agents, orchestrator, repository decisions |
| `frontend/` | React console |
| `packages/ballast_policy`, `packages/ballast_adapters` | Plan parsing, redaction, the hard-block gate; one adapter per IaC engine |
| `scripts/` | The runner used by workflows; `scripts/demo/` for the offline demo |
| `bootstrap/org/`, `infra/` | Terraform for the AWS side and the StackSet |
| `../../.github/workflows/` | The reusable `ballast-*` workflows that run inside each IaC repo, and Ballast's own deploy, destroy and cleanup workflows |
| `docs/design/` | Decisions and designs; `docs/research/` the scenario matrix |

Tests: `cd backend; uv sync; .\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider`.

## Encrypted state

Default S3 encryption needs no KMS configuration. For a customer-managed key, set its ARN in StackSet `StateKmsKeyArns` (Terraform `state_kms_key_arns`; CLI `'ParameterKey=StateKmsKeyArns,ParameterValue="arn1,arn2"'`) and update the StackSet. The key policy must enable account-root IAM policies or explicitly allow `arn:aws:iam::<account>:role/<prefix>state-reader` to `kms:Decrypt`/`kms:DescribeKey`; see the [example key-policy statement](../bootstrap/org/README.md#encrypted-state).

State-reader can read any `*.tfstate` object in any bucket of its own account; state can contain secrets. Set `StateBucketPrefix` (`state_bucket_prefix`) to narrow bucket names, for example `tf-state`; empty matches all buckets. The prefix must match every state bucket you use, and changes require a StackSet update.

### Update IaC PR grouping

Bindings default to `pr_group=repo`, sharing one repository PR. Engineers can approve `pr_group=root` for a root with its own deploy action; CI proposes this with provenance. Workspaces of one root stay together. Patches touching a shared file automatically combine their groups, with an audit/result explanation. Each PR has independent approvals and crash recovery. A held same-resource restore waits only for its group's merge. Every item still requires a decision, restores run per state workspace, and a second repository batch waits until every PR and restore finishes. The five hard blocks and two human checkpoints are unchanged.

## Cost

Planning estimate for ap-south-1, 730 hours/month, USD before tax and credits:
about $103/month before and $60/month after (about $43 saved). Assumptions:
Fargate $38 on-demand becomes $11.40 Spot (assumed 70% discount; prices and
availability vary), worker $32 becomes $16, three single-AZ interface endpoints
$24, one public IPv4 $3.65 ($0.005/hour), five secrets $2, and 30 GB gp3 about
$2.88. EFS stays and currently costs cents. Logs, requests, image storage,
transfer, CPU surplus credits and AI usage are additional.

Run `.github/workflows/platform-power.yml` with state `off` to scale ECS to zero
and stop the worker; `on` resumes both and prints the new public app URL on port
8080. Paused baseline is about $29/month: endpoints, secrets and disk remain
billed. EFS and stored data remain intact. A hosting deployment
(`deploy-platform-infra.yml`, `host_on_aws_fargate=true`) also starts a stopped
worker and restores desired count 1. Power and deploy share a concurrency lock.

The 2 GiB worker retains one coding session at a time; its container limit is
1536 MiB including tmpfs, leaving about 512 MiB for the OS and Docker. SQLite/EFS
retains single-writer deployment settings. Spot interruptions can cause downtime.
FARGATE is registered for an explicit on-demand switch; its zero weight does
not automatically provide fallback when Spot capacity is unavailable.

The interface endpoints remain private. Removing them could save about $24/month
plus processing, but ECR and Secrets Manager would need public HTTPS via a public
worker address and internet route (retaining Docker ingress restrictions), or a
NAT gateway. Public IPv4 costs about $3.65/month; NAT hourly and processing charges
can exceed endpoint savings. That isolation change needs a separate decision.

Out-of-band detection (change source, state written outside the pipeline, unmanaged discovery, Adopt into IaC) was verified live on a Terraform root in the hub account on 19 December 2026. The Resource Explorer path, the coverage rule, Ignore, other engines, the member account, the new UI screens and Restore through a signed-in session were not exercised live. See [out-of-band-live-test.md](validation/out-of-band-live-test.md) and [unmanaged-and-out-of-band.md](guides/unmanaged-and-out-of-band.md).
