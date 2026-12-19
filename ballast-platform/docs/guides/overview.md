# Ballast Architecture & Trust Model (One-Page Overview)

Ballast detects configuration drift between your live AWS accounts and your Infrastructure-as-Code (IaC) GitHub repositories, investigates the cause with an AI agent using **read-only** AWS and CloudTrail access, and reconciles drift through **Restore AWS**, **Update IaC**, or **Defer**.

Every deployment enforces two non-negotiable rules:
- **Ballast has read-only access to customer AWS accounts.** It never creates or assumes a customer write role. All AWS resource changes execute inside the IaC repository's own GitHub Actions pipeline using that repository's own deploy/apply role.
- **Agents never receive AWS credentials, GitHub tokens, or raw state contents.** Plan and state files stay inside ephemeral CI/sandbox containers; only redacted `ChangeSet` summaries leave CI.

## Two Human Checkpoints

1. **Checkpoint 1 — Decision in Ballast:** An engineer signed into the Ballast console chooses **Restore AWS**, **Update IaC**, or **Defer** for every open drift item in a repository. Selecting **Restore AWS** requires an active browser login session (`ballast_session`), which writes a write-once authorization record to S3.
2. **Checkpoint 2 — Pull Request Review in GitHub:** For **Update IaC**, Ballast opens a pull request and dispatches `ballast-pr-check.yml`, which posts the **Ballast Policy Gate** check. An engineer reviews the diff and planned changes and merges the PR in GitHub.

## End-to-End Architecture: GitHub -> OIDC -> AWS -> PRs

```mermaid
flowchart LR
    subgraph GH["GitHub"]
        PLAT["Platform Repo (e.g. AWS-MSP)\ndeploy / destroy / power workflows"]
        IAC["Customer IaC Repos (owner/repo)\nballast-verify / drift / pr-check / restore\n+ repo's own deploy workflow"]
    end

    subgraph HUB["Hub AWS Account (Member Account, e.g. 135443845882)"]
        OIDC["GitHub OIDC Provider\ntoken.actions.githubusercontent.com"]
        CI["ballast-ci-terraform\n(PlatformBranch only,\nbounded by ballast-platform-boundary)"]
        PLAN["ballast-ci-plan-readonly\n(ReadOnlyAccess + scoped inline grants,\ntrusts PlanRoleRepositories)"]
        ECS["Ballast App on ECS Fargate\n(ballast-platform-task-role)\n+ EFS SQLite + EC2 Coding Worker\n+ S3 Approvals/Reports + DynamoDB"]
        MEM_HUB["ballast-member-investigator\nballast-state-reader"]
    end

    subgraph MEM["Member AWS Accounts (e.g. 334741109785)"]
        MP["ballast-member-plan\n(ReadOnlyAccess)"]
        SR["ballast-state-reader\n(S3 *.tfstate read-only)"]
        MI["ballast-member-investigator\n(ReadOnlyAccess + CloudTrail)"]
        APPLY["Repo's Own Apply Role\n(e.g. customer deploy role)\nCustomer-owned OIDC trust"]
    end

    PLAT -->|"OIDC (PlatformBranch)"| OIDC --> CI -->|"Provisions & updates"| ECS
    IAC -->|"Read-only jobs\n(env: ballast-onboarding)"| OIDC --> PLAN
    PLAN -->|"STS role chain"| MP -->|"Reads state"| SR
    PLAN -->|"Reads hub state"| SR
    ECS -->|"Investigation (read-only)"| MI
    ECS -->|"Investigation in hub"| MEM_HUB
    ECS -->|"Dispatches workflows &\nopens Update IaC PRs"| IAC
    IAC -->|"Restore apply job\n(default branch OIDC,\nno environment)"| APPLY
```

### ASCII Summary

```text
  GitHub Platform Repo (AWS-MSP)
    └─ OIDC (PlatformBranch) ──▶ ballast-ci-terraform (Hub) ──▶ ECS Fargate + EFS + EC2 Worker + S3/DynamoDB

  GitHub Customer IaC Repo (owner/repo)
    ├─ Read-only jobs (env: ballast-onboarding)
    │    └─ OIDC ──▶ ballast-ci-plan-readonly (Hub, PlanRoleRepositories)
    │                  ├─▶ Hub AWS resources & state
    │                  └─▶ sts:AssumeRole ──▶ ballast-member-plan (Member) ──▶ ballast-state-reader (*.tfstate)
    │
    ├─ Ballast Backend (ECS Task: ballast-platform-task-role)
    │    ├─ Read-only AI investigation ──▶ ballast-member-investigator (Finding's Account)
    │    ├─ Writes approvals & restore-authorizations (S3) + operation lock state (DynamoDB)
    │    └─ Opens Update IaC PRs ──▶ Customer reviews & merges in GitHub (Checkpoint #2)
    │
    └─ Restore AWS apply job (branch OIDC, no GitHub environment)
         └─ Verifies S3 restore authorization ──▶ OIDC ──▶ Repo's own apply role ──▶ AWS
```

## Changes Outside the Pipeline

Plan-based scans only see resources your IaC declares. Ballast adds three read-only checks for everything else, none of which adds a write role or any agent IAM:

- **Change source.** CloudTrail write events for a resource are classified deterministically (repository pipeline, console, local IaC tool, local SDK/CLI, AWS service, unknown). The AI investigator is told the category and may not contradict it.
- **State written outside the pipeline.** Each scan records the Terraform state serial and lineage. A change with no GitHub Actions run that could have written state raises a notice, and a resource in state but not in code becomes a **State ahead of code** finding (Update IaC or Defer only, never Restore).
- **Unmanaged resources.** Scans send only the ids and ARNs of resources in state. Discovery lists live resources through the read-only `member-investigator` role, removes managed ones and known exclusions, and raises a finding per leftover. **Adopt into IaC** opens an `import` PR that goes through the same gate and the same two checkpoints; a later cleanup PR removes the `import` block.

See [unmanaged-and-out-of-band.md](unmanaged-and-out-of-band.md).

## Roles and Responsibilities

| Identity | Where created | Who owns it | Access scope |
|---|---|---|---|
| `ballast-ci-terraform` | Hub account (StackSet `roles.json`) | Org admin | Scoped Terraform grants to deploy/destroy Ballast platform infra; enforces `ballast-platform-boundary` on runtime roles; restricted to `PlatformRepository` on `PlatformBranch`. |
| `ballast-platform-boundary` | Hub account (StackSet `roles.json`) | Org admin | IAM permissions boundary attached to `ecs_execution`, `platform_task`, and `worker` roles; no IAM write or customer AWS write permissions. |
| `ballast-ci-plan-readonly` | Hub account (StackSet `roles.json`) | Org admin | `ReadOnlyAccess` + S3 state read/lockfile + report upload + DynamoDB ops read + SSM `/ballast/iac-secrets/*` (with per-run session isolation) + CFN drift/preview. Trusts only `PlanRoleRepositories`. |
| `<prefix>member-plan` | Every target account | Org admin | `ReadOnlyAccess` + `sts:AssumeRole` into `<prefix>state-reader`. Assumed by `ballast-ci-plan-readonly`. |
| `<prefix>state-reader` | Every target account | Org admin | `s3:GetObject` (`*.tfstate`), `s3:ListBucket`, `s3:GetBucketLocation` (optionally scoped by `StateBucketPrefix` and `StateKmsKeyArns`). |
| `<prefix>member-investigator` | Every target account | Org admin | `ReadOnlyAccess` + `AWSCloudTrail_ReadOnlyAccess` with explicit denies on Secrets Manager, SSM, KMS decrypt, and S3 `GetObject`. Assumed by `HubBackendRoleName`. |
| Repo's own apply role (`AWS_ROLE_ARN`) | Customer resource account(s) | Customer / repo team | Existing pipeline deploy role. Assumed directly by GitHub Actions in the IaC repo during own deploys and `ballast-restore.yml` `apply`. |

## Next Step

Continue to [install-platform.md](install-platform.md) for prerequisites, deploying the organization StackSet, configuring GitHub, and deploying Ballast on AWS Fargate.
