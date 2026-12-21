# Plan: auto-discovery of unmanaged AWS resources and adoption into Terraform

Status: built and superseded by [out-of-band-changes.md](out-of-band-changes.md) (19 December 2026). This file is kept as the original proposal. Differences: discovery lists through Cloud Control by default, Adopt writes the code with the coding agent and checks it with the `ADOPT_*` gate rules, and a deterministic cleanup PR removes the leftover `import` block.

## Problem

Ballast today finds drift in resources that the IaC already declares (plan shows a change). It does not find resources that exist in AWS and appear in no IaC. Examples: a bucket created in the console, a queue added by another team, a log group created by a Lambda at runtime. The goal is to discover those resources, show them to the engineer, and turn each accepted one into code in the existing Terraform repository, imported into state, through the same pull request path.

## Constraints (unchanged)

- Ballast owns no write role and changes no AWS resource. Discovery reads only. Adoption is a pull request in the IaC repo, applied by that repo's own workflow and role.
- Two human checkpoints only: the engineer's choice per finding, and review before merge. No extra approval steps.
- Agents get no credentials and no state.
- New read permissions go through `ci-permissions.yaml`, a `template_version` bump and a StackSet update.

## New finding kind: `unmanaged_resource`

An unmanaged resource is a live resource that no state file in any onboarded target claims, and that is not excluded. The engineer choices become:

| Choice | Result |
|---|---|
| Adopt into IaC | PR to the chosen repo and root: resource block plus an `import` block. After merge the repo plan shows no change and the resource is managed. |
| Delete from AWS | Not offered in the first release. Ballast never deletes resources outside a repo plan. If wanted later, it is a PR that adopts, then removes the block with a reviewed destroy. |
| Ignore | Stored like Defer, scoped to the resource arn, with an optional reason and expiry. |

## Discovery

1. Inventory. Per account and region, list resources with read-only APIs. Preferred source is AWS Resource Explorer or the Cloud Control `ListResources` API for the supported type list, with per-service `List*` calls as fallback. Added to the existing read-only member and plan roles via `ci-permissions.yaml`. Tags come from the Resource Groups Tagging API.
2. Managed set. Collect every ARN and physical id from the state of each onboarded target (state reads already exist for drift scans). For CloudFormation, SAM and CDK targets use stack resources. A resource in any managed set is not a finding.
3. Exclusions, so the list stays useful: AWS-managed and service-linked resources, default VPC items, resources created by CloudFormation stacks outside onboarded targets (tag `aws:cloudformation:stack-id`), Ballast's own `ballast-*` resources, anything tagged `ballast:ignore`, and a per-account exclude list in Ballast settings.
4. Findings. Each unmanaged resource becomes a finding with account, region, type, id, tags, created time (CloudTrail `LookupEvents` can name the creator, reusing the investigator path) and a suggested target repo.

## Choosing the target repo and root

Rank candidate roots, then the engineer confirms in the finding card:

1. Same account and region as the root's provider and backend.
2. Tag match: `Project`, `Environment`, `Stack`, or a tag naming the repo.
3. Name prefix shared with resources already in that root's state (for example `msp-test-multi-`).
4. Related resources: a resource referenced by a managed one (a queue policy, a subscription, a log group of a managed Lambda).

If no candidate scores, the card asks the engineer to pick a repo and root. Only Terraform and OpenTofu roots are adoption targets in the first release. Terragrunt follows. CloudFormation, SAM and CDK return a clean "not supported" like Update IaC does today.

## Generating code

Reuse the Update IaC patcher, with a new `adopt` task type.

1. Read the resource's full configuration from the AWS API (inside the central runner, as a plan role already does). Map it to an `aws_*` resource with the repo's AWS provider version (pinned).
2. Preferred path: `terraform plan -generate-config-out` from an `import` block. Terraform writes the resource block from live state. The agent then cleans it: remove computed attributes, replace literals with existing variables or locals when the repo has them, follow the repo's naming and tagging conventions, place it in the file that matches the repo layout.
3. Add the `import` block (`to`, `id`). Keep it in the PR until merge so the apply imports it, as the repo's own deploy workflow runs `apply` from the default branch.
4. Validate in the sandbox: `terraform validate`, then plan against the real state with the import block. Acceptance gate: the plan shows exactly one import for the new address and zero other changes. Anything else fails the gate and nothing is opened.
5. Dependencies: if the resource references another unmanaged resource (a role used by a function), offer them as one grouped adoption so the plan imports both.
6. Secrets and sensitive values (database passwords, key material) are never written to code. Resources that need them are marked "adopt without secret" (attribute ignored through `lifecycle { ignore_changes }`) or are not supported.

Existing PR gate rules stay: 5 hard blocks, stale evidence never blocks, one PR per root, the central policy gate must pass before merge.

## After merge

The repo's deploy workflow applies, state now holds the resource, and Ballast rescans. The finding resolves when the resource appears in a managed set. A scheduled rescan also resolves findings when someone deletes the resource.

## Phases

| Phase | Scope | Exit check |
|---|---|---|
| 0 | Decide supported resource types (start: S3 bucket, SQS queue, SNS topic, CloudWatch log group, IAM role, DynamoDB table, Lambda function, security group). Add inventory read permissions, template bump. | Inventory of one account lists the test resources. |
| 1 | Managed-set builder from state and stack resources, exclusions, `unmanaged_resource` findings in the UI (read only, with Ignore). | A resource created by hand shows as a finding; managed resources never do. |
| 2 | Adopt for Terraform single root, one resource at a time, import block flow and gate. | Live test: create a log group and queue in the console, adopt to `msp-iac-test-compute`, merge, repo apply, rescan shows zero findings. |
| 3 | Root and repo suggestion, grouped adoption of dependent resources, monorepo and multi-account roots. | Live test across `msp-iac-test-multi` (hub and member account). |
| 4 | OpenTofu and Terragrunt, then wider type coverage and creator hint from CloudTrail. | Same live test per engine. |

## Risks and open decisions

- Cost and rate limits: inventory across all accounts and regions. Mitigate with Resource Explorer aggregator index and a scan schedule, not per-click scans.
- Generated config quality varies by resource type. The plan acceptance gate (one import, zero changes) is the safety net. Unsupported types are listed as "not adoptable".
- Resources managed by tools outside onboarded repos (another Terraform repo, console-owned) look unmanaged. Mitigation: onboarding more repos, exclusions, and the tag `ballast:ignore`.
- Decision needed: should a resource missing from every managed set but tagged by an onboarded stack be adopted into that stack automatically as a suggestion only. Recommended: suggest, never auto-adopt.
- Decision needed: Delete is out of scope for this plan, to keep "Ballast makes no AWS changes" unambiguous.
