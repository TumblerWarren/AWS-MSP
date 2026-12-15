# Onboard an IaC Repository

This guide covers repository-side prerequisites and the end-to-end onboarding workflow in the Ballast console.

## 1. Repository-Side Requirements

Prepare the IaC repository before onboarding it in Ballast:

1. **Authorize the repository in the organization StackSet.**
   Ask the administrator to add `owner/repo` to the StackSet parameter `PlanRoleRepositories`, unless an existing wildcard already covers it. The hub plan role trusts both `repo:owner/repo:*` and `repo:owner@*/repo@*:*` subject forms at any ref. Empty trusts nobody. `BALLAST_TERRAFORM_REPOSITORIES` registers repositories and branches with the application; it does not grant AWS trust. No platform redeploy is required when only the StackSet allow-list changes.
2. **Use a branch (default branch) for Ballast runs.**
   All four Ballast workflows (`ballast-verify.yml`, `ballast-drift.yml`, `ballast-pr-check.yml`, `ballast-restore.yml`) require `$GITHUB_REF_TYPE = "branch"` and are dispatched on your configured target/default branch.
3. **Create the `ballast-onboarding` GitHub environment.**
   Read-only jobs (`ballast-verify`, `ballast-drift`, `ballast-pr-check`, and `ballast-restore` plan/verify) run in `environment: ballast-onboarding`. Restore `apply` declares no environment so it uses the branch OIDC subject already trusted by your deploy role.
4. **Set the repository's own GitHub Actions variables.**
   These belong to your pipeline. Ballast does not set them.

   | Variable | Required | Description |
   |---|---|---|
   | `AWS_ROLE_ARN` | Yes (for repo deploy & Restore AWS) | The repository pipeline's own deploy/apply role ARN. Ballast reads it from your deploy workflow and suggests it as the apply role (see step 2 below). |
   | `AWS_REGION` | Recommended | Default AWS region (workflow defaults to `ap-south-1`) |
   | `TF_STATE_BUCKET` | If used by deploy workflow | S3 state bucket name (also set in `backend.hcl` for discovery) |
   | `BALLAST_SCOPED_SESSIONS` | Optional | Set `1` to derive tighter STS inline session policies per phase (subject to 2,048-char STS limit) |
   | `BALLAST_APPROVED_SECRET_PREFIXES` | When state or inputs use SSM secrets | Comma-separated `ssm:/` or `secretsmanager:` prefixes for passphrase and `secret_vars` references |
   | `BALLAST_ENABLE_RESTORE` | Optional | Operator kill switch (`false`, `0`, `no`, `off`, `disabled` blocks restore apply; unset/true enables) |

   Ballast writes these variables itself after you approve a binding: `AWS_CI_PLAN_ROLE_ARN`, `BALLAST_APPROVED_PLAN_ROLES`, `BALLAST_APPROVED_APPLY_ROLES`, and the engine image variables (`BALLAST_OPENTOFU_IMAGE`, `BALLAST_TERRAGRUNT_IMAGE`, `BALLAST_PULUMI_IMAGE`, `BALLAST_CDK_NODE20_IMAGE`). See step 3 of the onboarding flow below. The Ballast token needs **Variables: Read and write** on the IaC repository.

5. **Configure the repository deploy role's OIDC trust in both subject forms.**
   GitHub OIDC tokens can send either plain `owner/repo` or numeric-ID `owner@<id>/repo@<id>` in the `sub` claim. Trust both on your deploy/apply role for the default branch:

   ```json
   "StringLike": {
     "token.actions.githubusercontent.com:sub": [
       "repo:your-org/your-repo:ref:refs/heads/main",
       "repo:your-org@*/your-repo@*:ref:refs/heads/main"
     ]
   }
   ```

   Keep normal state read/write and lock permissions on this deploy role; Ballast never provisions or assumes a customer write role.

6. **Configure `backend.hcl`, lockfiles, and pinned versions.**
   - For Terraform/OpenTofu/Terragrunt, commit `backend.hcl` with `bucket = "<state-bucket>"` (and `key`/`region` if omitted from `backend "s3" {}`) so both CI `init -backend-config=backend.hcl` and Ballast discovery read the state location automatically.
   - Commit `.terraform.lock.hcl` with exact provider checksums (for example `hashicorp/aws = 5.100.0`). If omitted, **Verify** generates an Ballast-managed lockfile pin, though committed lockfiles are recommended so your own CI and Ballast share exact versions.
   - Pin Terraform to a version in Ballast's allow-list (for example `1.10.5` in `.terraform-version` or `required_version`), and pin any GitHub Actions in your own deploy workflow to 40-character commit SHAs.
   - Ensure your own deploy workflow has already run `apply` at least once so remote state (or the CloudFormation/SAM/CDK/Pulumi stack) exists before Verify.
   - **Encrypted-state passphrases** (OpenTofu, Terragrunt on OpenTofu, Pulumi): create a `SecureString` SSM parameter at `/ballast/iac-secrets/<owner>/<repo>/<name>` (lowercase owner and repo) before Verify. Approval refuses any other path. Ballast cannot create it, because Ballast never handles the secret value.

7. **Configure branch protection on the target branch.**
   - Enable **Require status checks to pass before merging** and require **`Ballast Policy Gate`**.
   - Enable **Require branches to be up to date before merging** (strict status checks).
   - Enable **Require a pull request before merging** with **at least 1 approving review** (this is the second human checkpoint).

## 2. Common Onboarding Flow in Ballast

1. **Discover.**
   Open **Repositories** in Ballast, enter `owner/repo` and branch (for example `main` or `release`), and click **Discover**. Ballast reads the GitHub tree, config files, CI workflows, and `.tfvars` without AWS credentials or running code, and lists detected units alongside a **Compatibility report** (`compatible`, `compatible_with_warnings`, or `blocked`). Fix any blocking compatibility rules before proceeding.

2. **Review and approve binding fields.**
   Open a discovered unit and verify each field (provenance hints show where prefilled values came from):

   | Field | Notes |
   |---|---|
   | **Environment** | Logical label (e.g. `prod`, `staging`) |
   | **Open a separate PR for this root** (`pr_group`) | Unchecked (`repo`) shares one Update IaC PR across the repository; check (`root`) when the root has its own deploy action |
   | **Workspace** | Terraform/OpenTofu workspace (default `default`) |
   | **AWS account ID** | 12-digit target account where resources live |
   | **AWS region** | Target AWS region (e.g. `ap-south-1`) |
   | **S3 state location** (`state_locator`) | `s3://<bucket>/<key>` (base key; Ballast computes workspace prefix automatically) |
   | **State bucket region** (optional) | Needed only if the state bucket is in a different region |
   | **State account ID** & **State reader role ARN** (optional) | Needed only when Terraform state lives in a different account than the resources (defaults to `arn:aws:iam::<state_account>:role/<prefix>state-reader`) |
   | **Workspace key prefix** | Shown when workspace != `default` (default `env:`) |
   | **Read-only plan role ARN** | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` (hub) or `arn:aws:iam::<member>:role/<prefix>member-plan` (member) |
   | **Apply role ARN** (`apply_role_arn`) | Your repository pipeline's own apply role. Ballast suggests it from the deploy workflow (`role-to-assume`, or the variable it names such as `AWS_ROLE_ARN`) or a provider `assume_role` block. Tick the confirmation before approval: the server refuses an inferred role you have not confirmed. Required only for **Restore AWS**; leave blank to allow only Update IaC / Defer. |
   | **Engine version** (`terraform_version`) | Exact `x.y.z` (default `1.10.5`) |
   | **Variable files** (`variable_files`) | One relative `.tfvars` or `.tfvars.json` path per line |
   | **Provider accounts** (`provider_roles`, optional) | For Terraform/OpenTofu roots deploying to multiple accounts via provider aliases (`aws`, `aws.member`) |
   | **Secret variable references** (`secret_vars`) | Map any detected sensitive/ephemeral input to `ssm:/path` or `secretsmanager:<arn>` |

   Non-HCL engines (Terragrunt, CloudFormation, SAM, CDK, Pulumi) show engine-specific `engine_config` fields instead of HCL workspace/state-locator inputs. Click **Approve deployment target**.

3. **What Ballast sets for you, then install caller workflows.**
   Right after approval (and after every binding edit) Ballast writes Actions variables in the IaC repository through the GitHub API. It writes variables only, never secrets, and takes values only from the approved binding or Ballast's pinned image table.

   | Variable | Value | Set when |
   |---|---|---|
   | `AWS_CI_PLAN_ROLE_ARN` | Hub plan role `ballast-ci-plan-readonly` in `BALLAST_HUB_ACCOUNT_ID` (or the hub role the binding already uses) | Always |
   | `BALLAST_APPROVED_PLAN_ROLES` | JSON list: the hub role, every target `plan_role_arn`, every provider alias `plan_role_arn` | More than one plan role |
   | `BALLAST_APPROVED_APPLY_ROLES` | JSON list of the apply roles you entered | More than one plan role and at least one apply role |
   | `BALLAST_OPENTOFU_IMAGE`, `BALLAST_TERRAGRUNT_IMAGE`, `BALLAST_PULUMI_IMAGE`, `BALLAST_CDK_NODE20_IMAGE` | Digest-pinned image from Ballast's table | The repository has a matching engine and version |

   **Conflicts.** A variable that already holds a different value is never overwritten. Ballast shows both values with a retry button. Two exceptions: if the existing value already allows every role Ballast needs (a longer list, or `*`), Ballast keeps it; and if Ballast wrote that exact value earlier and nobody changed it, Ballast updates it when a later binding in the same repository needs more roles. If Ballast has no pinned image for your engine version, it sets nothing and the checklist asks you to set a digest-pinned image yourself (see [supply-chain-pins.md](../supply-chain-pins.md)).

   **Install the callers.**
   On the **Onboarding prerequisites** panel (or target alert), click **Install or update workflows**. Ballast opens a pull request in the IaC repository adding `.github/workflows/ballast-verify.yml`, `ballast-drift.yml`, `ballast-pr-check.yml`, and `ballast-restore.yml`, each pinned to a 40-character commit SHA with `secrets: inherit`. The pin is the last commit that changed the reusable workflows (`.github/workflows/ballast-*.yml`, `ballast-platform/scripts`, `ballast-platform/packages`, `workflow_contracts.json`), not the commit the platform was last deployed from. A platform deploy that changes none of them needs no new install PR.
   Review and merge that PR into the target branch (and default branch if different). Missing callers block Verify. An edited or outdated caller is a warning, and the checklist names it.

   **Follow the checklist.**
   The Repositories page shows one onboarding checklist per repository (`GET /api/onboarding/checklist?repo=owner/repo`): repository access, workflows installed, variables set, roles reachable, Verify and first scan, plus the passphrase step for encrypted-state engines. Each step shows its status, what Ballast did, the one action left for you, and a retry.

4. **Verify (or Verify all).**
   Click **Verify deployment target** (or **Verify all** to check every approved unit in the repository in parallel). `ballast-verify.yml` checks out the pinned revision, runs a zero-credential prepare check, assumes the plan role (chaining from `AWS_CI_PLAN_ROLE_ARN` for `member-plan`), verifies state existence and non-empty identity, and returns a signed verification receipt. If no `.terraform.lock.hcl` is committed, Verify records an Ballast-managed provider lockfile pin on the binding.

5. **Run the first drift scan.**
   Once status is `verified`, click **Run first drift scan** (or **Scan now**). `ballast-drift.yml` runs a read-only plan/refresh, strips unactionable no-op noise, redacts sensitive attributes, and uploads the report to S3. On a freshly applied stack, the scan should report zero findings.

6. **Investigate and decide (Repository Decisions).**
   When drift findings appear:
   - Click **Investigate** on a finding to run the Strands Bedrock agent via `<prefix>member-investigator` (read-only AWS + CloudTrail).
   - Open the repository's **Decisions** page. Ballast enforces a repository-wide batch: every open (non-deferred) finding item in the repository must be assigned **Restore AWS**, **Update IaC**, or **Defer** before **Submit** unlocks.
   - Mixed decisions on different resources run Restore AWS immediately while Update IaC opens a PR. If you select Restore AWS and Update IaC on the *same* resource, the restore waits automatically until the Update IaC PR merges, then rescans and continues.

7. **Review and merge PRs (`pr_group`).**
   - With **`pr_group=repo`** (default), Ballast opens one branch and one PR for all Update IaC items in the repository.
   - With **`pr_group=root`**, Ballast opens one PR per root (for example `stacks/orders` and `stacks/payments` in a monorepo). If a patch edits a shared module or file used by multiple groups, Ballast automatically merges those groups into one PR and explains why.
   - `ballast-pr-check.yml` plans every affected onboarded unit in parallel and posts the **Ballast Policy Gate** check run, commit status, and PR comment. Review **Needs your review** and the planned diffs in GitHub, then approve and merge (human checkpoint #2). After merge, Ballast rescans and marks reconciled findings `resolved`.
