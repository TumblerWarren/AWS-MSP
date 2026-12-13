# Onboard an IaC Repository

This guide covers repository-side prerequisites and the end-to-end onboarding workflow in the MSP console.

## 1. Repository-Side Requirements

Prepare the IaC repository before onboarding it in MSP:

1. **Register the repository in the platform deploy config.**
   Add `"owner/repo": "<target-branch>"` to `MSP_TERRAFORM_REPOSITORIES` in the MSP repository's `sandbox` environment and re-run **Deploy Platform AWS Infrastructure**. This adds the repo (in both `repo:owner/repo:*` and `repo:owner@*/repo@*:*` OIDC subject forms) to `msp-ci-plan-readonly`.
2. **Use a branch (default branch) for MSP runs.**
   All four MSP workflows (`msp-verify.yml`, `msp-drift.yml`, `msp-pr-check.yml`, `msp-restore.yml`) require `$GITHUB_REF_TYPE = "branch"` and are dispatched on your configured target/default branch.
3. **Create the `msp-onboarding` GitHub environment.**
   Read-only jobs (`msp-verify`, `msp-drift`, `msp-pr-check`, and `msp-restore` plan/verify) run in `environment: msp-onboarding`. Restore `apply` declares no environment so it uses the branch OIDC subject already trusted by your deploy role.
4. **Set repository GitHub Actions variables.**

   | Variable | Required | Description |
   |---|---|---|
   | `AWS_CI_PLAN_ROLE_ARN` | Yes | Hub read-only plan role ARN created by platform deploy (`arn:aws:iam::<hub_account_id>:role/msp-ci-plan-readonly`) |
   | `AWS_ROLE_ARN` | Yes (for repo deploy & Restore AWS) | The repository pipeline's own deploy/apply role ARN |
   | `AWS_REGION` | Recommended | Default AWS region (workflow defaults to `ap-south-1`) |
   | `TF_STATE_BUCKET` | If used by deploy workflow | S3 state bucket name (also set in `backend.hcl` for discovery) |
   | `MSP_SCOPED_SESSIONS` | Optional | Set `1` to derive tighter STS inline session policies per phase (subject to 2,048-char STS limit) |
   | `MSP_APPROVED_PLAN_ROLES` / `MSP_APPROVED_APPLY_ROLES` | When using custom/multi-account roles | Comma-separated or JSON array of extra approved role ARNs (fallback: `MSP_APPROVED_ROLES`) |
   | `MSP_ENABLE_RESTORE` | Optional | Operator kill switch (`false`, `0`, `no`, `off`, `disabled` blocks restore apply; unset/true enables) |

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

   Keep normal state read/write and lock permissions on this deploy role; MSP never provisions or assumes a customer write role.

6. **Configure `backend.hcl`, lockfiles, and pinned versions.**
   - For Terraform/OpenTofu/Terragrunt, commit `backend.hcl` with `bucket = "<state-bucket>"` (and `key`/`region` if omitted from `backend "s3" {}`) so both CI `init -backend-config=backend.hcl` and MSP discovery read the state location automatically.
   - Commit `.terraform.lock.hcl` with exact provider checksums (for example `hashicorp/aws = 5.100.0`). If omitted, **Verify** generates an MSP-managed lockfile pin, though committed lockfiles are recommended so your own CI and MSP share exact versions.
   - Pin Terraform to a version in MSP's allow-list (for example `1.10.5` in `.terraform-version` or `required_version`), and pin any GitHub Actions in your own deploy workflow to 40-character commit SHAs.
   - Ensure your own deploy workflow has already run `apply` at least once so remote state (or the CloudFormation/SAM/CDK/Pulumi stack) exists before Verify.

7. **Configure branch protection on the target branch.**
   - Enable **Require status checks to pass before merging** and require **`MSP Policy Gate`**.
   - Enable **Require branches to be up to date before merging** (strict status checks).
   - Enable **Require a pull request before merging** with **at least 1 approving review** (this is the second human checkpoint).

## 2. Common Onboarding Flow in MSP

1. **Discover.**
   Open **Repositories** in MSP, enter `owner/repo` and branch (for example `main` or `release`), and click **Discover**. MSP reads the GitHub tree, config files, CI workflows, and `.tfvars` without AWS credentials or running code, and lists detected units alongside a **Compatibility report** (`compatible`, `compatible_with_warnings`, or `blocked`). Fix any blocking compatibility rules before proceeding.

2. **Review and approve binding fields.**
   Open a discovered unit and verify each field (provenance hints show where prefilled values came from):

   | Field | Notes |
   |---|---|
   | **Environment** | Logical label (e.g. `prod`, `staging`) |
   | **Open a separate PR for this root** (`pr_group`) | Unchecked (`repo`) shares one Update IaC PR across the repository; check (`root`) when the root has its own deploy action |
   | **Workspace** | Terraform/OpenTofu workspace (default `default`) |
   | **AWS account ID** | 12-digit target account where resources live |
   | **AWS region** | Target AWS region (e.g. `ap-south-1`) |
   | **S3 state location** (`state_locator`) | `s3://<bucket>/<key>` (base key; MSP computes workspace prefix automatically) |
   | **State bucket region** (optional) | Needed only if the state bucket is in a different region |
   | **State account ID** & **State reader role ARN** (optional) | Needed only when Terraform state lives in a different account than the resources (defaults to `arn:aws:iam::<state_account>:role/<prefix>state-reader`) |
   | **Workspace key prefix** | Shown when workspace != `default` (default `env:`) |
   | **Read-only plan role ARN** | `arn:aws:iam::<hub>:role/msp-ci-plan-readonly` (hub) or `arn:aws:iam::<member>:role/<prefix>member-plan` (member) |
   | **Apply role ARN** (`apply_role_arn`) | Your repository pipeline's own apply role (`AWS_ROLE_ARN`). Required only for **Restore AWS**; leave blank to allow only Update IaC / Defer. |
   | **Engine version** (`terraform_version`) | Exact `x.y.z` (default `1.10.5`) |
   | **Variable files** (`variable_files`) | One relative `.tfvars` or `.tfvars.json` path per line |
   | **Provider accounts** (`provider_roles`, optional) | For Terraform/OpenTofu roots deploying to multiple accounts via provider aliases (`aws`, `aws.member`) |
   | **Secret variable references** (`secret_vars`) | Map any detected sensitive/ephemeral input to `ssm:/path` or `secretsmanager:<arn>` |

   Non-HCL engines (Terragrunt, CloudFormation, SAM, CDK, Pulumi) show engine-specific `engine_config` fields instead of HCL workspace/state-locator inputs. Click **Approve deployment target**.

3. **Install caller workflows via PR.**
   On the **Onboarding prerequisites** panel (or target alert), click **Install or update workflows**. MSP opens a pull request in the IaC repository adding `.github/workflows/msp-verify.yml`, `msp-drift.yml`, `msp-pr-check.yml`, and `msp-restore.yml`, each pinned to `MSP_WORKFLOWS_REF` (40-character commit SHA) with `secrets: inherit`.
   Review and merge that PR into the target branch (and default branch if different).

4. **Verify (or Verify all).**
   Click **Verify deployment target** (or **Verify all** to check every approved unit in the repository in parallel). `msp-verify.yml` checks out the pinned revision, runs a zero-credential prepare check, assumes the plan role (chaining from `AWS_CI_PLAN_ROLE_ARN` for `member-plan`), verifies state existence and non-empty identity, and returns a signed verification receipt. If no `.terraform.lock.hcl` is committed, Verify records an MSP-managed provider lockfile pin on the binding.

5. **Run the first drift scan.**
   Once status is `verified`, click **Run first drift scan** (or **Scan now**). `msp-drift.yml` runs a read-only plan/refresh, strips unactionable no-op noise, redacts sensitive attributes, and uploads the report to S3. On a freshly applied stack, the scan should report zero findings.

6. **Investigate and decide (Repository Decisions).**
   When drift findings appear:
   - Click **Investigate** on a finding to run the Strands Bedrock agent via `<prefix>member-investigator` (read-only AWS + CloudTrail).
   - Open the repository's **Decisions** page. MSP enforces a repository-wide batch: every open (non-deferred) finding item in the repository must be assigned **Restore AWS**, **Update IaC**, or **Defer** before **Submit** unlocks.
   - Mixed decisions on different resources run Restore AWS immediately while Update IaC opens a PR. If you select Restore AWS and Update IaC on the *same* resource, the restore waits automatically until the Update IaC PR merges, then rescans and continues.

7. **Review and merge PRs (`pr_group`).**
   - With **`pr_group=repo`** (default), MSP opens one branch and one PR for all Update IaC items in the repository.
   - With **`pr_group=root`**, MSP opens one PR per root (for example `stacks/orders` and `stacks/payments` in a monorepo). If a patch edits a shared module or file used by multiple groups, MSP automatically merges those groups into one PR and explains why.
   - `msp-pr-check.yml` plans every affected onboarded unit in parallel and posts the **MSP Policy Gate** check run, commit status, and PR comment. Review **Needs your review** and the planned diffs in GitHub, then approve and merge (human checkpoint #2). After merge, MSP rescans and marks reconciled findings `resolved`.
