# Step 4: Onboard an IaC Repository

This guide walks through choosing an engine and layout pattern, preparing your IaC repository in GitHub, onboarding it in the Ballast console, running your first scan, and completing the **Restore AWS**, **Update IaC**, and **Defer** flows — including multi-account and monorepo configurations.

---

## 1. Choose Your Engine and Pattern

Check what is supported and proven live before onboarding (per the 15 December 2026 acceptance runs):

| Engine | Pattern Guide | Verify & Scan | Restore AWS | Update IaC (PR) | Defer | Live Verification Status (15 Dec 2026) |
|---|---|---|---|---|---|---|
| **Terraform** (single root) | [terraform-single-root.md](patterns/terraform-single-root.md) | Yes | Yes (targeted & workspace) | Yes | Yes | **Verified live** A–F (`msp-iac-compute-security`) |
| **Terraform** (workspaces) | [terraform-workspaces.md](patterns/terraform-workspaces.md) | Yes | Yes (per workspace) | Yes | Yes | **Verified live** A–F (`msp-iac-edge-platform` `prod`/`staging`) |
| **Terraform** (monorepo) | [terraform-monorepo.md](patterns/terraform-monorepo.md) | Yes | Yes (per root/state) | Yes (`pr_group=root` or `repo`) | Yes | **Verified live** A–F (`msp-iac-microservices-monorepo`) |
| **Terraform** (multi-account & aliases) | [terraform-multi-account.md](patterns/terraform-multi-account.md), [terraform-multi-account-monorepo.md](patterns/terraform-multi-account-monorepo.md) | Yes (`member-plan` + `state-reader`) | Yes (including grouped cross-account) | Yes (single & monorepo `pr_group=root`) | Yes | **Verified live** A–F (`msp-iac-test-member`, `msp-iac-test-multi` PRs #7–#11) |
| **OpenTofu** (`>= 1.7.0`; `>= 1.11.0` for `provider_roles`/`secret_vars`) | [opentofu.md](patterns/opentofu.md) | Yes | Yes (incl. `pbkdf2` / `aws_kms` encrypted state) | Yes (`.tofu`, `.tofu.json`, `.hcl`) | Yes | **Verified live** A–F (`msp-iac-test-opentofu`) |
| **Terragrunt** (`>= 0.88.0`) | [terragrunt.md](patterns/terragrunt.md) | Yes | Yes (per leaf unit) | Yes (single-unit PRs) | Yes | **Verified live** A–F (`msp-iac-test-terragrunt`) |
| **CloudFormation** | [cloudformation.md](patterns/cloudformation.md) | Yes | Yes (whole-stack `REVERT_DRIFT` only) | **Refused (`HTTP 409`)** | Yes | **Verified live** A, C, D, E refusal (`409`), F (`msp-iac-test-cloudformation` `cloudformation/`) |
| **AWS SAM** | [sam.md](patterns/sam.md) | Yes (`s3://` or `InlineCode`) | Yes (whole-stack `REVERT_DRIFT` only) | **Refused (`HTTP 409`)** | Yes | **Verified live** A, C, D (two consecutive restores), E refusal (`409`), F (`sam/`) |
| **AWS CDK** (`node20` + `package-lock.json` v2/v3) | [cdk.md](patterns/cdk.md) | Yes (`cdk synth --no-lookups` offline) | Yes (whole-stack `REVERT_DRIFT` via CFN) | **Refused (`HTTP 409`)** | Yes | **Verified live** A, C, D (run `49263913532`), E refusal (`409`), F (`msp-iac-test-cdk`) |
| **Pulumi** (`nodejs` + S3 DIY backend) | [pulumi.md](patterns/pulumi.md) | Partial (Verify passed prior to per-repo passphrase path change) | Off by default (`BALLAST_ENABLE_PULUMI_RESTORE=true`, EC2/SG tags only) | **Refused (`HTTP 409` in code, not tested live)** | Supported in code | **Partial / Dropped by decision — not verified end-to-end.** |

---

## 2. Repository-Side Prerequisites (GitHub & AWS)

Complete these seven steps for each IaC repository before clicking **Discover** in Ballast:

1. **Authorize the repository in the organization StackSet (`PlanRoleRepositories`):**
   - Ask your AWS administrator to confirm `owner/repo` is covered by the `PlanRoleRepositories` parameter on the `ballast-organization-roles` StackSet (for example `your-org/iac-*` or an explicit `owner/repo`).
   - Empty `PlanRoleRepositories` trusts **nobody**. `BALLAST_TERRAFORM_REPOSITORIES` in the platform repo is application registration only and does not grant AWS IAM trust. No platform redeploy is needed when only `PlanRoleRepositories` is updated.

2. **Target a branch (usually your default branch, e.g. `main`):**
   - All four reusable Ballast workflows (`ballast-verify.yml`, `ballast-drift.yml`, `ballast-pr-check.yml`, `ballast-restore.yml`) require `$GITHUB_REF_TYPE = "branch"` and are dispatched on your configured branch.

3. **Create the `ballast-onboarding` GitHub Environment:**
   - In the IaC repository on GitHub: **Settings -> Environments -> New environment** -> name it **`ballast-onboarding`** -> **Configure environment**.
   - Read-only jobs (`ballast-verify`, `ballast-drift`, `ballast-pr-check`, and `ballast-restore` plan/verify) execute inside `environment: ballast-onboarding`.
   - The `ballast-restore.yml` `apply` job declares **no environment**, so it uses your branch OIDC subject (`repo:owner/repo:ref:refs/heads/<branch>`), reusing the exact trust already on your repository's own deploy role.

4. **Set the repository's own GitHub Actions variables:**
   In the IaC repository on GitHub: **Settings -> Secrets and variables -> Actions -> Variables -> New repository variable**. These belong to your repository pipeline; Ballast reads them (it never writes secrets or your deploy role):

   | Variable | Required | Description |
   |---|---|---|
   | `AWS_ROLE_ARN` | **Yes** (for repo deploys & Restore AWS) | Your repository pipeline's own deploy/apply IAM role ARN (e.g. `arn:aws:iam::135443845882:role/my-repo-deploy`). Ballast reads this from your deploy workflow and suggests it as the apply role. |
   | `AWS_REGION` | Recommended | Default AWS region (workflows default to `ap-south-1`). |
   | `TF_STATE_BUCKET` | If used by your deploy workflow | S3 state bucket name (also declare it in `backend.hcl` for discovery). |
   | `BALLAST_SCOPED_SESSIONS` | Optional | Set `1` to derive tighter STS inline session policies per phase (subject to AWS STS's 2,048-character limit). |
   | `BALLAST_APPROVED_SECRET_PREFIXES` | When state/inputs use SSM secrets | Comma-separated `ssm:/` or `secretsmanager:` prefixes (Ballast sets `ssm:/ballast/iac-secrets/<owner>/<repo>/` automatically when a binding uses a passphrase/secret in that namespace). |
   | `BALLAST_ENABLE_RESTORE` | Optional | Kill switch for Restore AWS (`false`, `0`, `no`, `off`, `disabled` blocks restore apply; unset/`true` enables). |

   *Variables Ballast sets automatically after approval:* `AWS_CI_PLAN_ROLE_ARN`, `BALLAST_APPROVED_PLAN_ROLES`, `BALLAST_APPROVED_APPLY_ROLES`, and pinned engine images (`BALLAST_OPENTOFU_IMAGE`, `BALLAST_TERRAGRUNT_IMAGE`, `BALLAST_PULUMI_IMAGE`, `BALLAST_CDK_NODE20_IMAGE`).

5. **Configure the repository deploy/apply role's OIDC trust in both subject forms:**
   GitHub OIDC tokens can send either plain `owner/repo` or numeric repository-ID `owner@<id>/repo@<id>` in the `sub` claim. Ensure your repository's own deploy/apply IAM role trusts **both** patterns for your target branch:

   ```json
   "Condition": {
     "StringEquals": {
       "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
     },
     "StringLike": {
       "token.actions.githubusercontent.com:sub": [
         "repo:your-org/your-repo:ref:refs/heads/main",
         "repo:your-org@*/your-repo@*:ref:refs/heads/main"
       ]
     }
   }
   ```

   Keep normal state read/write and lockfile permissions on this apply role. Ballast never provisions or assumes a customer write role.

6. **Configure backend, lockfiles, pinned versions, initial deploy, and passphrases:**
   - **Terraform / OpenTofu / Terragrunt:** Commit `backend.hcl` (`bucket = "<state-bucket>"`, and `key`/`region` if not in `backend "s3" {}`) and `.terraform.lock.hcl` with exact provider checksums (if omitted, Verify records a Ballast-managed lockfile pin). Pin an allowed Terraform version (e.g. `1.10.5` in `.terraform-version` or `required_version`).
   - **Pin your own GitHub Actions** to 40-character commit SHAs.
   - **Run your repository's own deploy (`apply`) at least once** so the remote state file (or CloudFormation/SAM/CDK/Pulumi stack) already exists before Verify.
   - **Encrypted-state passphrases** (OpenTofu `pbkdf2`, Terragrunt on OpenTofu, Pulumi `passphrase`): create an AWS SSM `SecureString` parameter in the hub account at **`/ballast/iac-secrets/<owner>/<repo>/<name>`** (all lowercase, exactly one segment below `<repo>`). Binding approval refuses any other path. Create it before Verify:
     ```bash
     aws ssm put-parameter \
       --region ap-south-1 \
       --name "/ballast/iac-secrets/your-org/your-repo/passphrase" \
       --type SecureString \
       --value "<your-passphrase>"
     ```

7. **Configure branch protection on the target branch:**
   In GitHub: **Settings -> Branches -> Add branch protection rule** (or Rulesets) for `main`:
   - **Require a pull request before merging** with **at least 1 approving review** (Human Checkpoint #2).
   - **Require status checks to pass before merging** -> require **`Ballast Policy Gate`**.
   - **Require branches to be up to date before merging** (strict status checks).

---

## 3. Onboard the Repository in the Ballast Console

Sign in to Ballast (`http://<PublicIP>:8080` as `admin`) and open **Repositories** in the left navigation.

### 3.1 Discover

1. Enter **`owner/repo`** and the target **branch** (e.g. `main`), then click **Discover**.
2. Ballast reads the repository tree, HCL/config files, `.tfvars`, and deploy workflows over the GitHub API without AWS credentials or running any code.
3. Inspect the discovered units and the **Compatibility report** (`compatible`, `compatible_with_warnings`, or `blocked`). Resolve any `blocked` rule before approving.

### 3.2 Review and Approve Binding Fields

Click a discovered unit and verify each prefilled field (provenance notes show which file or workflow each suggestion came from):

| Field | What to enter / check |
|---|---|
| **Environment** | Logical label (e.g. `prod`, `staging`) |
| **Open a separate PR for this root** (`pr_group`) | Unchecked (`repo`) shares one Update IaC PR across the repository. Check (`root`) in monorepos where each root has its own deploy workflow. |
| **Workspace** | Terraform/OpenTofu workspace (default `default`) |
| **Workspace key prefix** | Shown when workspace != `default` (default `env:`) |
| **AWS account ID** | 12-digit AWS account ID where resources live |
| **AWS region** | Target AWS region (e.g. `ap-south-1`) |
| **S3 state location** (`state_locator`) | `s3://<bucket>/<key>` (base key; Ballast adds workspace prefixes automatically) |
| **State bucket region** *(optional)* | Set only if the state bucket is in a different region |
| **State account ID** & **State reader role ARN** *(optional)* | Set when state lives in a different account than the resources (defaults to `arn:aws:iam::<state_account>:role/<prefix>state-reader`) |
| **Read-only plan role ARN** | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` (hub) or `arn:aws:iam::<member>:role/<prefix>member-plan` (member) |
| **Apply role ARN** (`apply_role_arn`) | Your repository pipeline's own apply role. Ballast suggests it from your deploy workflow (`role-to-assume` or the variable it names, e.g. `AWS_ROLE_ARN`) or provider `assume_role`. **You must tick the confirmation checkbox** (`I confirm the inferred apply role(s) above are what my repository's pipeline uses to apply.`) before approval — the server refuses unconfirmed inferred roles. Leave blank only if you want Update IaC / Defer without Restore AWS. |
| **Engine version** | Exact `x.y.z` (e.g. `1.10.5` for Terraform) |
| **Variable files** | One relative `.tfvars` or `.tfvars.json` path per line |
| **Provider accounts** (`provider_roles`, optional) | For Terraform `>= 1.10` / OpenTofu `>= 1.11` roots deploying to multiple accounts via provider aliases |
| **Secret variable references** (`secret_vars`) | Map any detected sensitive/ephemeral input to `ssm:/ballast/iac-secrets/<owner>/<repo>/<name>` |

Non-HCL engines (Terragrunt, CloudFormation, SAM, CDK, Pulumi) display engine-specific fields (see your pattern guide). Click **Approve deployment target**.

### 3.3 Automatic Repository Variables & Install Caller PR

Right after approval (and after any binding edit), Ballast writes Actions variables in your IaC repository via the GitHub API (variables only, never secrets):

| Variable | Value | When Ballast sets it |
|---|---|---|
| `AWS_CI_PLAN_ROLE_ARN` | `arn:aws:iam::<hub>:role/ballast-ci-plan-readonly` | Always |
| `BALLAST_APPROVED_PLAN_ROLES` | JSON list of the hub role, every target `plan_role_arn`, and every provider alias `plan_role_arn` | When more than one plan role is bound |
| `BALLAST_APPROVED_APPLY_ROLES` | JSON list of every bound `apply_role_arn` (including alias apply roles) | When more than one plan role and >= 1 apply role are bound |
| `BALLAST_APPROVED_SECRET_PREFIXES` | `ssm:/ballast/iac-secrets/<owner>/<repo>/` | When a binding references a passphrase or secret in that namespace |
| `BALLAST_OPENTOFU_IMAGE` / `BALLAST_TERRAGRUNT_IMAGE` / `BALLAST_PULUMI_IMAGE` / `BALLAST_CDK_NODE20_IMAGE` | Digest-pinned container image | When the bound engine/version matches Ballast's pinned table |

- **Conflicts:** If a variable already exists with a different value, Ballast does **not** overwrite it; it flags a conflict showing both values and a retry button (except when the existing value already covers all required roles, or when Ballast wrote that exact earlier value itself). If your engine version has no entry in Ballast's pinned table, the checklist asks you to set a digest-pinned image manually.

Next, install the caller workflows:
1. In the **Onboarding prerequisites** panel (or target alert), click **Install or update workflows**.
2. Ballast opens a PR in the IaC repository adding four callers pinned to `BALLAST_WORKFLOWS_REF` (a 40-char commit SHA) with `secrets: inherit`:
   - `.github/workflows/ballast-verify.yml`
   - `.github/workflows/ballast-drift.yml`
   - `.github/workflows/ballast-pr-check.yml`
   - `.github/workflows/ballast-restore.yml`
   *(If migrating from an older MSP install, the same PR deletes the four obsolete `msp-*.yml` callers while keeping your own deploy workflows untouched.)*
3. **Review and merge** that PR into your target branch (and default branch if different).

### 3.4 Follow the Onboarding Checklist

The **Onboarding checklist** on the **Repositories** page tracks every step automatically:
- Repository access -> Workflows installed -> Variables set -> Roles reachable -> Encrypted-state passphrase (if applicable) -> Verify -> First scan.
- Each step shows what Ballast did, the one remaining action (if any), and a retry button.

### 3.5 Verify and Run Your First Drift Scan

1. Click **Verify deployment target** (or **Verify all** to check every approved unit in the repo in parallel).
2. `ballast-verify.yml` checks out the pinned revision, validates inputs without credentials, assumes `AWS_CI_PLAN_ROLE_ARN` (and chains to `member-plan` if in a member account), confirms the remote state/stack exists, and returns a signed receipt. A background watcher checks finished Verify runs every **15 seconds** and moves targets from `verifying` to `verified`.
3. Once `verified`, click **Run first drift scan** (or **Scan now**). `ballast-drift.yml` runs a read-only plan/refresh, strips no-op noise, redacts sensitive attributes, and uploads the report to S3. A clean freshly applied stack returns **0 findings**.

---

## 4. Read Findings, Decide, and Reconcile

1. **Read & Investigate Findings:**
   - Open **Drift Inbox** in the left navigation to see open findings across accounts and repositories.
   - Click a finding to inspect the redacted attribute diff (**Intended** vs **Live**).
   - Click **Investigate with AI** to run the Strands Bedrock investigator via `<prefix>member-investigator` (read-only AWS + CloudTrail in the finding's account).

2. **Decide (Human Checkpoint #1 — Repository Decisions):**
   - Open **Repository decisions** for the repository. Ballast enforces a repository-wide batch: every open (non-deferred) drift item in the repository must be assigned an option before **Submit repository decisions** unlocks:
     - **Restore AWS:** Dispatches `ballast-restore.yml` to revert live AWS back to IaC. Requires an active browser login session (`ballast_session`) so Ballast can write the 2-hour restore authorization record to S3. Refuses deletes, replacements, out-of-scope changes, or state ops.
     - **Update IaC:** Invokes the Bedrock patcher inside the isolated coding sandbox (`ballast-platform-coding-worker`) to update IaC code/tfvars, opens a PR, and dispatches `ballast-pr-check.yml`. *(Unavailable — returns `HTTP 409` — for CloudFormation, SAM, CDK, and Pulumi.)*
     - **Defer:** Marks the finding `deferred`. Deferred findings persist across future scans and never block other restores or PRs.
   - **Mixed decisions:** Restores on unrelated resources run immediately while Update IaC opens a PR. If you select **Restore AWS** and **Update IaC** on the *same* resource, the restore stays held until the PR merges, then rescans and continues automatically.

3. **PR Gate, Merge (Human Checkpoint #2), and Rescan:**
   - `ballast-pr-check.yml` plans every affected onboarded unit in parallel and posts:
     - The **`Ballast Policy Gate`** check run and commit status
     - A single PR comment summarizing every planned unit and any **Needs your review** items
   - Review the PR diff and **Ballast Policy Gate** output in GitHub, approve, and merge.
   - After merge, Ballast automatically triggers a rescan (or click **Scan now**) and marks reconciled findings **`resolved`**.

---

## 5. Multi-Account and Monorepo Specifics

### Multi-Account Repositories (Member Accounts & Provider Aliases)

- **Member-account root (`stacks/member`):**
  - Set `account_id` to the member account (e.g. `334741109785`), `plan_role_arn` to `arn:aws:iam::<member>:role/ballast-member-plan`, and `apply_role_arn` to the member repo deploy role (`arn:aws:iam::<member>:role/<deploy-role>`).
  - Read-only jobs sign into `AWS_CI_PLAN_ROLE_ARN` (`ballast-ci-plan-readonly` in the hub) and STS role-chain into `member-plan`, which assumes `state-reader` in the state account.
  - `ballast-restore.yml` `apply` signs in directly to the member apply role via the member account's GitHub OIDC provider.
  - **Investigate with AI** assumes `ballast-member-investigator` directly in the **finding's resource account**.
  - If the member state bucket uses a customer-managed KMS key, ensure `StateKmsKeyArns` in the StackSet includes the key ARN and its KMS key policy allows `<prefix>state-reader` via `s3.*.amazonaws.com`.

- **Single root deploying to multiple accounts (`provider_roles`):**
  - Requires Terraform `>= 1.10.0` or OpenTofu `>= 1.11.0` (uses ephemeral provider inputs so saved plan bytes match between read-only plan and apply).
  - Provider `assume_role` blocks must live in the **root module**, not inside child modules.
  - Bind every `aws.<alias>` in **Provider accounts** (`provider_roles`) with its account ID, read-only plan role (`ballast-ci-plan-readonly` in hub, `ballast-member-plan` in member), and apply role.
  - Ensure the alias apply role in member accounts trusts `sts:AssumeRole` from the root's primary apply role, because `ballast-restore.yml` `apply` runs under the primary apply role and Terraform assumes the alias role.
  - See [terraform-multi-account.md](patterns/terraform-multi-account.md) and [terraform-multi-account-monorepo.md](patterns/terraform-multi-account-monorepo.md).

### Monorepos (`pr_group=root`)

- Onboard each root directory separately (`stacks/orders`, `stacks/payments`, `stacks/shared`).
- Check **Open a separate PR for this root** (`pr_group=root`) when each root has its own deploy workflow so Ballast opens independent branches and PRs per root.
- If a generated patch modifies a shared file or module (for example `modules/observability/main.tf`) used by multiple roots, Ballast automatically combines those groups into one PR and `ballast-pr-check.yml` plans every affected consumer root in parallel.

---

> **Step 4 Troubleshooting:**
> - **Verify fails assuming `ballast-ci-plan-readonly` (`AccessDenied`):** Add `owner/repo` to `PlanRoleRepositories` on the `ballast-organization-roles` StackSet and wait for stack instance update to complete.
> - **Verify fails assuming `member-plan` (`AccessDenied`):** Check that the StackSet succeeded in the member account and `BALLAST_ORGANIZATION_ID` / `OrganizationId` match.
> - **Checklist shows a variable conflict:** Compare the existing value in GitHub Actions variables with Ballast's required value, update or resolve it in GitHub, and click the retry button on the checklist step.
> - **Approve returns `Branch moved` (`branch_revision_changed`):** Click **Rebind to current revision** (e.g. after merging the install PR), then **Verify**.
