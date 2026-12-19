# Step 5: Day-Two Operations

Routine maintenance, expansion, upgrades, and recovery procedures once Ballast is running.

---

## 1. Refreshing Sessions and Credentials

| Session / Artifact | Lifetime | Symptom when expired | How to refresh |
|---|---|---|---|
| **Ballast UI login (`ballast_session` cookie)** | **12 hours** | `Sign in to Ballast to continue.` or Restore AWS stops after plan without applying | Open `http://<PublicIP>:8080`, click **Sign in** with `admin` and `BALLAST_API_TOKEN`, then re-submit **Restore AWS**. |
| **Restore authorization record (S3)** | **2 hours** | `ballast-restore.yml` rejects the authorization hash as expired | Re-select **Restore AWS** in the Ballast console to write a fresh authorization. |
| **CloudFormation reviewed change set** | **24 hours** | CloudFormation restore fails because the reviewed change set expired | Re-scan and re-submit **Restore AWS**. |
| **Local operator AWS SSO / STS credentials** | ~1–2 hours (depends on AWS Identity Center permission set) | `ExpiredTokenException` during CLI StackSet or test scripts | Refresh your AWS SSO login (`aws sso login --profile ...`) or raise the permission set session duration in IAM Identity Center. |
| **ECS Fargate public IP (`http://<PublicIP>:8080`)** | Until task restart / Spot interruption / `platform-power.yml` cycle | Browser connection times out after restart or power-on | Check ECS console, run `platform-power.yml` (`state=on`), or run the ECS IP lookup command in [install-platform.md](install-platform.md#33-find-the-app-url). |

---

## 2. Adding a New IaC Repository

1. **Authorize in AWS StackSet:** Update the `ballast-organization-roles` StackSet parameter `PlanRoleRepositories` to include the new `owner/repo` (unless an existing wildcard such as `your-org/iac-*` already covers it). Preserve all other parameters and creation flags (`CreateGitHubOidcProvider`, `CreatePlatformStateBucket`, `PlatformStateBucketName`, `PlatformBranch`). **No platform redeploy is needed.**
2. **Scope `BALLAST_GITHUB_PAT`:** If your fine-grained PAT was scoped to explicit repositories instead of "All repositories", add the new repository to the PAT in GitHub **Settings -> Developer settings -> Personal access tokens**.
3. *(Optional)* Add `"owner/repo": "main"` to `BALLAST_TERRAFORM_REPOSITORIES` in the platform repo if you keep a static registry.
4. Prepare the new repo (`ballast-onboarding` environment, `AWS_ROLE_ARN`, OIDC trust on deploy role, `backend.hcl`, branch protection) and run **Discover -> Approve -> Merge install PR -> Verify -> Scan** in Ballast as described in [onboard-repository.md](onboard-repository.md).

---

## 3. Adding a New AWS Member Account

- **If the StackSet targets the Organization root (`r-...`) or an OU with Automatic deployment enabled:** When a new member account joins the organization/OU, CloudFormation StackSets automatically deploys `<prefix>member-plan`, `<prefix>state-reader`, and `<prefix>member-investigator` in `ap-south-1`. Confirm the new stack instance shows `SUCCEEDED` in **CloudFormation -> StackSets -> `ballast-organization-roles` -> Stack instances**.
- **Customer-managed KMS keys:** If the new account's Terraform state bucket uses a customer-managed KMS key, add its ARN to `StateKmsKeyArns` in the StackSet, update the StackSet, and allow `arn:aws:iam::<new_account>:role/<prefix>state-reader` to call `kms:Decrypt` and `kms:DescribeKey` via `s3.*.amazonaws.com` in the key policy.
- **Management account exception:** AWS Organizations service-managed StackSets always skip the management account. Only if Ballast must read resources/state in the management account itself, deploy `ballast-platform/bootstrap/org/roles.json` there manually as a regular CloudFormation stack (`CAPABILITY_NAMED_IAM`, matching `HubAccountId`, `OrganizationId`, `RolePrefix`, `HubBackendRoleName`, `StateBucketPrefix`, `StateKmsKeyArns`).

---

## 4. Upgrading Ballast (`template_version` Bump + StackSet Update)

When pulling or merging a newer Ballast release onto `PlatformBranch`:

1. **Check whether `template_version` changed:** Inspect `ballast-platform/bootstrap/org/ci-permissions.yaml` (`template_version`) or check release notes in `ballast-platform/docs/permissions.md`.
2. **Update the StackSet *before* running Deploy Platform** (if `template_version` bumped):
   - In the management account (or delegated admin), open **CloudFormation -> StackSets -> `ballast-organization-roles` -> Actions -> Edit StackSet details**.
   - Upload the new `ballast-platform/bootstrap/org/roles.json`.
   - **Preserve all existing parameters and creation flags** (`CreateGitHubOidcProvider`, `CreatePlatformStateBucket`, `PlatformStateBucketName`, `PlanRoleRepositories`, `PlatformBranch`, etc.).
   - Submit and wait for every account instance to reach `SUCCEEDED`.
   - *(If you skip this step and deploy first, `ci_permissions_preflight.py` stops the workflow before applying Terraform with: `This release needs new permissions: update the ballast-organization-roles StackSet to template <version>`.)*
3. **Run `Deploy Platform AWS Infrastructure`** (`deploy-platform-infra.yml`, `host_on_aws_fargate=true`).
   - Your SQLite database on EFS (`/data/ballast.db`) is preserved across ordinary redeploys.
4. **Update IaC caller workflows only if `BALLAST_WORKFLOWS_REF` changed:**
   - Ballast pins callers to the last commit that modified the reusable workflows (`workflows_pin.py`), not every platform commit.
   - If reusable workflows changed, the Onboarding Checklist on affected repos shows `workflows_installed` = `warning`. Click **Install or update workflows** and merge the refreshed PR.

---

## 5. Recovering a Stuck Decision Batch (and Known `rerun-gate` Gap)

If an **Update IaC** or mixed decision batch gets stuck (for example in `waiting_error`, or after an infrastructure/AWS failure during `ballast-pr-check.yml`):

1. **Cancel the batch:**
   - **In the UI:** Open **Repository decisions** for that repository and click **Cancel batch** (available whenever a batch is not already `completed`, `needs_decisions`, `failed`, or `cancelled`).
   - **Via API:**
     ```bash
     curl -X POST "http://<PublicIP>:8080/api/repositories/<owner>/<repo>/decisions/<batch_id>/cancel" \
       -H "Authorization: Bearer $BALLAST_API_TOKEN"
     ```
2. **Close any orphaned Update IaC PR** opened by the cancelled batch in GitHub.
3. **Run a fresh drift scan** (**Scan now**) so findings carry current evidence and branch SHAs. (Deferred findings remain `deferred`.)
4. **Resubmit the repository decisions** on **Repository decisions**.

> **Known Gap (`rerun-gate` HTTP 409):** If `ballast-pr-check.yml` fails due to a transient infrastructure or IAM issue, calling `POST /api/remediations/{remediation_id}/rerun-gate` for the unchanged `(head_sha, base_sha)` currently returns **`HTTP 409: Immutable approval record already exists with different terms.`** and leaves the DynamoDB operation phase at `revision_review_required` (causing a GitHub workflow rerun of the gate to fail with `Operation is stale, superseded or does not match the approved PR revision`). Until that endpoint is updated, recover using **Cancel batch -> close PR -> Scan now -> resubmit**.

---

## 6. Secret & Passphrase Handling

- **Encrypted-state passphrases** (OpenTofu `pbkdf2`, Terragrunt on OpenTofu, Pulumi `passphrase`) must live in AWS SSM Parameter Store in the hub account as a `SecureString` at:
  ```text
  /ballast/iac-secrets/<owner>/<repo>/<name>
  ```
  (all lowercase, exactly one segment below `<repo>`). Binding approval rejects any other path.
- **Per-repository isolation:** Although `ballast-ci-plan-readonly` permits `ssm:GetParameter` on `/ballast/iac-secrets/*` and `kms:Decrypt` via `ssm.<region>.amazonaws.com`, every workflow run attaches an inline STS session policy that explicitly denies `ssm:GetParameter` outside that repository's own `/ballast/iac-secrets/<owner>/<repo>/` prefix.
- **Never store secrets in `BALLAST_TERRAFORM_REPOSITORIES`, `.tfvars`, or workflow logs:** Ballast scrubs/redacts secret values and passes secret references by name/ARN only.

---

## 7. Switching Bedrock Models Without Redeploying

If Bedrock returns `429 Too many requests` (for example on the default `in.moonshotai.kimi-k3.1` model), switch models immediately without redeploying:

- **In the UI:** Open **Settings -> AI models** in the left sidebar, pick **`MiniMax M2.5 · Mumbai`** (`minimax.minimax-m2.5`) under **IaC patch model**, and click **Save models**.
- **Via API:**
  ```bash
  curl -X PUT "http://<PublicIP>:8080/api/config/models" \
    -H "Authorization: Bearer $BALLAST_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"patcher": "minimax.minimax-m2.5"}'
  ```

> Note: Runtime model preferences are stored in SQLite (`/data/ballast.db`). They survive ordinary restarts/redeploys via EFS, but are reset if you run `destroy-platform-infra.yml` and recreate the database. Set `BALLAST_PATCHER_MODEL_ID` in GitHub Repository Variables to make the default permanent.

---

## 8. Unmanaged Resources and Out-of-Band Changes

Run **Run discovery** on the findings page (or `POST /api/discovery/run`) after you onboard or rescan a repository, and on a schedule that suits you. Discovery skips an account until every target in it has a complete managed inventory from a scan in the last 48 hours, so rescan new targets first.

- Review each **Unmanaged** finding: **Adopt into IaC** (Terraform and OpenTofu), or **Ignore** with a reason and an optional expiry.
- After an Adopt PR merges and applies, rescan and rerun discovery. The finding resolves as `adopted` and a cleanup PR removes the leftover `import` block. Merge it.
- A **state written outside the pipeline** notice on a repository means someone ran Terraform from a workstation or script. Check the **Change source** on the related findings, then decide: Update IaC for resources that exist only in state, or Defer.
- Upgrade note: the current permission template is `2026-12-19.2`. Update the StackSet to it before the next **Deploy Platform AWS Infrastructure** run, otherwise the platform destroy workflow can fail on `ec2:DetachNetworkInterface`.

Details, settings and limits: [unmanaged-and-out-of-band.md](unmanaged-and-out-of-band.md).
