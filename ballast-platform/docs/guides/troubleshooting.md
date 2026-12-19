# Troubleshooting Live Errors

This guide catalogs errors encountered during deployment, onboarding, and live operations, along with their exact causes and fixes.

---

## 1. GitHub OIDC `AccessDenied` Assuming Platform CI, Plan, or Repo Deploy Roles

- **Symptom A:** `deploy-platform-infra.yml` or `destroy-platform-infra.yml` fails `sts:AssumeRoleWithWebIdentity` on `ballast-ci-terraform`.
  - **Cause:** The workflow ran from a branch other than `PlatformBranch` (default `master`), or `PlatformRepository` in `ballast-organization-roles` does not match `<owner>/<repo>`.
  - **Fix:** Run platform workflows only from `PlatformBranch`, and confirm `PlatformRepository` and `PlatformBranch` in the StackSet parameters match your repo and branch.
- **Symptom B:** `ballast-verify.yml`, `ballast-drift.yml`, or `ballast-pr-check.yml` fails `sts:AssumeRoleWithWebIdentity` on `ballast-ci-plan-readonly`.
  - **Cause 1:** The IaC repository is missing from the StackSet parameter `PlanRoleRepositories` (empty trusts nobody). Note that `BALLAST_TERRAFORM_REPOSITORIES` in GitHub does *not* grant AWS IAM trust.
  - **Fix 1:** Have your org admin add `owner/repo` (or a covering wildcard) to `PlanRoleRepositories` on `ballast-organization-roles` and wait for stack instances to succeed. No platform redeploy is needed.
  - **Cause 2:** GitHub Enterprise / repository-ID OIDC tokens send `repo:<owner>@<id>/<repo>@<id>:...` instead of `repo:<owner>/<repo>:...`.
  - **Fix 2:** `ballast-platform/bootstrap/org/roles.json` already trusts both subject forms on `HubPlanRole` and `CiTerraformRole`. On your IaC repository's own deploy/apply role, include both subject patterns in the trust policy:
    ```json
    "StringLike": {
      "token.actions.githubusercontent.com:sub": [
        "repo:your-org/your-repo:ref:refs/heads/main",
        "repo:your-org@*/your-repo@*:ref:refs/heads/main"
      ]
    }
    ```

---

## 2. Deploy Preflight Fails (`This release needs new permissions`)

- **Symptom:** `deploy-platform-infra.yml` fails at `Check release CI permissions and configure runtime boundary` with:
  `This release needs new permissions: update the ballast-organization-roles StackSet to template <version>`
- **Cause:** The release bumped `template_version` in `ci-permissions.yaml`, and `ci_permissions_preflight.py` (`iam:SimulatePrincipalPolicy` on `ballast-ci-terraform`) detected missing grants in the installed StackSet.
- **Fix:** Update the `ballast-organization-roles` StackSet in CloudFormation with the new `ballast-platform/bootstrap/org/roles.json` (preserving all existing parameter values and creation flags), wait for all stack instances to reach `SUCCEEDED`, then re-run `deploy-platform-infra.yml`.

---

## 3. `Validate security prerequisites` Fails in `deploy-platform-infra.yml`

- **Symptom:** The deploy workflow exits immediately complaining about missing `BALLAST_API_TOKEN`, `BALLAST_AGENT_TOKEN`, `BALLAST_GITHUB_PAT`, or invalid `BALLAST_ALLOWED_UI_CIDRS`.
- **Cause 1:** Secrets or variables were saved only inside a GitHub **Environment** (e.g. `sandbox`) instead of **Repository secrets / Repository variables**. `deploy-platform-infra.yml` has no `environment:` key on its job.
- **Fix 1:** Move `AWS_CI_ROLE_ARN`, `BALLAST_API_TOKEN`, `BALLAST_AGENT_TOKEN`, `BALLAST_GITHUB_PAT`, `TF_STATE_BUCKET`, `AWS_REGION`, `BALLAST_ALLOWED_UI_CIDRS`, etc. to **Settings -> Secrets and variables -> Actions -> Repository secrets / Repository variables**.
- **Cause 2:** `BALLAST_AGENT_TOKEN` equals `BALLAST_API_TOKEN`, or `BALLAST_ALLOWED_UI_CIDRS` is not a JSON list of restricted IPv4 CIDRs (e.g. `0.0.0.0/0` is rejected).
- **Fix 2:** Use distinct random values for `BALLAST_API_TOKEN` and `BALLAST_AGENT_TOKEN`, and set `BALLAST_ALLOWED_UI_CIDRS` to e.g. `["203.0.113.42/32"]`.

---

## 4. `rerun-gate` Returns `HTTP 409` or Gate Rerun Fails as Stale

- **Symptom:** After `ballast-pr-check.yml` fails due to a transient AWS/IAM error (fixed outside the PR), calling `POST /api/remediations/{id}/rerun-gate` returns:
  `HTTP 409: Immutable approval record already exists with different terms.`
  or rerunning the GitHub gate workflow fails with:
  `ValueError: Operation is stale, superseded or does not match the approved PR revision.`
- **Cause:** Known gap — `rerun-gate` mutates operation metadata for an unchanged `(head_sha, base_sha)` without a matching reapproval artifact, and leaves DynamoDB phase at `revision_review_required`.
- **Fix:** Recover via batch cancellation:
  1. Click **Cancel batch** on **Repository decisions** (or `POST /api/repositories/<owner>/<repo>/decisions/<batch_id>/cancel`).
  2. Close the PR in GitHub.
  3. Click **Scan now** on the target.
  4. Resubmit the decision on **Repository decisions**.

---

## 5. Missing Plan Role Trust, Session Tagging, or Restore Apply Environment Mismatch

- **Symptom A (`AssumeRole` fails for `ballast-member-plan`):** Chained `sts:AssumeRole` into `ballast-member-plan` fails with `AccessDenied`.
  - **Cause 1:** `aws-actions/configure-aws-credentials` sends session tags by default, but `roles.json` grants `sts:AssumeRole` without `sts:TagSession`.
  - **Fix 1:** Keep `role-skip-session-tagging: true` and `role-chaining: true` in `ballast-*.yml`, and ensure `AWS_CI_PLAN_ROLE_ARN` points to `ballast-ci-plan-readonly`.
  - **Cause 2:** Member-account `ballast-member-plan` does not exist or `OrganizationId` / `BALLAST_ORGANIZATION_ID` mismatches.
  - **Fix 2:** Deploy `ballast-platform/bootstrap/org/roles.json` as a service-managed StackSet targeting the org root from the management account (or delegated admin).
- **Symptom B (`ballast-restore` apply failed OIDC assumption):** Plan and gate passed, but `apply` failed assuming `AWS_ROLE_ARN`.
  - **Cause:** Outdated `ballast-restore.yml` callers pointed to an older ref that declared `environment: sandbox` on `apply`, changing `sub` to `:environment:sandbox` while the deploy role only trusted `:ref:refs/heads/main`.
  - **Fix:** Current `ballast-restore.yml` declares no environment on `apply`. Click **Install or update workflows** and merge the refreshed PR so callers pin the current `BALLAST_WORKFLOWS_REF`.

---

## 6. `kms:Decrypt` Failures (Passphrases, DynamoDB, or Encrypted State)

- **Symptom A (Verify/Drift fails reading encrypted-state passphrase, or approval refuses `passphrase_secret_ref`):**
  - **Cause:** The parameter is not at `/ballast/iac-secrets/<owner>/<repo>/<name>` (all lowercase, one segment below `<repo>`), or does not exist yet. Each run's session policy denies `ssm:GetParameter` outside its own repository path, and `HubPlanRole` only allows `kms:Decrypt` via `ssm.<region>.amazonaws.com` and `dynamodb.<region>.amazonaws.com`.
  - **Fix:** Create a `SecureString` SSM parameter at `/ballast/iac-secrets/<owner>/<repo>/<name>` in the hub account before Verify and enter that exact path in the binding.
- **Symptom B (`state-reader` fails reading `.tfstate` with `AccessDenied` on KMS):**
  - **Cause:** The state bucket uses a customer-managed KMS key not listed in StackSet `StateKmsKeyArns`, or the KMS key policy does not allow `arn:aws:iam::<account>:role/<prefix>state-reader` (`kms:Decrypt`, `kms:DescribeKey` via `s3.*.amazonaws.com`).
  - **Fix:** Add the key ARN to `StateKmsKeyArns`, update the StackSet, and update the KMS key policy.

---

## 7. Missing `AWS_ROLE_ARN`, Variable Conflicts, or Refused Apply Role

- **Symptom:** Repository deploy fails with `Set the repository variable AWS_ROLE_ARN`, or `ballast-restore.yml` fails role validation (`Target must use the approved apply role`).
- **Cause:** `AWS_ROLE_ARN` is unset, or `apply_role_arn` was not confirmed/matched in `BALLAST_APPROVED_APPLY_ROLES`.
- **Fix:**
  1. Set `AWS_ROLE_ARN` in the IaC repository's Actions variables.
  2. Enter or confirm that exact ARN in Ballast's **Apply role ARN** field (tick the confirmation checkbox).
  3. If the Onboarding Checklist shows a variable conflict on `BALLAST_APPROVED_PLAN_ROLES` / `BALLAST_APPROVED_APPLY_ROLES`, compare both values in GitHub Variables, update GitHub if needed, and click **Retry** on the checklist step (never rely on manual edits without updating bindings).

---

## 8. `BALLAST_WORKFLOWS_REF` Mismatch and `BALLAST_GITHUB_PAT` 403 Errors

- **Symptom:** Verify or Prerequisite checks warn `Ballast workflow files differ from the expected version`, or onboarding fails with `HTTP 403` writing repository variables or opening install PRs.
- **Cause:** A platform deploy updated reusable workflows (`BALLAST_WORKFLOWS_REF`), leaving existing repo callers pinned to an older SHA; or `BALLAST_GITHUB_PAT` lacks **Variables: Read and write** / **Workflows: Read and write**.
- **Fix:**
  1. Verify `BALLAST_GITHUB_PAT` has all permissions listed in [install-platform.md](install-platform.md#prerequisites).
  2. On **Repositories -> Onboarding prerequisites**, click **Install or update workflows** and merge the PR into the target/default branch.

---

## 9. Shallow Checkout, Moved Branches, and Stale Evidence

- **Symptom A:** `ballast-drift.yml` or `ballast-restore.yml` fails ancestry check (`_is_git_ancestor`) after merging an install PR.
  - **Fix:** Current `ballast-*.yml` workflows use `fetch-depth: 0` on candidate checkouts. Merge the refreshed workflow install PR.
- **Symptom B:** `Verify` or `Approve` returns `Branch moved` (`branch_revision_changed`).
  - **Fix:** Click **Rebind to current revision** on the target, then **Verify**.
- **Symptom C:** Selecting Restore AWS or Update IaC fails with `Reviewed binding or state changed`.
  - **Fix:** Run **Scan now** and re-submit the decision.

---

## 10. Coding Sandbox Busy (`HTTP 500`) and Bedrock `429` Throttling

- **Symptom A (`HTTP 500: A Terraform coding sandbox is already running. Try again after it completes.`):**
  - **Cause:** The managed EC2 coding worker (`t3.small`) allows only one active container (`ballast-terraform-sandbox-active`) at a time.
  - **Fix:** Wait for the active Update IaC patcher run to finish (or check CloudWatch `/ecs/ballast-platform`), then retry serially.
- **Symptom B (`429 Too many requests` from Amazon Bedrock):**
  - **Cause:** Model throughput quota exceeded on the configured patcher model (observed on `in.moonshotai.kimi-k3.1`).
  - **Fix:** Switch **IaC patch model** to `minimax.minimax-m2.5` in **Settings -> AI models** or via `PUT /api/config/models`:
    ```bash
    curl -X PUT "http://<PublicIP>:8080/api/config/models" \
      -H "Authorization: Bearer $BALLAST_API_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{"patcher": "minimax.minimax-m2.5"}'
    ```

---

## 11. Expired Sessions, Authorizations, and Unreachable App URL

- **Symptom A (`Sign in to Ballast to continue`, or Restore AWS stops at `plan_ready` without applying):**
  - **Cause:** `ballast_session` cookie expired (12h), S3 restore authorization expired (2h), or Restore was submitted using only a static `Bearer` token without signing in via the browser / `/api/auth/login`.
  - **Fix:** Sign in via the UI (or `/api/auth/login`) and re-select **Restore AWS**.
- **Symptom B (App URL `http://<PublicIP>:8080` stops responding after deploy or power cycle):**
  - **Cause:** `ballast-platform-service` uses `FARGATE_SPOT` with a public IP on the task ENI; restarts assign a new IP. Also verify your current client IP is in `BALLAST_ALLOWED_UI_CIDRS`.
  - **Fix:** Look up the new public IP in ECS or run `platform-power.yml` (`state=on`).
- **Symptom C (`ExpiredTokenException` during local CLI/script steps):**
  - **Fix:** Refresh your local AWS SSO credentials (`aws sso login`) or raise the permission set session duration.

---

## 12. Additional Recorded Fixes & Quick Reference

| Error | Cause | Fix |
|---|---|---|
| `working-directory` error before `actions/checkout` in repo deploy workflow | `defaults.run.working-directory` pointed to a directory not yet checked out | Add `working-directory: .` to any `run` step before `actions/checkout` |
| PowerShell StackSet error: `Parameter 'HubAccountId' must match pattern [0-9]{12}` | Unquoted commas in `--parameters` split arguments in PowerShell | Quote every `'ParameterKey=...,ParameterValue=...'` string in PowerShell |
| `ParamValidation` on `assume-role-with-web-identity` (`file:///dev/stdin`) | AWS CLI v2 pipe limitation on `file:///dev/stdin` | Fixed in `runner_credentials.py` (`0600` temp file in `0700` dir, `e838ec7`) |
| Targeted restore `verify` fails on `data.aws_ami` or `complete=false` | `terraform plan -target=...` sets `complete=false` | Fixed in runner (`68e3037`, `a409077`): scopes verification to selected instances |
| OpenTofu `-minimal` fails TLS / certificate checks | `-minimal` image is `FROM scratch` without `/etc/ssl/certs` | Fixed in `docker_exec.py` (`b8af6fa`): mounts host CA certs |
| Extensionless `tfplan` discovery duplicates | CI inference missed `out=tfplan` | Fixed in `ci_inference.py` (`fd88439`) |
| EC2 `terraform destroy` fails with `OperationNotPermitted` | Instance has `disable_api_termination = true` | Disable termination protection via AWS CLI or IaC before destroying |

---

## 13. Out-of-Band Detection and Discovery

| Symptom | Cause and fix |
|---|---|
| Scan fails with `Terraform state changed during drift scan` | The state serial moved between the scan's two reads, usually because an apply was still finishing. Rescan. |
| Scan fails with `Cannot import non-existent remote object` | An adopted resource was deleted but its `import` block is still in the repository. Remove the block (the automatic cleanup PR normally does this after the finding resolves as `adopted`). |
| Discovery run lists an account under `skipped_accounts` | A target in that account has no complete inventory from the last 48 hours. Rescan the listed targets. Pulumi targets block the account because they send no inventory. |
| Unmanaged finding for a resource that no longer exists | Only possible with `BALLAST_DISCOVERY_SOURCE=resource-explorer` or `auto`. Each candidate is checked with Cloud Control `GetResource`; if the check could not run (throttled or denied) the region errors list it. Rerun, or use the default `cloud-control` source. |
| New resource does not appear | Resource Explorer indexes lag by minutes. Use the default `cloud-control` source, which lists live. |
| Change source shows "none" | CloudTrail delivers events 5 to 15 minutes late. Discovery and **Sync GitHub** retry for 24 hours, or use **Refresh**. |
| State notice `unknown` | GitHub could not be queried for workflow runs. Check the `BALLAST_GITHUB_PAT` token has Actions read access. |
| Update IaC on a state-ahead finding returns `HTTP 409` | The address is module-nested or indexed, or the target is not Terraform or OpenTofu. Edit the code by hand. |
| Adopt PR blocked with `ADOPT_EXCLUSIVE` | The plan changes something other than the allow-listed additive attributes (or a value is masked or missing). Read the check detail on the PR comment. |
| `rerun-gate` returns `HTTP 409` after the base moved | See section 4. Close the PR and adopt again after a fresh scan. |
| Restore AWS stops at `plan_ready` and the apply job is skipped | The decision came from an API token. Only a signed-in engineer session writes the apply authorization. Resubmit from the console. |
| **Destroy Platform AWS Infrastructure** fails with `UnauthorizedOperation` on `ec2:DetachNetworkInterface` | The StackSet is older than template `2026-12-19.2`. Update the StackSet and rerun. |
