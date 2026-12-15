# Troubleshooting Live Errors

This guide catalogs errors encountered during live deployment, onboarding, and acceptance testing, along with their causes and fixes.

## 1. GitHub OIDC `sub` Claim Forms (`AccessDenied` assuming IAM role)

- **Symptom:** GitHub Actions fails `sts:AssumeRoleWithWebIdentity` on `ballast-ci-terraform`, `ballast-ci-plan-readonly`, or the repository's own deploy/apply role even though `owner/repo` looks correct.
- **Cause:** GitHub Enterprise / repository-ID OIDC tokens send `repo:<owner>@<id>/<repo>@<id>:ref:refs/heads/main` instead of `repo:<owner>/<repo>:ref:refs/heads/main`.
- **Fix:**
  - Ensure `ballast-platform/bootstrap/org/roles.json` trust both plain and repository-ID subject forms.
  - On your IaC repository's own deploy role, include both subject patterns in the trust policy:
    ```json
    "token.actions.githubusercontent.com:sub": [
      "repo:your-org/your-repo:ref:refs/heads/main",
      "repo:your-org@*/your-repo@*:ref:refs/heads/main"
    ]
    ```

## 2. `working-directory` Set Before `actions/checkout` in Repo Deploy Workflows

- **Symptom:** A repository's own deploy workflow fails in the first step (`No such file or directory` for `envs/prod` or `stacks/<stack>`).
- **Cause:** `defaults.run.working-directory` was set to the stack directory, and the pre-checkout validation step ran before `actions/checkout` created that directory.
- **Fix:** Add `working-directory: .` to any `run` step that executes before `actions/checkout` (as fixed in `msp-iac-compute-security` commit `1dbec8f`).

## 3. Missing `AWS_ROLE_ARN` or Restore Apply Role Refused

- **Symptom:** Repository deploy workflow fails with `Set the repository variable AWS_ROLE_ARN`, or `ballast-restore.yml` fails role validation (`Target must use the approved apply role`).
- **Cause:** `AWS_ROLE_ARN` was not set as a GitHub Actions variable in the IaC repository, or `apply_role_arn` in the Ballast binding did not match an approved apply role variable.
- **Fix:**
  1. Set the repository Actions variable `AWS_ROLE_ARN` to your repository pipeline's deploy/apply role ARN.
  2. Enter that same ARN in Ballast's **Apply role ARN** binding field, or accept Ballast's suggestion and tick the confirmation. (`ballast-restore.yml` reads `AWS_CI_APPLY_ROLE_ARN`, `secrets.AWS_CI_APPLY_ROLE_ARN`, or `vars.AWS_ROLE_ARN`, plus `BALLAST_APPROVED_APPLY_ROLES` / `BALLAST_APPROVED_ROLES`.)
  3. Do not edit `BALLAST_APPROVED_APPLY_ROLES` by hand. Ballast writes it after approval. If the variables step of the onboarding checklist shows a conflict, the repository already holds a different value: compare both values, fix the repository variable yourself (or keep it if it already lists every role), then press the step's retry.

## 4. Missing Plan Role Trust, Session Tagging Error, or Apply Environment Mismatch

- **Symptom A (`AssumeRole` fails for `ballast-member-plan`):** Chained `sts:AssumeRole` into `ballast-member-plan` fails with `AccessDenied`.
  - **Cause 1:** `aws-actions/configure-aws-credentials` sends session tags by default, but `bootstrap/org/roles.json` only grants `sts:AssumeRole` (not `sts:TagSession`).
  - **Fix 1:** Keep `role-skip-session-tagging: true` and `role-chaining: true` in `ballast-*.yml`, and ensure `AWS_CI_PLAN_ROLE_ARN` points to `ballast-ci-plan-readonly`.
  - **Cause 2:** The IaC repository is not covered by the StackSet parameter `PlanRoleRepositories`, so the hub plan role does not trust it.
  - **Fix 2:** Ask the administrator to add `owner/repo` to the StackSet parameter `PlanRoleRepositories`, unless a wildcard already covers it. Empty trusts nobody. Application registration does not grant AWS trust; no platform redeploy is needed for this change.
  - **Cause 3:** Member-account `ballast-member-plan` role does not exist (Check 10 live blocker: StackSet `ballast-organization-roles` was not deployed or the caller lacked org-admin access).
  - **Fix 3:** Deploy `bootstrap/org/roles.json` from the AWS Organizations management account (or delegated StackSets admin) to the org root.
- **Symptom B (`ballast-restore` apply failed OIDC assumption):** Plan and gate passed, but the `apply` job failed assuming `AWS_ROLE_ARN`.
  - **Cause:** Earlier `ballast-restore.yml` declared `environment: sandbox`, which changed the OIDC `sub` claim to `repo:owner/repo:environment:sandbox`, whereas the repo deploy role only trusted `:ref:refs/heads/main`.
  - **Fix:** `ballast-restore.yml` `apply` now declares no GitHub environment, reusing the `:ref:refs/heads/main` subject. Merge the refreshed workflow installation PR so callers point to the current `BALLAST_WORKFLOWS_REF`.

## 5. `BALLAST_WORKFLOWS_REF` Mismatch and Install PR Refresh After Workflow Changes

- **Symptom:** After deploying a new commit to the Ballast repository, Verify or Prerequisite checks warn `Ballast workflow files differ from the expected version`, or runs fail because callers invoke an older workflow SHA.
- **Cause:** `deploy-platform-infra.yml` sets `BALLAST_WORKFLOWS_REF` to the last commit that changed `.github/workflows/ballast-*.yml`, `ballast-platform/scripts`, `ballast-platform/packages` or `workflow_contracts.json`. It is not the deployed commit, so a deploy that changes none of those leaves callers valid. You see this warning only when a deploy did change a reusable workflow, and already-onboarded IaC repositories still pin the previous SHA.
- **Fix:** Open **Repositories** -> **Onboarding prerequisites**, click **Install or update workflows** for each affected target, and merge the generated pull request into the target/default branch. (Also check that `BALLAST_GITHUB_PAT` has **Workflows: Read and write** and **Variables: Read**; an outdated PAT returned `HTTP 403` for Actions variables in live testing.)

## 6. Shallow Checkout Breaks Drift/Restore Ancestry Check

- **Symptom:** Clean `ballast-drift.yml` or `ballast-restore.yml` runs fail after merging the workflow installation PR because git cannot verify commit ancestry.
- **Cause:** `actions/checkout` defaulted to shallow depth (`fetch-depth: 1`), preventing `_is_git_ancestor` from proving the new commit descends from the approved revision.
- **Fix:** `ballast-drift.yml`, `ballast-pr-check.yml`, and `ballast-restore.yml` now set `fetch-depth: 0` on candidate checkouts. Merge the refreshed workflow install PR.

## 7. Stale Scans, `workspace_key_prefix` Mismatch, and Moved Branches

- **Symptom A:** Selecting Restore AWS or Update IaC fails with `Reviewed binding or state changed` (`engine_config.workspace_key_prefix`) even after rescanning.
  - **Cause:** Default `workspace_key_prefix = "env:"` was hashed differently by the runner vs the backend, or the branch moved after discovery.
  - **Fix:** Current `origin/master` aligns default prefix hashing and automatically dispatches a refresh scan / refreshes moved branch evidence before patch publication. If a finding still reports stale evidence, run **Scan now** and re-select the decision.
- **Symptom B:** `Verify` or `Approve` returns `Branch moved` (`branch_revision_changed`).
  - **Cause:** New commits (such as merging the workflow install PR) advanced the branch head after initial discovery.
  - **Fix:** Click **Rebind to current revision** on the target, then **Verify**.

## 8. Shared Coding Sandbox Busy (`HTTP 500`)

- **Symptom:** Triggering **Update IaC** fails with `HTTP 500`: `A Terraform coding sandbox is already running. Try again after it completes.`
- **Cause:** The managed EC2 coding worker (`t3.small`) enforces a single active container (`ballast-terraform-sandbox-active`). Dispatching Update IaC across multiple repositories concurrently hits the single-slot lock.
- **Fix:** Wait for the in-progress Update IaC patcher run to finish (or check CloudWatch `/ecs/ballast-platform`), then retry serially.

## 9. Amazon Bedrock `429 Too many requests`

- **Symptom:** Update IaC patch generation fails in Bedrock with `429 Too many requests` (observed on `in.moonshotai.kimi-k3.1` during live monorepo testing).
- **Cause:** Model throughput quota on the selected Bedrock model was exceeded.
- **Fix:** Switch the **IaC patch model** in the Ballast console (**Settings -> AI model settings**) or call `PUT /api/config/models`:
  ```sh
  curl -X PUT http://<app-ip>:8080/api/config/models \
    -H "Authorization: Bearer $BALLAST_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"patcher": "minimax.minimax-m2.5"}'
  ```
  Then retry the Update IaC decision.

## 10. Expired Sessions, Authorizations, and Local AWS Tokens

- **Symptom A (`Sign in to Ballast to continue` or Restore stops after plan):**
  - **Cause:** The UI `ballast_session` cookie expires after **12 hours**, and S3 restore authorization documents (`restore-authorizations/<correlation_id>.json`) expire after **2 hours**. Also, using only a static bearer token without signing in via the UI produces no restore authorization.
  - **Fix:** Sign in again in the browser (`LoginPage`), then re-select **Restore AWS**.
- **Symptom B (`ExpiredTokenException` during local CLI/script steps):**
  - **Cause:** Temporary local AWS SSO credentials expired during long test runs.
  - **Fix:** Refresh your local AWS SSO/STS credentials before running `bootstrap/`, `bootstrap/org/`, or `scripts/inject_drift.py`.

## 11. Other Live Fixes Recorded in Testing

| Error | Cause | Fix |
|---|---|---|
| Verify fails reading an encrypted-state passphrase, or approval refuses `passphrase_secret_ref` | The parameter is not at `/ballast/iac-secrets/<owner>/<repo>/<name>` (lowercase), or it does not exist yet. Each run's session policy denies `ssm:GetParameter` outside its own repository path. | Create a `SecureString` at the per-repository path before Verify and enter that exact path in the binding. |
| `ParamValidation` on `assume-role-with-web-identity` (`file:///dev/stdin`) | AWS CLI v2 cannot reliably read `--cli-input-json file:///dev/stdin` from subprocess pipes. | `runner_credentials.py` now writes a `0600` temp file in a `0700` temp dir (`e838ec7`). |
| Targeted restore `verify` fails on `data.aws_ami` or `complete=false` | `terraform plan -target=...` sets `complete=false`, and unrelated `data.aws_ami` (`most_recent = true`) changed unrelated outputs. | Runner scopes verification to selected instances and allows `complete=false` when selected instances have positive no-op evidence (`68e3037`, `a409077`). |
| OpenTofu `-minimal` fails TLS / certificate checks | `ghcr.io/opentofu/opentofu:*-minimal` is `FROM scratch` and omits `/etc/ssl/certs`. | `docker_exec.py` mounts `/etc/ssl/certs/ca-certificates.crt` and sets `SSL_CERT_FILE` (`b8af6fa`). |
| Extensionless `tfplan` discovery duplicates | CI inference only checked `.tfplan`/`.plan`, missing `out=tfplan`. | `ci_inference.py` now matches extensionless `tfplan` (`fd88439`). |
| PowerShell StackSet error: `Parameter 'HubAccountId' must match pattern [0-9]{12}` | Unquoted commas in `--parameters ParameterKey=...,ParameterValue=...` split arguments in PowerShell. | Quote each `ParameterKey=...,ParameterValue=...` string in PowerShell (`ab274ee`). |
| EC2 `terraform destroy` fails with `OperationNotPermitted` | Test repos like `msp-iac-compute-security` enable `disable_api_termination = true` on `aws_instance.app`. | Disable termination protection via AWS CLI or set `disable_api_termination = false` before destroying. |
