# Create and destroy the IaC repositories from GitHub Actions

Each IaC repository has a workflow, `.github/workflows/terraform-deploy.yml`, that runs `terraform plan`, creates
(`apply`) or destroys its infrastructure. It is independent of MSP: MSP only scans what these workflows create.

| Repository | Default branch | What you choose when you run it | Terraform root | State key (in the state bucket) |
|---|---|---|---|---|
| `msp-iac-compute-security` | `main` | action | `envs/prod` (`prod.tfvars`) | `msp-iac-compute-security/prod/terraform.tfstate` |
| `msp-iac-edge-platform` | `main` | action, environment `prod` or `staging` | repo root (`<env>.tfvars`, workspace = environment) | `msp-edge-env/<env>/msp-iac-edge-platform/terraform.tfstate` |
| `msp-iac-microservices-monorepo` | `main` | action, stack `orders` or `payments` | `stacks/<stack>` (`prod.tfvars`) | `msp-iac-microservices/<stack>/terraform.tfstate` |

Safety built into every workflow:
- `plan` is read-only. `apply` and `destroy` run **only from the default branch**.
- `destroy` needs you to type the repository name (the stack name in the monorepo) in `confirm`.
- It plans first and applies that saved plan. A second run for the same environment waits for the first.

## One-time setup (you do this; about 10 minutes)

All commands assume account `135443845882`, region `ap-south-1` and the state bucket `msp-sandbox-tfstate-135443845882`.
The GitHub OIDC provider already exists in the account, so nothing is needed there. The workflow is already on `main`
in all three repositories.

**What exists today (read-only check of the account):** the role `msp-ci-terraform` has `AdministratorAccess`, so its
permissions already cover these repositories. Its **trust policy** lists only the MSP repository
(`repo:TumblerWarren/AWS-MSP:*`), so the three IaC repositories can't assume it yet. The state bucket has no bucket
policy, so IAM permissions alone grant access. Pick one:

**Option A (recommended): a narrower role just for these repositories.** Least privilege; nothing admin.

```powershell
aws iam create-policy --policy-name msp-iac-deploy --policy-document file://msp-platform/docs/iac-deploy/permissions-policy.json
aws iam create-role --role-name msp-iac-deploy --assume-role-policy-document file://msp-platform/docs/iac-deploy/trust-policy.json
aws iam attach-role-policy --role-name msp-iac-deploy --policy-arn arn:aws:iam::135443845882:policy/msp-iac-deploy
```

- The trust policy ([trust-policy.json](iac-deploy/trust-policy.json)) lets only the default branch of each repository
  assume the role (`ref:refs/heads/main`). A run from another branch gets no AWS access, so `plan` also has to run
  from `main`. For plans from pull-request branches, add a second, read-only role.
- The permissions ([permissions-policy.json](iac-deploy/permissions-policy.json)) cover what these repositories create
  today: EC2 and VPC, security groups, IAM roles and policies named `msp-*`, S3 buckets `msp-sec-app-*` and
  `msp-edge-*`, CloudWatch, SNS, SQS and DynamoDB in `ap-south-1`, and read/write on these repositories' state objects
  only. It can't change the state bucket, MSP's own roles (`msp-ci-*`, `msp-platform-*`, `msp-investigator-*`) or itself.
  Add statements if a repository starts using another service.
- Role ARN to use: `arn:aws:iam::135443845882:role/msp-iac-deploy`.

**Option B (fastest): add the three repositories to the trust policy of `msp-ci-terraform`.** No new policy. Use
[trust-policy-existing-msp-ci-terraform.json](iac-deploy/trust-policy-existing-msp-ci-terraform.json):

```powershell
aws iam update-assume-role-policy --role-name msp-ci-terraform --policy-document file://msp-platform/docs/iac-deploy/trust-policy-existing-msp-ci-terraform.json
```

- Role ARN to use: `arn:aws:iam::135443845882:role/msp-ci-terraform`. These workflows would then run as
  administrator.
- `bootstrap/` owns this role in Terraform. The next `terraform apply` there resets the trust unless you also set
  `additional_github_repositories` (the three `TumblerWarren/msp-iac-*` names) in the bootstrap variables.

**Then set these repository variables in each of the three repositories** (Settings → Secrets and variables → Actions →
Variables; they are identifiers, not secrets):

| Variable | Value |
|---|---|
| `AWS_ROLE_ARN` | the role ARN from Option A or B |
| `TF_STATE_BUCKET` | `msp-sandbox-tfstate-135443845882` |
| `AWS_REGION` (optional) | `ap-south-1` |
## Run it

GitHub → the repository → Actions → **Terraform deploy** → Run workflow:

1. Run `plan` first and read the output.
2. Run `apply` to create the infrastructure.
3. Run `destroy` with `confirm` set to the repository name (or the stack name) to remove it.

To use it from the command line: `gh workflow run terraform-deploy.yml -f action=apply` (edge:
`-f environment=prod`; monorepo: `-f stack=orders`; destroy adds `-f confirm=<name>`).

## Then connect MSP

After `apply`, onboard the repository in MSP (Repositories → Discover → Approve → Verify). MSP needs existing resources
in the state to verify a target, so create first, then onboard. To test drift, change something by hand (each repo has
`scripts/inject_drift.py`), then run a scan in MSP.

## Notes

- Costs: the compute stack creates an EC2 instance and a VPC. Destroy it when you're done.
- The workflows pin Terraform 1.10.5 and use the providers' latest allowed versions (no lock file is committed).
  An update of the AWS provider can show up as a plan difference; that is also the case for MSP's scans.
- The edge repository uses registry modules (`terraform-aws-modules/s3-bucket` and `sqs`); the runner downloads them.
- The IAM policy was checked with IAM Access Analyzer (no errors or warnings). It has not been used for a real
  apply yet. If an apply is denied, CloudTrail shows the missing action; add it to the policy.

## Restore AWS

Bind the same apply role your repository's own pipeline already uses. MSP dispatches `msp-restore.yml` in that repository; its apply job assumes the role directly and applies only the saved gated plan after the engineer's repository decision. Backend state access uses that same session. MSP never assumes the role or changes AWS directly. Without this binding Restore is unavailable; Update IaC opens a branch and PR with the MSP policy check.
