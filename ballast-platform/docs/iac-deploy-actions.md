# Create and destroy the IaC repositories from GitHub Actions

Each IaC repository has a workflow, `.github/workflows/terraform-deploy.yml`, that runs `terraform plan`, creates
(`apply`) or destroys its infrastructure. It is independent of Ballast: Ballast only scans what these workflows create.

| Repository | Default branch | What you choose when you run it | Terraform root | State key (in the state bucket) |
|---|---|---|---|---|
| `msp-iac-compute-security` | `main` | action | `envs/prod` (`prod.tfvars`) | `msp-iac-compute-security/prod/terraform.tfstate` |
| `msp-iac-edge-platform` | `main` | action, environment `prod` or `staging` | repo root (`<env>.tfvars`, workspace = environment) | `ballast-edge-env/<env>/msp-iac-edge-platform/terraform.tfstate` |
| `msp-iac-microservices-monorepo` | `main` | action, stack `orders` or `payments` | `stacks/<stack>` (`prod.tfvars`) | `msp-iac-microservices/<stack>/terraform.tfstate` |

Safety built into every workflow:
- `plan` is read-only. `apply` and `destroy` run **only from the default branch**.
- `destroy` needs you to type the repository name (the stack name in the monorepo) in `confirm`.
- It plans first and applies that saved plan. A second run for the same environment waits for the first.

## Setup

Follow [Setup from zero](MVP.md#setup-from-zero). Each repository owns its deploy workflow, apply role and state/lock permissions. The sample layout above describes external repositories whose files are outside this checkout and were not verified here.

Set Actions variables `AWS_ROLE_ARN` (repo apply role), `TF_STATE_BUCKET` and optional `AWS_REGION` (default `ap-south-1`). Ballast sets `AWS_CI_PLAN_ROLE_ARN` (hub plan role created by platform deploy) when you approve a binding.

Bootstrap can trust IaC repos through `additional_github_repositories` or `onboarded_github_repositories`, generating both plain and ID forms restricted to main. See `bootstrap/terraform.tfvars.example` for the reported live trust inputs. Prefer repo-owned roles scoped to deployed resources. Bootstrap's platform role has inline permissions in `bootstrap/main.tf`; no AdministratorAccess attachment is defined there.

The hub plan role separately trusts the Ballast repo and every key in `BALLAST_TERRAFORM_REPOSITORIES` with both forms and any suffix for PR/environment runs. Restore apply uses no environment and the same default-branch subject as the repository deploy workflow, reusing its existing apply-role trust.

## Run and connect

Run the repository's plan, inspect it and apply from its default branch. Discover/approve the target in Ballast, merge caller workflows, Verify and scan. Bind the repo apply role for Restore; it needs normal state/lock access. Restore applies only the saved gated plan. Without the binding Restore is unavailable.

Use committed lockfiles and [supply-chain pins](supply-chain-pins.md); do not upgrade providers implicitly. External workflow behavior and live IAM permissions require operator validation.
