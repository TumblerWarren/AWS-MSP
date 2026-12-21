# Ballast User Guides

Ballast detects configuration drift between your AWS infrastructure and your IaC GitHub repositories, investigates the cause with read-only AWS and CloudTrail access, and reconciles it through **Restore AWS**, **Update IaC**, or **Defer**. Ballast enforces two human checkpoints: an engineer selects Restore AWS, Update IaC, or Defer in Ballast, and an engineer reviews and merges any generated pull request in GitHub. Ballast has only read-only access to customer AWS accounts; all AWS writes run inside the IaC repository's own GitHub Actions workflows using the repository's own apply role, and AI agents never receive AWS credentials, GitHub tokens, or raw state contents.

## Reading Order (GitHub to AWS End-to-End)

| Order | Guide | What it covers |
|---|---|---|
| 1 | [overview.md](overview.md) | One-page architecture & trust model: GitHub -> OIDC -> AWS roles (hub & member) -> read-only vs repo writes -> two human checkpoints |
| 2 | [install-platform.md](install-platform.md) | Prerequisites, Step 1 AWS (`ballast-organization-roles` StackSet), Step 2 GitHub (repo secrets & variables), Step 3 Deploy (`deploy-platform-infra.yml`, App URL, login, power/cost, teardown) |
| 3 | [onboard-repository.md](onboard-repository.md) | Step 4 Onboard an IaC repo (engine/pattern matrix, repo setup, Discover, binding, caller PR, checklist, Verify, scan, findings, Restore/Update/Defer, PR gate, multi-account, monorepo) |
| 4 | [day-two-operations.md](day-two-operations.md) | Step 5 Day-two operations: session refresh, adding repos & accounts, upgrading (`template_version`), stuck batch recovery, secret handling, Bedrock model switching |
| 5 | [unmanaged-and-out-of-band.md](unmanaged-and-out-of-band.md) | Change source (who made a change), state written outside the pipeline, state ahead of code, unmanaged-resource discovery, Adopt into IaC and its cleanup PR, settings and limits |
| 6 | [limitations.md](limitations.md) | Per-engine limits, StackSet/KMS/6,144-char IAM/2,048-char STS boundaries, runtime limits, session expiry, known gaps, and verification status |
| 7 | [troubleshooting.md](troubleshooting.md) | Live deployment, onboarding, OIDC, KMS, sandbox, Bedrock, and recovery errors with exact fixes |

## Pattern Guides (Choose Your Engine & Layout)

| Repository pattern | Engine | Live status (15 Dec 2026) | Guide |
|---|---|---|---|
| Single Terraform root (`envs/prod`) with one S3 state file | Terraform | Verified live (A–F) | [terraform-single-root.md](patterns/terraform-single-root.md) |
| Single Terraform root using multiple workspaces (`prod`, `staging`) | Terraform | Verified live (A–F) | [terraform-workspaces.md](patterns/terraform-workspaces.md) |
| Multiple Terraform roots in one repo (`stacks/orders`, `stacks/payments`), `pr_group=root` | Terraform | Verified live (A–F) | [terraform-monorepo.md](patterns/terraform-monorepo.md) |
| Terraform state and resources in an AWS Organizations member account | Terraform | Verified live (A–F) | [terraform-multi-account.md](patterns/terraform-multi-account.md) |
| Monorepo with roots in different accounts, or `provider_roles` aliases | Terraform | Verified live (A–F) | [terraform-multi-account-monorepo.md](patterns/terraform-multi-account-monorepo.md) |
| OpenTofu root (`.tofu` files, `.opentofu-version`, state/plan encryption) | OpenTofu | Verified live (A–F) | [opentofu.md](patterns/opentofu.md) |
| Terragrunt leaf units (`terragrunt.hcl`) with `root.hcl` and `dependency` blocks | Terragrunt | Verified live (A–F) | [terragrunt.md](patterns/terragrunt.md) |
| Raw AWS CloudFormation template deployed as a stack | CloudFormation | Verified live (Restore, Defer; Update IaC refused `409`) | [cloudformation.md](patterns/cloudformation.md) |
| AWS SAM template (`Transform: AWS::Serverless-2016-10-31`) with `samconfig.toml` | SAM | Verified live (Restore, Defer; Update IaC refused `409`) | [sam.md](patterns/sam.md) |
| AWS CDK v2 TypeScript/Node.js 20 app (`cdk.json`, `package-lock.json`) | CDK | Verified live (Restore, Defer; Update IaC refused `409`) | [cdk.md](patterns/cdk.md) |
| Pulumi TypeScript/Node.js stack with S3 DIY backend (`Pulumi.yaml`) | Pulumi | Partial / dropped by decision (not verified end-to-end) | [pulumi.md](patterns/pulumi.md) |
