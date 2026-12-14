# Ballast User Guides

Ballast detects configuration drift between your AWS infrastructure and your IaC repository, investigates the cause with read-only AWS and CloudTrail access, and reconciles it through **Restore AWS**, **Update IaC**, or **Defer**. Ballast enforces two human checkpoints: an engineer selects Restore AWS, Update IaC, or Defer per finding in Ballast, and an engineer reviews and merges any generated pull request in GitHub. Ballast has only read-only access to customer AWS accounts; all AWS writes run inside the IaC repository's own GitHub Actions workflows using the repository's own role, and AI agents never receive AWS credentials, GitHub tokens, or state contents.

## Core Guides

| Guide | What it covers |
|---|---|
| [install-platform.md](install-platform.md) | Deploy Ballast from zero: org prerequisites, bootstrap, read-only StackSet, Fargate deploy, login, pause, and teardown |
| [onboard-repository.md](onboard-repository.md) | Discover units, approve bindings, see what Ballast sets automatically, merge caller PRs, verify, scan, decide, and configure IaC repo prerequisites |
| [limitations.md](limitations.md) | Current engine, multi-account, sandbox, Spot, SQLite, Bedrock, expiry, and supply-chain limits |
| [troubleshooting.md](troubleshooting.md) | Live testing errors, root causes, and exact fixes |

## Which Guide Do I Need?

Choose the pattern guide that matches your IaC repository layout:

| Repository pattern | Engine | Guide |
|---|---|---|
| Single Terraform root (`envs/prod`) with one S3 state file | Terraform | [terraform-single-root.md](patterns/terraform-single-root.md) |
| Single Terraform root using multiple Terraform workspaces (`prod`, `staging`) | Terraform | [terraform-workspaces.md](patterns/terraform-workspaces.md) |
| Multiple Terraform roots in one repository (`stacks/orders`, `stacks/payments`), separate PRs per root | Terraform | [terraform-monorepo.md](patterns/terraform-monorepo.md) |
| Terraform state and resources in an AWS Organizations member account | Terraform | [terraform-multi-account.md](patterns/terraform-multi-account.md) |
| Monorepo with roots in different accounts, or one root deploying to hub and member accounts via provider aliases | Terraform | [terraform-multi-account-monorepo.md](patterns/terraform-multi-account-monorepo.md) |
| OpenTofu root (`.tofu` files, `.opentofu-version`, or state/plan encryption) | OpenTofu | [opentofu.md](patterns/opentofu.md) |
| Terragrunt leaf units (`terragrunt.hcl`) with shared `root.hcl` and `dependency` blocks | Terragrunt | [terragrunt.md](patterns/terragrunt.md) |
| Raw AWS CloudFormation template deployed as a stack | CloudFormation | [cloudformation.md](patterns/cloudformation.md) |
| AWS SAM template (`Transform: AWS::Serverless-2016-10-31`) with `samconfig.toml` | SAM | [sam.md](patterns/sam.md) |
| AWS CDK v2 TypeScript/Node.js 20 app (`cdk.json`, `package-lock.json`) | CDK | [cdk.md](patterns/cdk.md) |
| Pulumi TypeScript/Node.js stack with S3 backend (`Pulumi.yaml`) | Pulumi | [pulumi.md](patterns/pulumi.md) |
