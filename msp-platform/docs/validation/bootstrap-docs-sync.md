# Bootstrap trust and docs validation (2026-12-13)

No AWS/GitHub calls or pushes were made. Docker used Terraform 1.10.5 at digest `sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28`.

- `bootstrap/` and `infra/`: `TF_DATA_DIR=/tmp/td terraform init -backend=false -input=false`, `terraform validate`, `terraform fmt -check` passed.
- Bootstrap console with `terraform.tfvars.example`: exactly eight subjects, AWS-MSP plain/ID with `:*`, and the three IaC repositories plain/ID with `ref:refs/heads/main`.
- Backend `uv sync` passed. Full requested pytest command: 1285 passed, 2 skipped, 1 failed in 453.32s. The sole failure expected the removed secret's historical mention in the old adapter proposal. Updated that documentation-scan expectation to the remaining migration note; reran that test: 1 passed in 7.57s. The full suite was not repeated after this assertion-only correction.
- `git diff --check` passed.

External repository workflow contents and live IAM attachments/access were not verified. Deploy workflow still accepts a legacy apply-role secret fallback; current setup documents the supported `AWS_CI_ROLE_ARN` path. The bootstrap role has inline permissions in code, so historical claims of a live AdministratorAccess attachment cannot be established here. Live deployment and engine/account acceptance remain in GOAL.md.
