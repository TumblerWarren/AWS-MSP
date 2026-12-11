# MSP organization setup

This directory is a standalone Terraform root. It creates IAM roles only; there are no running workloads or paid resources. Use one region per organization because IAM roles are global.

## Administrator steps (Organizations)

1. In the AWS Organizations management account, enable all features and CloudFormation StackSets trusted access. In the CloudFormation console choose StackSets and enable trusted access. For a delegated administrator, register that account for CloudFormation StackSets first and use `call_as = "DELEGATED_ADMIN"` below. Service-managed StackSets do not deploy into the management account: use the per-account template there if needed.
2. Authenticate Terraform to the management or registered delegated administrator account. Create `terraform.tfvars` in this directory:

   ```hcl
   hub_account_id    = "111111111111"
   organization_id  = "o-example12345"
   ou_ids           = ["ou-abcd-12345678"]
   state_account_ids = ["222222222222"]
   region           = "ap-south-1"
   # call_as = "DELEGATED_ADMIN"
   # Restrict these further when state naming is known:
   state_bucket_names = ["company-tfstate-*"]
   lock_table_names   = ["terraform-locks"]
   ```

   State accounts must be under the selected OUs. Root IDs can also target the entire organization. Existing MSP role names must be removed or imported into CloudFormation before deployment; CloudFormation will not adopt them.
3. Run `terraform init`, `terraform plan`, then `terraform apply`. Keep this Terraform state for teardown. Wait for both member and state StackSet operations to succeed. New OU member accounts get member roles automatically. Add newly designated state accounts to `state_account_ids` and apply again. Do not change an existing account between the two target groups in one apply: first remove its instance, apply, then add it to the other group and apply.
4. In the hub's `bootstrap/` Terraform root, set `enable_multi_account = true`, `organization_id` to the same organization, and `role_prefix` if customized, then apply. Both sides of STS trust are required. Organization trust admits only the named hub roles for member roles; state roles additionally admit the matching member role names within that organization.
5. Set backend `MSP_HUB_ACCOUNT_ID`, `MSP_ROLE_PREFIX` and `MSP_ORGANIZATION_ID`, restart MSP, and run Verify on bound targets. Prerequisites reports each referenced account and role. Apply-role access remains unknown until an apply uses it; Verify never obtains mutation credentials.

`PermissionsBoundaryArn` must exist in each destination account when used. Without it, `member-apply` gets no IAM write permissions, so Restore AWS can't change IAM roles or instance profiles in member accounts. With it, `member-apply` can create or change only roles that carry that boundary, can pass roles only to EC2, ECS tasks and RDS, and can never change MSP's own roles. Account-specific boundaries can be supplied by extending per-account instance overrides. SCPs, KMS key policies, resource policies and explicit denies still apply. State KMS permissions are limited to S3 in the chosen deployment region; deploy the state-account template in the bucket region. A state account with buckets in several regions needs its KMS ViaService condition extended deliberately.

## Read-only access only

If each IaC repository's own pipeline roles run the plans and applies, MSP needs only one role in each account: the read-only investigator the MSP backend assumes. Set `read_only_only = true` in `terraform.tfvars` (or `RoleSet=readonly` for the CloudFormation template). The StackSet then deploys only `<prefix>member-investigator`: AWS `ReadOnlyAccess` plus CloudTrail read, with secrets, parameters, KMS decrypt and S3 object reads denied, trusting only the MSP backend role (`HubBackendRoleName`, default `msp-platform-task-role`) and, when `organization_id` is set, only principals in that organization. `state_account_ids` and `state_bucket_names` are not needed in this mode. For per-account setup links set `MSP_ROLE_SET=readonly` on the backend. Switching an existing deployment from `all` to `readonly` and applying removes the plan, apply and state roles.

## Without Organizations

Enable hub `enable_multi_account` without `organization_id`. Configure backend `MSP_HUB_ACCOUNT_ID` and `MSP_DRIFT_REPORT_BUCKET`. Sign into each destination account and click **Set up AWS account roles** in MSP Prerequisites or the binding form. Confirm the console account ID (the URL cannot switch or enforce the logged-in account), state-account flag, bucket names, lock tables and optional boundary; acknowledge named IAM creation and create the stack. Hub-role ARNs are explicit without Organizations; member-to-state chaining is deliberately unavailable without organization trust, so use the hub session for state-role assumption.

The authenticated `GET /api/onboarding/account-setup?account_id=...&region=...&is_state_account=true` endpoint returns a quick-create URL; `redirect=true` opens it. The backend uploads the shipped template to `drift-reports/bootstrap/roles-<sha256>.json` in the existing private reports bucket and presigns GetObject for one hour. This uses the backend reports read rights and the narrow `PublishAccountSetupTemplate` write grant (apply `infra/` before using the endpoint), requires no public bucket or target-account bucket-policy grant, and expires naturally. Links must be generated again after expiry. A template URL is a bearer read capability for the non-secret template only. Account ID is shown by MSP; CloudFormation quick-create has no destination-account parameter. The binding-form link defaults to creating state roles too, and the administrator may turn that off.

## Permissions and teardown

Plan attaches AWS ReadOnlyAccess. Member apply mirrors the hub's `SandboxAndPlatformInfraResources` service-management scope (including EC2/RDS/ECR/ECS/Logs service wildcards and explicit IAM/Secrets Manager actions); no AdministratorAccess or literal `Action: "*"` is granted. Member apply also receives the same account-scoped state writes as the state writer, so a target with state in its own member account can apply without chaining to a separate state role. Hub-specific reports, approval records and platform registry permissions stay on hub roles. State reader has only read access; writer adds state writes and deletes only `*.tflock`, plus lock-table writes. Bucket access is always constrained by `aws:ResourceAccount`. `state_bucket_names` is required for state accounts and may not be `*`; list exact names or prefixes such as `company-tfstate-*`. The state reader and writer trust both the hub roles and `member-plan` / `member-apply` in the organization, because a runner that switched into a member account reads that account's state through the same chain.

Run `terraform destroy` **here before disabling StackSets trusted access or deleting the hub**. Terraform deletes state instances, member instances (with `retain_stack = false`) and then the StackSet. It deletes the IAM roles and their inline policies; it retains no stacks and no resources. Auto deployment also removes stacks when accounts leave targeted OUs. If AWS reports an operation in progress, wait for that operation then retry destroy. Never remove the module or its Terraform state before destroying it. Do not manually detach state from Terraform to bypass deletion. Per-account quick-create installations are removed by deleting `msp-account-roles` in CloudFormation. Remove the opt-in hub policies by setting `enable_multi_account = false` and applying the hub root. The presigned template objects are under the existing reports prefix and follow that bucket's lifecycle/full teardown, with no separate hosting infrastructure to pay for.

Hub CI role names remain `msp-ci-plan-readonly` and `msp-ci-apply`, as created by the existing hub bootstrap. `RolePrefix` changes member and state role names. The template targets the commercial AWS partition (matching MSP); joined ARN lists use `arn:aws` delimiters.
