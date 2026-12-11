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

**Your account values** (read from AWS): the MSP backend runs as `arn:aws:iam::135443845882:role/msp-platform-task-role`
in account `135443845882`, a member of organization `o-g1ewf4fzkl` whose **management account is `685900399250`**.
Service-managed StackSets must therefore be created from `685900399250`. The task role in `135443845882` already
has permission to assume `arn:aws:iam::*:role/msp-member-investigator`, so nothing changes on the MSP side.

[readonly-role.json](readonly-role.json) is a small standalone template (one role, about 2.8 KB) that you can review and
deploy anywhere: the same `msp-member-investigator` role that the StackSet creates in `RoleSet=readonly` mode. Its
role is `ReadOnlyAccess` plus CloudTrail read, with secrets, parameters, KMS decrypt and S3 object reads denied, and
it trusts only `msp-platform-task-role` in the MSP account (and only principals in your organization when
`OrganizationId` is set).

**To every account in the organization (StackSet, run in `685900399250`):**

```powershell
# once: allow StackSets to deploy across the organization
aws cloudformation activate-organizations-access --region ap-south-1
# the root ID is r-xxxx (aws organizations list-roots); use an OU ID to limit it
aws cloudformation create-stack-set --region ap-south-1 --stack-set-name msp-readonly `
  --template-body file://msp-platform/bootstrap/org/readonly-role.json --capabilities CAPABILITY_NAMED_IAM `
  --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false `
  --parameters ParameterKey=HubAccountId,ParameterValue=135443845882 `
               ParameterKey=OrganizationId,ParameterValue=o-g1ewf4fzkl
aws cloudformation create-stack-instances --region ap-south-1 --stack-set-name msp-readonly `
  --deployment-targets OrganizationalUnitIds=<root-or-ou-id> --regions ap-south-1
```

New accounts in those OUs get the role automatically. The management account itself is not covered by a
service-managed StackSet; deploy the template there with the single-account command below if you need it.

**To one account (run signed in to that account):**

```powershell
aws cloudformation create-stack --region ap-south-1 --stack-name msp-readonly `
  --template-body file://msp-platform/bootstrap/org/readonly-role.json --capabilities CAPABILITY_NAMED_IAM `
  --parameters ParameterKey=HubAccountId,ParameterValue=135443845882 ParameterKey=OrganizationId,ParameterValue=o-g1ewf4fzkl
```

**Create it in the MSP account too (`135443845882`).** MSP investigates through `msp-member-investigator` in every
account, including the one it runs in; it no longer uses `msp-investigator-readonly`. Until the role exists there, an
investigation fails with "Account 135443845882 has no msp-member-investigator role MSP can assume".

**Removal:** `aws cloudformation delete-stack-instances` then `delete-stack-set` for the StackSet, or `delete-stack` for a
single account.

**Terraform alternative:** `read_only_only = true` in this module deploys the same role through the full StackSet template.
Its variables are `hub_account_id`, `organization_id`, `ou_ids` and `region`.

With the module, `read_only_only = true` also removes the plan, apply and state roles when you switch an existing deployment from `all` to `readonly`; `state_account_ids` and `state_bucket_names` aren't needed in this mode. For per-account setup links set `MSP_ROLE_SET=readonly` on the backend.

## Without Organizations

Enable hub `enable_multi_account` without `organization_id`. Configure backend `MSP_HUB_ACCOUNT_ID` and `MSP_DRIFT_REPORT_BUCKET`. Sign into each destination account and click **Set up AWS account roles** in MSP Prerequisites or the binding form. Confirm the console account ID (the URL cannot switch or enforce the logged-in account), state-account flag, bucket names, lock tables and optional boundary; acknowledge named IAM creation and create the stack. Hub-role ARNs are explicit without Organizations; member-to-state chaining is deliberately unavailable without organization trust, so use the hub session for state-role assumption.

The authenticated `GET /api/onboarding/account-setup?account_id=...&region=...&is_state_account=true` endpoint returns a quick-create URL; `redirect=true` opens it. The backend uploads the shipped template to `drift-reports/bootstrap/roles-<sha256>.json` in the existing private reports bucket and presigns GetObject for one hour. This uses the backend reports read rights and the narrow `PublishAccountSetupTemplate` write grant (apply `infra/` before using the endpoint), requires no public bucket or target-account bucket-policy grant, and expires naturally. Links must be generated again after expiry. A template URL is a bearer read capability for the non-secret template only. Account ID is shown by MSP; CloudFormation quick-create has no destination-account parameter. The binding-form link defaults to creating state roles too, and the administrator may turn that off.

## Permissions and teardown

Plan attaches AWS ReadOnlyAccess. Member apply mirrors the hub's `SandboxAndPlatformInfraResources` service-management scope (including EC2/RDS/ECR/ECS/Logs service wildcards and explicit IAM/Secrets Manager actions); no AdministratorAccess or literal `Action: "*"` is granted. Member apply also receives the same account-scoped state writes as the state writer, so a target with state in its own member account can apply without chaining to a separate state role. Hub-specific reports, approval records and platform registry permissions stay on hub roles. State reader has only read access; writer adds state writes and deletes only `*.tflock`, plus lock-table writes. Bucket access is always constrained by `aws:ResourceAccount`. `state_bucket_names` is required for state accounts and may not be `*`; list exact names or prefixes such as `company-tfstate-*`. The state reader and writer trust both the hub roles and `member-plan` / `member-apply` in the organization, because a runner that switched into a member account reads that account's state through the same chain.

Run `terraform destroy` **here before disabling StackSets trusted access or deleting the hub**. Terraform deletes state instances, member instances (with `retain_stack = false`) and then the StackSet. It deletes the IAM roles and their inline policies; it retains no stacks and no resources. Auto deployment also removes stacks when accounts leave targeted OUs. If AWS reports an operation in progress, wait for that operation then retry destroy. Never remove the module or its Terraform state before destroying it. Do not manually detach state from Terraform to bypass deletion. Per-account quick-create installations are removed by deleting `msp-account-roles` in CloudFormation. Remove the opt-in hub policies by setting `enable_multi_account = false` and applying the hub root. The presigned template objects are under the existing reports prefix and follow that bucket's lifecycle/full teardown, with no separate hosting infrastructure to pay for.

Hub CI role names remain `msp-ci-plan-readonly` and `msp-ci-apply`, as created by the existing hub bootstrap. `RolePrefix` changes member and state role names. The template targets the commercial AWS partition (matching MSP); joined ARN lists use `arn:aws` delimiters.
