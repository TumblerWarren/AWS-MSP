# Organization-wide read-only roles

Ballast never changes AWS directly and owns no customer write role. One service-managed StackSet deploys exactly three roles to every member account: `<prefix>member-plan`, `<prefix>state-reader` and `<prefix>member-investigator`. Target the organization root (for example `r-vfyq`) so auto-deployment covers future accounts. No per-account inputs are needed.

Member-plan uses AWS ReadOnlyAccess and may assume only state-reader for state access. It trusts the hub `ballast-ci-plan-readonly` role with organization and principal-ARN conditions. Member-investigator trusts only the hub backend role, uses ReadOnlyAccess and CloudTrail read, and explicitly denies secrets, parameters, KMS decrypt and S3 object reads.

The Terraform module accepts `hub_account_id`, `organization_id`, `target_ids`, `region`, `call_as`, `role_prefix`, `hub_backend_role_name`, `state_kms_key_arns` and `state_bucket_prefix`. Set `target_ids = ["r-vfyq"]` for the entire organization. `call_as` is SELF or DELEGATED_ADMIN. Auto-deployment is enabled with retain_stacks_on_account_removal=false.

Service-managed StackSets skip the organization management account. If Ballast needs roles there, create them manually from the same template (there is no second template):

```sh
aws cloudformation create-stack --stack-name ballast-account-roles --template-body file://roles.json --capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=HubAccountId,ParameterValue=111111111111 ParameterKey=OrganizationId,ParameterValue=o-exampleorgid
```

CLI alternative to Terraform, from this directory in the management account (substitute your IDs):

```sh
aws cloudformation activate-organizations-access
aws cloudformation create-stack-set --stack-set-name ballast-organization-roles --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false --template-body file://roles.json --capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=HubAccountId,ParameterValue=111111111111 ParameterKey=OrganizationId,ParameterValue=o-exampleorgid
aws cloudformation create-stack-instances --stack-set-name ballast-organization-roles --deployment-targets OrganizationalUnitIds=r-vfyq --regions ap-south-1
```

In **PowerShell** a bare comma makes an array, so each `ParameterKey=...,ParameterValue=...` argument must be quoted, or the CLI reports `Parameter 'HubAccountId' must match pattern [0-9]{12}`:

```powershell
aws cloudformation activate-organizations-access
aws cloudformation create-stack-set --region ap-south-1 --stack-set-name ballast-organization-roles --permission-model SERVICE_MANAGED --auto-deployment "Enabled=true,RetainStacksOnAccountRemoval=false" --template-body file://roles.json --capabilities CAPABILITY_NAMED_IAM --parameters "ParameterKey=HubAccountId,ParameterValue=135443845882" "ParameterKey=OrganizationId,ParameterValue=o-g1ewf4fzkl"
aws cloudformation create-stack-instances --region ap-south-1 --stack-set-name ballast-organization-roles --deployment-targets "OrganizationalUnitIds=r-vfyq" --regions ap-south-1
```

(`135443845882` is the account Ballast runs in and `o-g1ewf4fzkl` the organization ID.)
For delegated administration add `--call-as DELEGATED_ADMIN` to StackSet commands. Review the operation result before onboarding. Remove the instances before the StackSet; wait for each operation to succeed:

```sh
aws cloudformation update-stack-set --stack-set-name ballast-organization-roles --use-previous-template --auto-deployment Enabled=false,RetainStacksOnAccountRemoval=false --capabilities CAPABILITY_NAMED_IAM
aws cloudformation delete-stack-instances --stack-set-name ballast-organization-roles --deployment-targets OrganizationalUnitIds=r-vfyq --regions ap-south-1 --no-retain-stacks
aws cloudformation delete-stack-set --stack-set-name ballast-organization-roles
aws cloudformation delete-stack --stack-name ballast-account-roles
```

The last command applies only to the manually installed management-account stack. With Terraform, destroy the module instead after disabling auto-deployment. Backend per-account quick-create links use the same roles.json template for the management-account exception; use the organization StackSet for member accounts.

## State access and bucket prefix

State-reader reads any `*.tfstate` object in any bucket of its own account by default, and can list buckets and read their location. State files can contain secrets: this broad object scope is the cost of avoiding per-account bucket inputs. It cannot write, read lock files or access DynamoDB. Plans run with `-lock=false`.

Set `StateBucketPrefix` (Terraform `state_bucket_prefix`) to `tf-state` to limit access to `*.tfstate` objects in buckets whose names start with `tf-state`. Empty means every bucket in the account. A prefix must match all state buckets you use. Changing it means updating the StackSet parameter, for example add `ParameterKey=StateBucketPrefix,ParameterValue=tf-state` to create/update commands. Cross-account state bindings default to this state-reader role; engineers may override `state_role_arn` with another read-only identity.

## Encrypted state

SSE-S3 and default AWS-managed S3 encryption need no KMS setting. For a customer-managed key:

1. Put its ARN in `StateKmsKeyArns` (Terraform `state_kms_key_arns`), then update the StackSet and its instances. CLI parameter example: `'ParameterKey=StateKmsKeyArns,ParameterValue="arn1,arn2"'`. Supply real key ARNs. KMS decrypt/describe are granted only on these keys and only through `s3.*.amazonaws.com`.
2. The key's own policy must allow the role. If the key policy does not already enable IAM policies for the account root, add a statement like this (substitute account and prefix):

```json
{
  "Sid": "AllowStateReader",
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::111111111111:role/ballast-state-reader"},
  "Action": ["kms:Decrypt", "kms:DescribeKey"],
  "Resource": "*",
  "Condition": {"StringLike": {"kms:ViaService": "s3.*.amazonaws.com"}}
}
```

## Hub prerequisite

Bootstrap creates OIDC and `ballast-ci-terraform`; platform deploy creates `ballast-ci-plan-readonly` in `infra/ci_plan_role.tf`, trusting the Ballast repo and every key in `BALLAST_TERRAFORM_REPOSITORIES` in plain and ID forms. IaC repos set Actions variables `AWS_CI_PLAN_ROLE_ARN` to this role and `AWS_ROLE_ARN` to their apply role. See [Setup from zero](../../docs/MVP.md#setup-from-zero).
