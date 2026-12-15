# Ballast organization StackSet

Deploy this single StackSet for installation. It creates three read-only roles in every target account and ballast-ci-terraform (scoped platform permissions), optional GitHub OIDC and optional retained Terraform state bucket only in the hub. The hub must be a member account because StackSets skip management accounts. See the [installation guide](../../docs/guides/install-platform.md) for every parameter and existing-install settings. The Terraform wrapper deploys this same StackSet; it is optional, not another installation step.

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

The StackSet optionally creates OIDC and creates `ballast-ci-terraform`; the StackSet creates `ballast-ci-plan-readonly` in `bootstrap/org/roles.json`, trusting only repositories covered by the StackSet parameter `PlanRoleRepositories` (empty trusts nobody) in plain and ID forms. IaC repos set Actions variables `AWS_CI_PLAN_ROLE_ARN` to this role and `AWS_ROLE_ARN` to their apply role. See [Setup from zero](../../docs/MVP.md#setup-from-zero).

The hub CI policy and runtime boundary are generated from `ci-permissions.yaml`; see [permissions and release updates](../../docs/permissions.md). Use the template version required by the release before running Deploy Platform.
