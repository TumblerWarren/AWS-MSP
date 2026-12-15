# Platform deployment permissions

The organization StackSet is the administrator-owned permission contract. `TemplateVersion` identifies the installed release; `PermissionsBoundaryArn` identifies its hub-only `ballast-platform-boundary`. The CI role has no AdministratorAccess, and no permission to administer the StackSet or its policies.

## CI role scope

The generated grants cover the Terraform resource types in `infra/*.tf` plus deploy/destroy workflow operations: ECR repository/image management and pushes, ECS deployment, worker EC2 lifecycle, tagged network resources, EFS, CloudWatch Logs, platform Secrets Manager secrets, the operation registry, Terraform state and report artifacts. Resource ARNs use `ballast-*`, `ballast-platform*`, `/ecs/ballast-platform*`, and the hub account/region. The configured existing state bucket is an explicit legacy-name exception. Read-only inventory Describe/List/Get calls may use `*`. The AL2023 SSM parameter is a single public parameter. KMS DescribeKey is read-only; service-mediated grants are limited to EC2/EFS AWS resources. The platform does not create KMS keys.

EC2/EFS/ECS creation requires `aws:RequestTag/Project=ballast-platform`; mutation requires `aws:ResourceTag/Project=ballast-platform`. Tag-on-create permissions and existing VPC/network dependencies are separated. Tag maintenance cannot remove or overwrite Project. Existing untagged resources need administrator migration before CI can manage them. Only the platform's worker subnet, groups and network interfaces can be used for worker launch. Existing default VPC metadata remains readable. Role and repository prefixes are fixed for platform resources; RolePrefix controls member read-only roles.

CI cannot write approvals or restore-authorizations. It can read them and delete them during full teardown; the report bucket policy additionally protects writes and immutable records. It can read/write state and lock files only in the configured backend bucket. Customer IaC writes remain in customer-owned repository roles.

## IAM escalation controls

CreateRole, PutRolePolicy and AttachRolePolicy require `iam:PermissionsBoundary` to match the StackSet boundary. Attachments are limited to AmazonECSTaskExecutionRolePolicy. Every Terraform runtime role (task, execution and worker) sets that boundary. CI may set only this boundary on platform roles and may never remove one. PassRole permits `ballast-*` roles only to `ecs-tasks.amazonaws.com` or `ec2.amazonaws.com`. The AWS ECS service-linked role is the only service-linked creation exception.

Explicit denies protect the CI identity, the StackSet's member roles, hub plan role and boundary. Read-only IAM inspection remains allowed; `iam:SimulatePrincipalPolicy` is allowed only on the CI role itself. No IAM managed-policy creation/version editing is granted, so CI cannot broaden its own generated policies or its boundary.

The admin-owned hub plan role is created only in the hub by the StackSet, has no runtime boundary, and attaches AWS ReadOnlyAccess plus its existing scoped inline permissions. PlanRoleRepositories controls both GitHub subject forms; empty trusts nobody. Explicit denies preserve SSM repository-path isolation, secret-value refusal, object reads limited to state/report prefixes and KMS decrypt only through SSM. It may assume member-plan and state-reader under the organization condition. Platform CI cannot alter this identity. See [ownership transfer](MIGRATION-TO-BALLAST.md#hub-plan-role-ownership-transfer-2026-12-15).

The boundary is a shared maximum for runtime roles, not a grant: effective permissions also require each role's own inline/attached policy. It includes inventory reads used by plan/investigation, named report/state operations, platform secret and image reads, logs, Bedrock invocation, operation coordination, member read-only assumption, SSM passphrase reads with service-constrained KMS decrypt, and CloudFormation drift/preview (never execution). It grants no IAM mutation or customer infrastructure mutation. The CI role does not itself receive these runtime grants.

## Release process

1. When adding a component, update `bootstrap/org/ci-permissions.yaml`. It is JSON-compatible YAML so rendering needs only Python's standard library. Map each new Terraform resource type to the relevant CI statement IDs; update the boundary if a runtime role needs another action. Keep creation, mutation, dependency and tag grants separate.
2. Bump `template_version`. Run `python ballast-platform/scripts/render_ci_permissions.py`, then `--check`. Commit the source and rendered roles.json together. The renderer splits CI grants into managed-policy shards below IAM limits and keeps artifact permissions inline. The generated template uses compact indentation to fit the 51,200-byte StackSet upload limit. Tests reject stale output, unknown Terraform resource types, unbounded roles and IAM size-limit violations.
3. Validate both templates with cfn-lint, Terraform fmt/validate and the backend suite. Have an administrator review new actions, scopes and conditions. Update the existing ballast-organization-roles StackSet and wait for its instances to succeed. Preserve existing-provider/bucket creation flags and parameter values.
4. Run Deploy Platform. Before changing resources, the workflow calls SimulatePrincipalPolicy on the CI role for the release's action/resource/context scenarios. A missing grant or failed simulation stops deployment with `This release needs new permissions: update the ballast-organization-roles StackSet to template <version>`. The workflow supplies the boundary ARN to Terraform. Administrators can migrate existing roles by attaching the boundary before updating their inline policies; do not remove the boundary for deploy or destroy.

Simulation checks identity grants against representative tagged resources; it is not a live deployment or a guarantee about SCPs, resource policies, service quotas or actual tags. Those can still deny a later operation. Simulation is never run against AWS during local validation.

References for the authorization model: [IAM boundary and policy condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) and [EFS actions and tag-on-create conditions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_efs.html).
