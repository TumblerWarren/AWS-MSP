"""Canonical AWS resource type taxonomy and engine-to-canonical mappings (stdlib-only)."""

from __future__ import annotations

from typing import Iterable

# Exact mapping from Terraform AWS / AWSCC resource types to canonical CloudFormation/Cloud Control types.
CANONICAL_TYPE_BY_TERRAFORM: dict[str, str] = {
    # Protected relational, document, graph, analytical, and in-memory databases
    "aws_db_instance": "AWS::RDS::DBInstance",
    "awscc_rds_db_instance": "AWS::RDS::DBInstance",
    "aws_rds_cluster": "AWS::RDS::DBCluster",
    "awscc_rds_db_cluster": "AWS::RDS::DBCluster",
    "aws_rds_cluster_instance": "AWS::RDS::DBInstance",
    "aws_rds_global_cluster": "AWS::RDS::GlobalCluster",
    "awscc_rds_global_cluster": "AWS::RDS::GlobalCluster",
    "aws_db_subnet_group": "AWS::RDS::DBSubnetGroup",
    "awscc_rds_db_subnet_group": "AWS::RDS::DBSubnetGroup",
    "aws_docdb_cluster": "AWS::DocDB::DBCluster",
    "awscc_docdb_db_cluster": "AWS::DocDB::DBCluster",
    "aws_docdb_cluster_instance": "AWS::DocDB::DBInstance",
    "awscc_docdb_db_instance": "AWS::DocDB::DBInstance",
    "aws_docdb_subnet_group": "AWS::DocDB::DBSubnetGroup",
    "aws_neptune_cluster": "AWS::Neptune::DBCluster",
    "awscc_neptune_db_cluster": "AWS::Neptune::DBCluster",
    "aws_neptune_cluster_instance": "AWS::Neptune::DBInstance",
    "awscc_neptune_db_instance": "AWS::Neptune::DBInstance",
    "aws_neptune_subnet_group": "AWS::Neptune::DBSubnetGroup",
    "aws_redshift_cluster": "AWS::Redshift::Cluster",
    "awscc_redshift_cluster": "AWS::Redshift::Cluster",
    "aws_redshiftserverless_namespace": "AWS::RedshiftServerless::Namespace",
    "awscc_redshiftserverless_namespace": "AWS::RedshiftServerless::Namespace",
    "aws_redshiftserverless_workgroup": "AWS::RedshiftServerless::Workgroup",
    "awscc_redshiftserverless_workgroup": "AWS::RedshiftServerless::Workgroup",
    "aws_dynamodb_table": "AWS::DynamoDB::Table",
    "awscc_dynamodb_table": "AWS::DynamoDB::Table",
    "awscc_dynamodb_global_table": "AWS::DynamoDB::GlobalTable",
    "aws_memorydb_cluster": "AWS::MemoryDB::Cluster",
    "awscc_memorydb_cluster": "AWS::MemoryDB::Cluster",
    # Protected search, streaming, containers, and Kubernetes control planes
    "aws_opensearch_domain": "AWS::OpenSearchService::Domain",
    "awscc_opensearchservice_domain": "AWS::OpenSearchService::Domain",
    "aws_opensearchserverless_collection": "AWS::OpenSearchServerless::Collection",
    "awscc_opensearchserverless_collection": "AWS::OpenSearchServerless::Collection",
    "aws_elasticsearch_domain": "AWS::Elasticsearch::Domain",
    "aws_msk_cluster": "AWS::MSK::Cluster",
    "awscc_msk_cluster": "AWS::MSK::Cluster",
    "aws_msk_serverless_cluster": "AWS::MSK::ServerlessCluster",
    "awscc_msk_serverless_cluster": "AWS::MSK::ServerlessCluster",
    "aws_ecr_repository": "AWS::ECR::Repository",
    "awscc_ecr_repository": "AWS::ECR::Repository",
    "aws_eks_cluster": "AWS::EKS::Cluster",
    "awscc_eks_cluster": "AWS::EKS::Cluster",
    # Protected storage, backup, encryption keys, secrets, DNS zones, and core VPC
    "aws_s3_bucket": "AWS::S3::Bucket",
    "awscc_s3_bucket": "AWS::S3::Bucket",
    "aws_s3_directory_bucket": "AWS::S3Express::DirectoryBucket",
    "awscc_s3express_directory_bucket": "AWS::S3Express::DirectoryBucket",
    "aws_glacier_vault": "AWS::Glacier::Vault",
    "aws_ebs_volume": "AWS::EC2::Volume",
    "awscc_ec2_volume": "AWS::EC2::Volume",
    "aws_efs_file_system": "AWS::EFS::FileSystem",
    "awscc_efs_file_system": "AWS::EFS::FileSystem",
    "aws_backup_vault": "AWS::Backup::BackupVault",
    "awscc_backup_backup_vault": "AWS::Backup::BackupVault",
    "aws_kms_key": "AWS::KMS::Key",
    "awscc_kms_key": "AWS::KMS::Key",
    "aws_secretsmanager_secret": "AWS::SecretsManager::Secret",
    "awscc_secretsmanager_secret": "AWS::SecretsManager::Secret",
    "aws_cognito_user_pool": "AWS::Cognito::UserPool",
    "awscc_cognito_user_pool": "AWS::Cognito::UserPool",
    "aws_route53_zone": "AWS::Route53::HostedZone",
    "awscc_route53_hosted_zone": "AWS::Route53::HostedZone",
    "aws_vpc": "AWS::EC2::VPC",
    "awscc_ec2_vpc": "AWS::EC2::VPC",
    "aws_subnet": "AWS::EC2::Subnet",
    "awscc_ec2_subnet": "AWS::EC2::Subnet",
    # ElastiCache & FSx common types (also covered by prefixes)
    "aws_elasticache_cluster": "AWS::ElastiCache::CacheCluster",
    "aws_elasticache_replication_group": "AWS::ElastiCache::ReplicationGroup",
    "awscc_elasticache_replication_group": "AWS::ElastiCache::ReplicationGroup",
    "aws_elasticache_subnet_group": "AWS::ElastiCache::SubnetGroup",
    "aws_elasticache_parameter_group": "AWS::ElastiCache::ParameterGroup",
    "aws_elasticache_serverless_cache": "AWS::ElastiCache::ServerlessCache",
    "awscc_elasticache_serverless_cache": "AWS::ElastiCache::ServerlessCache",
    "aws_fsx_lustre_file_system": "AWS::FSx::FileSystem",
    "aws_fsx_ontap_file_system": "AWS::FSx::FileSystem",
    "aws_fsx_openzfs_file_system": "AWS::FSx::FileSystem",
    "aws_fsx_windows_file_system": "AWS::FSx::FileSystem",
    "awscc_fsx_file_system": "AWS::FSx::FileSystem",
    # Immutable revision types
    "aws_ecs_task_definition": "AWS::ECS::TaskDefinition",
    "awscc_ecs_task_definition": "AWS::ECS::TaskDefinition",
    "aws_launch_template": "AWS::EC2::LaunchTemplate",
    "awscc_ec2_launch_template": "AWS::EC2::LaunchTemplate",
    "aws_vpc_security_group_ingress_rule": "AWS::EC2::SecurityGroupIngress",
    "awscc_ec2_security_group_ingress": "AWS::EC2::SecurityGroupIngress",
    "aws_vpc_security_group_egress_rule": "AWS::EC2::SecurityGroupEgress",
    "awscc_ec2_security_group_egress": "AWS::EC2::SecurityGroupEgress",
    # Compute, networking, IAM, S3 sub-resources, and common AWS services
    "aws_instance": "AWS::EC2::Instance",
    "awscc_ec2_instance": "AWS::EC2::Instance",
    "aws_security_group": "AWS::EC2::SecurityGroup",
    "awscc_ec2_security_group": "AWS::EC2::SecurityGroup",
    "aws_security_group_rule": "AWS::EC2::SecurityGroupRule",
    "aws_volume_attachment": "AWS::EC2::VolumeAttachment",
    "aws_internet_gateway": "AWS::EC2::InternetGateway",
    "awscc_ec2_internet_gateway": "AWS::EC2::InternetGateway",
    "aws_nat_gateway": "AWS::EC2::NatGateway",
    "awscc_ec2_nat_gateway": "AWS::EC2::NatGateway",
    "aws_route_table": "AWS::EC2::RouteTable",
    "awscc_ec2_route_table": "AWS::EC2::RouteTable",
    "aws_route": "AWS::EC2::Route",
    "aws_eip": "AWS::EC2::EIP",
    "awscc_ec2_eip": "AWS::EC2::EIP",
    "aws_iam_role": "AWS::IAM::Role",
    "awscc_iam_role": "AWS::IAM::Role",
    "aws_iam_policy": "AWS::IAM::Policy",
    "awscc_iam_policy": "AWS::IAM::Policy",
    "aws_iam_managed_policy": "AWS::IAM::ManagedPolicy",
    "awscc_iam_managed_policy": "AWS::IAM::ManagedPolicy",
    "aws_iam_role_policy": "AWS::IAM::RolePolicy",
    "aws_iam_role_policy_attachment": "AWS::IAM::RolePolicyAttachment",
    "aws_iam_user": "AWS::IAM::User",
    "awscc_iam_user": "AWS::IAM::User",
    "aws_iam_group": "AWS::IAM::Group",
    "awscc_iam_group": "AWS::IAM::Group",
    "aws_iam_instance_profile": "AWS::IAM::InstanceProfile",
    "awscc_iam_instance_profile": "AWS::IAM::InstanceProfile",
    "aws_iam_openid_connect_provider": "AWS::IAM::OIDCProvider",
    "awscc_iam_oidc_provider": "AWS::IAM::OIDCProvider",
    "aws_s3_bucket_policy": "AWS::S3::BucketPolicy",
    "awscc_s3_bucket_policy": "AWS::S3::BucketPolicy",
    "aws_s3_bucket_versioning": "AWS::S3::BucketVersioning",
    "aws_s3_bucket_server_side_encryption_configuration": "AWS::S3::BucketEncryption",
    "aws_s3_bucket_public_access_block": "AWS::S3::BucketPublicAccessBlock",
    "aws_s3_bucket_lifecycle_configuration": "AWS::S3::BucketLifecycle",
    "aws_lambda_function": "AWS::Lambda::Function",
    "awscc_lambda_function": "AWS::Lambda::Function",
    "aws_ecs_cluster": "AWS::ECS::Cluster",
    "awscc_ecs_cluster": "AWS::ECS::Cluster",
    "aws_ecs_service": "AWS::ECS::Service",
    "awscc_ecs_service": "AWS::ECS::Service",
    "aws_lb": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "aws_alb": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "aws_lb_target_group": "AWS::ElasticLoadBalancingV2::TargetGroup",
    "aws_lb_listener": "AWS::ElasticLoadBalancingV2::Listener",
    "aws_autoscaling_group": "AWS::AutoScaling::AutoScalingGroup",
    "aws_cloudwatch_log_group": "AWS::Logs::LogGroup",
    "awscc_logs_log_group": "AWS::Logs::LogGroup",
    "aws_sns_topic": "AWS::SNS::Topic",
    "awscc_sns_topic": "AWS::SNS::Topic",
    "aws_sqs_queue": "AWS::SQS::Queue",
    "awscc_sqs_queue": "AWS::SQS::Queue",
    "aws_events_rule": "AWS::Events::Rule",
    "awscc_events_rule": "AWS::Events::Rule",
    "aws_secretsmanager_secret_version": "AWS::SecretsManager::SecretVersion",
    "aws_route53_record": "AWS::Route53::RecordSet",
    "awscc_route53_record_set": "AWS::Route53::RecordSet",
    "aws_kms_alias": "AWS::KMS::Alias",
    "awscc_kms_alias": "AWS::KMS::Alias",
}

PROTECTED_CANONICAL_TYPES: frozenset[str] = frozenset(
    {
        "AWS::RDS::DBInstance",
        "AWS::RDS::DBCluster",
        "AWS::RDS::GlobalCluster",
        "AWS::RDS::DBSubnetGroup",
        "AWS::DocDB::DBCluster",
        "AWS::DocDB::DBInstance",
        "AWS::DocDB::DBSubnetGroup",
        "AWS::Neptune::DBCluster",
        "AWS::Neptune::DBInstance",
        "AWS::Neptune::DBSubnetGroup",
        "AWS::Redshift::Cluster",
        "AWS::RedshiftServerless::Namespace",
        "AWS::RedshiftServerless::Workgroup",
        "AWS::DynamoDB::Table",
        "AWS::DynamoDB::GlobalTable",
        "AWS::MemoryDB::Cluster",
        "AWS::OpenSearchService::Domain",
        "AWS::OpenSearchServerless::Collection",
        "AWS::Elasticsearch::Domain",
        "AWS::MSK::Cluster",
        "AWS::MSK::ServerlessCluster",
        "AWS::ECR::Repository",
        "AWS::EKS::Cluster",
        "AWS::S3::Bucket",
        "AWS::S3Express::DirectoryBucket",
        "AWS::Glacier::Vault",
        "AWS::EC2::Volume",
        "AWS::EFS::FileSystem",
        "AWS::Backup::BackupVault",
        "AWS::KMS::Key",
        "AWS::SecretsManager::Secret",
        "AWS::Cognito::UserPool",
        "AWS::Route53::HostedZone",
        "AWS::EC2::VPC",
        "AWS::EC2::Subnet",
    }
)

PROTECTED_CANONICAL_TYPE_PREFIXES: tuple[str, ...] = (
    "AWS::ElastiCache::",
    "AWS::FSx::",
)

IMMUTABLE_REVISION_CANONICAL_TYPES: frozenset[str] = frozenset(
    {
        "AWS::ECS::TaskDefinition",
        "AWS::EC2::LaunchTemplate",
        "AWS::EC2::SecurityGroupIngress",
        "AWS::EC2::SecurityGroupEgress",
    }
)

VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE: dict[str, frozenset[str]] = {
    "*": frozenset({"timeouts"}),
    "AWS::RDS::DBInstance": frozenset({"latest_restorable_time", "engine_version_actual", "replicas", "status"}),
    "AWS::EC2::Instance": frozenset({"instance_state"}),
}


def _to_pascal(snake: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in snake.split("_") if part)


# SAM shorthand is expanded before execution. These aliases aid static policy
# checks on the primary resource represented by an unexpanded SAM declaration.
CANONICAL_TYPE_BY_SAM = {
    "AWS::Serverless::Function": "AWS::Lambda::Function",
    "AWS::Serverless::SimpleTable": "AWS::DynamoDB::Table",
    "AWS::Serverless::LayerVersion": "AWS::Lambda::LayerVersion",
    "AWS::Serverless::Api": "AWS::ApiGateway::RestApi",
    "AWS::Serverless::HttpApi": "AWS::ApiGatewayV2::Api",
    "AWS::Serverless::StateMachine": "AWS::StepFunctions::StateMachine",
    "AWS::Serverless::Application": "AWS::CloudFormation::Stack",
}


# Pulumi AWS classic provider tokens (``aws:<module>/<resource>:<Type>``) to canonical types.
CANONICAL_TYPE_BY_PULUMI: dict[str, str] = {
    "aws:rds/instance:Instance": "AWS::RDS::DBInstance",
    "aws:rds/clusterInstance:ClusterInstance": "AWS::RDS::DBInstance",
    "aws:rds/cluster:Cluster": "AWS::RDS::DBCluster",
    "aws:rds/globalCluster:GlobalCluster": "AWS::RDS::GlobalCluster",
    "aws:rds/subnetGroup:SubnetGroup": "AWS::RDS::DBSubnetGroup",
    "aws:docdb/cluster:Cluster": "AWS::DocDB::DBCluster",
    "aws:docdb/clusterInstance:ClusterInstance": "AWS::DocDB::DBInstance",
    "aws:docdb/subnetGroup:SubnetGroup": "AWS::DocDB::DBSubnetGroup",
    "aws:neptune/cluster:Cluster": "AWS::Neptune::DBCluster",
    "aws:neptune/clusterInstance:ClusterInstance": "AWS::Neptune::DBInstance",
    "aws:neptune/subnetGroup:SubnetGroup": "AWS::Neptune::DBSubnetGroup",
    "aws:redshift/cluster:Cluster": "AWS::Redshift::Cluster",
    "aws:redshiftserverless/namespace:Namespace": "AWS::RedshiftServerless::Namespace",
    "aws:redshiftserverless/workgroup:Workgroup": "AWS::RedshiftServerless::Workgroup",
    "aws:dynamodb/table:Table": "AWS::DynamoDB::Table",
    "aws:dynamodb/globalTable:GlobalTable": "AWS::DynamoDB::GlobalTable",
    "aws:memorydb/cluster:Cluster": "AWS::MemoryDB::Cluster",
    "aws:opensearch/domain:Domain": "AWS::OpenSearchService::Domain",
    "aws:opensearch/serverlessCollection:ServerlessCollection": "AWS::OpenSearchServerless::Collection",
    "aws:elasticsearch/domain:Domain": "AWS::Elasticsearch::Domain",
    "aws:msk/cluster:Cluster": "AWS::MSK::Cluster",
    "aws:msk/serverlessCluster:ServerlessCluster": "AWS::MSK::ServerlessCluster",
    "aws:ecr/repository:Repository": "AWS::ECR::Repository",
    "aws:eks/cluster:Cluster": "AWS::EKS::Cluster",
    "aws:s3/bucket:Bucket": "AWS::S3::Bucket",
    "aws:s3/bucketV2:BucketV2": "AWS::S3::Bucket",
    "aws:s3/directoryBucket:DirectoryBucket": "AWS::S3Express::DirectoryBucket",
    "aws:glacier/vault:Vault": "AWS::Glacier::Vault",
    "aws:ebs/volume:Volume": "AWS::EC2::Volume",
    "aws:efs/fileSystem:FileSystem": "AWS::EFS::FileSystem",
    "aws:backup/vault:Vault": "AWS::Backup::BackupVault",
    "aws:kms/key:Key": "AWS::KMS::Key",
    "aws:kms/alias:Alias": "AWS::KMS::Alias",
    "aws:secretsmanager/secret:Secret": "AWS::SecretsManager::Secret",
    "aws:secretsmanager/secretVersion:SecretVersion": "AWS::SecretsManager::SecretVersion",
    "aws:route53/zone:Zone": "AWS::Route53::HostedZone",
    "aws:route53/record:Record": "AWS::Route53::RecordSet",
    "aws:ec2/vpc:Vpc": "AWS::EC2::VPC",
    "aws:ec2/subnet:Subnet": "AWS::EC2::Subnet",
    "aws:elasticache/cluster:Cluster": "AWS::ElastiCache::CacheCluster",
    "aws:elasticache/replicationGroup:ReplicationGroup": "AWS::ElastiCache::ReplicationGroup",
    "aws:elasticache/serverlessCache:ServerlessCache": "AWS::ElastiCache::ServerlessCache",
    "aws:ecs/taskDefinition:TaskDefinition": "AWS::ECS::TaskDefinition",
    "aws:ec2/launchTemplate:LaunchTemplate": "AWS::EC2::LaunchTemplate",
    "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule": "AWS::EC2::SecurityGroupIngress",
    "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule": "AWS::EC2::SecurityGroupEgress",
    "aws:ec2/instance:Instance": "AWS::EC2::Instance",
    "aws:ec2/securityGroup:SecurityGroup": "AWS::EC2::SecurityGroup",
    "aws:ec2/securityGroupRule:SecurityGroupRule": "AWS::EC2::SecurityGroupRule",
    "aws:ec2/volumeAttachment:VolumeAttachment": "AWS::EC2::VolumeAttachment",
    "aws:ec2/internetGateway:InternetGateway": "AWS::EC2::InternetGateway",
    "aws:ec2/natGateway:NatGateway": "AWS::EC2::NatGateway",
    "aws:ec2/routeTable:RouteTable": "AWS::EC2::RouteTable",
    "aws:ec2/route:Route": "AWS::EC2::Route",
    "aws:ec2/eip:Eip": "AWS::EC2::EIP",
    "aws:iam/role:Role": "AWS::IAM::Role",
    "aws:iam/policy:Policy": "AWS::IAM::ManagedPolicy",
    "aws:iam/rolePolicy:RolePolicy": "AWS::IAM::RolePolicy",
    "aws:iam/rolePolicyAttachment:RolePolicyAttachment": "AWS::IAM::RolePolicyAttachment",
    "aws:iam/user:User": "AWS::IAM::User",
    "aws:iam/group:Group": "AWS::IAM::Group",
    "aws:iam/instanceProfile:InstanceProfile": "AWS::IAM::InstanceProfile",
    "aws:iam/openIdConnectProvider:OpenIdConnectProvider": "AWS::IAM::OIDCProvider",
    "aws:s3/bucketPolicy:BucketPolicy": "AWS::S3::BucketPolicy",
    "aws:lambda/function:Function": "AWS::Lambda::Function",
    "aws:ecs/cluster:Cluster": "AWS::ECS::Cluster",
    "aws:ecs/service:Service": "AWS::ECS::Service",
    "aws:lb/loadBalancer:LoadBalancer": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "aws:alb/loadBalancer:LoadBalancer": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "aws:lb/targetGroup:TargetGroup": "AWS::ElasticLoadBalancingV2::TargetGroup",
    "aws:lb/listener:Listener": "AWS::ElasticLoadBalancingV2::Listener",
    "aws:autoscaling/group:Group": "AWS::AutoScaling::AutoScalingGroup",
    "aws:cloudwatch/logGroup:LogGroup": "AWS::Logs::LogGroup",
    "aws:sns/topic:Topic": "AWS::SNS::Topic",
    "aws:sqs/queue:Queue": "AWS::SQS::Queue",
    "aws:cloudwatch/eventRule:EventRule": "AWS::Events::Rule",
}

# ``aws-native:<service>:<Type>`` modules to the CloudFormation service namespace.
PULUMI_NATIVE_SERVICES: dict[str, str] = {
    "autoscaling": "AutoScaling", "backup": "Backup", "dynamodb": "DynamoDB", "ec2": "EC2", "ecr": "ECR",
    "ecs": "ECS", "efs": "EFS", "eks": "EKS", "elasticache": "ElastiCache",
    "elasticloadbalancingv2": "ElasticLoadBalancingV2", "events": "Events", "fsx": "FSx", "glacier": "Glacier",
    "iam": "IAM", "kms": "KMS", "lambda": "Lambda", "logs": "Logs", "memorydb": "MemoryDB", "msk": "MSK",
    "neptune": "Neptune", "opensearchserverless": "OpenSearchServerless", "opensearchservice": "OpenSearchService",
    "rds": "RDS", "redshift": "Redshift", "redshiftserverless": "RedshiftServerless", "route53": "Route53",
    "s3": "S3", "s3express": "S3Express", "secretsmanager": "SecretsManager", "sns": "SNS", "sqs": "SQS",
}


def _pulumi_canonical_type(rt: str) -> str:
    exact = CANONICAL_TYPE_BY_PULUMI.get(rt)
    if exact:
        return exact
    parts = rt.split(":")
    if parts[0] == "aws-native" and len(parts) == 3 and parts[2]:
        service = PULUMI_NATIVE_SERVICES.get(parts[1].lower())
        if service:
            return f"AWS::{service}::{parts[2]}"
    elif parts[0] == "aws" and len(parts) == 3 and "/" in parts[1] and parts[2]:
        module, _, resource = parts[1].partition("/")
        name = parts[2]
        if module == "elasticache":
            return f"AWS::ElastiCache::{name}"
        if module == "fsx":
            return f"AWS::FSx::{name}"
        if module == "iam":
            return f"AWS::IAM::{name}"
        if module == "s3" and name.startswith("Bucket") and name != "BucketV2":
            return f"AWS::S3::{name}"
    return f"unknown:pulumi:{rt}"


def to_canonical_type(resource_type: str, engine: str = "terraform") -> str:
    """Resolve an engine-native AWS resource type to its canonical AWS::Service::Type."""
    rt = str(resource_type or "").strip()
    if not rt:
        return f"unknown:{engine}:"

    if engine == "sam" and rt in CANONICAL_TYPE_BY_SAM:
        return CANONICAL_TYPE_BY_SAM[rt]

    if engine in ("cloudformation", "sam", "cdk") and rt.startswith("AWS::"):
        return rt

    if engine == "pulumi":
        return _pulumi_canonical_type(rt)

    if engine in ("terraform", "opentofu", "terragrunt"):
        exact = CANONICAL_TYPE_BY_TERRAFORM.get(rt)
        if exact:
            return exact
        if rt.startswith(("aws_elasticache_", "awscc_elasticache_")):
            suffix = rt.split("_", 2)[2] if "_" in rt[4:] else rt
            return f"AWS::ElastiCache::{_to_pascal(suffix)}"
        if rt.startswith(("aws_fsx_", "awscc_fsx_")):
            suffix = rt.split("_", 2)[2] if "_" in rt[4:] else rt
            return f"AWS::FSx::{_to_pascal(suffix)}"
        if rt.startswith(("aws_iam_", "awscc_iam_")):
            suffix = rt.split("_", 2)[2] if "_" in rt[4:] else rt
            return f"AWS::IAM::{_to_pascal(suffix)}"
        if rt.startswith("aws_s3_bucket_"):
            suffix = rt[len("aws_s3_bucket_") :]
            return f"AWS::S3::Bucket{_to_pascal(suffix)}"
        if rt.startswith("awscc_s3_bucket_"):
            suffix = rt[len("awscc_s3_bucket_") :]
            return f"AWS::S3::Bucket{_to_pascal(suffix)}"
        return f"unknown:{engine}:{rt}"

    if rt.startswith("AWS::"):
        return rt
    return f"unknown:{engine}:{rt}"


def is_protected_canonical_type(canonical_type: str) -> bool:
    """Return True if canonical_type is a protected stateful/critical resource."""
    return canonical_type in PROTECTED_CANONICAL_TYPES or canonical_type.startswith(PROTECTED_CANONICAL_TYPE_PREFIXES)


def volatile_attributes_for(
    canonical_type: str,
    *,
    resource_type: str = "",
    legacy_volatile: dict[str, frozenset[str]] | None = None,
) -> frozenset[str]:
    """Return volatile attributes by canonical type (plus optional legacy fallback)."""
    ignored = set(VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE.get("*", frozenset()))
    ignored |= VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE.get(canonical_type, frozenset())
    if legacy_volatile:
        ignored |= legacy_volatile.get("*", frozenset())
        if resource_type:
            ignored |= legacy_volatile.get(resource_type, frozenset())
    return frozenset(ignored)


def canonical_or_native_match(
    candidate_types: Iterable[str],
    *,
    resource_type: str,
    canonical_type: str,
) -> bool:
    cand_set = set(candidate_types)
    return resource_type in cand_set or canonical_type in cand_set
