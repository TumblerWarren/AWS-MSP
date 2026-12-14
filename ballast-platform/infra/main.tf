terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
  }

  # Configured via -backend-config="bucket=..." in GitHub Actions (deploy-platform-infra.yml)
  backend "s3" {
    key          = "platform/terraform.tfstate"
    region       = "ap-south-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "ballast-platform"
      ManagedBy = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# 1. ECR Repository & CloudWatch Logs for Agent + Backend Container
# ---------------------------------------------------------------------------

resource "aws_ecr_repository" "platform" {
  name                 = "ballast-platform"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_cloudwatch_log_group" "platform" {
  name              = "/ecs/ballast-platform"
  retention_in_days = 14
}

# ---------------------------------------------------------------------------
# 2. ECS Task Role (Strands + OpenAI Agents SDK runtime) & Execution Role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ecs_execution" {
  permissions_boundary = var.platform_permissions_boundary_arn
  name                 = "ballast-platform-ecs-execution"
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "ecs_execution_default" {
  role       = aws_iam_role.ecs_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "platform_task" {
  permissions_boundary = var.platform_permissions_boundary_arn
  name                 = "ballast-platform-task-role"
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
}

data "aws_iam_policy_document" "platform_task_permissions" {
  statement {
    sid       = "CoordinatePatchOperations"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.operations.arn]
  }
  statement {
    sid       = "PatchPublicationArtifacts"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/operations/*"]
  }
  statement {
    sid       = "WriteImmutablePatchArtifacts"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/operations/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:if-none-match"
      values   = ["*"]
    }
  }
  statement {
    sid    = "AllowBedrockInference"
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream"
    ]
    resources = ["*"]
  }


  # Member accounts get <prefix>member-investigator from bootstrap/org: read-only, with the same denies on
  # secrets, keys and object reads. Only that role name, only inside the organization when one is set.
  dynamic "statement" {
    for_each = var.member_investigator_enabled ? [1] : []
    content {
      sid       = "AllowAssumeMemberInvestigatorRoles"
      effect    = "Allow"
      actions   = ["sts:AssumeRole"]
      resources = ["arn:aws:iam::*:role/${var.role_prefix}member-investigator"]
      dynamic "condition" {
        for_each = var.organization_id != "" ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:ResourceOrgID"
          values   = [var.organization_id]
        }
      }
    }
  }

  # Account setup templates remain private and inherit reports lifecycle/teardown.
  statement {
    sid       = "PublishAccountSetupTemplate"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/drift-reports/bootstrap/*"]
  }

  statement {
    sid       = "ReadDriftReports"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/drift-reports/*"]
  }

  statement {
    sid       = "DetectMissingDriftReports"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.drift_reports.arn]
  }

  statement {
    sid       = "ReadApprovalRecords"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/approvals/*"]
  }

  # The backend is the only principal that may write these prefixes (bucket policy in drift-reports.tf). Restore
  # authorizations are written when an engineer selects Restore AWS. The CI roles can only read them.
  statement {
    sid     = "WriteImmutableApprovalRecordsAndRestoreAuthorizations"
    actions = ["s3:PutObject"]
    resources = [
      "${aws_s3_bucket.drift_reports.arn}/approvals/*",
      "${aws_s3_bucket.drift_reports.arn}/restore-authorizations/*",
    ]
    condition {
      test     = "StringEquals"
      variable = "s3:if-none-match"
      values   = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "platform_task_permissions" {
  name   = "ballast-platform-task-policy"
  role   = aws_iam_role.platform_task.id
  policy = data.aws_iam_policy_document.platform_task_permissions.json
}

# ---------------------------------------------------------------------------
# 4. ECS Fargate Cluster, Task Definition & Optional Service
# ---------------------------------------------------------------------------

resource "aws_ecs_cluster" "main" {
  name = "ballast-platform-cluster"
}

resource "aws_ecs_cluster_capacity_providers" "main" {
  cluster_name       = aws_ecs_cluster.main.name
  capacity_providers = ["FARGATE_SPOT", "FARGATE"]
}

resource "aws_secretsmanager_secret" "github_token" {
  count                   = var.deploy_ecs_service ? 1 : 0
  name_prefix             = "ballast-platform/github-token-"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "github_token" {
  count         = var.deploy_ecs_service ? 1 : 0
  secret_id     = aws_secretsmanager_secret.github_token[0].id
  secret_string = var.github_token
}

resource "aws_secretsmanager_secret" "api_token" {
  count                   = var.deploy_ecs_service ? 1 : 0
  name_prefix             = "ballast-platform/api-token-"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "api_token" {
  count         = var.deploy_ecs_service ? 1 : 0
  secret_id     = aws_secretsmanager_secret.api_token[0].id
  secret_string = var.api_token != "" ? var.api_token : "unset"
}

resource "aws_secretsmanager_secret" "agent_token" {
  count                   = var.deploy_ecs_service ? 1 : 0
  name_prefix             = "ballast-platform/agent-token-"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "agent_token" {
  count         = var.deploy_ecs_service ? 1 : 0
  secret_id     = aws_secretsmanager_secret.agent_token[0].id
  secret_string = var.agent_token
}

data "aws_iam_policy_document" "ecs_execution_secrets" {
  count = var.deploy_ecs_service ? 1 : 0
  statement {
    sid    = "ReadPlatformSecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
    ]
    resources = concat([
      aws_secretsmanager_secret.github_token[0].arn,
      aws_secretsmanager_secret.api_token[0].arn,
      aws_secretsmanager_secret.agent_token[0].arn,
    ], local.worker_client == "" ? [] : [local.worker_client])
  }
}

resource "aws_iam_role_policy" "ecs_execution_secrets" {
  count  = var.deploy_ecs_service ? 1 : 0
  name   = "ballast-platform-ecs-secrets"
  role   = aws_iam_role.ecs_execution.id
  policy = data.aws_iam_policy_document.ecs_execution_secrets[0].json
}

resource "aws_ecs_task_definition" "platform" {
  family                   = "ballast-platform"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "1024"
  memory                   = "2048"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.platform_task.arn

  container_definitions = jsonencode([
    {
      name      = "ballast-platform"
      image     = "${aws_ecr_repository.platform.repository_url}${startswith(var.container_image_tag, "sha256:") ? "@" : ":"}${var.container_image_tag}"
      essential = true
      mountPoints = var.deploy_ecs_service ? [
        { sourceVolume = "platform-data", containerPath = "/data", readOnly = false }
      ] : []
      portMappings = [
        {
          containerPort = 8080
          hostPort      = 8080
          protocol      = "tcp"
        }
      ]
      environment = concat([
        { name = "BALLAST_AWS_REGION", value = var.aws_region },
        { name = "BALLAST_DATABASE_URL", value = var.deploy_ecs_service ? "sqlite:////data/ballast.db" : "sqlite:///./ballast.db" },
        { name = "BALLAST_HUB_ACCOUNT_ID", value = data.aws_caller_identity.current.account_id },
        { name = "BALLAST_ROLE_PREFIX", value = var.role_prefix },
        { name = "BALLAST_ORGANIZATION_ID", value = var.organization_id },
        { name = "BALLAST_OPERATION_TABLE", value = aws_dynamodb_table.operations.name },
        { name = "BALLAST_BEDROCK_REGION", value = var.bedrock_region },
        { name = "BALLAST_STRANDS_MODEL_ID", value = var.strands_model_id },
        { name = "BALLAST_PATCHER_MODEL_ID", value = var.patcher_model_id },
        { name = "BALLAST_PATCHER_BEDROCK_REGION", value = var.patcher_bedrock_region },
        { name = "BALLAST_AWS_MCP_ENABLED", value = "true" },
        { name = "BALLAST_DRIFT_REPORT_BUCKET", value = aws_s3_bucket.drift_reports.bucket },
        { name = "BALLAST_GITHUB_REPO", value = var.github_repo },
        { name = "BALLAST_WORKFLOWS_REF", value = var.workflows_ref },
        { name = "BALLAST_CENTRAL_RUNNER_REPO", value = var.central_runner_repo },
        { name = "BALLAST_TERRAFORM_REPOSITORIES", value = jsonencode(var.terraform_repositories) },
        { name = "BALLAST_TERRAFORM_ROOTS", value = jsonencode(var.terraform_roots) },
        { name = "BALLAST_APPROVED_SECRET_PREFIXES", value = var.approved_secret_prefixes }
        ], local.worker_host == "" ? [] : [
        { name = "BALLAST_PATCHER_SANDBOX_BACKEND", value = "docker" },
        { name = "BALLAST_PATCHER_SANDBOX_IMAGE", value = local.worker_image },
        { name = "BALLAST_PATCHER_SINGLE_WORKER_SLOT", value = tostring(local.managed_worker) },
        { name = "DOCKER_HOST", value = local.worker_host },
      ])
      secrets = var.deploy_ecs_service ? concat([
        { name = "BALLAST_GITHUB_TOKEN", valueFrom = aws_secretsmanager_secret.github_token[0].arn },
        { name = "BALLAST_API_TOKEN", valueFrom = aws_secretsmanager_secret.api_token[0].arn },
        { name = "BALLAST_AGENT_TOKEN", valueFrom = aws_secretsmanager_secret.agent_token[0].arn }
        ], local.worker_client == "" ? [] : [
        { name = "BALLAST_PATCHER_DOCKER_TLS_JSON", valueFrom = local.managed_worker ? "${local.worker_client}:::${var.worker_tls_version}" : local.worker_client }
      ]) : []
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.platform.name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])

  dynamic "volume" {
    for_each = var.deploy_ecs_service ? [1] : []
    content {
      name = "platform-data"
      efs_volume_configuration {
        file_system_id     = aws_efs_file_system.platform_data[0].id
        transit_encryption = "ENABLED"
        authorization_config {
          access_point_id = aws_efs_access_point.platform_data[0].id
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = (var.patcher_docker_host == "") == (var.patcher_docker_tls_secret_arn == "")
      error_message = "Configure both the coding sandbox Docker endpoint and its TLS secret ARN."
    }
  }
}

data "aws_vpc" "default" {
  count   = var.deploy_ecs_service ? 1 : 0
  default = true
}

data "aws_subnets" "default" {
  count = var.deploy_ecs_service ? 1 : 0
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default[0].id]
  }
}

resource "aws_security_group" "platform_service" {
  count       = var.deploy_ecs_service ? 1 : 0
  name        = "ballast-platform-service-sg"
  description = "Allow HTTP 8080 to Ballast platform & agent service"
  vpc_id      = data.aws_vpc.default[0].id

  ingress {
    description = "HTTP UI & API"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = var.allowed_ui_cidrs
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ecs_service" "platform" {
  count           = var.deploy_ecs_service ? 1 : 0
  name            = "ballast-platform-service"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.platform.arn
  desired_count   = 1
  # ECS requires a new deployment when migrating from launch_type to capacity providers.
  force_new_deployment = true

  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
    base              = 0
  }
  capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 0
  }
  # One SQLite writer at a time on the shared volume: stop the old task before starting the new one.
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

  network_configuration {
    subnets          = local.service_subnets
    security_groups  = [aws_security_group.platform_service[0].id]
    assign_public_ip = true
  }

  depends_on = [aws_ecs_cluster_capacity_providers.main, aws_iam_role_policy.ecs_execution_secrets, aws_instance.worker, aws_efs_mount_target.platform_data]

  lifecycle {
    precondition {
      condition     = length(var.allowed_ui_cidrs) > 0 && !contains(var.allowed_ui_cidrs, "0.0.0.0/0") && length(trimspace(var.api_token)) > 0 && length(trimspace(var.github_token)) > 0 && length(trimspace(var.agent_token)) > 0 && trimspace(var.agent_token) != trimspace(var.api_token)
      error_message = "Deploying public Fargate service requires explicit restricted allowed_ui_cidrs (no 0.0.0.0/0) and non-empty api_token, github_token and a distinct agent_token."
    }
  }
}
