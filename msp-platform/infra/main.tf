terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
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
      Project   = "msp-platform"
      ManagedBy = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# 1. ECR Repository & CloudWatch Logs for Agent + Backend Container
# ---------------------------------------------------------------------------

resource "aws_ecr_repository" "platform" {
  name                 = "msp-platform"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_cloudwatch_log_group" "platform" {
  name              = "/ecs/msp-platform"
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
  name               = "msp-platform-ecs-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "ecs_execution_default" {
  role       = aws_iam_role.ecs_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "platform_task" {
  name               = "msp-platform-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

# ---------------------------------------------------------------------------
# 3. Read-Only Investigator Role (assumed by Strands MCP servers via STS)
# ---------------------------------------------------------------------------

locals {
  investigator_principals = distinct(concat(
    length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : [
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
    ],
    [aws_iam_role.platform_task.arn]
  ))
}

data "aws_iam_policy_document" "investigator_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = local.investigator_principals
    }
  }
}

resource "aws_iam_role" "investigator_readonly" {
  name               = "msp-investigator-readonly"
  assume_role_policy = data.aws_iam_policy_document.investigator_assume.json
}

resource "aws_iam_role_policy_attachment" "readonly" {
  role       = aws_iam_role.investigator_readonly.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy_attachment" "cloudtrail_readonly" {
  role       = aws_iam_role.investigator_readonly.name
  policy_arn = "arn:aws:iam::aws:policy/AWSCloudTrail_ReadOnlyAccess"
}

data "aws_iam_policy_document" "investigator_guardrails" {
  statement {
    sid    = "ExplicitDenySecretsAndKeys"
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
      "kms:Decrypt"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ExplicitDenyTerraformState"
    effect = "Deny"
    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:ListBucket"
    ]
    resources = [
      var.state_bucket_arn,
      "${var.state_bucket_arn}/*"
    ]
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

  statement {
    sid       = "DenyDirectDriftReportAccess"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.drift_reports.arn, "${aws_s3_bucket.drift_reports.arn}/*"]
  }
}

resource "aws_iam_role_policy" "investigator_guardrails" {
  name   = "msp-investigator-guardrails"
  role   = aws_iam_role.investigator_readonly.id
  policy = data.aws_iam_policy_document.investigator_guardrails.json
}

# Task role can invoke Bedrock and assume only the read-only investigator role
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

  statement {
    sid       = "AllowAssumeInvestigatorReadOnlyRole"
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.investigator_readonly.arn]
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
  name   = "msp-platform-task-policy"
  role   = aws_iam_role.platform_task.id
  policy = data.aws_iam_policy_document.platform_task_permissions.json
}

# ---------------------------------------------------------------------------
# 4. ECS Fargate Cluster, Task Definition & Optional Service
# ---------------------------------------------------------------------------

resource "aws_ecs_cluster" "main" {
  name = "msp-platform-cluster"
}

resource "aws_secretsmanager_secret" "github_token" {
  count                   = var.deploy_ecs_service ? 1 : 0
  name_prefix             = "msp-platform/github-token-"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "github_token" {
  count         = var.deploy_ecs_service ? 1 : 0
  secret_id     = aws_secretsmanager_secret.github_token[0].id
  secret_string = var.github_token != "" ? var.github_token : "unset"
}

resource "aws_secretsmanager_secret" "api_token" {
  count                   = var.deploy_ecs_service ? 1 : 0
  name_prefix             = "msp-platform/api-token-"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "api_token" {
  count         = var.deploy_ecs_service ? 1 : 0
  secret_id     = aws_secretsmanager_secret.api_token[0].id
  secret_string = var.api_token != "" ? var.api_token : "unset"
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
    ], local.worker_client == "" ? [] : [local.worker_client])
  }
}

resource "aws_iam_role_policy" "ecs_execution_secrets" {
  count  = var.deploy_ecs_service ? 1 : 0
  name   = "msp-platform-ecs-secrets"
  role   = aws_iam_role.ecs_execution.id
  policy = data.aws_iam_policy_document.ecs_execution_secrets[0].json
}

resource "aws_ecs_task_definition" "platform" {
  family                   = "msp-platform"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "1024"
  memory                   = "2048"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.platform_task.arn

  container_definitions = jsonencode([
    {
      name      = "msp-platform"
      image     = "${aws_ecr_repository.platform.repository_url}${startswith(var.container_image_tag, "sha256:") ? "@" : ":"}${var.container_image_tag}"
      essential = true
      portMappings = [
        {
          containerPort = 8080
          hostPort      = 8080
          protocol      = "tcp"
        }
      ]
      environment = concat([
        { name = "MSP_AWS_REGION", value = var.aws_region },
        { name = "MSP_OPERATION_TABLE", value = aws_dynamodb_table.operations.name },
        { name = "MSP_BEDROCK_REGION", value = var.bedrock_region },
        { name = "MSP_INVESTIGATOR_ROLE_ARN", value = aws_iam_role.investigator_readonly.arn },
        { name = "MSP_STRANDS_MODEL_ID", value = var.strands_model_id },
        { name = "MSP_PATCHER_MODEL_ID", value = var.patcher_model_id },
        { name = "MSP_PATCHER_BEDROCK_REGION", value = var.patcher_bedrock_region },
        { name = "MSP_AWS_MCP_ENABLED", value = "true" },
        { name = "MSP_DRIFT_REPORT_BUCKET", value = aws_s3_bucket.drift_reports.bucket },
        { name = "MSP_GITHUB_REPO", value = var.github_repo },
        { name = "MSP_WORKFLOW_MODE", value = var.workflow_mode },
        { name = "MSP_WORKFLOWS_REF", value = var.workflows_ref },
        { name = "MSP_TERRAFORM_REPOSITORIES", value = jsonencode(var.terraform_repositories) },
        { name = "MSP_TERRAFORM_ROOTS", value = jsonencode(var.terraform_roots) }
        ], local.worker_host == "" ? [] : [
        { name = "MSP_PATCHER_SANDBOX_BACKEND", value = "docker" },
        { name = "MSP_PATCHER_SANDBOX_IMAGE", value = local.worker_image },
        { name = "MSP_PATCHER_SINGLE_WORKER_SLOT", value = tostring(local.managed_worker) },
        { name = "DOCKER_HOST", value = local.worker_host },
      ])
      secrets = var.deploy_ecs_service ? concat([
        { name = "MSP_GITHUB_TOKEN", valueFrom = aws_secretsmanager_secret.github_token[0].arn },
        { name = "MSP_API_TOKEN", valueFrom = aws_secretsmanager_secret.api_token[0].arn }
        ], local.worker_client == "" ? [] : [
        { name = "MSP_PATCHER_DOCKER_TLS_JSON", valueFrom = local.managed_worker ? "${local.worker_client}:::${var.worker_tls_version}" : local.worker_client }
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
  name        = "msp-platform-service-sg"
  description = "Allow HTTP 8080 to MSP platform & agent service"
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
  name            = "msp-platform-service"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.platform.arn
  desired_count   = 1
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = setsubtract(toset(data.aws_subnets.default[0].ids), toset(aws_subnet.worker[*].id))
    security_groups  = [aws_security_group.platform_service[0].id]
    assign_public_ip = true
  }

  depends_on = [aws_iam_role_policy.ecs_execution_secrets, aws_instance.worker]

  lifecycle {
    precondition {
      condition     = length(var.allowed_ui_cidrs) > 0 && !contains(var.allowed_ui_cidrs, "0.0.0.0/0") && length(trimspace(var.api_token)) > 0
      error_message = "Deploying public Fargate service requires explicit restricted allowed_ui_cidrs (no 0.0.0.0/0) and non-empty api_token."
    }
  }
}
