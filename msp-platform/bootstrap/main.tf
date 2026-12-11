terraform {
  required_version = ">= 1.10.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project   = "msp-platform"
      ManagedBy = "terraform-bootstrap"
    }
  }
}

data "aws_caller_identity" "current" {}

variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "github_repo" {
  type        = string
  description = "Central MSP GitHub repository in 'owner/repo' format (e.g. 'TumblerWarren/AWS-MSP')."
}

variable "platform_github_repo" {
  type        = string
  default     = ""
  description = "Optional platform GitHub repository in 'owner/repo' format (e.g. 'your-org/msp-platform') also allowed to assume the OIDC CI role."
}

variable "additional_github_repositories" {
  type        = set(string)
  default     = []
  description = "Optional additional Terraform repositories allowed to assume the CI roles."
}

variable "onboarded_github_repositories" {
  type        = set(string)
  default     = []
  description = "IaC repositories trusted as their own CI (owner/repo). Apply requires the sandbox GitHub environment."
}

variable "state_bucket_name" {
  type        = string
  default     = ""
  description = "Optional custom S3 state bucket name. Defaults to msp-sandbox-tfstate-<account_id>."
}

locals {
  bucket_name             = var.state_bucket_name != "" ? var.state_bucket_name : "msp-sandbox-tfstate-${data.aws_caller_identity.current.account_id}"
  drift_report_bucket_arn = "arn:aws:s3:::msp-drift-reports-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  repo_parts              = split("/", var.github_repo)
  allowed_subs = compact(concat([
    "repo:${var.github_repo}:*",
    "repo:${local.repo_parts[0]}@*/${local.repo_parts[1]}@*:*",
    var.platform_github_repo != "" ? "repo:${var.platform_github_repo}:*" : ""
  ], [for repo in setunion(var.additional_github_repositories, var.onboarded_github_repositories) : "repo:${repo}:*"]))
  allowed_apply_subs = distinct(compact(concat([
    "repo:${var.github_repo}:environment:sandbox",
    "repo:${local.repo_parts[0]}@*/${local.repo_parts[1]}@*:environment:sandbox",
    var.platform_github_repo != "" ? "repo:${var.platform_github_repo}:environment:sandbox" : ""
  ], [for repo in setunion(var.additional_github_repositories, var.onboarded_github_repositories) : "repo:${repo}:environment:sandbox"])))
}

# --- Terraform State Bucket (native S3 lockfile locking in TF >= 1.10) ---
resource "aws_s3_bucket" "tfstate" {
  bucket        = local.bucket_name
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket                  = aws_s3_bucket.tfstate.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- GitHub Actions OIDC Provider + Scoped CI Role ---
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"]
}

data "aws_iam_policy_document" "github_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.allowed_subs
    }
  }
}

resource "aws_iam_role" "ci_terraform" {
  name               = "msp-ci-terraform"
  assume_role_policy = data.aws_iam_policy_document.github_assume.json
}

data "aws_iam_policy_document" "ci_terraform_permissions" {
  statement {
    sid = "ManagePatchOperationRegistry"
    actions = ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable", "dynamodb:UpdateTable",
      "dynamodb:DescribeContinuousBackups", "dynamodb:UpdateContinuousBackups", "dynamodb:DescribeTimeToLive",
    "dynamodb:ListTagsOfResource", "dynamodb:TagResource", "dynamodb:UntagResource"]
    resources = ["arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/msp-platform-operations"]
  }
  statement {
    sid    = "TerraformStateBucket"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject"
    ]
    resources = [
      aws_s3_bucket.tfstate.arn,
      "${aws_s3_bucket.tfstate.arn}/*"
    ]
  }

  statement {
    sid    = "SandboxAndPlatformInfraResources"
    effect = "Allow"
    actions = [
      "ec2:*",
      "rds:*",
      "ecr:*",
      "ecs:*",
      "logs:*",
      "iam:GetRole",
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:PassRole",
      "iam:CreateInstanceProfile",
      "iam:GetInstanceProfile",
      "iam:DeleteInstanceProfile",
      "iam:AddRoleToInstanceProfile",
      "iam:RemoveRoleFromInstanceProfile",
      "iam:TagInstanceProfile",
      "iam:TagRole",
      "iam:CreateServiceLinkedRole",
      "secretsmanager:CreateSecret",
      "secretsmanager:DeleteSecret",
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetResourcePolicy",
      "secretsmanager:ListSecretVersionIds",
      "secretsmanager:PutSecretValue",
      "secretsmanager:TagResource",
      "secretsmanager:UpdateSecret",
      "kms:CreateGrant",
      "kms:DescribeKey"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ResolveAmazonLinuxWorkerImage"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.aws_region}::parameter/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"]
  }

  statement {
    sid     = "RestorePendingPlatformSecretsForDestroy"
    actions = ["secretsmanager:RestoreSecret"]
    resources = [
      "arn:aws:secretsmanager:${var.aws_region}:${data.aws_caller_identity.current.account_id}:secret:msp-platform/github-token-??????",
      "arn:aws:secretsmanager:${var.aws_region}:${data.aws_caller_identity.current.account_id}:secret:msp-platform/api-token-??????",
    ]
  }

  statement {
    sid = "ManageDriftReportBucket"
    actions = [
      "s3:CreateBucket",
      "s3:DeleteBucket",
      "s3:ListBucket",
      "s3:GetBucket*",
      "s3:ListBucketVersions",
      "s3:GetAccelerateConfiguration",
      "s3:GetEncryptionConfiguration",
      "s3:GetLifecycleConfiguration",
      "s3:GetReplicationConfiguration",
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
      "s3:PutBucketTagging",
      "s3:PutBucketPublicAccessBlock",
      "s3:PutEncryptionConfiguration",
      "s3:PutLifecycleConfiguration"
    ]
    resources = [local.drift_report_bucket_arn]
  }

  # Delete is limited to the prefixes CI manages. approvals/* and restore-authorizations/* are write-once and writable
  # only by the MSP backend role (see infra/drift-reports.tf). CI roles cannot delete them: records expire by
  # lifecycle rule, so destroying a bucket that still holds records waits for them to expire.
  statement {
    sid     = "EmptyDriftReportBucketOnDestroy"
    actions = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = [
      "${local.drift_report_bucket_arn}/drift-reports/*",
      "${local.drift_report_bucket_arn}/restore-plans/*",
      "${local.drift_report_bucket_arn}/deploy-plans/*",
      "${local.drift_report_bucket_arn}/operations/*",
      # Full teardown also removes PR approval records and restore authorizations. These roles can delete
      # them but never write them; the infra bucket policy keeps writes backend-only.
      "${local.drift_report_bucket_arn}/approvals/*",
      "${local.drift_report_bucket_arn}/restore-authorizations/*",
    ]
  }

  statement {
    sid       = "PublishDriftReports"
    actions   = ["s3:PutObject"]
    resources = ["${local.drift_report_bucket_arn}/drift-reports/*"]
  }

  statement {
    sid     = "TransferPlansAndReadApprovals"
    actions = ["s3:GetObject", "s3:PutObject"]
    resources = [
      "${local.drift_report_bucket_arn}/restore-plans/*",
      "${local.drift_report_bucket_arn}/deploy-plans/*",
    ]
  }

  statement {
    sid       = "ReadPatchOperationRegistry"
    actions   = ["dynamodb:GetItem"]
    resources = ["arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/msp-platform-operations"]
  }

  statement {
    sid       = "ScanPatchOperationsForMaintenance"
    actions   = ["dynamodb:Scan"]
    resources = ["arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/msp-platform-operations"]
  }

  statement {
    sid       = "RecordCompletedArtifactCleanup"
    actions   = ["dynamodb:PutItem"]
    resources = ["arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/msp-platform-operations"]
    condition {
      test     = "ForAllValues:StringLike"
      variable = "dynamodb:LeadingKeys"
      values   = ["cleanup:*"]
    }
  }

  # Read only. Only the MSP backend role may write these prefixes.
  statement {
    sid     = "ReadApprovalRecordsAndRestoreAuthorizations"
    actions = ["s3:GetObject"]
    resources = [
      "${local.drift_report_bucket_arn}/approvals/*",
      "${local.drift_report_bucket_arn}/restore-authorizations/*",
    ]
  }
}

resource "aws_iam_role_policy" "ci_terraform" {
  name   = "msp-ci-terraform-policy"
  role   = aws_iam_role.ci_terraform.id
  policy = data.aws_iam_policy_document.ci_terraform_permissions.json
}

# Staged split roles (cutover: set AWS_CI_PLAN_ROLE_ARN and AWS_CI_APPLY_ROLE_ARN secrets, then retire msp-ci-terraform)
resource "aws_iam_role" "ci_plan_readonly" {
  name               = "msp-ci-plan-readonly"
  assume_role_policy = data.aws_iam_policy_document.github_assume.json
}

resource "aws_iam_role_policy_attachment" "ci_plan_readonly" {
  role       = aws_iam_role.ci_plan_readonly.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "ci_plan_s3_and_lock" {
  statement {
    sid    = "TerraformStateList"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.tfstate.arn,
    ]
  }

  statement {
    sid    = "TerraformStateReadOnly"
    effect = "Allow"
    actions = [
      "s3:GetObject",
    ]
    resources = [
      "${aws_s3_bucket.tfstate.arn}/*",
    ]
  }

  statement {
    sid    = "TerraformStateLockfileOnly"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:DeleteObject",
    ]
    resources = [
      "${aws_s3_bucket.tfstate.arn}/*.tflock",
    ]
  }

  statement {
    sid     = "PublishReportsAndCandidatePlans"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "${local.drift_report_bucket_arn}/drift-reports/*",
      "${local.drift_report_bucket_arn}/restore-plans/*",
      "${local.drift_report_bucket_arn}/deploy-plans/*",
    ]
  }

  statement {
    sid       = "ReadPatchOperationRegistry"
    actions   = ["dynamodb:GetItem"]
    resources = ["arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/msp-platform-operations"]
  }

  # Read only. Only the MSP backend role may write approvals/* and restore-authorizations/*. Central restore reads the
  # engineer's authorization with a session policy limited to restore-authorizations/<correlation_id>.json.
  statement {
    sid     = "ReadApprovalRecordsAndRestoreAuthorizations"
    effect  = "Allow"
    actions = ["s3:GetObject"]
    resources = [
      "${local.drift_report_bucket_arn}/approvals/*",
      "${local.drift_report_bucket_arn}/restore-authorizations/*",
    ]
  }

  # Central restore downloads the reviewed plan with a session policy limited to this prefix.
  statement {
    sid       = "ReadReviewedRestorePlans"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${local.drift_report_bucket_arn}/restore-plans/*"]
  }

  statement {
    sid    = "DenySecretsDecryption"
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ci_plan_s3_and_lock" {
  name   = "msp-ci-plan-s3-and-lock"
  role   = aws_iam_role.ci_plan_readonly.id
  policy = data.aws_iam_policy_document.ci_plan_s3_and_lock.json
}

data "aws_iam_policy_document" "github_apply_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.allowed_apply_subs
    }
  }
}

resource "aws_iam_role" "ci_apply" {
  name               = "msp-ci-apply"
  assume_role_policy = data.aws_iam_policy_document.github_apply_assume.json
}

resource "aws_iam_role_policy" "ci_apply" {
  name   = "msp-ci-apply-policy"
  role   = aws_iam_role.ci_apply.id
  policy = data.aws_iam_policy_document.ci_terraform_permissions.json
}

output "state_bucket_name" {
  value = aws_s3_bucket.tfstate.bucket
}

output "state_bucket_arn" {
  value = aws_s3_bucket.tfstate.arn
}

output "ci_role_arn" {
  value = aws_iam_role.ci_terraform.arn
}

output "ci_plan_role_arn" {
  value = aws_iam_role.ci_plan_readonly.arn
}

output "ci_apply_role_arn" {
  value = aws_iam_role.ci_apply.arn
}

output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

# Opt in only after deploying the spoke roles; defaults preserve single-account bootstrap.
variable "enable_multi_account" {
  type    = bool
  default = false
}
variable "organization_id" {
  type    = string
  default = ""
}
variable "role_prefix" {
  type    = string
  default = "msp-"
}

data "aws_iam_policy_document" "spoke_assume" {
  for_each = var.enable_multi_account ? toset(["plan", "apply"]) : toset([])
  statement {
    actions = ["sts:AssumeRole"]
    resources = each.key == "plan" ? [
      "arn:aws:iam::*:role/${var.role_prefix}member-plan",
      "arn:aws:iam::*:role/${var.role_prefix}state-reader",
    ] : [
      "arn:aws:iam::*:role/${var.role_prefix}member-apply",
      "arn:aws:iam::*:role/${var.role_prefix}state-writer",
    ]
    dynamic "condition" {
      for_each = var.organization_id != "" ? [var.organization_id] : []
      content {
        test     = "StringEquals"
        variable = "aws:ResourceOrgID"
        values   = [condition.value]
      }
    }
  }
}
resource "aws_iam_role_policy" "spoke_assume" {
  for_each = data.aws_iam_policy_document.spoke_assume
  name     = "msp-assume-spoke-roles"
  role     = each.key == "plan" ? aws_iam_role.ci_plan_readonly.id : aws_iam_role.ci_apply.id
  policy   = each.value.json
}
