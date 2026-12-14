# The hub role that the IaC repositories' MSP workflows (msp-verify, msp-drift, msp-pr-check) sign in to through GitHub
# OIDC. It only reads: ReadOnlyAccess, the Terraform state, and a few report prefixes. It then assumes the
# <role_prefix>member-plan and <role_prefix>state-reader roles that the StackSet deploys in every account.
# The GitHub OIDC provider is created once by bootstrap/ and only looked up here.

variable "state_bucket_name" {
  type        = string
  default     = ""
  description = "Terraform state bucket. Defaults to msp-sandbox-tfstate-<account_id>."
}

variable "ci_github_repository" {
  type        = string
  default     = ""
  description = "owner/repo of the MSP repository whose workflows run this deploy (github.repository)."
}

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  state_bucket_arn   = "arn:aws:s3:::${var.state_bucket_name != "" ? var.state_bucket_name : "msp-sandbox-tfstate-${data.aws_caller_identity.current.account_id}"}"
  reports_bucket_arn = "arn:aws:s3:::msp-drift-reports-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  ci_plan_repositories = setunion(
    var.ci_github_repository != "" ? [var.ci_github_repository] : [],
    keys(var.terraform_repositories),
  )
  # GitHub sends either owner/repo or owner@<id>/repo@<id> in the sub claim, so trust both forms.
  ci_plan_subs = flatten([
    for repo in local.ci_plan_repositories : [
      "repo:${repo}:*",
      "repo:${split("/", repo)[0]}@*/${split("/", repo)[1]}@*:*",
    ]
  ])
}

data "aws_iam_policy_document" "ci_plan_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.ci_plan_subs
    }
  }
}

resource "aws_iam_role" "ci_plan_readonly" {
  name               = "msp-ci-plan-readonly"
  assume_role_policy = data.aws_iam_policy_document.ci_plan_assume.json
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
      local.state_bucket_arn,
    ]
  }

  statement {
    sid    = "TerraformStateReadOnly"
    effect = "Allow"
    actions = [
      "s3:GetObject",
    ]
    resources = [
      "${local.state_bucket_arn}/*",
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
      "${local.state_bucket_arn}/*.tflock",
    ]
  }

  statement {
    sid     = "PublishReportsAndCandidatePlans"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "${local.reports_bucket_arn}/drift-reports/*",
      "${local.reports_bucket_arn}/restore-plans/*",
      "${local.reports_bucket_arn}/deploy-plans/*",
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
      "${local.reports_bucket_arn}/approvals/*",
      "${local.reports_bucket_arn}/restore-authorizations/*",
    ]
  }

  # Central restore downloads the reviewed plan with a session policy limited to this prefix.
  statement {
    sid       = "ReadReviewedRestorePlans"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${local.reports_bucket_arn}/restore-plans/*"]
  }

  statement {
    sid    = "DenySecretsDecryption"
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
    ]
    resources = ["*"]
  }

  statement {
    sid     = "DenySsmParameterOutsideIacSecrets"
    effect  = "Deny"
    actions = ["ssm:GetParameter"]
    not_resources = [
      "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/msp/iac-secrets/*",
    ]
  }

  # The role may read anything under /msp/iac-secrets/. Every MSP workflow narrows that for its run: the
  # session policy it builds denies ssm:GetParameter outside /msp/iac-secrets/<owner>/<repo>/ of the run's own
  # repository (session_policy.own_repository_ssm_deny), so one repository cannot read another's passphrase.
  statement {
    sid     = "AllowReadIacSecretPassphrases"
    effect  = "Allow"
    actions = ["ssm:GetParameter"]
    resources = [
      "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/msp/iac-secrets/*",
    ]
  }

  statement {
    sid     = "AllowDecryptIacSecretPassphrasesViaSsm"
    effect  = "Allow"
    actions = ["kms:Decrypt"]
    resources = [
      "arn:aws:kms:${var.aws_region}:${data.aws_caller_identity.current.account_id}:key/*",
    ]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.aws_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "ci_plan_s3_and_lock" {
  name   = "msp-ci-plan-s3-and-lock"
  role   = aws_iam_role.ci_plan_readonly.id
  policy = data.aws_iam_policy_document.ci_plan_s3_and_lock.json
}

data "aws_iam_policy_document" "ci_plan_spoke_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    resources = [
      "arn:aws:iam::*:role/${var.role_prefix}member-plan",
      "arn:aws:iam::*:role/${var.role_prefix}state-reader",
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

resource "aws_iam_role_policy" "ci_plan_spoke_assume" {
  name   = "msp-assume-spoke-roles"
  role   = aws_iam_role.ci_plan_readonly.id
  policy = data.aws_iam_policy_document.ci_plan_spoke_assume.json
}

data "aws_iam_policy_document" "ci_plan_cloudformation" {
  statement {
    sid    = "CloudFormationDriftDetection"
    effect = "Allow"
    actions = [
      "cloudformation:DetectStackDrift",
      "cloudformation:DetectStackResourceDrift",
    ]
    resources = ["arn:aws:cloudformation:*:${data.aws_caller_identity.current.account_id}:stack/*/*"]
  }

  statement {
    sid    = "CloudFormationPreviewChangeSets"
    effect = "Allow"
    actions = [
      "cloudformation:CreateChangeSet",
      "cloudformation:DeleteChangeSet",
    ]
    resources = ["arn:aws:cloudformation:*:${data.aws_caller_identity.current.account_id}:stack/*/*"]
    condition {
      test     = "StringLike"
      variable = "cloudformation:ChangeSetName"
      values = [
        "msp-*",
        "arn:aws:cloudformation:*:${data.aws_caller_identity.current.account_id}:changeSet/msp-*/*",
      ]
    }
  }

  statement {
    sid     = "CloudFormationTransformChangeSets"
    effect  = "Allow"
    actions = ["cloudformation:CreateChangeSet"]
    resources = [
      "arn:aws:cloudformation:*:aws:transform/LanguageExtensions",
      "arn:aws:cloudformation:*:aws:transform/Serverless-2016-10-31",
    ]
  }
}

resource "aws_iam_role_policy" "ci_plan_cloudformation" {
  name   = "msp-ci-plan-cloudformation"
  role   = aws_iam_role.ci_plan_readonly.id
  policy = data.aws_iam_policy_document.ci_plan_cloudformation.json
}

output "ci_plan_role_arn" {
  value = aws_iam_role.ci_plan_readonly.arn
}
