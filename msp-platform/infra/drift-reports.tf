resource "aws_s3_bucket" "drift_reports" {
  bucket = "msp-drift-reports-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
}

resource "aws_s3_bucket_public_access_block" "drift_reports" {
  bucket                  = aws_s3_bucket.drift_reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "drift_reports" {
  bucket = aws_s3_bucket.drift_reports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "drift_reports" {
  bucket = aws_s3_bucket.drift_reports.id

  rule {
    id     = "expire-binary-restore-plans"
    status = "Enabled"

    filter {
      prefix = "restore-plans/"
    }

    expiration {
      days = 1
    }
  }

  rule {
    id     = "expire-binary-deploy-plans"
    status = "Enabled"

    filter {
      prefix = "deploy-plans/"
    }

    expiration {
      days = 1
    }
  }

  rule {
    id     = "expire-drift-reports"
    status = "Enabled"

    filter {
      prefix = "drift-reports/"
    }

    expiration {
      days = 14
    }
  }

  rule {
    id     = "expire-approval-records"
    status = "Enabled"

    filter {
      prefix = "approvals/"
    }

    expiration {
      days = 14
    }
  }

  rule {
    id     = "expire-restore-authorizations"
    status = "Enabled"

    filter {
      prefix = "restore-authorizations/"
    }

    expiration {
      days = 14
    }
  }
}

locals {
  # The only principals that may write approvals/* and restore-authorizations/*. The runner and the CI roles are not
  # among them: they read these objects and cannot create or replace them.
  approval_writer_arns = distinct(concat([aws_iam_role.platform_task.arn], var.approval_writer_principal_arns))
  # Roles that run destroy-platform-infra.yml (bootstrap creates both). They may delete these records so the bucket can
  # be emptied and destroyed. Deleting a record can only make a gate or restore fail closed; it cannot authorize anything.
  approval_teardown_arns = [
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/msp-ci-apply",
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/msp-ci-terraform",
  ]
  approval_protected_resources = [
    "${aws_s3_bucket.drift_reports.arn}/approvals/*",
    "${aws_s3_bucket.drift_reports.arn}/restore-authorizations/*",
  ]
}

data "aws_iam_policy_document" "drift_reports_bucket_policy" {
  # Trust model of PR approval records and restore authorizations: the backend writes, everyone else reads.
  statement {
    sid    = "DenyApprovalPrefixWritesExceptBackend"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions = [
      "s3:PutObject",
      "s3:PutObjectAcl",
      "s3:PutObjectVersionAcl",
    ]
    resources = local.approval_protected_resources
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = local.approval_writer_arns
    }
  }

  statement {
    sid    = "DenyApprovalPrefixDeletesExceptTeardown"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]
    resources = local.approval_protected_resources
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = local.approval_teardown_arns
    }
  }

  statement {
    sid    = "EnforceConditionalWriteOnApprovals"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.platform_task.arn]
    }
    actions   = ["s3:PutObject"]
    resources = local.approval_protected_resources
    condition {
      test     = "StringNotEquals"
      variable = "s3:if-none-match"
      values   = ["*"]
    }
  }

  statement {
    sid    = "DenyDeleteApprovals"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.platform_task.arn]
    }
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]
    resources = local.approval_protected_resources
  }
}

resource "aws_s3_bucket_policy" "drift_reports" {
  bucket = aws_s3_bucket.drift_reports.id
  policy = data.aws_iam_policy_document.drift_reports_bucket_policy.json
}
