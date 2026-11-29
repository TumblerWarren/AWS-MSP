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
}

data "aws_iam_policy_document" "drift_reports_bucket_policy" {
  statement {
    sid    = "EnforceConditionalWriteOnApprovals"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.platform_task.arn]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.drift_reports.arn}/approvals/*"]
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
    resources = ["${aws_s3_bucket.drift_reports.arn}/approvals/*"]
  }
}

resource "aws_s3_bucket_policy" "drift_reports" {
  bucket = aws_s3_bucket.drift_reports.id
  policy = data.aws_iam_policy_document.drift_reports_bucket_policy.json
}
