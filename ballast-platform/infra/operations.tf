# Claims/revisions must survive Fargate replacements. No automatic TTL deletion:
# an expired lease is not evidence that a GitHub publication did not happen.
resource "aws_dynamodb_table" "operations" {
  name         = "ballast-platform-operations"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "key"

  attribute {
    name = "key"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  deletion_protection_enabled = true
}
