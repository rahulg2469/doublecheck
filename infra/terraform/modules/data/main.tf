# DynamoDB tables (docs/contracts.md sections 6 and 7), on-demand billing.

# Scan history: one item per finished scan (SAST and pentest)
#   base table  repo + scanAt     -> "history for a repo"
#   GSI ByStream stream + scanAt  -> "compare with the previous scan"
resource "aws_dynamodb_table" "scans" {
  name         = "${var.name}-scans"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "repo"
  range_key    = "scanAt"

  attribute {
    name = "repo"
    type = "S"
  }
  attribute {
    name = "scanAt"
    type = "S"
  }
  attribute {
    name = "stream"
    type = "S"
  }

  global_secondary_index {
    name            = "ByStream"
    hash_key        = "stream"
    range_key       = "scanAt"
    projection_type = "ALL"
  }
}

# In-progress jobs, kept apart from history; the sweeper finds stuck ones by status
resource "aws_dynamodb_table" "jobs" {
  name         = "${var.name}-jobs"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "jobId"

  attribute {
    name = "jobId"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
  attribute {
    name = "createdAt"
    type = "S"
  }

  global_secondary_index {
    name            = "ByStatus"
    hash_key        = "status"
    range_key       = "createdAt"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "expiresAt"
    enabled        = true
  }
}

# Merge commit -> PR, so pentest results can find the PR that caused a deploy
resource "aws_dynamodb_table" "merges" {
  name         = "${var.name}-merges"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "repo"
  range_key    = "commitSha"

  attribute {
    name = "repo"
    type = "S"
  }
  attribute {
    name = "commitSha"
    type = "S"
  }
}
