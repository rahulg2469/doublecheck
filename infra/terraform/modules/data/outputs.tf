output "scans_table" { value = aws_dynamodb_table.scans.name }
output "jobs_table" { value = aws_dynamodb_table.jobs.name }
output "merges_table" { value = aws_dynamodb_table.merges.name }
