variable "name" { type = string }
variable "role_arn" { type = string }
variable "lambdas_dir" { type = string }
variable "reports_bucket" { type = string }
variable "alert_emails" { type = list(string) }
variable "scans_table" { type = string }
variable "merges_table" { type = string }
variable "token_secret_id" { type = string }
