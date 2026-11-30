# Learner Lab does not allow creating IAM roles; every task uses LabRole.
data "aws_caller_identity" "current" {}

locals {
  lab_role_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/LabRole"
}

module "network" {
  source = "./modules/network"

  name                       = var.name
  region                     = var.region
  app_port                   = var.app_port
  enable_nat                 = var.enable_nat
  enable_interface_endpoints = var.enable_interface_endpoints
  create_outsider_sg         = var.create_outsider_sg
}

module "staging" {
  source = "./modules/staging"

  name               = var.name
  vpc_id             = module.network.vpc_id
  private_subnet_ids = module.network.private_subnet_ids
  alb_sg_id          = module.network.sg_staging_alb_id
  app_sg_id          = module.network.sg_staging_app_id
  image              = var.staging_image
  app_port           = var.app_port
  desired_count      = var.staging_desired_count
  role_arn           = local.lab_role_arn
}

module "pentest" {
  source = "./modules/pentest"

  name     = var.name
  image    = var.pentest_image
  role_arn = local.lab_role_arn
}

module "trigger" {
  source = "./modules/trigger"

  name              = var.name
  role_arn          = local.lab_role_arn
  lambdas_dir       = "${path.root}/../../lambdas"
  cluster_arn       = module.staging.cluster_arn
  task_family       = module.pentest.task_family
  subnet_ids        = module.network.private_subnet_ids
  security_group_id = module.network.sg_pentest_worker_id
  allowed_target    = "http://${module.staging.alb_dns_name}"
  default_endpoints = var.default_endpoints
}

module "alerts" {
  source = "./modules/alerts"

  name           = var.name
  role_arn       = local.lab_role_arn
  lambdas_dir    = "${path.root}/../../lambdas"
  reports_bucket  = module.pentest.reports_bucket
  alert_emails    = var.alert_emails
  scans_table     = module.data.scans_table
  merges_table    = module.data.merges_table
  token_secret_id = aws_secretsmanager_secret.github_token.name
}

# ---------- Stage 1 (SAST) and shared data ----------

# GitHub token used by the SAST worker and Lambdas (statuses, comments, code download).
# The value comes from terraform.tfvars (never committed); state is encrypted in S3.
resource "aws_secretsmanager_secret" "github_token" {
  name                    = "${var.name}/github-token"
  description             = "GitHub fine-grained token for DoubleCheck"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "github_token" {
  secret_id     = aws_secretsmanager_secret.github_token.id
  secret_string = var.github_token
}

module "data" {
  source = "./modules/data"
  name   = var.name
}

module "sast" {
  source = "./modules/sast"

  name              = var.name
  role_arn          = local.lab_role_arn
  lambdas_dir       = "${path.root}/../../lambdas"
  image             = var.sast_image
  cluster_arn       = module.staging.cluster_arn
  subnet_ids        = var.sast_in_public_subnet ? module.network.public_subnet_ids : module.network.private_subnet_ids
  assign_public_ip  = var.sast_in_public_subnet
  security_group_id = module.network.sg_sast_scanner_id
  reports_bucket    = module.pentest.reports_bucket
  scans_table       = module.data.scans_table
  jobs_table        = module.data.jobs_table
  merges_table      = module.data.merges_table
  alerts_topic_arn  = module.alerts.topic_arn
  token_secret_id   = aws_secretsmanager_secret.github_token.name
  desired_count     = var.sast_desired_count

  depends_on = [aws_secretsmanager_secret_version.github_token]
}

module "dashboard" {
  source = "./modules/dashboard"

  name              = var.name
  role_arn          = local.lab_role_arn
  lambdas_dir       = "${path.root}/../../lambdas"
  api_id            = module.sast.api_id
  api_execution_arn = module.sast.api_execution_arn
  scans_table       = module.data.scans_table
}
