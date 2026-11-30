# Stage 1 (Rahul's code): SAST on every pull request.
#   GitHub webhook --> API Gateway POST /webhook --> webhook-intake Lambda
#     --> SQS sast-jobs --> SAST worker (ECS service, private subnets, NAT to GitHub)
#     --> PR status + comment, report to S3, summary to doublecheck-scans
#   3 failed tries --> DLQ --> dlq-handler Lambda (PR "error", job ERROR, SNS)
#   every 5 min    --> sweeper Lambda (closes jobs stuck over 10 min)

data "aws_region" "current" {}

# ---------- webhook secret (shared with GitHub's webhook settings) ----------
resource "random_password" "webhook" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "webhook" {
  name                    = "${var.name}/github-webhook-secret"
  description             = "HMAC secret GitHub uses to sign webhooks"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "webhook" {
  secret_id     = aws_secretsmanager_secret.webhook.id
  secret_string = random_password.webhook.result
}

# ---------- queue: 3 tries, then the dead-letter queue ----------
resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-sast-jobs-dlq"
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "jobs" {
  name                       = "${var.name}-sast-jobs"
  visibility_timeout_seconds = 120
  receive_wait_time_seconds  = 20
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })
}

# ---------- Lambda code ----------
data "archive_file" "fn" {
  for_each    = toset(["webhook-intake", "dlq-handler", "sweeper"])
  type        = "zip"
  source_file = "${var.lambdas_dir}/${each.key}/index.mjs"
  output_path = "${path.module}/.build/${each.key}.zip"
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = toset(["webhook-intake", "dlq-handler", "sweeper"])
  name              = "/aws/lambda/${var.name}-${each.key}"
  retention_in_days = 7
}

locals {
  fn_env = {
    "webhook-intake" = {
      SECRET_ID       = aws_secretsmanager_secret.webhook.name
      TOKEN_SECRET_ID = var.token_secret_id
      QUEUE_URL       = aws_sqs_queue.jobs.url
      JOBS_TABLE      = var.jobs_table
      MERGES_TABLE    = var.merges_table
    }
    "dlq-handler" = {
      TOKEN_SECRET_ID  = var.token_secret_id
      JOBS_TABLE       = var.jobs_table
      ALERTS_TOPIC_ARN = var.alerts_topic_arn
    }
    "sweeper" = {
      TOKEN_SECRET_ID  = var.token_secret_id
      JOBS_TABLE       = var.jobs_table
      ALERTS_TOPIC_ARN = var.alerts_topic_arn
      STALE_MINUTES    = "10"
    }
  }
}

resource "aws_lambda_function" "fn" {
  for_each         = local.fn_env
  function_name    = "${var.name}-${each.key}"
  role             = var.role_arn
  runtime          = "nodejs22.x"
  handler          = "index.handler"
  filename         = data.archive_file.fn[each.key].output_path
  source_code_hash = data.archive_file.fn[each.key].output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = each.value
  }

  depends_on = [aws_cloudwatch_log_group.fn]
}

# DLQ --> dlq-handler (it reports per-message failures back to SQS)
resource "aws_lambda_event_source_mapping" "dlq" {
  event_source_arn        = aws_sqs_queue.dlq.arn
  function_name           = aws_lambda_function.fn["dlq-handler"].arn
  batch_size              = 1
  function_response_types = ["ReportBatchItemFailures"]
}

# Every 5 minutes --> sweeper
resource "aws_cloudwatch_event_rule" "sweeper" {
  name                = "${var.name}-sweeper"
  description         = "Close SAST jobs stuck in PENDING or RUNNING"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_target" "sweeper" {
  rule = aws_cloudwatch_event_rule.sweeper.name
  arn  = aws_lambda_function.fn["sweeper"].arn
}

resource "aws_lambda_permission" "sweeper" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["sweeper"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sweeper.arn
}

# ---------- public HTTPS API: webhook now, dashboard routes added by the dashboard module ----------
resource "aws_apigatewayv2_api" "public" {
  name          = "${var.name}-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.public.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 20
    throttling_rate_limit  = 10
  }
}

resource "aws_apigatewayv2_integration" "webhook" {
  api_id                 = aws_apigatewayv2_api.public.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.fn["webhook-intake"].invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "webhook" {
  api_id    = aws_apigatewayv2_api.public.id
  route_key = "POST /webhook"
  target    = "integrations/${aws_apigatewayv2_integration.webhook.id}"
}

resource "aws_lambda_permission" "webhook" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["webhook-intake"].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.public.execution_arn}/*/POST/webhook"
}

# ---------- SAST worker: always-on ECS service that long-polls the queue ----------
resource "aws_cloudwatch_log_group" "worker" {
  name              = "/${var.name}/sast-scanner"
  retention_in_days = 7
}

resource "aws_ecs_task_definition" "worker" {
  family                   = "sast-scanner"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = var.role_arn
  task_role_arn            = var.role_arn

  container_definitions = jsonencode([{
    name      = "sast-scanner"
    image     = var.image
    essential = true
    environment = [
      { name = "QUEUE_URL", value = aws_sqs_queue.jobs.url },
      { name = "TOKEN_SECRET_ID", value = var.token_secret_id },
      { name = "REPORTS_BUCKET", value = var.reports_bucket },
      { name = "SCANS_TABLE", value = var.scans_table },
      { name = "JOBS_TABLE", value = var.jobs_table },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.worker.name
        awslogs-region        = data.aws_region.current.region
        awslogs-stream-prefix = "sast"
      }
    }
  }])
}

resource "aws_ecs_service" "worker" {
  name            = "sast-scanner"
  cluster         = var.cluster_arn
  task_definition = aws_ecs_task_definition.worker.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = [var.security_group_id]
    assign_public_ip = var.assign_public_ip
  }

  # New task running before the old one stops
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
}
