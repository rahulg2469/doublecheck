# Dashboard on the same public HTTP API as the webhook (CloudFront is blocked in Learner Lab):
#   GET /                                      -> dashboard-site Lambda (the page, over HTTPS)
#   GET /api/repos, /api/scans, /api/trends    -> dashboard-api Lambda (read-only JSON from doublecheck-scans)

data "archive_file" "api" {
  type        = "zip"
  source_file = "${var.lambdas_dir}/dashboard-api/index.mjs"
  output_path = "${path.module}/.build/dashboard-api.zip"
}

data "archive_file" "site" {
  type        = "zip"
  source_dir  = "${var.lambdas_dir}/dashboard-site"
  output_path = "${path.module}/.build/dashboard-site.zip"
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${var.name}-dashboard-api"
  retention_in_days = 7
}

resource "aws_cloudwatch_log_group" "site" {
  name              = "/aws/lambda/${var.name}-dashboard-site"
  retention_in_days = 7
}

resource "aws_lambda_function" "api" {
  function_name    = "${var.name}-dashboard-api"
  role             = var.role_arn
  runtime          = "nodejs22.x"
  handler          = "index.handler"
  filename         = data.archive_file.api.output_path
  source_code_hash = data.archive_file.api.output_base64sha256
  timeout          = 15
  memory_size      = 256

  environment {
    variables = { SCANS_TABLE = var.scans_table }
  }

  depends_on = [aws_cloudwatch_log_group.api]
}

resource "aws_lambda_function" "site" {
  function_name    = "${var.name}-dashboard-site"
  role             = var.role_arn
  runtime          = "nodejs22.x"
  handler          = "index.handler"
  filename         = data.archive_file.site.output_path
  source_code_hash = data.archive_file.site.output_base64sha256
  timeout          = 5
  memory_size      = 128

  depends_on = [aws_cloudwatch_log_group.site]
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = var.api_id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_integration" "site" {
  api_id                 = var.api_id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.site.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "api" {
  for_each  = toset(["GET /api/repos", "GET /api/scans", "GET /api/trends"])
  api_id    = var.api_id
  route_key = each.key
  target    = "integrations/${aws_apigatewayv2_integration.api.id}"
}

resource "aws_apigatewayv2_route" "site" {
  api_id    = var.api_id
  route_key = "GET /"
  target    = "integrations/${aws_apigatewayv2_integration.site.id}"
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${var.api_execution_arn}/*/GET/api/*"
}

resource "aws_lambda_permission" "site" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.site.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${var.api_execution_arn}/*/GET/"
}
