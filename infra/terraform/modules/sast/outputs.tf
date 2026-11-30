output "api_id" { value = aws_apigatewayv2_api.public.id }
output "api_endpoint" { value = aws_apigatewayv2_api.public.api_endpoint }
output "api_execution_arn" { value = aws_apigatewayv2_api.public.execution_arn }
output "webhook_url" { value = "${aws_apigatewayv2_api.public.api_endpoint}/webhook" }
output "webhook_secret_name" { value = aws_secretsmanager_secret.webhook.name }
output "queue_url" { value = aws_sqs_queue.jobs.url }
