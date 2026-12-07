terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { Project = "cloudsentinel", ManagedBy = "terraform" } }
}

locals { name = "cloudsentinel" }

# ---------- Ingestion ----------
resource "aws_kinesis_stream" "flows" {
  name             = "${local.name}-flows"
  retention_period = 24
  encryption_type  = "KMS"
  kms_key_id       = "alias/aws/kinesis"
  stream_mode_details { stream_mode = "ON_DEMAND" }
}

# ---------- Storage ----------
resource "aws_dynamodb_table" "detections" {
  name         = "${local.name}-detections"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "device_id"
  range_key    = "ts_seq"
  attribute {
    name = "device_id"
    type = "S"
  }
  attribute {
    name = "ts_seq"
    type = "S"
  }
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }
}

# ---------- Alerting ----------
resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${local.name}-detector-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

# ---------- Detector Lambda (container image with scikit-learn model) ----------
resource "aws_ecr_repository" "detector" {
  name                 = "${local.name}-detector"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_lambda_function" "detector" {
  function_name = "${local.name}-detector"
  role          = aws_iam_role.detector.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.detector.repository_url}:${var.image_tag}"
  image_config { command = ["detector.handler"] }
  memory_size = 1024
  timeout     = 60
  tracing_config { mode = "Active" }
  environment {
    variables = {
      DETECTIONS_TABLE = aws_dynamodb_table.detections.name
      ALERT_TOPIC_ARN  = aws_sns_topic.alerts.arn
      ALERT_CONFIDENCE = "0.80"
    }
  }
}

resource "aws_lambda_event_source_mapping" "kinesis" {
  event_source_arn                   = aws_kinesis_stream.flows.arn
  function_name                      = aws_lambda_function.detector.arn
  starting_position                  = "LATEST"
  batch_size                         = 500
  maximum_batching_window_in_seconds = 2
  parallelization_factor             = 2
  bisect_batch_on_function_error     = true
  maximum_retry_attempts             = 3
  function_response_types            = ["ReportBatchItemFailures"]
  destination_config {
    on_failure { destination_arn = aws_sqs_queue.dlq.arn }
  }
}

# ---------- Query API ----------
resource "aws_lambda_function" "api" {
  function_name = "${local.name}-api"
  role          = aws_iam_role.api.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.detector.repository_url}:${var.image_tag}"
  image_config { command = ["api.handler"] }
  memory_size = 256
  timeout     = 10
  environment {
    variables = { DETECTIONS_TABLE = aws_dynamodb_table.detections.name }
  }
}

resource "aws_apigatewayv2_api" "http" {
  name          = "${local.name}-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.http.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "detections" {
  api_id             = aws_apigatewayv2_api.http.id
  route_key          = "GET /devices/{device_id}/detections"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.http.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 20
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.http.execution_arn}/*/*"
}

# ---------- Monitoring ----------
resource "aws_cloudwatch_metric_alarm" "ddos_spike" {
  alarm_name          = "${local.name}-ddos-spike"
  namespace           = "CloudSentinel"
  metric_name         = "Detections"
  dimensions          = { Attack = "DDoS" }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 2
  threshold           = var.ddos_alarm_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "iterator_age" {
  alarm_name          = "${local.name}-consumer-lag"
  namespace           = "AWS/Lambda"
  metric_name         = "IteratorAge"
  dimensions          = { FunctionName = aws_lambda_function.detector.function_name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 5
  threshold           = 60000
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
