variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "image_tag" {
  type        = string
  description = "Tag of the detector image pushed to ECR"
  default     = "v1"
}

variable "alert_email" {
  type        = string
  description = "Email subscribed to SNS alerts (confirm the subscription mail)"
  default     = ""
}

variable "ddos_alarm_threshold" {
  type    = number
  default = 100
}

output "stream_name" { value = aws_kinesis_stream.flows.name }
output "api_url" { value = aws_apigatewayv2_stage.default.invoke_url }
output "ecr_repo" { value = aws_ecr_repository.detector.repository_url }
output "alerts_topic" { value = aws_sns_topic.alerts.arn }
