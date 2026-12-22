variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "region" {
  description = "AWS region for ARN construction."
  type        = string
}

variable "account_id" {
  description = "AWS account ID for ARN construction."
  type        = string
}

variable "log_group_arn" {
  description = "CloudWatch log group ARN."
  type        = string
}

variable "log_group_name" {
  description = "CloudWatch log group name (passed to Lambda environment)."
  type        = string
}

variable "findings_table_name" {
  description = "DynamoDB findings table name."
  type        = string
}

variable "audit_bucket_name" {
  description = "Private audit S3 bucket name."
  type        = string
}

variable "lambda_timeout_seconds" {
  description = "API Lambda maximum execution time (seconds)."
  type        = number
  default     = 30

  validation {
    condition     = var.lambda_timeout_seconds > 0 && var.lambda_timeout_seconds <= 900
    error_message = "lambda_timeout_seconds must be between 1 and 900."
  }
}

variable "lambda_memory_mb" {
  description = "API Lambda memory allocation (MB)."
  type        = number
  default     = 256

  validation {
    condition     = var.lambda_memory_mb >= 128 && var.lambda_memory_mb <= 3008
    error_message = "lambda_memory_mb must be between 128 and 3008."
  }
}

# Feature flag: provisioning Cognito, API Gateway, and Lambda creates a live
# authenticated endpoint. Gate behind gate-0.2 and console acceptance tests.
variable "enable_console" {
  description = "Deploy Cognito, API Gateway, and API Lambda. Set true only after gate-0.2 Cognito/API Gateway contract is confirmed and console acceptance tests are ready."
  type        = bool
  default     = false
}

variable "lambda_package_path" {
  description = "Path to the built CCG Lambda deployment zip (from scripts/build_lambda_package.py or the root archive_file). Defaults to the committed placeholder so the module validates standalone before a real build exists."
  type        = string
  default     = ""
}

variable "lambda_package_hash" {
  description = "base64-encoded sha256 of the Lambda package, for source_code_hash change detection. Empty with the placeholder."
  type        = string
  default     = ""
}

variable "console_origin" {
  description = "Exact browser origin of the hosted console (scheme + host [+ port], no path, no wildcard), e.g. https://d111111abcdef8.cloudfront.net. Drives CORS on the HTTP API. Empty (default) emits no CORS configuration. http is accepted only for localhost."
  type        = string
  default     = ""

  validation {
    condition     = var.console_origin == "" || can(regex("^(https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|http://localhost)(:[0-9]{1,5})?$", var.console_origin))
    error_message = "console_origin must be empty or an exact origin: https://host[:port] (or http://localhost[:port]). No wildcard, path or trailing slash."
  }

  validation {
    condition     = !strcontains(var.console_origin, "*")
    error_message = "console_origin must not contain a wildcard."
  }
}


variable "auth_token_use" {
  description = "Cognito token type the API accepts (CCG_AUTH_TOKEN_USE): id or access. The handler re-asserts the token_use claim."
  type        = string
  default     = "access"

  validation {
    condition     = contains(["id", "access"], var.auth_token_use)
    error_message = "auth_token_use must be id or access."
  }
}

variable "auth_clock_skew_seconds" {
  description = "Allowed clock skew in seconds for exp/nbf checks (CCG_AUTH_CLOCK_SKEW_SECONDS), 0-120."
  type        = number
  default     = 30

  validation {
    condition     = var.auth_clock_skew_seconds >= 0 && var.auth_clock_skew_seconds <= 120 && var.auth_clock_skew_seconds == floor(var.auth_clock_skew_seconds)
    error_message = "auth_clock_skew_seconds must be an integer between 0 and 120."
  }
}

variable "cognito_deletion_protection" {
  description = "Cognito user pool deletion protection. Default ACTIVE. Teardown applies INACTIVE first, then sets enable_console = false (docs/TEARDOWN_RUNBOOK.md)."
  type        = string
  default     = "ACTIVE"

  validation {
    condition     = contains(["ACTIVE", "INACTIVE"], var.cognito_deletion_protection)
    error_message = "cognito_deletion_protection must be ACTIVE or INACTIVE."
  }
}
