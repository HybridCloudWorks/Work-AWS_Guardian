# Plan-mode, credential-free assertions for task 9.6 (issues #86, #87, #89,
# #82; CCG-REQ-036, CCG-REQ-038, CCG-REQ-039).
#
# A mock AWS provider supplies computed values; no AWS calls are made. Module
# runs target a single module. data.aws_iam_policy_document `json` is a mock
# value under mock_provider, so policy assertions inspect the configured
# statement blocks. The IAM-role invoke denies are asserted on rendered JSON in
# tests/iam_negative_permissions.tftest.hcl (application_roles_deny_direct_tool_invoke).
#
# Run from the repository root:
#   terraform init -backend=false -input=false
#   terraform test

mock_provider "aws" {}

# --- #87: assume_role_arn input validation (P1-P2) ---------------------------
# Variable validation runs before planning, so the root config can be used.
# The null default emits no assume_role block (dynamic for_each over []), which
# `terraform validate` covers; a positive root plan is not possible under the
# mock provider (see storage_retention.tftest.hcl note).

run "root_rejects_non_role_assume_role_arn" {
  command = plan

  variables {
    assume_role_arn = "arn:aws:iam::123456789012:user/alice"
  }

  expect_failures = [var.assume_role_arn]
}

run "root_rejects_wildcard_assume_role_arn" {
  command = plan

  variables {
    assume_role_arn = "*"
  }

  expect_failures = [var.assume_role_arn]
}

# --- #89: console_origin must be exact (P3-P5) -------------------------------
# Asserted on the console-api module: the root console_origin variable carries
# the same validation, but a root plan continues past a failed variable that is
# not used by the provider and then hits the mock-provider coalesce() limits.
# Asserted on the console-api module: the root console_origin variable carries
# the same validation, but a root plan continues past a failed variable that is
# not used by the provider and then hits the mock-provider coalesce() limits.

run "console_api_rejects_wildcard_console_origin" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    console_origin      = "*"
  }

  expect_failures = [var.console_origin]
}

run "console_api_rejects_console_origin_with_path" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    console_origin      = "https://console.example.com/app"
  }

  expect_failures = [var.console_origin]
}

run "console_api_rejects_wildcard_subdomain_origin" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    console_origin      = "https://*.example.com"
  }

  expect_failures = [var.console_origin]
}

run "console_api_exact_origin_cors" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    console_origin      = "https://d111111abcdef8.cloudfront.net"
  }

  assert {
    condition     = length(aws_apigatewayv2_api.console[0].cors_configuration) == 1
    error_message = "C1: CORS must be configured when console_origin is set."
  }

  assert {
    condition     = length(aws_apigatewayv2_api.console[0].cors_configuration[0].allow_origins) == 1 && contains(tolist(aws_apigatewayv2_api.console[0].cors_configuration[0].allow_origins), "https://d111111abcdef8.cloudfront.net")
    error_message = "C2: CORS must allow exactly the configured origin and nothing else."
  }

  assert {
    condition     = aws_apigatewayv2_api.console[0].cors_configuration[0].allow_credentials == true && !contains(tolist(aws_apigatewayv2_api.console[0].cors_configuration[0].allow_origins), "*")
    error_message = "C3: credentials are allowed only together with an exact (non-wildcard) origin."
  }

  assert {
    condition     = contains(tolist(aws_apigatewayv2_api.console[0].cors_configuration[0].allow_headers), "x-ccg-request-id")
    error_message = "C4: the CSRF header X-CCG-Request-Id must be an allowed CORS header."
  }
}

run "console_api_no_origin_no_cors" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
  }

  assert {
    condition     = length(aws_apigatewayv2_api.console[0].cors_configuration) == 0
    error_message = "C5: no CORS configuration may be emitted while console_origin is empty."
  }

  assert {
    condition     = aws_cognito_user_pool.poc[0].deletion_protection == "ACTIVE"
    error_message = "D1: Cognito deletion protection must still default to ACTIVE."
  }
}

# Teardown step 1: INACTIVE is accepted, anything else is rejected (D2-D3).
run "console_api_cognito_protection_can_be_disabled_for_teardown" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix                 = "ccg-poc"
    region                      = "us-east-1"
    account_id                  = "123456789012"
    log_group_arn               = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name              = "ccg-poc"
    findings_table_name         = "ccg-poc-findings"
    audit_bucket_name           = "ccg-poc-audit"
    enable_console              = true
    cognito_deletion_protection = "INACTIVE"
  }

  assert {
    condition     = aws_cognito_user_pool.poc[0].deletion_protection == "INACTIVE"
    error_message = "D2: teardown must be able to set Cognito deletion protection INACTIVE."
  }
}

run "console_api_cognito_protection_rejects_other_values" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix                 = "ccg-poc"
    region                      = "us-east-1"
    account_id                  = "123456789012"
    log_group_arn               = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name              = "ccg-poc"
    findings_table_name         = "ccg-poc-findings"
    audit_bucket_name           = "ccg-poc-audit"
    enable_console              = true
    cognito_deletion_protection = "OFF"
  }

  expect_failures = [var.cognito_deletion_protection]
}

# --- #82: tool Lambda resource policy names only the Gateway role (L1-L3) ----

run "tool_lambda_permission_gateway_role_only" {
  command = plan

  module {
    source = "./modules/remediation-tools"
  }

  variables {
    name_prefix                = "ccg-poc"
    region                     = "us-east-1"
    account_id                 = "123456789012"
    log_group_arn              = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name             = "ccg-poc"
    tool_execution_role_arn    = "arn:aws:iam::123456789012:role/ccg-poc-tool-exec"
    findings_table_name        = "ccg-poc-findings"
    audit_bucket_name          = "ccg-poc-audit"
    enable_remediation_tools   = true
    gateway_execution_role_arn = "arn:aws:iam::123456789012:role/ccg-poc-agentcore-gateway"
  }

  assert {
    condition = alltrue([
      for p in [
        aws_lambda_permission.gateway_invoke_sg_correction[0],
        aws_lambda_permission.gateway_invoke_s3_encryption[0],
        aws_lambda_permission.gateway_invoke_tagging[0],
        aws_lambda_permission.gateway_invoke_key_rotation[0],
      ] : p.principal == "arn:aws:iam::123456789012:role/ccg-poc-agentcore-gateway" && p.action == "lambda:InvokeFunction"
    ])
    error_message = "L1: each tool Lambda permission must name only the Gateway execution role."
  }

  assert {
    condition = alltrue([
      for p in [
        aws_lambda_permission.gateway_invoke_sg_correction[0],
        aws_lambda_permission.gateway_invoke_s3_encryption[0],
        aws_lambda_permission.gateway_invoke_tagging[0],
        aws_lambda_permission.gateway_invoke_key_rotation[0],
      ] : p.principal != "*" && p.function_url_auth_type == null
    ])
    error_message = "L2: no tool Lambda permission may be public or create a function URL path."
  }
}

run "tool_lambda_permission_rejects_non_role_principal" {
  command = plan

  module {
    source = "./modules/remediation-tools"
  }

  variables {
    name_prefix                = "ccg-poc"
    region                     = "us-east-1"
    account_id                 = "123456789012"
    log_group_arn              = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name             = "ccg-poc"
    findings_table_name        = "ccg-poc-findings"
    audit_bucket_name          = "ccg-poc-audit"
    enable_remediation_tools   = true
    gateway_execution_role_arn = "*"
  }

  expect_failures = [var.gateway_execution_role_arn]
}

# --- #86: audit bucket append-only shape for application roles (A1-A5) -------

run "audit_bucket_application_role_denies" {
  command = plan

  module {
    source = "./modules/audit-storage"
  }

  variables {
    name_prefix           = "ccg-poc"
    audit_expiration_days = 30
    enable_access_logging = true
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.bucket.statement :
      s.sid if s.sid == "DenyApplicationRoleObjectDeletion" && s.effect == "Deny" &&
      contains(tolist(s.actions), "s3:DeleteObject") && contains(tolist(s.actions), "s3:DeleteObjectVersion")
    ]) == 1
    error_message = "A1: application roles must be denied s3:DeleteObject and s3:DeleteObjectVersion."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.bucket.statement :
      s.sid if s.sid == "DenyApplicationRoleOverwrite" && s.effect == "Deny" &&
      contains(tolist(s.actions), "s3:PutObject") &&
      length([for c in s.condition : c if c.test == "Null" && c.variable == "s3:if-none-match" && contains(tolist(c.values), "true")]) == 1
    ]) == 1
    error_message = "A2: application-role PutObject without If-None-Match must be denied (no overwrite path)."
  }

  assert {
    condition = alltrue([
      for s in data.aws_iam_policy_document.bucket.statement :
      length([
        for c in s.condition : c
        if c.test == "ArnLike" && c.variable == "aws:PrincipalArn" && length(c.values) == 5 &&
        alltrue([for v in c.values : endswith(v, "role/ccg-poc-discovery") || endswith(v, "role/ccg-poc-tool-exec") || endswith(v, "role/ccg-poc-ctrl-plane") || endswith(v, "role/ccg-poc-audit-reader") || endswith(v, "role/ccg-poc-api")])
      ]) == 1
      if startswith(s.sid, "DenyApplicationRole")
    ])
    error_message = "A3: the denies must be scoped to exactly the five application roles (deploy role excluded for teardown)."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.bucket.statement :
      s.sid if s.sid == "DenyApplicationRoleBucketControlChanges" &&
      contains(tolist(s.actions), "s3:PutLifecycleConfiguration") && contains(tolist(s.actions), "s3:PutBucketPolicy")
    ]) == 1
    error_message = "A4: application roles must not change the bucket policy, versioning or lifecycle."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.audit.rule[0].expiration[0].days == 30
    error_message = "A5: lifecycle expiration (performed by the S3 service) must remain in place."
  }
}

# --- console-hosting (H1-H9) -------------------------------------------------

run "console_hosting_disabled_by_default" {
  command = plan

  module {
    source = "./modules/console-hosting"
  }

  variables {
    name_prefix = "ccg-poc"
  }

  assert {
    condition     = length(aws_s3_bucket.site) == 0 && length(aws_cloudfront_distribution.site) == 0 && length(aws_cloudfront_response_headers_policy.security) == 0
    error_message = "H1: console hosting must create nothing while enable_console_hosting = false."
  }
}

run "console_hosting_enabled_headers" {
  command = plan

  module {
    source = "./modules/console-hosting"
  }

  variables {
    name_prefix            = "ccg-poc"
    enable_console_hosting = true
    api_origin             = "https://abc123.execute-api.us-east-1.amazonaws.com"
  }

  assert {
    condition = output.content_security_policy == join("; ", [
      "default-src 'self'",
      "script-src 'self'",
      "connect-src 'self' https://abc123.execute-api.us-east-1.amazonaws.com",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "object-src 'none'",
    ])
    error_message = "H2: CSP must match the approved directive set exactly."
  }

  assert {
    condition     = aws_cloudfront_response_headers_policy.security[0].security_headers_config[0].content_security_policy[0].content_security_policy == output.content_security_policy
    error_message = "H3: the response headers policy must carry the CSP."
  }

  assert {
    condition     = length(aws_cloudfront_response_headers_policy.security[0].security_headers_config[0].content_type_options) == 1
    error_message = "H4: X-Content-Type-Options nosniff must be set."
  }

  assert {
    condition     = aws_cloudfront_response_headers_policy.security[0].security_headers_config[0].referrer_policy[0].referrer_policy == "no-referrer"
    error_message = "H5: Referrer-Policy must be no-referrer."
  }

  assert {
    condition = anytrue([
      for i in aws_cloudfront_response_headers_policy.security[0].custom_headers_config[0].items :
      i.header == "Permissions-Policy" && i.value == "microphone=(), camera=()"
    ])
    error_message = "H6: Permissions-Policy must be microphone=(), camera=()."
  }

  assert {
    condition     = aws_cloudfront_response_headers_policy.security[0].security_headers_config[0].strict_transport_security[0].access_control_max_age_sec >= 31536000
    error_message = "H7: HSTS must be set with max-age of at least one year."
  }

  assert {
    condition     = aws_cloudfront_distribution.site[0].price_class == "PriceClass_100" && aws_cloudfront_distribution.site[0].default_cache_behavior[0].viewer_protocol_policy == "redirect-to-https"
    error_message = "H8: distribution must use PriceClass_100 and redirect to HTTPS."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.site[0].block_public_policy == true && aws_s3_bucket_public_access_block.site[0].restrict_public_buckets == true && aws_cloudfront_origin_access_control.site[0].signing_behavior == "always"
    error_message = "H9: the site bucket must be private and reached only through OAC."
  }
}

run "console_hosting_versioning_lifecycle_logging" {
  command = plan

  module {
    source = "./modules/console-hosting"
  }

  variables {
    name_prefix            = "ccg-poc"
    enable_console_hosting = true
    enable_access_logging  = true
    access_log_bucket_name = "ccg-poc-audit-example"
  }

  assert {
    condition     = aws_s3_bucket_versioning.site[0].versioning_configuration[0].status == "Enabled"
    error_message = "Triage 10.1: the site bucket must be versioned (CKV_AWS_21)."
  }

  assert {
    condition     = anytrue([for r in aws_s3_bucket_lifecycle_configuration.site[0].rule : r.status == "Enabled" && length(r.noncurrent_version_expiration) == 1])
    error_message = "Triage 10.1: noncurrent site versions must expire (CKV2_AWS_61)."
  }

  assert {
    condition     = aws_s3_bucket_logging.site[0].target_prefix == "log/console/" && aws_s3_bucket_logging.site[0].target_bucket == "ccg-poc-audit-example"
    error_message = "Triage 10.1: site access logs must go to the audit bucket under log/console/ (CKV_AWS_18)."
  }
}

run "console_hosting_connect_src_self_only_without_api" {
  command = plan

  module {
    source = "./modules/console-hosting"
  }

  variables {
    name_prefix            = "ccg-poc"
    enable_console_hosting = true
  }

  assert {
    condition     = strcontains(output.content_security_policy, "connect-src 'self';")
    error_message = "H10: without api_origin, connect-src must be 'self' only."
  }
}

# --- Task 9.10: API Lambda receives the auth claim configuration (#80) -------
run "console_api_lambda_gets_auth_env" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    auth_token_use      = "id"
  }

  assert {
    condition = alltrue([
      for k in ["CCG_AUTH_ISSUER", "CCG_AUTH_CLIENT_ID", "CCG_AUTH_TOKEN_USE", "CCG_AUTH_CLOCK_SKEW_SECONDS"] :
      contains(keys(aws_lambda_function.api[0].environment[0].variables), k)
    ])
    error_message = "A1: the API Lambda must receive all four CCG_AUTH_* variables."
  }

  assert {
    condition     = aws_lambda_function.api[0].environment[0].variables["CCG_AUTH_TOKEN_USE"] == "id" && aws_lambda_function.api[0].environment[0].variables["CCG_AUTH_CLOCK_SKEW_SECONDS"] == "30"
    error_message = "A2: token_use and the default 30s skew must pass through."
  }
}

run "console_api_rejects_bad_token_use" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix         = "ccg-poc"
    region              = "us-east-1"
    account_id          = "123456789012"
    log_group_arn       = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name      = "ccg-poc"
    findings_table_name = "ccg-poc-findings"
    audit_bucket_name   = "ccg-poc-audit"
    enable_console      = true
    auth_token_use      = "refresh"
  }

  expect_failures = [var.auth_token_use]
}

run "console_api_rejects_excess_clock_skew" {
  command = plan

  module {
    source = "./modules/console-api"
  }

  variables {
    name_prefix             = "ccg-poc"
    region                  = "us-east-1"
    account_id              = "123456789012"
    log_group_arn           = "arn:aws:logs:us-east-1:123456789012:log-group:ccg-poc"
    log_group_name          = "ccg-poc"
    findings_table_name     = "ccg-poc-findings"
    audit_bucket_name       = "ccg-poc-audit"
    enable_console          = true
    auth_clock_skew_seconds = 600
  }

  expect_failures = [var.auth_clock_skew_seconds]
}
