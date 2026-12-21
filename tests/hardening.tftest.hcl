# Plan-mode, credential-free assertions for task 8.10 Terraform hardening
# (issues #78, #80, #86, #87; CCG-REQ-036, CCG-REQ-038, CCG-REQ-039).
#
# A mock AWS provider supplies computed values; no AWS calls are made. Module
# runs target a single module. The data.aws_iam_policy_document `json` output is
# a mock value, so policy assertions inspect the configured statement blocks.
#
# Run from the repository root:
#   terraform init -backend=false -input=false
#   terraform test

mock_provider "aws" {}

# --- audit-storage: retention (H1-H3) ----------------------------------------

run "audit_storage_retention_alignment" {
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
    condition = alltrue([
      for r in aws_s3_bucket_lifecycle_configuration.audit.rule :
      r.noncurrent_version_expiration[0].noncurrent_days == 1 if r.id == "expire-poc-audit"
    ])
    error_message = "H1: noncurrent versions must expire after 1 day so total retention stays ~30 days."
  }

  assert {
    condition = length([
      for r in aws_s3_bucket_lifecycle_configuration.audit.rule :
      r.id if r.id == "cleanup-expired-delete-markers" && r.status == "Enabled" && r.expiration[0].expired_object_delete_marker == true
    ]) == 1
    error_message = "H2: an enabled rule must clean up expired object delete markers."
  }

  assert {
    condition = alltrue([
      for r in aws_s3_bucket_lifecycle_configuration.audit.rule :
      r.expiration[0].days == 30 if r.id == "expire-poc-audit"
    ])
    error_message = "H3: current-version expiration must remain 30 days."
  }
}

# --- audit-storage: log delivery and encryption-deny exemption (H4-H7) -------

run "audit_storage_log_delivery_policy" {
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
      s.sid if s.sid == "AllowS3ServerAccessLogDelivery" && s.effect == "Allow" &&
      contains(tolist(s.actions), "s3:PutObject") &&
      alltrue([for p in s.principals : contains(tolist(p.identifiers), "logging.s3.amazonaws.com")])
    ]) == 1
    error_message = "H4: bucket policy must allow s3:PutObject for logging.s3.amazonaws.com."
  }

  assert {
    condition = alltrue([
      for s in data.aws_iam_policy_document.bucket.statement :
      length([for c in s.condition : c.variable if c.variable == "aws:SourceAccount"]) == 1 &&
      length([for c in s.condition : c.variable if c.variable == "aws:SourceArn"]) == 1
      if s.sid == "AllowS3ServerAccessLogDelivery"
    ])
    error_message = "H5: log delivery allow must be scoped by aws:SourceAccount and aws:SourceArn. (The log/* resource ARN is unknown at plan time under the mock provider.)"
  }

  assert {
    condition = alltrue([
      for s in data.aws_iam_policy_document.bucket.statement :
      length([
        for c in s.condition : c.variable
        if c.variable == "aws:PrincipalServiceName" && c.test == "StringNotEquals" && contains(tolist(c.values), "logging.s3.amazonaws.com")
      ]) == 1
      if contains(["DenyUnencryptedObjectUploads", "DenyNonAes256ObjectUploads"], s.sid)
    ])
    error_message = "H6: both encryption denies must exempt the logging service principal."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.bucket.statement :
      s.sid if contains(["DenyUnencryptedObjectUploads", "DenyNonAes256ObjectUploads"], s.sid) && s.effect == "Deny"
    ]) == 2
    error_message = "H7: both encryption deny statements must remain in place."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.audit.block_public_policy == true && aws_s3_bucket_ownership_controls.audit.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "H8: public access block and ownership controls must be preserved."
  }
}

# --- console-api: Cognito hardening and gating (H9-H14) ----------------------

run "console_api_disabled_creates_no_auth_surface" {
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
    enable_console      = false
  }

  assert {
    condition     = length(aws_cognito_user_pool.poc) == 0 && length(aws_cognito_user_pool_client.console) == 0
    error_message = "H9: no Cognito pool or client may be created while enable_console = false."
  }

  assert {
    condition     = output.user_pool_id == null && output.user_pool_arn == null
    error_message = "H10: pool outputs must be null while enable_console = false."
  }
}

run "console_api_enabled_pool_hardening" {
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
    condition     = length(aws_cognito_user_pool.poc) == 1 && aws_cognito_user_pool.poc[0].admin_create_user_config[0].allow_admin_create_user_only == true
    error_message = "H11: self sign-up must be disabled (allow_admin_create_user_only = true)."
  }

  assert {
    condition     = aws_cognito_user_pool.poc[0].mfa_configuration == "ON"
    error_message = "H12: MFA must be ON."
  }

  assert {
    condition     = aws_cognito_user_pool.poc[0].software_token_mfa_configuration[0].enabled == true
    error_message = "H13: TOTP (software token) MFA must be enabled."
  }

  assert {
    condition     = aws_apigatewayv2_route.proxy[0].authorization_type == "JWT" && aws_apigatewayv2_authorizer.cognito[0].authorizer_type == "JWT"
    error_message = "H14: the route must remain protected by the JWT authorizer."
  }
}

# --- root: environment = prod is rejected (H15-H16) --------------------------

run "root_rejects_prod_environment" {
  command = plan

  variables {
    environment = "prod"
  }

  expect_failures = [var.environment]
}

run "root_rejects_prod_environment_case_insensitive" {
  command = plan

  variables {
    environment = "PROD"
  }

  expect_failures = [var.environment]
}
