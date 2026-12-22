# Static hosting for the Next.js console: private S3 bucket reached only through
# CloudFront Origin Access Control, with security response headers.
#
# GATING: everything is gated behind enable_console_hosting (default false).
# COST: CloudFront and S3 are pay-per-use with no idle charge; PriceClass_100.
# No always-on compute, NAT gateway or multi-AZ topology.
#
# CSP VALIDATION REQUIRED: the Content-Security-Policy below is strict
# (script-src 'self', no inline script or style allowances). A default
# `next build` output can emit inline bootstrap scripts that this policy blocks.
# Validate the policy against a real `next build` + static export in a browser
# (no CSP violations in the console) before relying on it, and adjust the
# build (for example nonce/hash based or external scripts) rather than loosening
# the policy to 'unsafe-inline'.

locals {
  enabled = var.enable_console_hosting

  connect_src = trimspace("'self' ${var.api_origin}")

  content_security_policy = join("; ", [
    "default-src 'self'",
    "script-src 'self'",
    "connect-src ${local.connect_src}",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "object-src 'none'",
  ])
}

resource "aws_s3_bucket" "site" {
  count = local.enabled ? 1 : 0

  bucket_prefix = "${var.name_prefix}-console-"

  # The site is a rebuildable build artifact, not evidence, so teardown may
  # delete a non-empty bucket. (Contrast with the versioned audit bucket.)
  force_destroy = true

  # Triaged Checkov findings (recorded in docs/security/SECURITY_ASSESSMENT_PLAN.md, section 7):
  #checkov:skip=CKV_AWS_144:No cross-region replication in the POC (cost rule); the site is a rebuildable artifact, not evidence.
  #checkov:skip=CKV_AWS_145:AES256 with AWS-managed keys by design (ADR-0003, no customer-managed KMS key in the POC).
  #checkov:skip=CKV2_AWS_62:No event notifications are needed for a static site bucket.

  tags = {
    Component = "console-hosting"
    CCGDemo   = "true"
  }
}

# Versioning (CKV_AWS_21): lets a bad console deploy be rolled back by
# restoring the previous object version. Old versions are expired by the
# lifecycle rule below so storage stays within the POC cost rules.
resource "aws_s3_bucket_versioning" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

# Lifecycle (CKV2_AWS_61). Current site objects are never expired; only
# displaced versions, delete markers and failed multipart uploads are cleaned.
resource "aws_s3_bucket_lifecycle_configuration" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id

  # Versioning must be on before noncurrent-version rules are accepted.
  depends_on = [aws_s3_bucket_versioning.site]

  rule {
    id     = "expire-noncurrent-site-versions"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_expiration_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  rule {
    id     = "cleanup-expired-delete-markers"
    status = "Enabled"

    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }
}

# Server access logging (CKV_AWS_18). Delivered to the audit bucket under the
# log/console/ prefix (no second always-on log bucket, POC cost rule). The audit
# bucket policy authorizes this bucket as an additional log source and its
# 30-day lifecycle expires the logs. Off unless the root passes the audit bucket.
resource "aws_s3_bucket_logging" "site" {
  count = local.enabled && var.enable_access_logging ? 1 : 0

  # NOTE: the audit bucket policy (other module) must already allow delivery.
  # A module-level depends_on would form a cycle with the audit module input,
  # so on a first apply re-run if S3 rejects the target before the policy lands.
  bucket        = aws_s3_bucket.site[0].id
  target_bucket = var.access_log_bucket_name
  target_prefix = "log/console/"
}

resource "aws_s3_bucket_public_access_block" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_cloudfront_origin_access_control" "site" {
  count = local.enabled ? 1 : 0

  name                              = "${var.name_prefix}-console-oac"
  description                       = "CCG console static site OAC"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_response_headers_policy" "security" {
  count = local.enabled ? 1 : 0

  name    = "${var.name_prefix}-console-security-headers"
  comment = "CCG console security headers (CSP, nosniff, referrer, permissions, HSTS)."

  security_headers_config {
    content_security_policy {
      content_security_policy = local.content_security_policy
      override                = true
    }

    content_type_options {
      override = true
    }

    frame_options {
      frame_option = "DENY"
      override     = true
    }

    referrer_policy {
      referrer_policy = "no-referrer"
      override        = true
    }

    strict_transport_security {
      access_control_max_age_sec = 63072000
      include_subdomains         = true
      preload                    = false
      override                   = true
    }
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = "microphone=(), camera=()"
      override = true
    }
  }
}

resource "aws_cloudfront_distribution" "site" {
  count = local.enabled ? 1 : 0

  #checkov:skip=CKV2_AWS_42:A custom domain and ACM certificate need a registered domain the POC does not have. The default cloudfront.net certificate is used; CloudFront fixes its minimum TLS version for that certificate and minimum_protocol_version is only configurable with a custom certificate. HTTPS is still forced (redirect-to-https) and HSTS is set.
  #checkov:skip=CKV2_AWS_47:AWS WAF (web ACL) is out of the POC budget (cost rule); the site is static, read-only and behind a private origin.

  enabled             = true
  comment             = "${var.name_prefix} CCG console"
  default_root_object = "index.html"
  price_class         = var.price_class
  http_version        = "http2"

  origin {
    domain_name              = aws_s3_bucket.site[0].bucket_regional_domain_name
    origin_id                = "site"
    origin_access_control_id = aws_cloudfront_origin_access_control.site[0].id
  }

  default_cache_behavior {
    target_origin_id           = "site"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    response_headers_policy_id = aws_cloudfront_response_headers_policy.security[0].id

    # AWS managed policy "CachingOptimized".
    cache_policy_id = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }

  tags = {
    Component = "console-hosting"
    CCGDemo   = "true"
  }
}

data "aws_iam_policy_document" "site" {
  count = local.enabled ? 1 : 0

  statement {
    sid       = "AllowCloudFrontOACRead"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.site[0].arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudfront_distribution.site[0].arn]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.site[0].arn, "${aws_s3_bucket.site[0].arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "site" {
  count  = local.enabled ? 1 : 0
  bucket = aws_s3_bucket.site[0].id
  policy = data.aws_iam_policy_document.site[0].json
}
