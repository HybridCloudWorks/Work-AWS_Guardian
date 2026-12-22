resource "aws_s3_bucket" "audit" {
  bucket_prefix = "${var.name_prefix}-audit-"

  # Triaged Checkov findings (recorded in docs/security/SECURITY_ASSESSMENT_PLAN.md, section 7):
  #checkov:skip=CKV_AWS_144:No cross-region replication in the POC (cost rule); evidence is retained 30 days and the bucket is single-region by design.
  #checkov:skip=CKV_AWS_145:AES256 with AWS-managed keys by design (ADR-0003, no customer-managed KMS key in the POC); the bucket policy pins AES256.
  #checkov:skip=CKV2_AWS_62:No event notifications are needed; audit objects are read explicitly, not through triggers.
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket = aws_s3_bucket.audit.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    id     = "expire-poc-audit"
    status = "Enabled"

    filter {}

    expiration {
      days = var.audit_expiration_days
    }

    # Current versions expire after audit_expiration_days (S3 adds a delete
    # marker); the displaced version is then removed 1 day later, so total
    # retention is audit_expiration_days + 1 day rather than roughly double.
    noncurrent_version_expiration {
      noncurrent_days = 1
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  # Remove delete markers left with no remaining versions. This needs its own
  # rule: expired_object_delete_marker cannot be combined with "days" in the
  # same expiration block.
  rule {
    id     = "cleanup-expired-delete-markers"
    status = "Enabled"

    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  # Application roles (see modules/identity) that write or read audit evidence.
  # The deploy role and human operators are deliberately NOT listed, so an
  # operator can still empty the bucket during teardown. Bucket-policy denies
  # apply to these role sessions only; S3 lifecycle expiration is performed by
  # the S3 service itself and is not subject to them.
  application_role_arns = [
    for suffix in var.application_role_suffixes :
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.name_prefix}-${suffix}"
  ]
}

data "aws_iam_policy_document" "bucket" {
  # Append-only SHAPE for application roles (not WORM). These denies stop the
  # runtime roles from deleting objects or object versions and from replacing an
  # existing key. They do NOT stop an account administrator or the deploy role
  # from changing this policy, and there is no S3 Object Lock in the POC.
  statement {
    sid    = "DenyApplicationRoleObjectDeletion"
    effect = "Deny"

    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]
    resources = ["${aws_s3_bucket.audit.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = local.application_role_arns
    }
  }

  # Overwrite path: require create-only writes. A PutObject without
  # If-None-Match: * (s3:if-none-match header) is denied, so an existing key is
  # never replaced by a new version. Writers must use unique keys and send the
  # header.
  statement {
    sid    = "DenyApplicationRoleOverwrite"
    effect = "Deny"

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = local.application_role_arns
    }

    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["true"]
    }
  }

  # Application roles must not alter the controls that give the bucket its
  # append-only shape.
  statement {
    sid    = "DenyApplicationRoleBucketControlChanges"
    effect = "Deny"

    actions = [
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
      "s3:PutBucketVersioning",
      "s3:PutLifecycleConfiguration",
    ]
    resources = [aws_s3_bucket.audit.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = local.application_role_arns
    }
  }

  # S3 server access log delivery. Scoped to the log/ prefix and to this bucket
  # in this account so the logging service cannot be used as a confused deputy.
  statement {
    sid    = "AllowS3ServerAccessLogDelivery"
    effect = "Allow"

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/log/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = concat([aws_s3_bucket.audit.arn], var.additional_log_source_bucket_arns)
    }
  }

  # Encryption in transit: reject any request not using TLS.
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]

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

  # Encryption at rest: reject uploads that omit a server-side-encryption
  # header. Complements the bucket default SSE so a write cannot bypass
  # encryption. The canonical AWS pattern denies when the header is absent
  # (Null = true).
  statement {
    sid    = "DenyUnencryptedObjectUploads"
    effect = "Deny"

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["true"]
    }

    # Exempt the S3 log delivery service, which does not send the SSE header
    # (the bucket default SSE applies to its writes). Negated operators such as
    # StringNotEquals also evaluate true when the key is absent, so every other
    # principal (no aws:PrincipalServiceName) remains subject to this deny.
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalServiceName"
      values   = ["logging.s3.amazonaws.com"]
    }
  }

  # Pin the SSE algorithm. The statement above forbids a write with no SSE
  # header; this one forbids a write that supplies a header with any value
  # other than AES256 (e.g. an attempt to switch to aws:kms). Together they
  # force every write to use exactly the bucket default (AES256, AWS-managed
  # keys per ADR 0003). A negated operator such as StringNotEquals also
  # evaluates true when the key is absent, so this statement alone would deny a
  # header-absent write too; DenyUnencryptedObjectUploads above states that
  # case explicitly.
  statement {
    sid    = "DenyNonAes256ObjectUploads"
    effect = "Deny"

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["AES256"]
    }

    # Exempt the S3 log delivery service (see DenyUnencryptedObjectUploads).
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalServiceName"
      values   = ["logging.s3.amazonaws.com"]
    }
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = data.aws_iam_policy_document.bucket.json
}

# Server access logging. POC decision: log to the audit bucket itself under a
# "log/" prefix (self-logging) instead of provisioning a second always-on log
# bucket, which the cost/POC constraint forbids. Self-logging is an accepted
# AWS pattern for low-volume buckets; the lifecycle rule above expires the
# log/ objects on the same 30-day schedule as the rest of the bucket, so the
# access logs do not accumulate cost. The access-log delivery writes do not
# carry the client SSE header, so BucketOwnerEnforced + bucket-default SSE
# (AES256) cover them; the PutObject deny statements exempt the logging
# service principal and AllowS3ServerAccessLogDelivery permits only its writes
# to log/. Flip enable_access_logging off for teardown or if a reviewer
# prefers a separate feature-flagged log bucket.
resource "aws_s3_bucket_logging" "audit" {
  count = var.enable_access_logging ? 1 : 0

  # The delivery allow must exist before S3 validates the logging target.
  depends_on = [aws_s3_bucket_policy.audit]

  bucket        = aws_s3_bucket.audit.id
  target_bucket = aws_s3_bucket.audit.id
  target_prefix = "log/"
}
