output "bucket_name" {
  description = "Console site bucket name (null while enable_console_hosting = false)."
  value       = one(aws_s3_bucket.site[*].id)
}

output "bucket_arn" {
  description = "Console site bucket ARN (null while enable_console_hosting = false). Authorized as an access-log source by the audit bucket policy."
  value       = one(aws_s3_bucket.site[*].arn)
}

output "distribution_id" {
  description = "CloudFront distribution ID (null while enable_console_hosting = false)."
  value       = one(aws_cloudfront_distribution.site[*].id)
}

output "console_origin" {
  description = "Exact https origin of the console (null while enable_console_hosting = false). Feed this to console_origin on the API for CORS."
  value       = try("https://${aws_cloudfront_distribution.site[0].domain_name}", null)
}

output "content_security_policy" {
  description = "Content-Security-Policy value applied by the response headers policy (null while disabled). Must be validated against a real next build."
  value       = local.enabled ? local.content_security_policy : null
}
