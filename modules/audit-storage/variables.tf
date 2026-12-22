variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "audit_expiration_days" {
  description = "Audit object expiration period."
  type        = number
}
variable "enable_access_logging" {
  description = "Enable S3 server access logging. POC default on: logs are written to the audit bucket itself under a log/ prefix (self-logging) to avoid a second always-on log bucket. Set false for teardown or when a dedicated log bucket is provisioned instead."
  type        = bool
  default     = true
}

variable "application_role_suffixes" {
  description = "Suffixes of the application roles (name_prefix-<suffix>) that are denied object deletion, overwrite and bucket-control changes on the audit bucket. Must match modules/identity role names. The deploy role is intentionally excluded so teardown can empty the bucket."
  type        = list(string)
  default     = ["discovery", "tool-exec", "ctrl-plane", "audit-reader", "api"]
}

variable "additional_log_source_bucket_arns" {
  description = "ARNs of other buckets in this account (for example the console site bucket) allowed to deliver S3 server access logs to this bucket under log/. Default empty keeps the log-delivery grant limited to this bucket."
  type        = list(string)
  default     = []
}
