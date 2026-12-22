variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "enable_console_hosting" {
  description = "Create the private S3 bucket, CloudFront distribution (OAC) and response headers policy for the static Next.js console. Default false: nothing is created."
  type        = bool
  default     = false
}

variable "api_origin" {
  description = "Exact origin of the console HTTP API (scheme + host, no path), added to the CSP connect-src directive, e.g. https://abc123.execute-api.us-east-1.amazonaws.com. Empty restricts connect-src to 'self'. The CSP must be validated against a real `next build` output before the console is relied on."
  type        = string
  default     = ""

  validation {
    condition     = var.api_origin == "" || can(regex("^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$", var.api_origin))
    error_message = "api_origin must be empty or an exact https origin (https://host[:port]) with no path, wildcard or trailing slash."
  }
}

variable "price_class" {
  description = "CloudFront price class. PriceClass_100 (North America and Europe edges) is the cheapest and has no idle cost."
  type        = string
  default     = "PriceClass_100"

  validation {
    condition     = contains(["PriceClass_100", "PriceClass_200", "PriceClass_All"], var.price_class)
    error_message = "price_class must be PriceClass_100, PriceClass_200 or PriceClass_All."
  }
}
