variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "assume_role_policy_json" {
  description = "Trust policy JSON for the Gateway execution role."
  type        = string
}

variable "gateway_arn_for_trust" {
  description = "Optional bedrock-agentcore Gateway ARN. When null (default) the trust policy is unchanged. When set, aws:SourceAccount (current account) and aws:SourceArn conditions are added to the Gateway assume-role trust policy (confused-deputy protection). Supply only after the real gateway ARN is known (live-gated, issue #75)."
  type        = string
  default     = null

  validation {
    condition     = var.gateway_arn_for_trust == null || can(regex("^arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/[A-Za-z0-9-]+$", var.gateway_arn_for_trust))
    error_message = "gateway_arn_for_trust must be null or a bedrock-agentcore gateway ARN (arn:aws:bedrock-agentcore:<region>:<12-digit-account>:gateway/<id>)."
  }
}

variable "execution_policy_json" {
  description = "Permission policy JSON for the Gateway execution role."
  type        = string
}

variable "enable_gateway" {
  description = "Feature flag. When false (default) NO AgentCore Gateway is created — only the execution role exists. Set true only after the Phase 1.2 threat model is reviewed and a reviewed HCP plan is approved for schema capture."
  type        = bool
  default     = false
}
