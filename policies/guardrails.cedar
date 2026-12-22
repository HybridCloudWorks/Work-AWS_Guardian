// CCG guardrails.cedar — always-on forbid policies
//
// SCHEMA STATUS: Intent stubs. These policies use the confirmed AgentCore Cedar
// namespace and context shape but contain PLACEHOLDER action IDs.
//
// Exact action identifiers are generated from the Gateway target name and tool
// name at deploy time (format: AgentCore::Action::"<TargetName>___<tool_name>").
// The proposed target name is "RemediationTarget". Replace each placeholder
// below with the confirmed identifier from `agentcore status` / ListGatewayTargets
// after the first sandbox deploy, then re-run the policy analyzer before
// task 1.3 is considered complete.
//
// ACTIVATION GATE: <GATEWAY_ARN> below is a deliberate activation blocker
// (ADR-0007). Do not remove it until the deployed gateway ARN is known and the
// analyzer (validationMode=FAIL_ON_ANY_FINDINGS) passes. Cedar CLI/analyzer
// validation has NOT been run on this file; it is verified live or in CI later.
//
// Resource: every policy that names a specific action MUST use a specific
// gateway ARN: resource == AgentCore::Gateway::"<gateway-arn>".
// Replace <GATEWAY_ARN> with the value from `agentcore status` after deploy.
//
// IMPORTANT — what changed from the previous version (and why):
//
//   1. Removed: resource.hasTag("Environment", "prod")
//      REASON: AgentCore::Gateway entities do not support .hasTag(). Resource
//      tags are NOT available in Cedar context. The prod-target gate is enforced
//      at two server-side layers: IAM deny condition (aws:ResourceTag/Environment=prod)
//      on the tool execution role, and a live tag recheck inside each tool Lambda
//      before mutation. See AGENTCORE_CAPABILITY_RECORD.md §2.
//
//   2. Changed: Action::"ModifySecurityGroup" → Action::"RemediationTarget___security_group_correction"
//      REASON: Real action IDs follow <TargetName>___<tool_name> format. The
//      old name was a placeholder that would have been rejected by the analyzer.
//
//   3. Changed: resource.proposedCidr → context.input.proposed_cidr
//      REASON: Tool parameters are in context.input, not on the resource entity.
//
//   4. Changed: Action::"MakeS3Public" → Action::"RemediationTarget___s3_encryption_enablement"
//      and added context.input.make_public condition.
//      REASON: Same format issue; the real tool has a make_public parameter.
//
//   5. Changed: Action::"DisableCloudTrail" → Action::"RemediationTarget___access_key_rotation"
//      NOTE: CloudTrail disablement is not one of the four registered CCG tools.
//      The original intent was to block any unregistered tool that could disable
//      CloudTrail. Because Cedar default-deny already handles unregistered actions,
//      no explicit forbid is needed for a non-existent action. This policy is
//      replaced with a catch-all forbid for any action that is not in the registered
//      tool set — expressed as forbid-unless-CallTool, which is the parent action
//      group for all registered MCP tools. Actions outside the MCP hierarchy are
//      denied by default; this forbid makes the intent explicit.
//
//   6. Hardened (task 8.5, issue #79): optional context attributes are read only
//      behind a `context.input has <attr> &&` guard (the Cedar validator rejects
//      unguarded reads of optional attributes, and a missing attribute would be
//      an evaluation error, which Cedar treats as "policy does not apply", so the
//      forbid would silently not fire). The open-internet CIDR forbid is widened
//      from two exact strings to a set of patterns (see the CIDR note below).
//
// CIDR NOTE — what Cedar can and cannot express here:
//   proposed_cidr is a plain String. Cedar `like` supports only `*` wildcards
//   (any run of characters) and `==` is exact. Cedar has no regex, no string
//   splitting, no integer parsing of a prefix length, and no CIDR arithmetic on
//   Strings (the `ip()` extension type is not what the Gateway context carries
//   for a String input). So these forbids are a best-effort DENYLIST of
//   spellings, deliberately over-broad:
//     - any value containing "/0" (covers /0, /00, ::/0, 0:0:0:0:0:0:0:0/0,
//       10.0.0.0/0, trailing whitespace, and also zero-padded prefixes such as
//       /08, which are refused rather than parsed),
//     - the unspecified addresses 0.0.0.0* and "::" even without a prefix,
//     - values with a space or comma (multi-value or smuggled lists).
//   Cedar cannot prove a value is a canonical, specific, private CIDR. Canonical
//   parsing (ipaddress.ip_network, fail closed on unparseable input, refuse any
//   prefix-0 network) is enforced in src/ccg/authz.py and in the tool layer, and
//   those remain authoritative. An allowlist-style `forbid unless` on private
//   ranges is not added here because it would change which remediations are
//   permitted; that is a product decision for a maintainer.
//
//   7. Added (task 9.3, issues #82/#85, ADR-0004): confirmed access-key rotation
//      is a distinct action, RemediationTarget___access_key_rotation_confirmed.
//      It has NO permit in remediation-permits.cedar (default deny) and an
//      unconditional forbid below. Dry-run rotation stays on
//      RemediationTarget___access_key_rotation. Never add a permit for the
//      confirmed action; scripts/validate_policy_baseline.py fails if one
//      appears or if this forbid is removed. The schema file is JSON and cannot
//      carry comments, so the rationale lives here and in ADR-0004.
//
// REFERENCES:
//   AGENTCORE_CAPABILITY_RECORD.md §1.3 (action format), §1.5 (resource),
//   §1.6 (context), §2 (CCGDemo/Environment enforcement)

// PLACEHOLDER — replace <GATEWAY_ARN> with the deployed gateway ARN.
// Forbid open-internet ingress on security-group correction.
// proposed_cidr is declared required in ccg-schema.cedarschema, so it needs no
// `has` guard; every optional attribute below does.
forbid(
  principal,
  action == AgentCore::Action::"RemediationTarget___security_group_correction",
  resource == AgentCore::Gateway::"<GATEWAY_ARN>"
) when {
  context.input.proposed_cidr == "0.0.0.0/0" ||
  context.input.proposed_cidr == "::/0" ||
  context.input.proposed_cidr == "::" ||
  context.input.proposed_cidr like "*/0*" ||
  context.input.proposed_cidr like "0.0.0.0*" ||
  context.input.proposed_cidr like "* *" ||
  context.input.proposed_cidr like "*,*"
};

// Forbid the make_public flag on S3 encryption enablement.
// make_public is optional in the schema, hence the `has` guard.
forbid(
  principal,
  action == AgentCore::Action::"RemediationTarget___s3_encryption_enablement",
  resource == AgentCore::Gateway::"<GATEWAY_ARN>"
) when {
  context.input has make_public &&
  context.input.make_public == true
};

// Forbid confirmed (real) access-key rotation outright (ADR-0004). Defense in
// depth on top of default deny: a permit for this action could never override it.
// PLACEHOLDER — replace <GATEWAY_ARN> with the deployed gateway ARN.
forbid(
  principal,
  action == AgentCore::Action::"RemediationTarget___access_key_rotation_confirmed",
  resource == AgentCore::Gateway::"<GATEWAY_ARN>"
);

// Forbid any action that is not an MCP tool call (i.e. not in the CallTool
// action group). All four registered CCG tools inherit from CallTool → Mcp.
// Any non-tool invocation attempt is denied explicitly here in addition to
// the default-deny baseline.
//
// NOTE: This policy does NOT use a specific gateway ARN because it is
// intended to apply to the gateway at type level. Cedar requires:
//   - Specific actions → specific gateway ARN
//   - Unconstrained action → type-check (resource is AgentCore::Gateway) is acceptable
// This forbid leaves `action` unconstrained (no == or in), so the type-check form is valid.
forbid(
  principal,
  action,
  resource is AgentCore::Gateway
) unless {
  action in AgentCore::Action::"CallTool"
};
