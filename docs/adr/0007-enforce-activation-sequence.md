# ADR 0007 — ENFORCE activation sequence and default-deny baseline gate

**Status:** Accepted
**Date:** 2026-12-21

## Context

ADR-0002 established that `LOG_ONLY` evaluates without enforcing, so the capture-phase safety basis is "no active permits exist," never "forbids block." The remaining review findings (C1/C2 remainder, P0.2) required an explicit, reviewed sequence for ever moving the deployed engine to `ENFORCE`, because an enforcement-mode flip without placeholder-free policies would authorize real mutations.

## Decision

Enforcement is reached only through this ordered sequence, each step gated on the previous one:

1. **Live capability capture** (gate 0.2 remainder): the minimal, reviewed sandbox schema-capture deploy fills every BLOCKED field in `docs/AGENTCORE_CAPABILITY_RECORD.md` — deployed gateway ID/ARN, generated action strings (`<TargetName>___<ToolName>`), tool-count/schema-size limits, HCP OIDC rows — and confirms the `python3.15` Lambda runtime identifier for the region.
2. **Placeholder-free policies**: `policies/remediation-permits.cedar` and `policies/guardrails.cedar` are updated to the confirmed identifiers and pass the policy analyzer (`validationMode=FAIL_ON_ANY_FINDINGS`). Any remaining `<GATEWAY_ARN>` / `<ACCOUNT_ID>` / placeholder action ID is a hard activation blocker.
3. **Default-deny baseline review**: the permit set is reviewed as the default-deny baseline — with all permit policies in `LOG_ONLY`, no tool call is authorized; activation of the reviewed set is the only path to any ALLOW.
4. **Audited activation only**: activation moves exclusively through `PolicyActivationService` (versioned request, generation-based concurrency, intent-before-result audit, `UpdatePolicy` + `GetPolicy` propagation polling, deny-safe rollback to `LOG_ONLY` on uncertainty). Never via Terraform, CLI, or a UI boolean.
5. **Live propagation validation** (P0.3 live remainder): the audited activation is exercised against the real AgentCore control plane and the enforcement-mode propagation is observed and reconciled before any mutation-bearing demo.

`enable_agentcore_gateway` stays `false` until steps 1–3 are complete and reviewed, and no policy may be activated while any placeholder remains.

## Consequences

- The sandbox tag gates (`CCGDemo=true` required, `Environment=prod` forbidden) are NOT expressible as AgentCore Cedar context attributes; they remain enforced by IAM conditions plus the Lambda-layer live tag recheck. That split is deliberate defense-in-depth and must be restated in the threat model rather than silently "simplified" later.
- Permit principal matching tightens to exact role/session principal forms once real identifiers exist, rather than broad `like` prefixes.
- Enforcement-mode deploy remains last, via a reviewed HCP plan; nothing in this ADR authorizes an apply or activation by itself.
