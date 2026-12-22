# ADR 0004 — Access-key rotation is dry-run unless explicitly confirmed

**Status:** Accepted
**Date:** 2026-09-18

## Context
Access-key rotation is the highest-blast-radius of the four remediation tools. A wrong rotation can lock out an identity.

## Decision
`access_key_rotation` defaults to a validated **dry-run** that returns a create→validate→disable plan without mutating. A real rotation requires an explicit `confirm=true` parameter AND an active permit AND sandbox tags. Secret material must never appear in `ToolResult`, `details`, logs, or audit.

## Consequences
- **Positive:** demonstrates the workflow and Cedar boundary with minimal blast radius.
- **Caveat (review M-tools):** the "no secret leaks" property currently holds only because the tool is a stub. When a live `Effector` is implemented, rotation necessarily produces a new secret; the Effector contract must deliver it out-of-band (e.g. Secrets Manager) and never return it to the handler, with an invariant/test at that seam.
- `confirm` is a plain parameter; consider a second control (e.g. a separate approval) before enabling real rotation. (Superseded in part by the amendment below.)

## Amendment (2026-12-21, task 9.3, issues #82 and #85 F20)

**Decision.** A confirmed rotation is authorized as a separate action, `access_key_rotation_confirmed` (Cedar `AgentCore::Action::"RemediationTarget___access_key_rotation_confirmed"`). Dry-run rotation stays on `access_key_rotation`.

- The confirmed action is declared in `policies/ccg-schema.cedarschema`. It has **no permit** in `policies/remediation-permits.cedar`, so default deny refuses it. `policies/guardrails.cedar` also carries an unconditional forbid for it, so a permit added later could not override it.
- The local model in `src/ccg/authz.py` maps any request whose `confirm` is present and not exactly `false` to the confirmed action (fail closed: `"true"`, `1` and `null` count as confirmed) and denies it with the forbid `always-deny-confirmed-access-key-rotation`. Decision evidence records the confirmed action ID.
- `scripts/validate_policy_baseline.py` fails when a permit names the confirmed action, when the unconditional forbid is missing, or when the schema stops declaring it.
- The tool layer rejects a non-boolean `confirm`, binds `identity` to the IAM user in the target ARN and validates `old_access_key_id`, and re-reads the live tags through the effector immediately before any mutation. A dry-run effector reports `changed=false` and `details.dry_run=true`.

**Consequence.** Real rotation is impossible in this POC regardless of `confirm`, UI state or any application flag. Enabling it requires a new ADR, a maintainer-reviewed permit for the confirmed action, removal of the guardrail forbid and of the baseline check through the same review, and a live effector that delivers the new secret out of band.
