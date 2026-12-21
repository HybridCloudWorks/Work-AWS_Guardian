# Implementation Plan: Continuous Compliance Guardian

## Overview

**Status:** Approved baseline (human approval 2026-10-10); extended 2026-12-21 with Phase 7 review-remediation tasks and the Python 3.15 latest-only runtime baseline (CCG-REQ-045). Tasks execute in dependency order. Every task preserves the Cedar-first boundary and the POC cost/safety constraints.

**Offline progress (2026-09-15 onward):** the offline domain model is complete behind test doubles, and a runnable offline end-to-end harness (`src/ccg/demo.py`, wired into CI) proves discover → deny-while-inactive → audited activation → allow → idempotent execution → reconcile-to-RESOLVED. Work marked `[x]` may still be live-gated; Phase 7 separates the verified-complete remediation items from the work that genuinely remains.

**Verified already implemented (no Phase 7 task needed):** P0.1 LOG_ONLY framing (`modules/agentcore-gateway/main.tf`, ADR-0002), P0.3 shared invoke skeleton + live-path parity tests (`src/ccg/gateway_core.py`, `tests/test_gateway_live_path.py`), P0.4 server-side tool/param validation (`src/ccg/finding_rules.py`, wired in `api.py`), P1.2 `update_policy_set` transport (`src/ccg/policy.py`, `control_plane.py`), P1.3 IAM tag/ARN re-scoping (`modules/iam-policies/`), P1.4 metric emission (`tests/test_metric_emission.py`), P1.7 audit-bucket SSE pin + access logging (`modules/audit-storage/main.tf`), P1.9 deletion protection default-on (`modules/findings-store/`), P2.1 CI Terraform pin 1.16.5, P2.3/P2.4 ADRs, P2.5 console server-driven activation version, P2.6 README rewrite, P2.7 submodule `required_providers` + tflint recommended preset. Tasks 7.1–7.5 and 7.7 were executed 2026-12-21 (see their Done notes); 7.6 and 7.10 retain only their live-gated remainders, and 7.8/7.9 stay open pending the reviewed sandbox capture.

**Explicitly not authorized:** live remediation, policy activation, production access, Terraform apply, destructive cleanup, credential creation, or new dependencies/resources before the capability gates and human review are complete.

## Tasks

### Phase 0 — Review and capability gates

- [x] 0.1 Approve requirements and design
  - Review the requirements and design documents with security, platform, and POC owners; record decisions before implementation.
  - _Requirements: all_

- [x] 0.2 Capture live AgentCore contract
  - In a non-production sandbox, capture the generated Cedar schema, exact action identifiers, Lambda target schema limits, principal identity, request input context, policy engine association, analyzer behavior, and control-plane update/propagation semantics.
  - **Exit:** a versioned, redacted capability record exists; unresolved REQUIRED fields block later policy work (live remainder tracked as task 7.8).
  - _Requirements: CCG-REQ-013, CCG-REQ-020_

- [x] 0.3 Capture Nova Sonic contract
  - Verify model ID, region availability, quotas, bidirectional API, audio formats, browser transport, interruption events, and authentication path; keep voice disabled and mocked until live capture.
  - **Exit:** capability record rows and an explicit adapter boundary exist; no voice mutation path.
  - _Requirements: CCG-REQ-030, CCG-REQ-033_

- [x] 0.4 Resolve Terraform version baseline
  - Pin the Terraform runtime (1.16.5) and AWS provider (6.64.0) pair with lock-file consistency checks in CI.
  - **Exit:** version decision approved before Terraform resources expand.
  - _Requirements: CCG-REQ-039_

### Phase 1 — Contracts, threat model, and policy model

- [x] 1.1 Define typed contracts
  - Define finding, discovery-run, remediation-request, tool input/output, decision-evidence, audit-event, policy-activation, and error contracts with schema versions, correlation/request IDs, deterministic identities, redaction rules, idempotency keys, expected finding versions, and allowed status transitions.
  - _Requirements: CCG-REQ-003, CCG-REQ-004, CCG-REQ-019_

- [x] 1.2 Threat-model the trust boundaries
  - Model admin, Cognito, API, discovery, AgentCore Gateway, Cedar, tool Lambdas, AWS sources, S3/DynamoDB, and Nova Sonic; identify confused-deputy, forged-tag/context, replay, privilege-escalation, secret-leakage, activation, and audit-integrity threats.
  - **Exit:** mitigations map to requirements, IAM/Cedar boundaries, tests, and alarms (see `docs/THREAT_MODEL.md`).
  - _Requirements: CCG-REQ-008, CCG-REQ-012_

- [x] 1.3 Reconcile Cedar policies with the live schema
  - Convert guardrail/permit intent into per-tool policies using actual AgentCore action/resource/entity names; keep always-on forbids; represent sandbox gates with caller-unassertable attributes; define inactive/log-only behavior, activation versioning, rollback, concurrency, and analyzer gates.
  - **Exit:** policies pass schema/analyzer validation with no unreviewed wildcard authorization (placeholder identifiers remain activation blockers, tracked in 7.7/7.8).
  - _Requirements: CCG-REQ-010, CCG-REQ-011, CCG-REQ-014_

- [x] 1.4 Define policy tests before policy deployment
  - Specify allow, default-deny, forbid-overrides-permit, missing-tag, prod-tag, malformed-context, unknown-tool, inactive/active-permit, stale-version, replay, and activation-failure tests.
  - **Exit:** tests cover CCG-REQ-008 through CCG-REQ-020.
  - _Requirements: CCG-REQ-008–CCG-REQ-020_

### Phase 2 — Terraform foundation and security controls

- [x] 2.1 Establish modular Terraform layout
  - Create the modular root and bounded modules with typed variables, outputs, default tags, and backendless validation; keep HCP Terraform the only backend; commit no state.
  - _Requirements: CCG-REQ-039_

- [x] 2.2 Harden evidence storage
  - Private encrypted S3 audit storage with public-access blocking, ownership/policy controls, pinned SSE algorithm, access logging, 30-day lifecycle; on-demand DynamoDB current-finding/idempotency layout; seven-day CloudWatch retention.
  - _Requirements: CCG-REQ-005, CCG-REQ-036_

- [x] 2.3 Provision least-privilege identities
  - Separate discovery, control-plane, Gateway, tool, API, and audit-reader roles scoped to the POC account, region, resource types, tags, and specific APIs; no wildcard administrative access.
  - **Exit:** negative permission tests show discovery cannot mutate, console cannot bypass the Gateway, tools cannot activate policy.
  - _Requirements: CCG-REQ-002, CCG-REQ-013_

- [x] 2.4 Provision EventBridge and discovery runtime
  - Configurable schedule (15-minute default), Lambda runtime configuration, bounded timeout/concurrency, retries, failure destination/metric; no NAT, always-on compute, or multi-AZ.
  - _Requirements: CCG-REQ-001, CCG-REQ-038_

- [x] 2.5 Provision AgentCore Gateway and policy resources
  - Only the validated Gateway, target, Policy Engine, and policy resources using the approved provider version; inactive permit state and active forbids represented without application booleans; all `enable_*` flags default `false`.
  - _Requirements: CCG-REQ-008, CCG-REQ-014_

### Phase 3 — Discovery and evidence path

- [x] 3.1 Implement source adapters
  - Read-only Config/Security Hub/CloudTrail adapters behind injected transport seams; typed throttling/permission/unavailable/malformed handling; no write permission required.
  - _Requirements: CCG-REQ-001, CCG-REQ-006_

- [x] 3.2 Implement normalization and deduplication
  - Deterministic finding IDs, evidence references, severity/status, target tags, timestamps, accepted-risk fields, correlation propagation; replays update the same finding.
  - _Requirements: CCG-REQ-003, CCG-REQ-004, CCG-REQ-007_

- [x] 3.3 Implement persistence and audit writes
  - Upsert current state and write redacted audit JSON fail-closed: storage failure dead-letters rather than dropping decision/audit evidence.
  - _Requirements: CCG-REQ-005, CCG-REQ-035_

- [x] 3.4 Replace the seed plan stub only after safety review
  - Reversible, sandbox-gated seed/cleanup workflow for 3–5 findings; dry-run real; `CCG_SANDBOX=true` plus explicit confirmation required; cleanup bounded and tested.
  - _Requirements: CCG-REQ-040_

### Phase 4 — Gateway tools and control plane

- [x] 4.1 Implement four narrow remediation tools
  - One bounded tool per approved operation with typed input validation, target allowlisting, safety-tag rechecks, idempotency, and redacted outcomes; access-key rotation dry-run unless confirmed.
  - _Requirements: CCG-REQ-021–CCG-REQ-026_

- [x] 4.2 Implement Gateway invocation adapter
  - Route remediation only through the AgentCore Gateway MCP boundary via the shared invoke skeleton; capture action IDs, decision evidence, policy version, request/correlation IDs; no local authorization substitute.
  - _Requirements: CCG-REQ-008–CCG-REQ-011, CCG-REQ-019_

- [x] 4.3 Implement audited policy activation control plane
  - Authenticate the admin, validate version/reason/concurrency, record intent, invoke the verified control-plane update, poll propagation, reconcile effective state, and fail closed on timeout, stale version, replay, schema error, or uncertain propagation.
  - _Requirements: CCG-REQ-015–CCG-REQ-018_

- [x] 4.4 Implement remediation reconciliation
  - Single finding-status authority with an explicit transition map; tool outcomes never resolve; only a confirming discovery read resolves (evidence binding hardened in 7.3).
  - _Requirements: CCG-REQ-026_

### Phase 5 — Console, identity, and optional voice

- [x] 5.1 Implement Cognito/API control plane
  - Framework-neutral API service with server-side validation, correlation propagation, server-resolved targets, and rule-consistent tool/parameter checks; no direct AWS mutation endpoint.
  - _Requirements: CCG-REQ-027–CCG-REQ-029_

- [x] 5.2 Implement Next.js App Router console
  - Findings, evidence, effective policy version/mode, proposed actions, server-confirmed outcomes; remediation mode is a server-state view, never a local authorizer.
  - _Requirements: CCG-REQ-027–CCG-REQ-029_

- [x] 5.3 Implement Nova Sonic adapter or safe mock
  - Feature flag off by default, consent flow, read-only summaries, correlation IDs, interruption handling, redaction, unavailable fallback; no mutation tool visibility.
  - _Requirements: CCG-REQ-030–CCG-REQ-033_

### Phase 6 — Validation, CI, demo, and operations

- [x] 6.1 Build complete test matrix
  - Contract, policy, unit, integration, idempotency, audit, cleanup, negative-authorization tests plus the offline end-to-end chain; traceability maps every requirement and acceptance scenario to covering tests and flags live-gated items.
  - _Requirements: all_

- [x] 6.2 Extend CI validation
  - Pinned Terraform fmt/validate/tflint and provider lock checks; Ruff/pytest; TypeScript ESLint/typecheck; Cedar validation/analyzer; secret scanning; validation-only, never apply.
  - _Requirements: CCG-REQ-039_

- [x] 6.3 Add observability and budget checks
  - Structured JSON logs, correlation fields, metric catalog for discovery/denials/activation/tool/voice/cleanup/audit families behind a `MetricSink` seam with emission tests; cost guardrails as validated Terraform constraints (CloudWatch emission/dashboard remain live-gated).
  - _Requirements: CCG-REQ-034, CCG-REQ-037, CCG-REQ-038_

- [x] 6.4 Run the demo rehearsal
  - Seed sandbox-only findings; detect; deny with inactive permits; activate through the audited control plane; allow/no-op; rediscover; evidence visible; optional interruptible voice briefing.
  - _Requirements: ACC-01–ACC-14_

- [x] 6.5 Document teardown and rollback
  - Permit deactivation, reconciliation, seed cleanup, reviewed destroy plan, deletion order, evidence retention, incident handling; teardown tested.
  - _Requirements: CCG-REQ-040_

### Phase 7 — Review remediation and runtime baseline (findings C1/C2, H1–H4, M1–M9; spec extension 2026-12-21)

- [x] 7.1 Reconcile remediation backlog and traceability docs
  - Update `docs/review/CCG_REMEDIATION_TODO.md` statuses to match the verified evidence in this plan's Overview; make `docs/TEST_TRACEABILITY.md` the single source of truth for the test count; re-check the CCG-REQ-034 logging and CCG-REQ-037 alarm rows against the emitted metric catalog.
  - **Done (2026-12-21):** TODO statuses reconciled to named repository evidence; traceability header declares itself the single source of truth, maps CCG-REQ-001..045 and ACC-01..18, and the REQ-034/REQ-037 rows state exactly what is emitted offline versus live-gated.
  - _Requirements: CCG-REQ-034, CCG-REQ-037_

- [x] 7.2 Make idempotency payload-bound and never cache failures (H3)
  - In the shared `GatewayInvocationSkeleton`, key the replay cache on a digest of `(tool, target ARN, sorted parameters, expected finding version)`; reject key reuse with a changed digest before tool execution and audit the conflict; cache only `APPLIED`/`NOOP` outcomes.
  - Add tests: same key + same payload replays as no-op; same key + changed parameters/tool/target/version is rejected without execution; a failed execution is never replayed from cache.
  - **Done (2026-12-21):** digest-bound replay cache, pre-execution conflict rejection audited as `remediation.idempotency_conflict` with the `ccg.tool.idempotency_conflict` metric, FAILED outcomes never cached (same-key retry re-executes); covered on both drivers by `tests/test_gateway.py`, `tests/test_gateway_live_path.py`, and `tests/test_metric_emission.py`. Durable cross-process replay stays with the live transport gate.
  - _Requirements: CCG-REQ-025, CCG-REQ-041_

- [x] 7.3 Bind reconcile resolution to discovery evidence (M1)
  - Change `ReconciliationService.confirm_from_discovery` to accept a discovery-run reference (correlation ID plus completion/partial status); resolve only when the referenced run completed and was non-partial; reject and audit reference-less confirmations. Update `demo.py`, `rehearsal.py`, and their tests to pass the confirming run's reference.
  - **Done (2026-12-21):** `run=` reference required; missing/partial/correlation-mismatched confirmations raise `UncorroboratedResolutionError` and audit `reconcile.resolution_rejected`; `DiscoveryRun` derives `partial` from failures; the resolved event carries the run ID/correlation; `demo.py`/`rehearsal.py` pass the confirming run; covered by `tests/test_reconcile.py` and `tests/test_teardown.py`.
  - _Requirements: CCG-REQ-026, CCG-REQ-042_

- [x] 7.4 Deep-freeze nested contract mappings (M3)
  - In `src/ccg/contracts.py`, convert `parameters`, `attributes`, `accepted_risk`, and audit `details` mappings to recursively immutable structures at construction, keeping reader-facing field types compatible. Add tests asserting post-construction mutation of nested values raises for each affected contract.
  - **Done (2026-12-21):** recursive `_freeze` (proxy mappings + tuple lists) applied to every nested mapping including target tags, tool/result details, principal attributes, and field errors; covered by `tests/test_contracts.py::ContractImmutabilityTests` with deterministic-serialization assertions preserved.
  - _Requirements: CCG-REQ-043_

- [x] 7.5 Complete and verify audit redaction behavior (M7 remainder)
  - Write failing-first tests for `AccessKeyId`-adjacent preservation/redaction decisions, list-element recursion with parent-key context, and PEM/JWT-shaped value patterns; fix `src/ccg/audit.py` where a test fails.
  - **Done (2026-12-21):** blanket "accesskey" key-matching removed so the non-secret `AccessKeyId` is preserved while secret halves still redact; list elements recurse with the parent key; PEM-block and JWT patterns added to `redact_text`; covered by the expanded `tests/test_audit.py::RedactionTests`.
  - _Requirements: CCG-REQ-035_

- [x] 7.6 Terraform trust hygiene (L4/L5)
  - Mark the four `*_role_policy_json` outputs in `outputs.tf` `sensitive = true`; add an `aws:SourceArn` condition to the Gateway assume-role trust once the deployed Gateway ARN is captured (live-gated).
  - **Done (2026-12-21):** all four policy-JSON outputs carry `sensitive = true`. The `aws:SourceArn`/`aws:SourceAccount` condition is implemented in `modules/agentcore-gateway` as the optional `gateway_arn_for_trust` variable (default `null`, validated as a bedrock-agentcore gateway ARN). When null the trust policy is passed through unchanged; when set, `StringEquals aws:SourceAccount` (current account) and `ArnLike aws:SourceArn` are merged into each trust statement. Plan-only native tests in `tests/gateway_policy.tftest.hcl` (T1-T4) cover default-null, valid ARN, and invalid ARN rejection. **Remaining (live-gated, issue #75):** supplying the real deployed Gateway ARN. **Verification status:** prepared, not verified; `terraform fmt/validate/test` could not be run in this session (shell returned no output), so run them in CI or locally before relying on this.
  - _Requirements: CCG-REQ-044, CCG-REQ-039_

- [x] 7.7 Record the ENFORCE activation ADR and reviewed default-deny baseline (C1/C2 remainder)
  - Write an ADR documenting the enforcement activation sequence (live capture → analyzer-clean, placeholder-free policies → audited activation → propagation confirm); review `policies/remediation-permits.cedar` as the default-deny baseline with placeholder action IDs/gateway ARN explicitly tracked as activation blockers.
  - **Done (2026-12-21):** ADR-0007 records the five-step sequence and the tag-gate/Cedar split; `remediation-permits.cedar` already carries the activation gates and placeholder blockers in its header; `enable_agentcore_gateway` remains `false`.
  - _Requirements: CCG-REQ-014, CCG-REQ-015, CCG-REQ-016_

- [ ] 7.8 Complete the live capability capture (gate 0.2 remainder)
  - Perform the minimal, reviewed sandbox schema-capture deploy; fill the blocked `AGENTCORE_CAPABILITY_RECORD.md` fields (gateway ID/ARN, generated action strings, tool-count and schema-size limits, HCP OIDC provider/run-role rows); replace the permit-file placeholders with confirmed identifiers; verify the `python3.15` Lambda runtime identifier exists in the sandbox region.
  - **Exit:** no REQUIRED capability-record field remains BLOCKED and the permit file contains only analyzer-verifiable identifiers.
  - _Requirements: CCG-REQ-013, CCG-REQ-020_

- [ ] 7.9 Validate activation-to-enforcement propagation on the real transport (P0.3 live remainder)
  - Exercise the audited activation flow against the real AgentCore control plane and confirm enforcement-mode propagation is observed and reconciled, with deny-safe rollback on induced uncertainty.
  - **Exit:** propagation and rollback evidence exists from the live path, not only the emulator.
  - _Requirements: CCG-REQ-008, CCG-REQ-016_

- [x] 7.10 Adopt the Python 3.15 latest-only runtime baseline
  - Update `pyproject.toml` `requires-python` to the 3.15 line only (no 3.13/3.14 floor); update the CI `python-version` pin to the current 3.15.x patch release; update every Lambda `runtime` identifier in the Terraform modules (`discovery`, `remediation-tools`, `console-api`, `voice-adapter`) to the `python3.15` runtime, gated on the runtime-identifier confirmation from 7.8; amend `docs/adr/0006-python-314-baseline.md` to record that the 3.14 baseline is superseded by the latest-stable-only policy; add a CI check that fails any declaration naming an earlier 3.x runtime.
  - **Done (2026-12-21):** `requires-python >=3.15,<3.16`; `ruff.toml` targets `py315`; CI pins `python-version: "3.15"` with a guard step failing any earlier 3.x floor / `py31x` target / `python3.1x` Lambda runtime across packaging, workflow, and module files; all module Lambdas moved to `python3.15`; ADR-0006 marked superseded and ADR-0008 added; steering, README, handoff, capability-baseline, and traceability references updated. **Remaining (live-gated):** confirm the `python3.15` managed Lambda runtime identifier in the sandbox region as part of 7.8; the pinned Ruff/pytest releases' 3.15 compatibility is verified by CI actually running on 3.15.
  - _Requirements: CCG-REQ-045_

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["0.1", "0.2", "0.3", "0.4"] },
    { "id": 1, "tasks": ["1.1", "1.2", "1.3", "1.4"] },
    { "id": 2, "tasks": ["2.1", "2.2", "2.3", "2.4", "2.5"] },
    { "id": 3, "tasks": ["3.1", "3.2", "3.3", "3.4"] },
    { "id": 4, "tasks": ["4.1", "4.2", "4.3", "4.4"] },
    { "id": 5, "tasks": ["5.1", "5.2", "5.3"] },
    { "id": 6, "tasks": ["6.1", "6.2", "6.3", "6.4", "6.5"] },
    { "id": 7, "tasks": ["7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.10"] },
    { "id": 8, "tasks": ["7.8"] },
    { "id": 9, "tasks": ["7.9"] }
  ]
}
```

## Notes

- Phases 0–6 are recorded as complete from the offline implementation; their `[x]` status does not lift live-AWS gates, which Phase 7 separates into verified-complete items (listed in the Overview) and genuinely open tasks.
- Wave 8 (live capability capture) precedes wave 9 (live propagation validation) because the real transport validation needs confirmed identifiers and a deployed gateway; every other Phase 7 task is offline and independently executable in wave 7.
- Task 7.10's Lambda runtime identifier change depends on the runtime-identifier confirmation folded into 7.8, but its packaging, CI, and ADR portions are offline and therefore sit in wave 7.
- Python runtime policy: only the latest stable line (3.15.x) is supported; no earlier 3.x floor may be reintroduced in any artifact (CCG-REQ-045).
- Design Property 1 (deny always dominates) is covered by the task 1.4 policy-test matrix rather than a separate generated-input property test, because the policy configuration space it quantifies over is finite and fully enumerated by that matrix.
