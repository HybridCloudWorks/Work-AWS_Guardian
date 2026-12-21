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

- [~] 7.8 Complete the live capability capture (gate 0.2 remainder)
  - Perform the minimal, reviewed sandbox schema-capture deploy; fill the blocked `AGENTCORE_CAPABILITY_RECORD.md` fields (gateway ID/ARN, generated action strings, tool-count and schema-size limits, HCP OIDC provider/run-role rows); replace the permit-file placeholders with confirmed identifiers; verify the `python3.15` Lambda runtime identifier exists in the sandbox region.
  - **Exit:** no REQUIRED capability-record field remains BLOCKED and the permit file contains only analyzer-verifiable identifiers.
  - _Requirements: CCG-REQ-013, CCG-REQ-020_

- [~] 7.9 Validate activation-to-enforcement propagation on the real transport (P0.3 live remainder)
  - Exercise the audited activation flow against the real AgentCore control plane and confirm enforcement-mode propagation is observed and reconciled, with deny-safe rollback on induced uncertainty.
  - **Exit:** propagation and rollback evidence exists from the live path, not only the emulator.
  - _Requirements: CCG-REQ-008, CCG-REQ-016_

- [x] 7.10 Adopt the Python 3.15 latest-only runtime baseline
  - Update `pyproject.toml` `requires-python` to the 3.15 line only (no 3.13/3.14 floor); update the CI `python-version` pin to the current 3.15.x patch release; update every Lambda `runtime` identifier in the Terraform modules (`discovery`, `remediation-tools`, `console-api`, `voice-adapter`) to the `python3.15` runtime, gated on the runtime-identifier confirmation from 7.8; amend `docs/adr/0006-python-314-baseline.md` to record that the 3.14 baseline is superseded by the latest-stable-only policy; add a CI check that fails any declaration naming an earlier 3.x runtime.
  - **Done (2026-12-21):** `requires-python >=3.15,<3.16`; `ruff.toml` targets `py315`; CI pins `python-version: "3.15"` with a guard step failing any earlier 3.x floor / `py31x` target / `python3.1x` Lambda runtime across packaging, workflow, and module files; all module Lambdas moved to `python3.15`; ADR-0006 marked superseded and ADR-0008 added; steering, README, handoff, capability-baseline, and traceability references updated. **Remaining (live-gated):** confirm the `python3.15` managed Lambda runtime identifier in the sandbox region as part of 7.8; the pinned Ruff/pytest releases' 3.15 compatibility is verified by CI actually running on 3.15.
  - _Requirements: CCG-REQ-045_

### Phase 8 — Review-driven hardening, governance, and customer-deployability (offline; issues #78–#91)

All Phase 8 tasks are offline: no cloud access, no apply, no policy activation. Each was derived from the 2026-12 independent reviews and is tracked by the GitHub issue named in its entry. The sandbox shell was unavailable to prior agents, so every task must report honestly whether `pytest`, `ruff`, `terraform fmt/validate/test`, or `npm` checks actually ran; an unrun check is reported as not verified, never as passed.

- [x] 8.1 Gateway client fails closed on non-ENFORCE ALLOW and action mismatch (issue #81)
  - In `src/ccg/gateway.py`, make `AgentCoreGatewayClient._decide` raise `AmbiguousDecisionError` on an ALLOW unless `response.enforcement_mode is GatewayEnforcementMode.ENFORCE`, when `response.action_id` differs from `to_cedar_action_id(request.tool)`, or when a known forbid policy ID is among the determining policies; reconcile the module docstring with the emulator so LOG_ONLY semantics are described accurately and the safety basis stated as "no active permit", not "forbids block".
  - Add negative tests in `tests/test_gateway_live_path.py`: ALLOW under LOG_ONLY refused with zero tool executions; ALLOW whose `action_id` names another tool refused; ALLOW with a forbid ID among determining policies refused.
  - **Exit:** the three refusals are covered, existing matrix tests still pass.
  - **Done (prepared, not verified):** `AgentCoreGatewayClient._decide` now calls `_require_unambiguous_allow`, which raises `AmbiguousDecisionError` on an ALLOW with no determining policy, a non-ENFORCE `enforcement_mode`, an `action_id` differing from `to_cedar_action_id(request.tool)`, or a `FORBID_RULES` policy id among the determining policies. The `gateway.py` docstring and comments now state that LOG_ONLY evaluates without enforcing, that safety rests on no active permit (not on forbids blocking), and that the emulator's DENY under LOG_ONLY is a conservative model with live behavior confirmed in the gate-0.2 capture (issue #75). `tests/test_gateway_live_path.py` adds `AmbiguousAllowRefusalTests` (valid stub allow executes; LOG_ONLY, other-tool action_id, and forbid-id ALLOWs are refused with zero tool executions). **Verification status:** the shell returned no output in this session, so `pytest` and `ruff` were NOT run; run `pytest tests/test_gateway_live_path.py` before relying on this.
  - _Requirements: CCG-REQ-008, CCG-REQ-010, CCG-REQ-011, CCG-REQ-020_

- [x] 8.2 Tool input hardening: CIDR parsing and typed malformed-event errors (issue #82, #85)
  - **Done:** `authz.normalize_cidr` (strict `ipaddress.ip_network`, whitespace stripped) is the single helper; `authz.is_global_open_cidr` fails closed (prefix 0 or unparseable, including host bits set and non-strings, matches `always-deny-global-open-ingress`; an absent/None `proposed_cidr` still does not). `tools` rejects unparseable, host-bits-set, `/0`, and networks shorter than `MIN_INGRESS_PREFIX_V4 = 8` / `MIN_INGRESS_PREFIX_V6 = 32`, and applies the canonical form. `_request_from_event` raises `ToolInputError` for missing/non-mapping `target`, `tags`, `parameters`; the handler catches `ToolInputError`, `ValueError`, `TypeError` and returns FAILED with `error: input_validation`. Table-driven tests added in `tests/test_tools.py` and `tests/test_authz.py`. Verified on CPython 3.15.2 with `unittest`: `tests.test_tools`, `tests.test_authz`, `tests.test_policy_scenarios` pass (123 tests). `tests/test_lambda_handlers.py` could not be run (needs pytest, not installed for 3.15). Note: `128.0.0.0/1` is permitted by authz (valid, non-zero prefix) and refused only by the tool-layer minimum.
  - In `src/ccg/tools.py` and `src/ccg/authz.py`, parse CIDRs with `ipaddress.ip_network(strict=True)`, normalize before comparison, and reject any network whose prefix is shorter than an agreed minimum (document the chosen minimum) so `::0/0`, `0:0:0:0:0:0:0:0/0`, `0.0.0.0/00`, whitespace variants, and split halves are refused; make `_request_from_event` raise `ToolInputError` for non-mapping `tags`/`parameters` and add `TypeError` to the handler's typed-failure path.
  - Add table-driven tests in `tests/test_tools.py` and `tests/test_authz.py` for each CIDR variant and each malformed-event shape.
  - **Exit:** variants are denied by both the authorization model and the tool layer; malformed events return a typed FAILED result, never an unhandled exception.
  - _Requirements: CCG-REQ-012, CCG-REQ-013, CCG-REQ-021_

- [x] 8.3 Lambda package and artifact hygiene (issue #83)
  - Move the production-neutral in-memory classes used by `src/ccg/discovery_handler.py` into a new packaged module (for example `src/ccg/inmemory.py`); have `src/ccg/testing.py` re-export them so existing tests keep working; keep `InMemoryCedarGateway`, `FakeTokenVerifier`, and other Cedar test doubles out of the package; make `scripts/build_lambda_package.py` skip symlinks.
  - Add a test in `tests/test_lambda_handlers.py` that builds the package (or inspects its file list) and asserts every handler module imports using only packaged modules, and that an allowlist/denylist check proves no test double ships.
  - **Exit:** the discovery handler imports without `testing.py`; the zip contains no Cedar test double; the build stays byte-reproducible.
  - **Done (2026-12-21):** `src/ccg/inmemory.py` now holds `InMemoryFindingRepository` and `RecordingAuditSink`; `testing.py` re-exports them; `discovery_handler` imports `ccg.inmemory`; `build_lambda_package.py` skips symlinked files/directories, still excludes `testing.py`/`demo.py`/`rehearsal.py`, output name unchanged. New tests in `tests/test_lambda_handlers.py` cover no `InMemoryCedarGateway` in the zip, packaged-only imports (static resolution plus a subprocess import from the extracted zip), symlink skipping, and byte-reproducibility. `FakeTokenVerifier` still ships from `ccg/auth.py`; its absence test is a skipped TODO tied to issue #80. **Verification status:** prepared, not verified; the sandbox shell returned no output, so pytest/ruff were not run.
  - _Requirements: CCG-REQ-008, CCG-REQ-035_

- [x] 8.4 Redaction and HTTP boundary hardening (issue #85)
  - In `src/ccg/audit.py`, extend sensitive key parts (`apikey`, `passwd`, `pwd`, `bearer`, `signature`, `sessionid`, `connectionstring`), fix the assignment pattern so `Authorization: Bearer opaque123` and `password is hunter2` are fully redacted, and apply value-level `redact_text` to string values inside `details` at the shared redaction function so every sink benefits; keep `AccessKeyId` preserved. In `src/ccg/http.py`, use the strict integer helper for `expected_generation`, bound and validate `request_id`/`x-correlation-id` format and length, reject unauthenticated principals before parsing POST bodies, return a generic 403 body, and catch `AuditWriteError`/`AmbiguousDecisionError` returning a generic 5xx with the correlation ID.
  - Add tests in `tests/test_audit.py` and `tests/test_http.py` for each behavior, including the exact strings above and a nested list of dicts with sensitive keys.
  - **Exit:** all new tests pass and previously added redaction tests (AccessKeyId preserved, list recursion, PEM/JWT) still pass.
  - **Done (prepared, not verified):** `audit.py` adds the seven key parts, a credential-assignment pattern that accepts a `:`/`=`/`is`/whitespace joiner and an optional following `Bearer` word, and exact-`str` value-level `redact_text` inside the shared `_redact` (so every sink, nested lists/dicts included, benefits). `http.py` uses `_strict_int` for `expected_generation`; validates `request_id` (body and `/decisions` query) and `x-correlation-id` (case-insensitive header) against `[A-Za-z0-9._:-]{1,128}` via `fullmatch` (400 on failure); rejects unauthenticated principals with 403 before any header/body parsing; returns `{"error":"forbidden"}` for every `UnauthorizedError` (no role named); maps `AuditWriteError`/`AmbiguousDecisionError` to 500 `{"error":"internal error","correlation_id":...}`. Tests: `ValueLevelRedactionTests` in `tests/test_audit.py` and `HttpHardeningTests` in `tests/test_http.py`. Not yet checked for other tests asserting audit-detail strings or the old 403 message (no repo search was possible). **Verification status:** the shell returned no output, so `pytest`/`ruff` were NOT run; run `pytest tests/test_audit.py tests/test_http.py` and the full suite before relying on this.
  - _Requirements: CCG-REQ-028, CCG-REQ-034, CCG-REQ-035_

- [x] 8.5 Cedar policy hardening (issue #79)
  - In `policies/remediation-permits.cedar`, anchor the principal pattern as `.../assumed-role/<REMEDIATOR_ROLE_NAME>/*` (note the `/` before `*`); in `policies/guardrails.cedar`, guard optional attributes with `context.input has make_public &&` (and equivalents for any other optional attribute) and prefer an allowlist-style forbid for ingress CIDRs where the schema allows; update `scripts/validate_policy_baseline.py` and its tests so the baseline check enforces these properties and a prefix-collision principal fixture is denied.
  - Do not remove placeholder markers; they remain activation blockers (ADR-0007). Do not run or install the Cedar CLI; note that CLI validation is verified in CI once a pinned CLI step exists (task 8.8 notes).
  - **Exit:** the policy-baseline script and tests encode forbid-overrides-permit, default-deny, the `/`-anchored principal, and the guarded optional attribute.
  - **Done (offline, static only):** permits now use `.../assumed-role/<REMEDIATOR_ROLE_NAME>/*`; `make_public` read is behind `context.input has make_public &&` (`proposed_cidr` is schema-required, so no guard; schema unchanged); the CIDR forbid also covers `/0` anywhere (`*/0*`), `0.0.0.0*`, `::`, spaces and commas (a best-effort denylist; Cedar `like` cannot parse CIDRs, so canonical parsing stays in `src/ccg/authz.py` and the tool layer; no private-range allowlist added, since that changes permitted behaviour and needs a maintainer decision). Placeholders, header SCHEMA STATUS/ACTIVATION GATE comments and enforcement modes are unchanged. `scripts/validate_policy_baseline.py` now checks the anchor, has-guards (from the schema), forbid presence/coverage, broad or unpinned permits, permit/forbid file separation and placeholder/header consistency; `tests/test_policy_baseline.py` covers each rule. **Verification:** the script passed and 20 tests passed locally, but on Python 3.14.11 (the project requires 3.15); the Cedar CLI/analyzer was not run, so Cedar syntax and validator acceptance are unverified (CI step per task 8.8).
  - _Requirements: CCG-REQ-010, CCG-REQ-011, CCG-REQ-012, CCG-REQ-020_

- [x] 8.6 Governance and customer-clone documentation (issues #88, #87)
  - Update `CODEOWNERS` to cover `/deploy/`, `/src/ccg/authz.py`, `/src/ccg/gateway*.py`, `/src/ccg/policy.py`, `/docs/adr/`, `/modules/identity/`, `/modules/audit-storage/`, `/modules/console-api/`, `/main.tf`, `/versions.tf`, `/.terraform.lock.hcl`, `/scripts/`, and `/CODEOWNERS`, with a comment that a second security owner must be added (a single owner cannot satisfy independent review). Add `GOVERNANCE.md` (roles; policy-change process requiring an ADR plus Cedar test diff and two approvals, no self-approval; emergency changes get a retrospective ADR), `docs/RELEASE_POLICY.md` (SemVer tags, changelog, deprecation window, customers pin a tag or commit SHA, loosened policy is a breaking-change note), `docs/CUSTOMER_CLONE_CHECKLIST.md` (private fork or template, `upstream` remote synced by tag, never commit `*.tfvars`/state/`backend.tf`, OIDC not static keys, sandbox tags only on demo resources, voice off, push protection, budget), an expanded `SECURITY.md` (supported versions, response targets, scope and POC disclaimer), PR-template checkboxes (touches Cedar/IAM/Gateway, deny and idempotency tests, no secrets/state, cost impact), and `.gitignore` additions (`.terraform/` kept, `*.pem`, `crash.log`, `override.tf*`, `*.auto.tfvars`, `.env*` already present).
  - Do NOT edit `DISTRIBUTION.md` (owned by task 8.11).
  - **Exit:** every new document is accurate to the repository, links to the relevant ADRs/issues, and makes no compliance or certification claim.
  - **Done (offline, docs-only):** `CODEOWNERS` extended with all listed paths plus a prominent second-owner/ruleset notice (individual handle only, no invented teams); `GOVERNANCE.md`, `docs/RELEASE_POLICY.md` (release verification marked not implemented, issue #88), and `docs/CUSTOMER_CLONE_CHECKLIST.md` created; `SECURITY.md` expanded; PR template checkboxes added; `.gitignore` additions made; issue-template contact link now points to the private advisory form (blank issues were already disabled); `CONTRIBUTING.md` links the new docs. **Verification status:** the shell returned no output, so nothing was run; links to ADR-0001/0002/0005/0007/0008 and runbooks were checked against the session file tree only, and the files were not read back after writing. `/modules/identity/`, `/modules/console-api/`, and `/scripts/` CODEOWNERS paths were taken from the task text and not confirmed on disk. Remaining: add a second maintainer/security owner and a code-owner-review ruleset (human action).
  - _Requirements: CCG-REQ-035, CCG-REQ-039_

- [x] 8.7 Security assessment, scan program, and penetration-test planning package (issues #90, #91)
  - Create `docs/security/` with `SECURITY_ASSESSMENT_PLAN.md` (layered no-cloud and on-demand scan program: SAST, secrets history, SCA/SBOM, IaC, Cedar, Actions linting, Scorecard, Dependency Review; ZAP/Schemathesis and Prowler/ScoutSuite flagged as requiring a deployed sandbox plus written authorization; gating and suppression rules), `PENTEST_PLAN_DRAFT.md` (catalogue IDs CFG-01..04, IDN-01..03, API-01..04, WEB-01..03, JWT-01..03, CED-01..10, VOI-01..02, LLM-01, ABR-01..05 with intent and expected result; global exclusions; stop conditions; cleanup; evidence handling), `RULES_OF_ENGAGEMENT_TEMPLATE.md` (blank, all fields required: named authority, exact targets and exclusions, window and time zone, permitted catalogue IDs, identities, data handling, stop conditions, contacts, provider-policy confirmation, cost ceiling, signatures), `AGENT_USAGE.md` (evidence-collector, control-reviewer, penetration-test-operator: what each may and may never do; stage gates), and `CONTROL_MAP.md` (key controls mapped to NIST CSF 2.0 and CIS Controls v8 with honest evidence levels and no compliance or certification claims).
  - Every document is a DRAFT; nothing may state that a scan or test was run. Link to issues #90 and #91 and to the existing threat model.
  - **Exit:** the documents exist, are internally consistent with ADR-0002/0007/0008, and state that no testing is authorized until a signed rules-of-engagement exists.
  - _Requirements: CCG-REQ-035, CCG-REQ-039_
  - **Done (8.7):** Created DRAFT documents under `docs/security/`: `README.md`, `SECURITY_ASSESSMENT_PLAN.md`, `PENTEST_PLAN_DRAFT.md`, `RULES_OF_ENGAGEMENT_TEMPLATE.md`, `AGENT_USAGE.md`, `CONTROL_MAP.md`. Each states that no scan or test has been run and that no testing is authorized until a signed rules-of-engagement exists. Cited repository paths were checked to exist. No tool was executed; control-map evidence levels are ceilings pending reviewer assessment.

- [x] 8.8 CI hardening that needs no network lookups (issues #88, #79, #89)
  - In `.github/workflows/ci.yml` and `codeql.yml`: set `persist-credentials: false` on every checkout, add `timeout-minutes` to every job, add a `concurrency` group with cancel-in-progress for pull requests, keep top-level `permissions: contents: read`, make the runtime-baseline guard fail closed when a scanned file is missing, add a report-only `npm audit --omit=dev --audit-level=high` step for `console/`, and add a `cfn-lint` step for `deploy/bootstrap-role.yaml` only if it can be installed from PyPI with a pinned version already known to exist; otherwise record it in a comment as pending version verification.
  - Do NOT invent action commit SHAs or tool versions; SHA pinning and the Cedar CLI pin are follow-ups that require network verification (issues #88, #79). Add a short comment block listing exactly which pins remain.
  - **Exit:** workflow YAML is syntactically valid, least-privilege is preserved, and no new third-party action is introduced unpinned.
  - _Requirements: CCG-REQ-039, CCG-REQ-045_
  - **Done (offline, YAML only):** `ci.yml` and `codeql.yml` now set `persist-credentials: false` on every checkout, `timeout-minutes` on every job (30 test/analysis, 15 secret-scan), and a workflow+ref `concurrency` group that cancels only pull request runs; top-level `contents: read` kept (codeql keeps its job-level `security-events: write`). The runtime-baseline guard now checks each scanned path exists before grepping and fails on a missing path or an earlier 3.x floor. Report-only `npm audit --omit=dev --audit-level=high || true` added after `npm ci` (blocking after the first triaged baseline, issue #90). `dependabot.yml` gains grouped minor/patch for github-actions and terraform, plus a `/modules/*` terraform entry; no entries removed. Pending pins are listed in a comment block at the top of `ci.yml`: action commit SHAs (#88), pinned Cedar CLI with checksum replacing `CEDAR_SOFT_SKIP` (#79), actionlint and zizmor (#88), cfn-lint for `deploy/bootstrap-role.yaml` (#78). No SHAs, versions or new actions were invented. **Verification status:** the YAML files parsed with PyYAML; no workflow was run, the `directories` glob and the guard script are verified only by CI on the PR.

- [x] 8.9 Console hardening (issue #89)
  - In `console/`: add runtime response validation in `lib/api.ts` (hand-rolled guards or zod if already a dependency; do not add dependencies without noting them), reject unknown `decision`/`enforcement_mode` values, check `content-type`, add `cache: "no-store"`, `AbortSignal.timeout`, and a guard against overlapping refreshes; add `app/error.tsx`; add an activation confirm dialog, `maxLength` on `reason`, a generated request/correlation ID header, and `refresh()` after a failed activation; validate `NEXT_PUBLIC_API_BASE_URL` is https or same-origin; handle 401/403 with fixed user-safe messages; update `console/README.md` with required hosting headers (CSP, frame-ancestors, nosniff, Referrer-Policy, Permissions-Policy microphone=(), HSTS), cookie flags, CORS and CSRF requirements, and a warning that `NEXT_PUBLIC_*` values are public.
  - Add tests in `console/__tests__/` for hostile strings rendering as inert text, malformed responses, 401/403, the confirm step, and timeouts. Do not run `npm install` that changes `package-lock.json` unless a dependency is added deliberately.
  - **Exit:** the console never authorizes anything; the activation request is still built from server state; tests cover each new behavior.
  - **Done (2026-12-21):** hand-rolled guards for policy state, findings, and decision evidence reject unknown `decision`/`enforcement_mode` and non-JSON content types; fixed user-safe messages for 401/403/409/timeout/network; `cache: "no-store"`, 10 s `AbortSignal.timeout`, `X-CCG-Request-Id` (`crypto.randomUUID()`) on every request; refresh token against overlapping refreshes; evidence fetches capped at 25; `app/error.tsx`; activation confirm step, reason `maxLength=200` plus API-side cap, refresh after failed activation including 409; `NEXT_PUBLIC_API_BASE_URL` must be empty or https; `package.json` gains `engines.node >=20.9.0` and exact `next`/`eslint-config-next` 16.5.1 (the versions already in `package-lock.json`); README documents cookie flags, CORS, CSRF, the `NEXT_PUBLIC_*` warning, and the required hosting headers (CSP must be validated against a real `next build`; the hosting module that sets them is not in this repo). Tests: `console/__tests__/api-hardening.test.ts`, `page-hardening.test.tsx`; existing tests updated for response headers and the confirm click. **Verification status:** prepared, not verified; no shell output was available in this session, so `npm run typecheck`, `lint`, `test`, and `build` were not run. Run them in CI or locally.
  - _Requirements: CCG-REQ-027, CCG-REQ-028, CCG-REQ-029_

- [x] 8.10 Terraform hardening (issues #78, #80, #86, #87)
  - `modules/console-api/main.tf`: set `allow_admin_create_user_only = true`, require TOTP MFA, and add a group/scope requirement on the route; create the Cognito pool only when `enable_console` is true if that does not break existing tests, otherwise document why not. `modules/audit-storage/main.tf`: align noncurrent-version expiration so total retention is 30 days, add expired-delete-marker cleanup, add a scoped `logging.s3.amazonaws.com` allow (`aws:SourceAccount`/`aws:SourceArn`) with the encryption denies exempting that principal, and fix the incorrect negated-operator comment. Root `variables.tf`: reject `environment = "prod"` with a validation message. Extend `tests/*.tftest.hcl` with plan-mode, credential-free assertions for each change.
  - Do NOT run `terraform apply`, `destroy`, `import`, or any state command; no credentials are available or needed.
  - **Exit:** each change has a plan-mode assertion; default behavior of every `enable_*` flag is unchanged.
  - **Done:** `console-api`: pool and client now gated on `enable_console` (outputs use `one()`, null when off), `allow_admin_create_user_only = true`, `mfa_configuration = "ON"` with TOTP; group enforcement stays in the API handler (HTTP API JWT authorizer cannot express `cognito:groups`; comment added); deletion protection kept ACTIVE (must be set INACTIVE before flipping the flag off). `audit-storage`: noncurrent expiry 1 day (total ~31 days) plus a separate `cleanup-expired-delete-markers` rule; `AllowS3ServerAccessLogDelivery` for `logging.s3.amazonaws.com` scoped by `aws:SourceAccount`/`aws:SourceArn` to `log/*`; both encryption denies exempt `aws:PrincipalServiceName = logging.s3.amazonaws.com`; wrong negated-operator comment fixed; logging depends on the bucket policy. Root `variables.tf`: `environment` rejects `prod` case-insensitively. Tests: new `tests/hardening.tftest.hcl` (H1-H16, incl. two `expect_failures` runs), `storage_retention.tftest.hcl` S2 updated to 1 day, stale `discovery_runtime.tftest.hcl` DR5 updated to `python3.15` (ADR 0008). **Verification:** `terraform fmt -check -recursive`, `terraform validate`, and `terraform test` (mock provider, no credentials) ran locally: 24 passed, 0 failed. Not verified: live apply, real S3 log delivery, Cognito behavior. Follow-up for 8.11: `DISTRIBUTION.md` must no longer list the Cognito pool as created by a default apply.
  - _Requirements: CCG-REQ-036, CCG-REQ-038, CCG-REQ-039_

- [x] 8.11 Bootstrap role and distribution documentation hardening (issues #78, #87)
  - In `deploy/bootstrap-role.yaml`: remove `iam:AttachRolePolicy`/`DetachRolePolicy`, require a permissions boundary via an `iam:PermissionsBoundary` condition on role creation and `PutRolePolicy`, deny modification of the deploy role itself and of permissions boundaries (`PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary`, `UpdateAssumeRolePolicy`), add `iam:PassedToService` conditions to `iam:PassRole`, remove the `ExternalId` default and add `MinLength`/`AllowedPattern`, add an `AllowedPattern` to `TrustedPrincipalArn` that rejects `*` and bare account roots, and pin regions in resource ARNs where the service supports it. In `DISTRIBUTION.md`: replace inline `external_id` HCL with a sensitive variable instruction, document `CAPABILITY_NAMED_IAM`, correct the "scoped, never admin" and "nothing deploys by default" claims to state precisely what a default apply creates (audit bucket, findings table, log group, Cognito pool, gateway execution role), list prerequisites (AWS Config and Security Hub) and their cost, and reconcile the provider-block instructions with `main.tf`.
  - Do not launch the stack or run `aws` commands. Where an action list cannot be finalized without a sandbox apply, say so explicitly and leave it for issue #78.
  - **Exit:** the template contains no default secret value, no self-escalation path in the written policy, and documentation claims match the template and `main.tf`.
  - **Done (static edit only, not deployed or linted):** `deploy/bootstrap-role.yaml` rewritten: no Attach/DetachRolePolicy; required `PermissionsBoundaryArn` enforced by `iam:PermissionsBoundary` on CreateRole/PutRolePolicy plus an explicit deny; explicit deny of IAM writes and PassRole on the deploy role itself, of Put/DeleteRolePermissionsBoundary, of boundary-policy edits, and of UpdateAssumeRolePolicy outside the prefix; PassRole limited by `iam:PassedToService` (lambda, bedrock-agentcore); `ExternalId` has no default, MinLength 16 and an AllowedPattern; `TrustedPrincipalArn` has no default and must be an IAM role ARN; new `Region` parameter used in regional ARNs; Cognito gated by request/resource tag `Project=comp_guardian`; API Gateway limited to regional API collections. `DISTRIBUTION.md` rewritten (CAPABILITY_NAMED_IAM, no inline external_id, accurate default-apply list, Config/Security Hub prerequisites and cost caveat, provider guidance reconciled with `main.tf`, links to clone checklist and release policy). `README-terraform.md` line 5 corrected for the same provider claim. **Not verified:** no shell output was usable and no cfn-lint or CloudFormation validation ran; the template was checked only by reading it. Cognito tag gating, API Gateway scope, the PassedToService service list and the S3/global-service region gap are unverified and still need a sandbox apply/destroy (#78). Role-ARN/external-ID provider variable and OIDC trust remain pending (#87). The customer's boundary policy contents are not defined in this repo.
  - _Requirements: CCG-REQ-002, CCG-REQ-038, CCG-REQ-039_

- [x] 8.12 Integration verification on Python 3.15 and cross-task reconciliation
  - Run the full offline suite on the Python 3.15 interpreter (`C:\Users\saulp\AppData\Roaming\uv\python\cpython-3.15.2-windows-x86_64-none\python.exe`) in a local virtual environment with `ruff==0.16.6` and `pytest==8.3.5` as CI pins: `ruff check src tests scripts`, `pytest -q`, `python -m ccg.demo`, `python scripts/validate_policy_baseline.py`, and `terraform fmt -check -recursive` + `terraform validate` + `terraform test` (mock providers, no credentials). If the console toolchain is available, run `npm ci`, `npm run lint`, `npm run typecheck`, `npm test` in `console/`.
  - Fix failures caused by the parallel Phase 7/8 changes (known reports: failures in `test_audit`, `test_contracts`, `test_gateway`, `test_policy_api_voice`, and `test_lambda_handlers` imports) by correcting the code or a test whose expectation encoded now-fixed unsafe behavior; never weaken a security assertion or the Cedar-first matrix. Correct `DISTRIBUTION.md` so its default-apply inventory reflects that the Cognito pool is now created only when `enable_console = true` (task 8.10).
  - **Exit:** every check above was actually executed with its command and exit code recorded; all pass, or each remaining failure is documented with root cause and a linked issue.
  - **Done (2026-12-21, all checks executed, all pass):** venv `.venv/` (gitignored) on CPython 3.15.2 with `ruff==0.16.6` and `pytest==8.3.5` (both installed on 3.15; ruff prints a "3.15 under development" warning). Final results: `ruff check src tests scripts` exit 0; `pytest -q` (PYTHONPATH=src) exit 0, 475 passed, 2 skipped (pre-existing skips, incl. the #80 FakeTokenVerifier TODO); `python -m ccg.demo` exit 0 (all invariants held); `python scripts/validate_policy_baseline.py` exit 0; `terraform fmt -check -recursive` exit 0; `terraform init -backend=false -lockfile=readonly` exit 0; `terraform validate` exit 0; `terraform test` exit 0 (24 passed, 0 failed, mock providers); in `console/`: `npm ci` exit 0 (lockfile hash unchanged), `npm run lint` exit 0, `npm run typecheck` exit 0, `npm test` exit 0 (4 files, 73 tests). Initial run found 4 pytest failures and 2 ruff errors, root-caused and fixed: (1) **product bug** `audit._redact`: the 8.4 value-level pass masked the `AKIA...` value under an `AccessKeyId` key, violating the M7/8.4 "AccessKeyId preserved" rule; now an `accesskeyid` key keeps its string value (key IDs in free text are still masked). (2) **product bug (security)** `audit._redact` only recursed into `dict`/`list`, so the frozen `MappingProxyType`/tuple details produced by the 7.x immutable contracts bypassed redaction (`{"nested": {"audio": "raw-audio"}}` leaked); it now recurses into `Mapping` and `tuple`. This fixed `test_policy_api_voice` unchanged. (3) **test fix** `test_contracts`: `test_principal_attributes_stored_as_dict` encoded the mutable-dict behavior Phase 7 deliberately removed; replaced by an immutable-mapping test (read-only, caller mutation does not leak). (4) **test arithmetic fix** `test_gateway`: the failed-then-retry-then-replay test asserted 3 executions while its own comments and the `idempotency_replayed` assertion require 2 (replay never executes); corrected to 2, which is stricter about no replay execution. No security assertion, forbid-overrides-permit/default-deny matrix, Cedar-first behavior or `.cedar` file was weakened or touched. (5) ruff: B023 loop-variable binding in `tests/test_http.py`, E501 in `tests/test_lambda_handlers.py` (reformatted). The `test_lambda_handlers` pytest import failure no longer occurs now that pytest is installed (CI pin). `DISTRIBUTION.md` default-apply inventory no longer lists the Cognito pool as created by default and now lists it under `enable_console`; `README-terraform.md` makes no Cognito claim, so unchanged. Not verified: Cedar CLI/analyzer, cfn-lint, live AWS behavior, `next build`. Observation: `.terraform.lock.hcl` shows an added `h1:` hash for hashicorp/archive in the working tree (not made deliberately by this task; origin unknown, review before commit). `console/package.json` is also modified in the working tree by task 8.9 (exact `next` pins and `engines`), and `npm ci` accepted it against the lockfile. `npm ci` reports 3 audit vulnerabilities (1 moderate, 2 high), triage belongs to issue #90.
  - _Requirements: CCG-REQ-039, CCG-REQ-045_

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
    { "id": 7, "tasks": ["7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.10", "8.1", "8.3", "8.4", "8.6", "8.9"] },
    { "id": 8, "tasks": ["8.2", "8.7", "8.8", "8.10", "8.11"] },
    { "id": 9, "tasks": ["8.5"] },
    { "id": 10, "tasks": ["8.12"] },
    { "id": 11, "tasks": ["7.8"] },
    { "id": 12, "tasks": ["7.9"] }
  ]
}
```

## Notes

- Phases 0–6 are recorded as complete from the offline implementation; their `[x]` status does not lift live-AWS gates, which Phase 7 separates into verified-complete items (listed in the Overview) and genuinely open tasks.
- Wave 8 (live capability capture) precedes wave 9 (live propagation validation) because the real transport validation needs confirmed identifiers and a deployed gateway; every other Phase 7 task is offline and independently executable in wave 7.
- Task 7.10's Lambda runtime identifier change depends on the runtime-identifier confirmation folded into 7.8, but its packaging, CI, and ADR portions are offline and therefore sit in wave 7.
- Python runtime policy: only the latest stable line (3.15.x) is supported; no earlier 3.x floor may be reintroduced in any artifact (CCG-REQ-045).
- Design Property 1 (deny always dominates) is covered by the task 1.4 policy-test matrix rather than a separate generated-input property test, because the policy configuration space it quantifies over is finite and fully enumerated by that matrix.
