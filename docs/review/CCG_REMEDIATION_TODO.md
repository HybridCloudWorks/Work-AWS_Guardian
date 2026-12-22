% Continuous Compliance Guardian — Remediation TODO
% Prioritized backlog from the 2026-09-18 deep review
% Status reconciled 2026-12-21 against repository evidence (task 7.1)

# How to read this

Every item cites its finding ID and its verified status. Items marked **DONE**
were reconciled against concrete repository evidence (code, tests, Terraform, or
docs) on 2026-12-21; the evidence location is named so a reviewer can re-check
it. Items marked **LIVE-GATED** are implemented and proven offline but require
the live capability capture (gate 0.2 remainder) or a reviewed HCP plan before
their live-AWS half counts as closed. Items still **OPEN** have no covering
evidence yet.

Legend: 🔴 blocks enforcement deploy · 🟠 correctness/security · 🟡 hygiene/docs

---

## P0 — Must fix before ANY enforcement-mode (`ENFORCE`) deploy

- [x] 🔴 **P0.1 (C1) Correct the LOG_ONLY framing everywhere — DONE.**
  `modules/agentcore-gateway/main.tf` states LOG_ONLY evaluates-but-does-not-enforce and names "no active permits" as the capture-safety basis; ADR-0002 records the corrected semantics; threat model and deploy runbook gate wording reviewed with it.

- [x] 🔴 **P0.2 (C1) Enforcement activation design — DONE (offline design), LIVE-GATED identifiers.**
  ADR-0007 records the ordered activation sequence (live capture → placeholder-free, analyzer-clean policies → default-deny baseline review → audited activation → live propagation validation). `policies/remediation-permits.cedar` documents the same gates in file header comments. The placeholder action IDs / gateway ARN are tracked there as hard activation blockers and close only with the live capture (P0-live below). `enable_agentcore_gateway` stays `false`.

- [x] 🔴 **P0.3 (C2) Close the production enforcement gap — DONE (offline), LIVE-GATED propagation.**
  `src/ccg/gateway_core.py` centralizes evidence/audit/idempotency/ordering in one `GatewayInvocationSkeleton` shared by the production client (`gateway.AgentCoreGatewayClient`) and the double (`testing.InMemoryCedarGateway`); `tests/test_gateway_live_path.py` runs the identical scenario matrix against both, including activation→enforcement propagation and fail-closed ambiguous ALLOW. Activation→enforcement propagation exists as the `EffectivePolicyView` seam driven by the audited control plane (`policy.py`/`control_plane.py`). Remaining live half: exercise the real AgentCore control-plane propagation (see P0-live).

- [x] 🔴 **P0.4 (M2/T2) Server-side tool+params validation and attribute-source confirmation — DONE.**
  `src/ccg/finding_rules.py` + `api.py::request_remediation` derive/validate the tool and bounded parameter allow-list from the finding's `rule_id` and reject mismatches before any Gateway call; covered by `tests/test_api_control_plane.py` and `tests/test_api_authorization.py`. Safety-attribute source (caller cannot self-assert `CCGDemo`/`Environment`) is documented in `policies/remediation-permits.cedar` and enforced by IAM conditions (`modules/iam-policies/`) plus the tool-layer live tag recheck; the live request-context shape row stays with the capability capture.

## P1 — Correctness & security

- [x] 🟠 **P1.1 (H3) Payload-bound idempotency, failures never cached — DONE (2026-12-21).**
  `GatewayInvocationSkeleton` binds each idempotency key to a digest of `(tool, target ARN, sorted parameters, expected finding version)`; a changed payload under a reused key is rejected before execution and audited (`remediation.idempotency_conflict` + `ccg.tool.idempotency_conflict` metric); only `APPLIED`/`NOOP` outcomes are replayable. Covered on both drivers by `tests/test_gateway.py` and `tests/test_gateway_live_path.py`, plus emission tests in `tests/test_metric_emission.py`. Live note: durable cross-process replay (DynamoDB conditional write on the digest) belongs to the live transport gate.

- [x] 🟠 **P1.2 (H4) `update_policy_set` on the transport protocol — DONE.**
  Declared on `PolicyControlPlaneTransport` (`src/ccg/policy.py`) and implemented by both `AgentCoreControlPlaneTransport` (`src/ccg/control_plane.py`, real-operation mapping with async-202 polling and deny-safe rollback) and the in-memory double; generation-based concurrency is the single source of truth.

- [x] 🟠 **P1.3 (H1) IAM tag-gating fixed — DONE.**
  `modules/iam-policies/main.tf` scopes S3 bucket-level actions by explicit sandbox bucket ARNs (tag condition documented as unenforceable there), keeps `aws:ResourceTag` only where it binds (SG ingress), splits `tag:GetResources` read fan-out from write grants, and records the corrected history in comments; negatives covered by `tests/iam_negative_permissions.tftest.hcl`.

- [x] 🟠 **P1.4 (H2) Observability wired — DONE (offline emission), LIVE-GATED CloudWatch/alarms/dashboard.**
  `MetricSink` is injected through discovery/gateway/policy/reconcile/audit/voice/cleanup paths with emission tests (`tests/test_metric_emission.py`, `tests/test_observability.py`); the metric catalog covers every CCG-REQ-037 family and real failure alarms exist in `tests/discovery_runtime.tftest.hcl` (DR11/DR12/DR14). CloudWatch EMF emission and the dashboard remain live-gated on 0.2.

- [x] 🟠 **P1.5 (M1) Evidence-bound reconciliation — DONE (2026-12-21).**
  `ReconciliationService.confirm_from_discovery` now requires the confirming `DiscoveryRun`: a missing reference, a partial run (failures derive `partial=True` in the contract), or a correlation mismatch is rejected and audited (`reconcile.resolution_rejected`) instead of resolving; the resolved audit event carries the run ID/correlation. `demo.py`/`rehearsal.py` pass the confirming run. Covered by `tests/test_reconcile.py` and `tests/test_teardown.py`.

- [x] 🟠 **P1.6 (M3) Deep-frozen contract mappings — DONE (2026-12-21).**
  `src/ccg/contracts.py` recursively freezes nested mappings (`parameters`, `attributes`, `accepted_risk`, audit/tool `details`, `principal_attributes`, `field_errors`, target `tags`) into read-only proxies/tuples at construction; covered by `tests/test_contracts.py::ContractImmutabilityTests`, which also proves deterministic serialization is preserved.

- [x] 🟠 **P1.7 (M6) Audit bucket hardened — DONE.**
  `modules/audit-storage/main.tf` pins the SSE algorithm via a `StringNotEquals` deny (header-absent writes caught by the unencrypted-upload deny) and adds `aws_s3_bucket_logging` behind `enable_access_logging`.

- [x] 🟠 **P1.8 (M7) Audit redaction completed — DONE (2026-12-21).**
  `src/ccg/audit.py` adds PEM and JWT value patterns to `redact_text`, recurses list elements with parent-key context, and deliberately preserves non-secret `AccessKeyId` while `SecretAccessKey`/session tokens still redact (blanket "accesskey" key-matching removed); covered by the expanded `tests/test_audit.py::RedactionTests`.

- [x] 🟠 **P1.9 (M4) DynamoDB deletion protection default-on — DONE.**
  `modules/findings-store/` defaults `enable_deletion_protection = true`; teardown flips it explicitly per the module README/teardown runbook.

## P2 — Hygiene, docs, and CI

- [x] 🟡 **P2.1 (M8) CI pins real Terraform — DONE.** `hashicorp/setup-terraform@v4` with `terraform_version: 1.16.5`, plus provider-lock consistency assertions.
- [x] 🟡 **P2.2 (M9) Documentation reconciled — DONE (2026-12-21).** This file's statuses now match repository evidence; `docs/TEST_TRACEABILITY.md` is the declared single source of truth for test counts and maps CCG-REQ-001..045 and ACC-01..18, with the REQ-034 logging row still explicitly noting the live CloudWatch JSON-logging binding is gated and REQ-037 rows naming real alarm coverage plus the offline metric catalog.
- [x] 🟡 **P2.3 (M5) AWS-managed-keys ADR — DONE.** ADR-0003.
- [x] 🟡 **P2.4 (L1) ADR set — DONE.** ADRs 0001–0008 (0007 enforcement activation sequence and 0008 Python 3.15 latest-only baseline added 2026-12-21).
- [x] 🟡 **P2.5 (L2) Console server-state activation — DONE.** Console builds activation requests from server policy state; tests assert the requested version is never the hardcoded `"v1"` (`console/__tests__/page.test.tsx`, `api.test.ts`).
- [x] 🟡 **P2.6 (L3) README rewrite — DONE.** States planning-stage POC posture, correct Terraform root layout, demo entrypoint, and now the Python 3.15 baseline.
- [x] 🟡 **P2.7 (M-tf) Submodule `required_providers` + tflint recommended preset — DONE.** Every module carries `required_providers`; `.tflint.hcl` enables the `terraform` plugin with `preset = "recommended"`.
- [ ] 🟡 **P2.8 (L4) `aws:SourceArn` on the Gateway assume-role — OPEN (LIVE-GATED).** The Gateway ARN exists only after the first deploy; add the trust condition (plus `aws:SourceAccount`) in the same reviewed change that captures the gateway ARN. Recorded in ADR-0007.
- [x] 🟡 **P2.9 (L5) Policy-JSON outputs `sensitive = true` — DONE (2026-12-21).** All four `*_role_policy_json` outputs in `outputs.tf`.

## Remaining live-AWS items (consolidated)

1. **Live capability capture (gate 0.2 remainder):** minimal reviewed sandbox deploy; fill BLOCKED `AGENTCORE_CAPABILITY_RECORD.md` fields (gateway ARN, generated action strings, tool-count/schema-size limits, HCP OIDC rows); replace permit-file placeholders; confirm the `python3.15` Lambda runtime identifier for the region.
2. **Live activation→enforcement propagation:** exercise the audited activation against the real control plane, observe/reconcile propagation, induce-uncertainty rollback evidence.
3. **P2.8 trust-condition hardening** once the gateway ARN exists.
4. **Durable cross-process idempotency** (DynamoDB conditional write keyed by the payload digest) as part of the live tool-transport work.
5. Enforcement-mode deploy last, via a reviewed HCP plan, per ADR-0007.

## Traceability

Full evidence and severity rationale: [`CCG_REVIEW_REPORT.md`](CCG_REVIEW_REPORT.md). Coverage mapping: [`docs/TEST_TRACEABILITY.md`](../TEST_TRACEABILITY.md). Activation sequence: ADR-0007. Runtime baseline: ADR-0008.

---

## Phase 9 — Remaining offline work (2026-12-21, task 9.10)

Status reconciled against the 9.10 verification run (Python 3.15.2, ruff 0.16.6:
593 pytest passed / 1 skipped, 43 Terraform tests, 73 console tests, `npm audit`
clean, actionlint, zizmor and cfn-lint clean). No live AWS call was made.

- [x] 🟠 **#48 Preflight account-ID digits — DONE** (`scripts/gate02_preflight.py`, `tests/test_gate02_preflight.py`).
- [x] 🟠 **#79 Cedar validation mandatory in CI — DONE offline, LIVE-GATED on CI.** Soft skip removed and CLI pinned to 4.16.0; no local Cedar CLI (no `cargo`), so the first CI run is the Cedar check.
- [x] 🟠 **#80 API authentication — DONE offline.** Claim re-assertion, CSRF header, group-gated reads, `CCG_AUTH_*` variables on the API Lambda. Open: `_build_service()` wiring and a live Cognito token check.
- [x] 🟠 **#82 Tool safety — DONE offline.** Live tag recheck, parameter binding, confirmed rotation default-deny, tool-Lambda invoke restricted to the Gateway role. Open: confirm live that the Gateway invokes targets as its execution role.
- [x] 🟠 **#83/#85 Package hygiene, redaction, voice framing — DONE.**
- [x] 🟠 **#84 Durable idempotency and generation — DONE offline.** Open: DynamoDB tables and handler wiring in `modules/` (tracked with #76).
- [x] 🟠 **#86/#87 Audit append-only denies, provider assume-role — DONE.** Wording states append-only for application roles, no Object Lock.
- [x] 🟡 **#78 Bootstrap role — DONE offline.** `ConstraintDescription` quoted; `cfn-lint` 1.64.0 exit 0.
- [x] 🟡 **#88/#90 Supply chain and scans — DONE offline.** Open: first CI/scan runs, `release` environment, second maintainer for code-owner review and signed commits.
- [ ] 🔴 **#75, #76, #77, #91, #50 — OPEN, live or human gated** (tasks 7.8/7.9).

