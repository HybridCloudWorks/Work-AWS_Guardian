# Continuous Compliance Guardian — Infrastructure Design

**Status:** Approved baseline (human review 2026-10-10); extended 2026-12-21 with §Components review-remediation hardening traced to findings C1/C2, H1–H4, M1–M9.

**Design objective:** Build the smallest event-driven AWS sandbox topology that demonstrates discovery, external Cedar authorization, safe remediation, auditability, and an optional read-only voice briefing while preserving a monthly POC budget below $150.

## Overview

Design principles:

- **Cedar first:** A mutation is authorized only by the AgentCore Gateway Policy Engine. Application code can validate and reject, but cannot grant authorization.
- **Forbid wins:** Always-on forbids remain effective even when a permit is active. No matching permit is deny.
- **Sandbox only:** Every mutation requires `CCGDemo=true`; every `Environment=prod` target is denied.
- **Separate read and write trust:** Discovery, console reads, policy administration, Gateway, and each tool target use separate IAM roles and contracts.
- **Event-driven and reversible:** Prefer schedules, Lambda, DynamoDB on-demand, S3 lifecycle, and short-lived sessions. Keep applies manual and cleanup documented.
- **Evidence by default:** Every meaningful event has a correlation ID, structured JSON record, and an auditable outcome.
- **Capability honesty:** AgentCore-generated schemas, SDK operations, model IDs, quotas, and region support are verified before code or Terraform is emitted.

## Architecture

```text
                         +------------------------------+
                         | Cognito POC user pool        |
                         +---------------+--------------+
                                         |
                                  authenticated admin
                                         |
+------------------+          +----------v-----------+          +-------------------+
| Next.js App      | HTTPS    | API Gateway + Lambda |          | Nova Sonic adapter|
| Router console   +----------> read/control plane   |<---------+ read-only voice  |
| static/serverless|          +----+-------------+---+          | off by default    |
+------------------+               |             |
                                   |             +-----------------------------+
                                   |                                           |
                         findings/policy status                    audited policy activation
                                   |                                           |
                   +---------------v---------------+                 +---------v----------+
                   | DynamoDB current findings     |                 | AgentCore control  |
                   | S3 private audit JSON         |                 | plane adapter      |
                   | CloudWatch structured logs    |                 +---------v----------+
                   +-------------------------------+                           |
                                                                               |
EventBridge schedule --> Discovery Lambda (Python 3.14, read-only)             |
       |                       |                                                |
       |                       +--> Config / Security Hub / CloudTrail          |
       |                       +--> normalize + deduplicate                      |
       |                                                                      policy state
       |                                                                         |
       |                  Remediation request                                    |
       +--------------------------------------------------------------------------v
                              AgentCore Gateway (MCP)
                              Policy Engine / Cedar
                              LOG_ONLY for inactive permits; ENFORCE boundary
                                         |
                       +-----------------+------------------+
                       | registered Lambda MCP targets    |
                       | SG | S3 encryption | tags | keys  |
                       +-----------------------------------+
                                         |
                              eligible CCGDemo sandbox only
```

The diagram is logical. The exact AgentCore runtime/client placement, console hosting mode, and Nova Sonic browser transport are implementation gates, not assumed resources.

Actors and trust boundaries:

| Actor/component | Trust boundary and responsibility |
|---|---|
| POC admin | Authenticated human who views findings and requests/activates operations; never directly authorizes a mutation from UI state. |
| Discovery agent | Read-only collector and normalizer; cannot write audited AWS resources or call remediation tools. |
| Remediation agent | Proposes and invokes only registered Gateway tools; has no direct mutation path around the Gateway. |
| API/control plane | Authenticates requests, validates contracts, records correlation data, and requests policy activation; it cannot replace Cedar decisions. |
| AgentCore Gateway | Mandatory mutation boundary; exposes MCP tools, evaluates the AgentCore Cedar Policy Engine, and blocks denied calls before the target. |
| Cedar policy engine | Deterministic authorization decision point. Forbids override permits and no match denies. |
| Lambda tool targets | Execute only validated, idempotent operations after a Gateway allow; recheck safe preconditions before changing AWS. |
| AWS evidence services | Config, Security Hub, CloudTrail, DynamoDB, S3, and CloudWatch; accessed under separate least-privilege roles. |
| Nova Sonic adapter | Optional read-only voice interface; may request finding summaries only and cannot invoke mutation tools. |

## Components and Interfaces

### Discovery path

- EventBridge invokes a Python 3.15 (latest stable line) discovery Lambda at a configurable schedule, defaulting to 15 minutes.
- The discovery role can read only the approved AWS Config, Security Hub, and CloudTrail APIs plus write the finding/audit destinations. It cannot assume the remediation role, call Gateway mutation tools, change resource tags, or alter policy state.
- Source adapters normalize findings into a stable contract. A deterministic identity is derived from rule ID plus target identity and relevant scope. Source errors remain visible as partial-run evidence.
- DynamoDB stores current finding state and operational idempotency metadata. S3 stores append-only-shaped JSON audit records with private access, encryption, lifecycle expiration at 30 days, and no credentials or secrets.
- Discovery does not mark a finding compliant solely because a remediation call returned success; a later read confirms the desired state.

### Gateway and Cedar boundary

- AgentCore Gateway is the only mutation ingress. It is configured for MCP and exposes four explicit Lambda-backed targets after the target schema has been captured.
- The Gateway is configured with a Policy Engine. The policy engine is the external decision boundary and receives the authenticated principal, exact generated action identifier, Gateway resource, and validated input context needed to make the sandbox decision.
- Always-on forbids cover production targets, unapproved/global-open ingress, public S3 changes, and CloudTrail disablement. Their exact Cedar expressions and entity references must be adapted to the deployed AgentCore schema; the committed files are policy intent, not a deployable schema contract.
- Permit policies are split by registered tool/action rather than a broad wildcard permit. Each permit requires the sandbox tag and excludes production. No permit is considered active until its effective enforcement mode is confirmed by the AgentCore control plane.
- The default state is fail-closed: forbids are active, the permit set is inactive or log-only, and the Gateway enforces deny for calls with no active permit. `LOG_ONLY` evaluates without enforcing, so capture-phase safety rests on no active permits existing, never on forbids enforcing.
- The activation flow is a control-plane operation, not a UI boolean: authenticate the admin, check version and optimistic concurrency, write an activation-intent audit record, call the supported AgentCore policy update operation, poll propagation, write the result, and expose the server-confirmed effective state. Any timeout or ambiguous result leaves mutation authorization denied until reconciled.
- A Gateway decision record includes request ID, actor/principal, exact action, target, decision, matched/determining policy IDs, effective policy version, correlation ID, timestamp, and validation/error details.

### Remediation targets

Each tool target is a small Lambda with an explicit input/output schema and a separate least-privilege execution role. The target rechecks safety preconditions but cannot override a Gateway denial.

| Tool | Allowed operation | Safety and idempotency contract |
|---|---|---|
| Security-group correction | Correct one approved sandbox ingress rule to the declared compliant value. | Reject unsupported CIDR/protocol/port changes; never create global IPv4/IPv6 ingress; compliant state is a no-op. |
| S3 encryption enablement | Enable the approved encryption configuration on one eligible sandbox bucket. | Never make a bucket public; reject prod/unowned bucket; already encrypted is a no-op. |
| Compliant tagging | Add/correct approved compliance tags on an eligible target. | Preserve `CCGDemo=true`; never write `Environment=prod`; stable desired state is a no-op. |
| Access-key rotation workflow | Rotate a specifically approved sandbox identity/key under a controlled sequence. | Replacement must validate before old key disablement; secret material never returns to logs, responses, or state; uncertain result pauses for reconciliation. |

The target contract includes an idempotency key, expected finding version, target ARN, requested change, actor, and correlation ID. A target never accepts an arbitrary AWS API operation or resource ARN outside its allowlisted type and scope.

### Console and control plane

- Cognito authenticates the POC admin. API Gateway and Lambda provide read-only findings/policy views and administrative activation/deactivation requests.
- The console renders effective server state, decision evidence, and proposed actions. It may send a request, but it cannot decide that a request is authorized.
- A static-exportable Next.js App Router deployment is preferred to avoid always-on compute; if App Router requirements need server execution, the hosting alternative must be approved against the cost constraint before implementation.
- The control plane may read current findings and policy metadata. Only the narrowly authorized admin operation can request policy activation. It cannot invoke a tool target directly.
- Cognito/API authorization and Cedar/Gateway authorization are separate: Cognito authenticates the operator; Cedar authorizes the mutation at the tool boundary.

### Nova Sonic adapter

- Nova Sonic is an optional adapter behind a typed interface. It is disabled by default and requires explicit feature enablement plus microphone consent.
- The adapter provides read-only finding summaries and policy status. It does not expose any remediation tool schema and cannot call the Gateway mutation surface.
- Browser audio capture and streaming use the transport selected after live model/region/API validation. Session correlation IDs are attached to logs; raw audio is not retained by default.
- Interruption sends the adapter's supported stop/supersede behavior and stops playback. If the API, model, region, quota, or browser path is unavailable, the adapter returns a safe unavailable result and the console remains functional.

### Review remediation hardening (findings C1/C2, H1–H4, M1–M9)

This section records the design for the review items that remain open after the 2026-09-18 deep review. Items already verified as implemented are listed in `tasks.md` Phase 7 and are not re-designed here.

- **Payload-bound idempotency (H3, CCG-REQ-041).** The replay guard binds an idempotency key to a digest of the executed payload: a canonical hash over `(tool, target ARN, sorted parameters, expected finding version)`. The gateway invocation skeleton stores the digest alongside the replayed outcome; a repeated key with an equal digest returns the original outcome as a no-op, and a repeated key with a changed digest is rejected before tool execution and emits an audit event recording the key conflict. Only `APPLIED` and `NOOP` outcomes are cached as replayable; failed and uncertain executions are never cached, so a retry cannot inherit a failure. The digest is computed inside the shared `GatewayInvocationSkeleton` so the production transport and the test double cannot diverge.
- **Evidence-bound resolution (M1, CCG-REQ-042).** `confirm_from_discovery` stops taking a bare `drift_still_present` boolean. It takes a discovery-run reference carrying the run's correlation ID and completion status; resolution proceeds only when the referenced run completed and was not partial. A confirmation without such a reference is rejected and audited, so a finding cannot be resolved from an optimistic or fabricated read.
- **Contract immutability (M3, CCG-REQ-043).** Contract dataclasses deep-freeze their nested mappings at construction: `parameters`, `attributes`, `accepted_risk`, and audit `details` are converted to recursively immutable structures in `__post_init__`, so any post-construction mutation raises instead of silently altering the values later authorized and audited.
- **Audit redaction remainder (M7).** The key-based and value-pattern redaction passes already exist; the remaining work is verification and completion of `AccessKeyId`-adjacent behavior, list-element recursion with parent-key context, and pattern coverage for PEM and JWT shapes, expressed as tests first.
- **Terraform trust hygiene (L4/L5, CCG-REQ-044).** Policy-JSON root outputs are marked `sensitive`, and the Gateway assume-role trust policy gains an `aws:SourceArn` condition once the deployed Gateway ARN exists (it is unknown before the first deploy, so this stays live-capture gated).
- **ENFORCE activation design (C1/C2 remainder).** Enforcement requires all of: `mode = ENFORCE`, a reviewed default-deny policy baseline in `remediation-permits.cedar` with real (non-placeholder) action identifiers and gateway ARN, and activation only through the audited `PolicyActivationService` flow, which already fail-closes to `LOG_ONLY` on uncertain propagation. An ADR records this activation sequence and the gate order (live capture → analyzer-clean policies → reviewed activation). `enable_agentcore_gateway` stays `false` until that sequence is reviewed.

## Data Models

The following are logical contracts, not implementation schemas.

### Normalized finding

Required fields: `finding_id`, `rule_id`, `source`, `source_event_id`, `target_arn`, `target_type`, `target_tags`, `severity`, `title`, `description`, `evidence_refs`, `status`, `first_seen_at`, `last_seen_at`, `accepted_risk`, `correlation_id`, and `schema_version`.

Allowed status transitions are explicit and monotonic enough for replay safety: `OPEN`, `REMEDIATION_REQUESTED`, `REMEDIATION_SUCCEEDED`, `REMEDIATION_NOOP`, `REMEDIATION_FAILED`, `RESOLVED`, and `ACCEPTED_RISK`. Only a confirming discovery read may transition a finding to `RESOLVED`.

### Decision evidence

Required fields: `decision_id`, `request_id`, `correlation_id`, `actor`, `principal_attributes`, `gateway_id`, `action_id`, `target`, `decision`, `determining_policy_ids`, `policy_set_version`, `enforcement_mode`, `validation_errors`, `created_at`, and `schema_version`.

### Audit event

Required fields: `event_id`, `event_type`, `actor`, `component`, `request_id`, `correlation_id`, `target`, `outcome`, `policy_set_version`, `timestamp`, a redacted `details` object, and `schema_version`. Audit events are written privately and are never used as an authorization input.

### Policy activation record

Required fields: `activation_id`, `requested_version`, `previous_version`, `requested_mode`, `actor`, `reason`, `expected_version`, `intent_recorded_at`, `control_plane_request_id`, `result`, `effective_version`, `effective_mode`, `completed_at`, and `correlation_id`. A failed or uncertain operation records a deny-safe state.

## Terraform composition

The implementation moved from the single-file scaffold to a modular root: `modules/audit-storage`, `findings-store`, `observability`, `identity`, `discovery`, `agentcore-gateway`, `gateway-policy`, `remediation-tools`, `iam-policies`, `console-api`, and `voice-adapter`, composed at the repository-root Terraform root with HCP Terraform as the sole state backend. The environment root owns composition and POC variables; modules own one bounded concern.

Managed resources include only the required event-driven/serverless pieces: IAM roles and policies, EventBridge schedule, discovery Lambda, AgentCore Gateway/targets/policy engine/policies, remediation Lambdas, API Gateway/Lambda, Cognito POC user pool, on-demand DynamoDB, private encrypted S3, CloudWatch logs/metrics/alarms, and the selected console hosting resources. NAT Gateway, EC2/ECS service, provisioned DynamoDB, and multi-AZ topology are excluded.

### Provider and runtime baseline

- Terraform floor is `>= 1.8.0, < 2.0.0`; CI pins 1.16.5, matching the validated runtime.
- AWS provider is pinned at 6.64.0 with a committed, readonly-checked lock file (ADR-0005).
- Terraform Cloud remains the sole state backend. No local state, credentials, or secret values enter Git or CI artifacts.
- The implementation must use a reviewed plan artifact and manual apply. Destructive cleanup requires a destroy plan, explicit scope review, and confirmation.
- Default tags include the POC safety identity and environment; tag defaults cannot accidentally imply production eligibility.

### Storage and retention controls

- S3 audit storage is private, encrypted with a pinned AWS-managed-key SSE algorithm, blocked from public access, scoped by bucket policy, access-logged, and expires records after 30 days. Versioning/object-lock semantics require a separate cost and service-availability decision; "immutable-shaped" records must not be represented as a guarantee of WORM compliance without validation.
- DynamoDB uses on-demand billing, a stable partition key for current findings, and deletion protection enabled by default; teardown flips it off explicitly.
- CloudWatch logs retain seven days. Structured logs avoid secrets and include correlation/request IDs. Alarms cover source failure, policy activation failure, denied-call spikes, tool errors, and budget/resource anomalies.

## Error Handling

- Unknown policy activation status: deny mutations, reconcile from the control plane, and surface the incident.
- Policy schema/analyzer failure: keep the affected policy inactive and fail the deployment/activation validation.
- Gateway unavailable: no direct fallback; mutation request fails closed.
- Tool timeout/uncertain AWS result: record uncertainty, do not claim resolution, and require discovery reconciliation.
- DynamoDB/S3 audit write failure: do not silently discard decision evidence; the fail-closed audit sink dead-letters the event and the mutation path cannot proceed without the required decision/audit record.
- Idempotency key reuse with a changed payload: reject before tool execution and audit the key conflict (CCG-REQ-041).
- Resolution confirmation without a completed, non-partial discovery-run reference: reject and leave the finding unresolved (CCG-REQ-042).
- Terraform drift: plan and review; never repair production or out-of-scope resources from the POC workspace.
- Cleanup: remove seed resources first, disable active permits, verify no pending tool operation, then destroy POC infrastructure using a reviewed destroy plan. Preserve only the explicitly required evidence window.

## Testing Strategy

CI remains validation-only: Terraform format/validate/tflint (recommended preset) with provider-lock assertions, Python Ruff/pytest on the 3.15 toolchain, TypeScript ESLint/typecheck, Cedar validation/analyzer checks against the captured schema, and secret scanning. CI also asserts the runtime baseline: the Python toolchain pin resolves to the latest stable 3.15.x line, and any packaging, workflow, or runtime declaration naming an earlier 3.x floor (3.13, 3.14) fails the check. The pipeline must not apply Terraform or invoke real remediation by default. Integration tests use doubles or explicitly tagged sandbox runs with teardown.

For the review-remediation hardening section, the test strategy is example-based, not property-based: each behavior is a concrete rejection or freeze path (key-conflict rejection, reference-less confirmation rejection, mutation-attempt raising, redaction fixture assertions, plan-sensitive visibility for the IaC items), covered by the existing pytest and Terraform native test suites with one focused test class per item. The offline demo and rehearsal harnesses keep proving the full discover → deny → audited activation → allow → idempotent replay → reconcile chain, and the sandbox-only end-to-end path remains gated on the live capability capture.

## Correctness Properties

The hardening additions in §Components are concrete rejection, freeze, or redaction paths over small enumerated fixtures, so they use the example-based strategy recorded in §Testing Strategy rather than generated-input properties. One correctness property is stated because its truth must hold across every policy configuration, and the Phase 1 policy-test matrix already enumerates that finite configuration space exhaustively:

### Property 1: Deny always dominates

For every remediation request, and for every reachable policy configuration, a matching forbid yields DENY even when a permit also matches, and a request with no matching active permit yields DENY, independent of caller identity, UI state, activation generation, or enforcement-mode transition in progress.

**Validates: Requirements 2.10, 2.11, 2.12** (CCG-REQ-010, CCG-REQ-011, CCG-REQ-012) — covered by the task 1.4 policy-test matrix (forbid-overrides-permit, default-deny, missing-tag, and prod-tag cases) running against both the in-memory double and the shared-skeleton transport path.

## Security model

- Discovery role: read-only source APIs plus narrowly scoped writes to evidence stores.
- Control-plane role: authenticated admin read access and narrowly scoped AgentCore policy activation operations; no remediation AWS permissions.
- Gateway role: only permissions needed to invoke the registered tool targets and operate the Gateway.
- Tool roles: one role per tool or bounded tool group, scoped to sandbox resources and required APIs; no wildcard administrative policy.
- Console hosting/API roles: no direct audited-resource mutation permissions.
- Audit readers: separate read-only role; audit records are not trusted as policy inputs.
- Network design avoids a VPC/NAT dependency for the POC unless a validated service requirement forces one; such a change requires cost and blast-radius review.

The Cedar schema must model the actual AgentCore request shape. `resource.hasTag(...)` expressions cannot be assumed to apply unchanged because AgentCore examples use Gateway resources plus principal tags and input context. The final schema must represent target identity and safety tags in a validated, tamper-resistant request context or entity relationship and must ensure the caller cannot self-assert those attributes; `CCGDemo`/`Environment` gating is therefore also enforced by IAM conditions and the Lambda-layer live tag recheck.

## Capability decision log

1. **Use AgentCore Policy Engine rather than introducing Verified Permissions for the Gateway decision.** Terraform supports both, but the requirement is an AgentCore Gateway boundary and AgentCore's native policy engine owns the Gateway tool schema. Verified Permissions remains a possible separate application authorization service only if a later requirement needs it; adding it now would create a second policy boundary.
2. **Use Lambda-backed Gateway targets for the four POC tools.** This matches the documented target capability and serverless cost constraint. OpenAPI/Smithy/MCP-server targets are not needed for the first implementation.
3. **Use Lambda for scheduled discovery unless an AgentCore Runtime requirement is proven.** The handoff requires a Python 3.15 Strands-compatible agent, not an always-on runtime. AgentCore Runtime is a validated provider resource but is not required by the discovery flow and would add an integration gate.
4. **Keep Nova Sonic optional and read-only.** The streaming and interruption capabilities are validated, but browser transport, model/region, quotas, and tool exposure remain unverified until live capture.
5. **Treat AWS provider 6.64.0 as the initial design baseline, adopted through a reviewed compatibility/lock-file task (ADR-0005).**
6. **Target only the latest stable Python line (3.15.x); support no earlier 3.x runtime.** Python 3.15.0 was released 2026-10-09 with 3.15.3 as the current maintenance release, so 3.15 supersedes the ADR-0006 Python 3.14 baseline. The migration updates `pyproject.toml` `requires-python`, the CI `python-version` pin, every Lambda runtime identifier in the Terraform modules, and ADR-0006 itself to record the latest-only policy. No compatibility shims or dual-runtime paths are introduced for 3.13 or 3.14. The only live verification remaining is that the sandbox region exposes the `python3.15` Lambda runtime identifier before module defaults change; discovery of that fact belongs to the capability capture, not to an assumption.

## Design review questions resolved and remaining

Resolved: activation/update flow with optimistic concurrency (generation-based), provider/runtime pinning, and offline-domain demonstration of the full chain. Remaining:

- How will target ARN and `CCGDemo`/`Environment` attributes reach Cedar without being supplied solely by the untrusted caller? (Live-capture item, capability record §2.)
- Which exact AgentCore Gateway principal/action/resource schema is generated for the four Lambda targets in the selected region? (First sandbox deploy.)
- Can the chosen console hosting mode satisfy Next.js App Router requirements without always-on compute or exceeding the budget?
- Are the four remediation scopes sufficiently narrow for a one-account sandbox demo, especially access-key rotation?
- What exact S3 immutability guarantee is required beyond private encrypted storage and lifecycle expiry?

Approval of this design authorizes planning only. It does not authorize code, Terraform, policy, IAM, seed, or live AWS changes.
