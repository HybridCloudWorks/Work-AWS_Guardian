# Continuous Compliance Guardian: Original GenAI Build Brief

> **Status: historical brief, not the current specification.** This is the brief the project was started from. The repository has since moved on, and several statements below no longer match it. Where this brief and the repository disagree, the repository wins.
>
> Current sources of truth:
> - Requirements, design and tasks: [`.kiro/specs/continuous-compliance-guardian/`](../.kiro/specs/continuous-compliance-guardian/)
> - Decisions: [`docs/adr/`](adr/)
> - Test coverage: [`docs/TEST_TRACEABILITY.md`](TEST_TRACEABILITY.md)
> - Deploying a clone: [`DISTRIBUTION.md`](../DISTRIBUTION.md) and [`docs/CUSTOMER_CLONE_CHECKLIST.md`](CUSTOMER_CLONE_CHECKLIST.md)

## Where the repository differs from this brief

Checked against the repository on 2026-12-21.

| Brief says | What the repository actually does | Tracking |
|---|---|---|
| "Python 3.15 Strands-compatible Discovery Agent" | Discovery is a plain Python 3.15 Lambda (`src/ccg/discovery.py`, `discovery_handler.py`). No Strands code exists. | Design decision log, item 3 |
| "immutable/auditable JSON to private S3" | The audit bucket is private, encrypted and versioned with a 30-day lifecycle. What is enforced is append-only for the application roles: the bucket policy denies them object deletion/version deletion, overwrite (`PutObject` without `If-None-Match`) and bucket policy/versioning/lifecycle changes. The deploy role and operators are not denied, and there is no Object Lock, so the records are not immutable or WORM. | #86 |
| "Modular Terraform with `environments/poc`" | The repository root is the Terraform root, composing `modules/*`. There is no `environments/` directory. | `README-terraform.md` |
| "CI: ... Cedar validation" | CI runs a static policy-baseline check (`scripts/validate_policy_baseline.py`). Full Cedar CLI validation is soft-skipped (`CEDAR_SOFT_SKIP`) because no pinned Cedar CLI is installed yet. | #79 |
| "browser mic streaming, transcript, barge-in" | Voice is a read-only adapter with a mock transport (`src/ccg/voice.py`), off by default. The console has no microphone or voice UI. | `docs/AGENTCORE_CAPABILITY_RECORD.md` (Nova Sonic) |
| "Enable AWS Documentation, Observability, DevOps, and Terraform Powers/MCP tools" | Observability and DevOps Powers are not installed in this workspace, and the requirements say not to claim integrations that are unavailable. | Requirements §1.3 |
| AgentCore Gateway evaluates Cedar for every mutation | True by design and proven offline against a faithful emulator. Not yet proven against a live AgentCore Gateway; nothing is deployed. | #75, #76, #77 |

Everything else in the brief still describes the intended design: Cedar-first authorization (forbid beats permit, default deny), the `CCGDemo=true` and `Environment=prod` gates, the inactive-by-default permit set activated only through the audited control plane, the four narrow idempotent tools, pinned Terraform and providers, manual applies, and the under-$150/month POC limits.

---

## Original brief (text unchanged; see the corrections above)

### Mission
Build a cost-bounded AWS sandbox POC that detects AWS Well-Architected Security-pillar drift, explains it through an admin console and optional Nova Sonic voice briefing, and proves that remediation is authorized at an external Cedar policy boundary—not by a prompt, client-side control, or application boolean.

### Required architecture
- Python 3.15 Strands-compatible Discovery Agent; EventBridge schedule configurable, POC default 15 minutes; read Config, Security Hub, CloudTrail; no write permissions to audited resources.
- Normalize findings with IDs, rule/evidence, severity, target ARN, status, timestamps, correlation ID, accepted-risk details. Persist current state in on-demand DynamoDB and immutable/auditable JSON to private S3 with 30-day lifecycle expiration.
- Remediation Agent exposes only registered, idempotent Gateway tools: restricted security-group correction, S3 encryption enablement, compliant tagging, and sandbox-safe access-key rotation workflow.
- AgentCore Gateway / MCP tool boundary evaluates Cedar. Always-active forbids deny production-tagged targets, global-open ingress, public S3 changes, and CloudTrail disablement. A separately versioned permit set is off by default and is activated only through an audited admin control-plane operation.
- Next.js App Router console, API Gateway/Lambda backend, Cognito POC user. Display findings, policy-set version, mode, proposed actions, and decision evidence. The toggle changes policy-set activation—not app state.
- Optional feature-flagged Nova Sonic adapter: browser mic streaming, transcript, barge-in, read-only finding lookup. Verify live APIs before implementation and isolate any unavailable API behind an adapter/mock; never bypass Cedar.

### Hard requirements
- Cedar: forbid overrides permit; no matching permit means deny. Log request ID, actor, tool, target, decision, matched policy IDs, policy version, correlation ID and timestamp for every call.
- Mutation requires `CCGDemo=true` and denies `Environment=prod`.
- Include allow, deny, idempotency, audit, and cleanup tests for every remediation.
- Terraform Cloud remote state only. Pin Terraform and providers. Modular Terraform with `environments/poc`; least-privilege IAM; default tags.
- Cost < $150/month: no NAT Gateway, EC2/ECS service, provisioned DynamoDB, multi-AZ, or always-on compute; 7-day CloudWatch retention; voice opt-in; teardown documented.
- CI: Terraform fmt/validate/tflint, Ruff/pytest, TypeScript eslint/typecheck, Cedar validation, secret scanning. Applies remain manual.

### Kiro method
Enable AWS Documentation, Observability, DevOps, and Terraform Powers/MCP tools. Follow requirements (EARS) → human review → design → tasks → human review → implementation. Never invent current AWS/AgentCore/Nova/provider APIs.

### Demo
Seed 3–5 sandbox-only tagged findings. Detect. Show denied remediation with permits inactive. Activate permit set. Re-run same action; show Cedar allow, one idempotent change, updated finding, audit evidence, and optional interruptible voice summary.

### Production later
Add all six WAF pillars, IAM Identity Center/SSO, cross-account discovery, CI policy gates, retention, resilience, threat modeling, change management, and human approval for high-impact changes.