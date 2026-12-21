# Control Map (DRAFT)

> **Status: DRAFT.** No scan or test has been run to produce this map. No testing is authorized until a signed rules-of-engagement exists ([RULES_OF_ENGAGEMENT_TEMPLATE.md](RULES_OF_ENGAGEMENT_TEMPLATE.md)). This map does **not** claim compliance with, or certification against, NIST CSF 2.0, CIS Controls v8, or any other framework. It records which repository controls are intended to support which framework categories, and how strong the evidence is.

Tracking: issues #90 and #91. Related: [THREAT_MODEL.md](../THREAT_MODEL.md), [SECURITY_ASSESSMENT_PLAN.md](SECURITY_ASSESSMENT_PLAN.md), [AGENT_USAGE.md](AGENT_USAGE.md).

## How to read this

- **Evidence level** (lowest to highest): `stated`, `documented`, `static`, `configuration`, `tested`, `observed-over-time`. A lower level never proves a higher claim. A document or a file's existence does not show that a control operates.
- Levels here are **ceilings assigned from file existence and repository documents**. The files named below were confirmed to exist in this task; their contents were not re-reviewed line by line. A `security-control-reviewer` pass must confirm or lower each level. No row reaches `configuration`, `tested`, or `observed-over-time`, because nothing has been deployed, exercised under authorization, or observed over a period.
- **Framework references are proposed mappings.** The category identifiers (NIST CSF 2.0 functions and categories, CIS Controls v8 numbers) come from general knowledge and have not been re-checked against the issuing bodies in this task. Verify each against NIST and the Center for Internet Security before any external use.
- Conclusions use `Satisfied`, `Other Than Satisfied`, `Not Assessed`, or `Not Applicable`. Every row below is **Not Assessed**, which is the honest state until a reviewer assesses it.
- The repository is AWS-only. Azure is not mapped.

## Control mapping

| # | Control | Repository basis | NIST CSF 2.0 (proposed) | CIS Controls v8 (proposed) | Evidence level (ceiling) | Conclusion | Open issues and gaps |
|---|---------|------------------|-------------------------|-----------------------------|--------------------------|------------|----------------------|
| 1 | Cedar-first authorization: every mutation passes the Gateway/policy boundary; forbid beats permit; default deny | `.kiro/steering/security-and-cedar.md`, `docs/adr/0001-cedar-first-authorization-boundary.md`, `policies/guardrails.cedar`, `policies/remediation-permits.cedar`, `policies/ccg-schema.cedarschema`, `tests/test_authz.py`, `tests/test_policy_scenarios.py` | PR.AA (access permissions and authorizations) | 6 (Access control management) | static | Not Assessed | Cedar CLI validation is soft-skipped in CI (issue #79). Direct Lambda invocation bypass (issue #82). Idempotency-key actor scoping (issue #84). Enforcement not yet active (ADR-0007) |
| 2 | Sandbox tag gates (`CCGDemo=true` required, `Environment=prod` denied), enforced in IAM conditions plus Lambda live recheck | `docs/adr/0007-enforce-activation-sequence.md`, `modules/iam-policies/main.tf`, `tests/iam_negative_permissions.tftest.hcl`, `src/ccg/tools.py` | PR.AA, PR.PS | 3 (Data protection), 6 | static | Not Assessed | Gates are not expressible as AgentCore Cedar context (ADR-0007); TOCTOU retag untested (PENTEST CED-10) |
| 3 | `LOG_ONLY` is non-enforcing; enforcement only via audited ENFORCE activation sequence | `docs/adr/0002-log-only-is-not-enforcement.md`, `docs/adr/0007-enforce-activation-sequence.md`, `src/ccg/control_plane.py`, `tests/test_activation_control_plane.py` | PR.PS, GV.PO | 4 (Secure configuration) | static | Not Assessed | Live propagation validation not done; `enable_agentcore_gateway` stays false until ADR-0007 steps 1 to 3 |
| 4 | Voice is read-only and off by default | `modules/voice-adapter/main.tf`, `src/ccg/voice.py`, `src/ccg/voice_handler.py`, `tests/test_voice.py` | PR.AA, PR.PS | 4, 6 | static | Not Assessed | Not exercised against a deployment (PENTEST VOI-01, VOI-02) |
| 5 | Least-privilege IAM and OIDC trust | `modules/iam-policies/main.tf`, `modules/identity/main.tf`, `deploy/bootstrap-role.yaml`, `tests/iam_negative_permissions.tftest.hcl` | PR.AA | 5 (Account management), 6 | static | Not Assessed | Bootstrap role self-escalation (issue #78); IDN-01 to IDN-03 untested |
| 6 | Audit logging and retention (logs 7 days; S3 audit data 30 days) | `modules/audit-storage/main.tf`, `modules/observability/main.tf`, `src/ccg/audit.py`, `tests/storage_retention.tftest.hcl`, `tests/test_audit.py`, `docs/OBSERVABILITY_RUNBOOK.md` | DE.CM, PR.PS | 8 (Audit log management) | static | Not Assessed | Short retention is a deliberate POC cost trade-off, not a monitoring-coverage claim. No operating evidence |
| 7 | AWS-managed keys, no customer-managed keys | `docs/adr/0003-aws-managed-keys-no-cmk.md`, `modules/audit-storage/main.tf` | PR.DS | 3 | documented | Not Assessed | Key control and separation of duties are limited by this decision; configuration not read live |
| 8 | Secrets and Terraform state not in Git | `.gitignore`, `backend.tf.example`, `.kiro/steering/project.md`, TruffleHog step in `.github/workflows/ci.yml`, `SECURITY.md` | PR.DS, PR.PS | 3, 16 | static | Not Assessed | Full-history secret scan not run (assessment layer 4) |
| 9 | Supply chain: pinned providers, lockfile, dependency updates | `.terraform.lock.hcl`, `.github/dependabot.yml`, `docs/adr/0005-terraform-provider-pin-hcp-oidc.md`, `console/package.json` | GV.SC, ID.RA | 2 (Software inventory), 7 (Vulnerability management), 16 | static | Not Assessed | Actions not SHA-pinned; no release checksums or attestations (issue #88); no SBOM; no SCA gate |
| 10 | CI hardening: least-privilege workflow permissions, CodeQL, tflint | `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.tflint.hcl`, `CODEOWNERS` | PR.PS, GV.SC | 16, 4 | static | Not Assessed | Hardening follow-ups in tasks 8.8 and issue #88; actionlint, zizmor, Scorecard not adopted |
| 11 | Python 3.15 latest-only baseline | `docs/adr/0008-python-315-latest-only-baseline.md`, `pyproject.toml`, `ruff.toml`, runtime guard step in `.github/workflows/ci.yml` | PR.PS | 2, 7 | static | Not Assessed | `python3.15` Lambda runtime identifier unconfirmed in the sandbox region (ADR-0008 caveat) |
| 12 | Cost guardrails (budget under $150 per month, serverless, no NAT, on-demand DynamoDB) | `.kiro/steering/cost-and-poc.md`, `tests/discovery_runtime.tftest.hcl`, `modules/findings-store/main.tf` | GV.RM (proposed), ID.AM | 4 | static | Not Assessed | Plan-JSON policy rules not yet written (assessment layer 12); not a security-compliance control |
| 13 | Console hardening (headers, framing, input handling) | `console/next.config.mjs`, `console/lib/api.ts`, `console/__tests__/page-hardening.test.tsx`, `console/__tests__/api-hardening.test.ts` | PR.PS | 16 | static | Not Assessed | Activation-button clickjacking (issue #89); WEB-01 to WEB-03 untested |

## Gaps tied to open issues

| Issue | Subject | Rows affected |
|-------|---------|---------------|
| #78 | Bootstrap role self-escalation | 5 |
| #79 | Cedar CLI soft-skipped in CI; pin and checksum pending | 1, 10 |
| #82 | Gateway bypass by direct Lambda invocation | 1 |
| #84 | Idempotency-key actor scoping | 1 |
| #88 | Supply chain: SHA pins, checksums, attestations | 9, 10 |
| #89 | Console hardening, activation-button clickjacking | 13 |
| #90, #91 | This security assessment and penetration-test planning package | all |

Issues #80, #81, #83, and #85 to #87 are in the same range but their subjects were not confirmed in this task, so they are not mapped. Add them after reading each issue.

## Limits

- The map is a planning aid. It does not show that any control operates.
- Updating a level requires new evidence recorded with a hash and date, per [AGENT_USAGE.md](AGENT_USAGE.md).
- Unavailable here: live configuration, authorized test results, operating evidence over time.
