# Security Assessment Plan (DRAFT)

> **Status: DRAFT.** No scan or test described here has been run. No testing is authorized until a signed rules-of-engagement document exists ([RULES_OF_ENGAGEMENT_TEMPLATE.md](RULES_OF_ENGAGEMENT_TEMPLATE.md)). Nothing in this plan states or implies compliance with, or certification against, any framework.

Tracking: issues #90 and #91. Related: [THREAT_MODEL.md](../THREAT_MODEL.md), [ADR-0001](../adr/0001-cedar-first-authorization-boundary.md), [ADR-0002](../adr/0002-log-only-is-not-enforcement.md), [ADR-0007](../adr/0007-enforce-activation-sequence.md), [ADR-0008](../adr/0008-python-315-latest-only-baseline.md), [PENTEST_PLAN_DRAFT.md](PENTEST_PLAN_DRAFT.md), [CONTROL_MAP.md](CONTROL_MAP.md), [AGENT_USAGE.md](AGENT_USAGE.md).

## 1. Scope and assumptions

- The repository is **AWS-only today**. Azure must not be added as a target until its scope is defined and recorded in an ADR and in a signed rules-of-engagement.
- The project is a proof of concept with a budget under $150 per month. Every layer below is either free, runs on GitHub-hosted runners, or runs on demand. Nothing adds always-on cloud compute.
- ADR-0002 applies: `LOG_ONLY` does not enforce. A scan result that depends on `LOG_ONLY` blocking anything is invalid.
- Tool names and gates below are **proposals**. Tool versions and action pins are not chosen here; they require network verification (issues #79, #88).

## 2. Layered scan program

"Sandbox" means a deployed sandbox AWS environment. Layers marked *Yes* must not run without the signed rules-of-engagement.

| # | Tool | Where it runs | Needs deployed sandbox | Output | Proposed gate |
|---|------|---------------|------------------------|--------|---------------|
| 1 | CodeQL | GitHub Actions; exists in `.github/workflows/codeql.yml` | No | SARIF in code scanning | Report-only until baseline triaged, then block on high/critical |
| 2 | Semgrep | CI or local | No | SARIF/JSON | Report-only until baseline |
| 3 | Bandit or ruff `S` rules (`ruff.toml` exists) | CI or local | No | Text/SARIF | Report-only until baseline |
| 4 | gitleaks, full history | CI or local, on demand | No | JSON (redacted) | Report-only first run; any verified secret is an incident, rotate first (see `SECURITY.md`) |
| 5 | TruffleHog, verified-only | Already runs in `.github/workflows/ci.yml` | No | CI log | Existing gate; keep verified-only |
| 6 | pip-audit | CI or local | No | JSON | Report-only until baseline |
| 7 | npm audit for `console/` | `ci.yml` has a report-only step (`--omit=dev`, high and above) | No | CI log | Stay report-only until baseline |
| 8 | OSV-Scanner | CI or local | No | JSON/SARIF | Report-only until baseline |
| 9 | Syft (CycloneDX SBOM) plus Grype | CI or local | No | SBOM artifact, Grype report | Report-only; SBOM retained as a build artifact |
| 10 | Checkov and Trivy config | CI or local | No | SARIF/JSON | Report-only until baseline |
| 11 | tflint | Exists (`.tflint.hcl`, `ci.yml`) | No | CI log | Existing gate |
| 12 | Terraform plan-JSON policy rules | CI or local, from a `terraform plan` of the credential-free mock configuration | No | Pass/fail list | Proposed hard gate once rules are written (see 2.1) |
| 13 | Cedar validate plus forbid-wins and default-deny tests | `scripts/validate_cedar.sh` and `tests/test_policy_scenarios.py`, `tests/test_authz.py` | No | CI log | The Cedar CLI step is **soft-skipped today** (`CEDAR_SOFT_SKIP`, issue #79). Becomes a hard gate when a pinned, checksum-verified CLI is installed |
| 14 | actionlint and zizmor | CI or local | No | Text/SARIF | Report-only until baseline |
| 15 | OpenSSF Scorecard | GitHub Actions, scheduled | No | SARIF | Report-only; track trend |
| 16 | Dependency Review | GitHub pull request check | No | PR annotation | Block on newly introduced high/critical, once enabled |
| 17 | OWASP ZAP baseline | Local or runner against a URL | **Yes** | HTML/JSON | Manual only. Signed rules-of-engagement required |
| 18 | Schemathesis or RESTler | Local or runner against a URL | **Yes** | JUnit/JSON | Manual only. Signed rules-of-engagement required |
| 19 | Prowler or ScoutSuite, read-only | Local with a read-only sandbox role | **Yes** | JSON/HTML | Manual only, read-only credentials, signed rules-of-engagement required |

### 2.1 Terraform plan-JSON policy rules (proposed)

Each rule restates a repository requirement from `.kiro/steering/cost-and-poc.md` or `.kiro/steering/security-and-cedar.md`:

- No NAT Gateway.
- No DynamoDB in provisioned billing mode.
- CloudWatch log retention is 7 days.
- S3 audit data lifecycle expires objects after 30 days.
- No wildcard action on a mutating IAM statement without a tag condition.

Existing related tests: `tests/storage_retention.tftest.hcl`, `tests/iam_negative_permissions.tftest.hcl`, `tests/gateway_policy.tftest.hcl`, `tests/discovery_runtime.tftest.hcl`. The new rules extend, not replace, these.

## 3. Gating policy

1. **Report-only until a triaged baseline exists.** A new tool starts non-blocking. Findings from its first run are triaged (fix, suppress, or accept) and recorded. Only then may the tool be changed to a blocking gate.
2. **After baseline, block on new findings** at or above the severity chosen for that tool at promotion time.
3. **Suppressions** are allowed only with every field below. A suppression missing any field is invalid.

| Field | Requirement |
|-------|-------------|
| id | Tool rule or finding identifier |
| file/line | Exact location, or resource address for IaC |
| reason | Why the finding is not exploitable or is accepted |
| reviewer | A named person other than the author |
| expiry | A date no more than 90 days after approval |
| linked record | An issue, ADR, or review record |

4. Expired suppressions fail the next run of the tool they belong to.
5. Authorization-related findings (Cedar, IAM, Gateway, tag gates) are never suppressed without a maintainer review, per `.kiro/steering/security-and-cedar.md`.

## 4. Order of work

1. Layers 1 to 16 need no cloud and may be adopted as report-only in CI in small pull requests, each pinned after network verification.
2. Layers 17 to 19 and every item in the penetration-test plan wait for: a deployed sandbox, the ADR-0007 activation sequence being complete for any ENFORCE-dependent test, and a signed rules-of-engagement.

## 5. Evidence and records

- Raw tool output stays out of Git unless it contains no secrets, account IDs, or real audit data. Store hashes and summaries instead (see the evidence rules in [PENTEST_PLAN_DRAFT.md](PENTEST_PLAN_DRAFT.md)).
- Each run record states tool, version, commit, date, and result. Until such records exist, no statement may say a scan was run.

## 6. Open items

- Pin the Cedar CLI and remove `CEDAR_SOFT_SKIP` (issue #79).
- SHA-pin actions and add release checksums (issue #88).
- Confirm every tool version against its upstream before adoption.

## 7. Checkov suppressions (task 10.1, issue #90)

Checkov 3.4.15 (the CI pin) reported 15 failed checks on the repository root. Three were fixed in `modules/console-hosting` (CKV_AWS_21 versioning, CKV2_AWS_61 lifecycle for noncurrent versions, CKV_AWS_18 access logging to the audit bucket under `log/console/`; the audit bucket policy lists the site bucket pattern as an extra log source and its 30-day lifecycle expires the logs). The 12 findings below are suppressed inline with `#checkov:skip=<ID>:<reason>` on the resource. Every suppression is reviewed by owner (approved 2026-12-21) and expires 2027-03-21; re-triage before that date.

| ID | Resource | Reason | Reviewer | Expiry |
|---|---|---|---|---|
| CKV_AWS_119 | `modules/findings-store` `aws_dynamodb_table.drift` | AWS-managed key, no customer-managed KMS key (ADR-0003). SSE is enabled. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_158 | `modules/observability` `aws_cloudwatch_log_group.app` | Default service encryption, no CMK (ADR-0003). | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_338 | `modules/observability` `aws_cloudwatch_log_group.app` | 7-day log retention rule (cost-and-poc); Checkov expects 1 year. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_144 | `modules/audit-storage` `aws_s3_bucket.audit` | No cross-region replication in the POC (cost rule). | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_144 | `modules/console-hosting` `aws_s3_bucket.site` | No cross-region replication; site is a rebuildable artifact. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_145 | `modules/audit-storage` `aws_s3_bucket.audit` | AES256 with AWS-managed keys (ADR-0003); bucket policy pins AES256. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_145 | `modules/console-hosting` `aws_s3_bucket.site` | AES256 with AWS-managed keys (ADR-0003). | owner (approved 2026-12-21) | 2027-03-21 |
| CKV2_AWS_62 | `modules/audit-storage` `aws_s3_bucket.audit` | No event notifications needed; objects are read explicitly. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV2_AWS_62 | `modules/console-hosting` `aws_s3_bucket.site` | No event notifications needed for a static site bucket. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV2_AWS_42 | `modules/console-hosting` `aws_cloudfront_distribution.site` | No registered domain, so no custom domain or ACM certificate. With the default `cloudfront.net` certificate the minimum TLS version is not configurable; HTTPS redirect and HSTS are set. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV2_AWS_47 | `modules/console-hosting` `aws_cloudfront_distribution.site` | AWS WAF is out of the POC budget (cost rule); static read-only site with a private origin. | owner (approved 2026-12-21) | 2027-03-21 |
| CKV_AWS_356 | `modules/iam-policies` `aws_iam_policy_document.discovery` | `*` only on read-only config/securityhub/cloudtrail Describe/Get/List/LookupEvents actions, which do not support resource-level permissions ([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference.html)), and on the explicit Deny boundary. All writes are ARN-scoped. | owner (approved 2026-12-21) | 2027-03-21 |
