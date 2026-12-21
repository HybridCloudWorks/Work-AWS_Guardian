# Security

## Reporting a vulnerability

Report privately: [open a private security advisory](https://github.com/HybridCloudWorks/Work-AWS_Guardian/security/advisories/new). Do not open public issues for vulnerabilities.

## Do not report publicly

Never post in issues, pull requests, or discussions: credentials or tokens, AWS account IDs, `ExternalId` values, policy bypasses or working exploit details, customer data, or real audit data. Use IAM roles, GitHub OIDC, and HCP Terraform workspace variables instead of static secrets. If you committed a secret by mistake, rotate it first, then tell us privately.

## Supported versions

Only the latest tagged release (`vMAJOR.MINOR.PATCH`) receives security fixes. See [docs/RELEASE_POLICY.md](docs/RELEASE_POLICY.md). Release checksums and attestations are not yet available (issue #88).

## Response targets

These are good-faith targets for a small project, not guarantees or an SLA.

- Acknowledge your report within **3 business days**.
- Triage (confirm, assess severity, decide next steps) within **7 business days**.
- We will keep you updated and credit you in the fix notes if you wish.

## Scope

In scope: code, Cedar policies, Terraform modules, CI configuration, and documentation in this repository. Examples: a way to mutate a resource without a Cedar `allow`, a `forbid` that fails to override a `permit`, bypassing the `CCGDemo=true` / `Environment=prod` tag gates, secret leakage in logs or audit output, and overly broad IAM policies. See [GOVERNANCE.md](GOVERNANCE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Out of scope: vulnerabilities in AWS services themselves or third-party dependencies (report to the vendor), findings that require already having administrator access to your own account, social engineering, denial-of-service testing, and any testing against infrastructure you do not own. Do not run active tests against deployed instances without written authorization from their owner.

## Proof-of-concept disclaimer

CCG is a proof of concept. It is not production-hardened and makes no compliance or certification claim. Policy enforcement is not active by default (see [ADR-0002](docs/adr/0002-log-only-is-not-enforcement.md) and [ADR-0007](docs/adr/0007-enforce-activation-sequence.md)). Run it only in a sandbox account.
