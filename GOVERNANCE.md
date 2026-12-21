# Governance

This document describes who decides what in Continuous Compliance Guardian (CCG), and how security-relevant changes are made. CCG is a proof of concept. Nothing here is a compliance or certification claim.

## Roles

| Role | Who | Can do |
|---|---|---|
| Maintainer | Listed in [CODEOWNERS](CODEOWNERS) | Review and merge pull requests, cut releases ([release policy](docs/RELEASE_POLICY.md)), triage issues. |
| Security owner | A maintainer designated for security-sensitive paths | Approve changes to Cedar policy, IAM, the Gateway boundary, deployment roles and CI. Triage private advisories ([SECURITY.md](SECURITY.md)). |
| Contributor | Anyone opening a pull request | Propose changes. Cannot merge or approve their own work. |

**Current gap:** `CODEOWNERS` lists one individual for every path. One person cannot independently review their own changes, so the two-approval rule below cannot be met until a second maintainer who acts as security owner is added and a repository ruleset requires code-owner review. Until then, treat security-sensitive merges as lacking independent review and record that in the pull request. The repository is personal, so team owners are not available; use individual handles.

## Cedar-first rules (summary)

The full rationale is in [ADR-0001](docs/adr/0001-cedar-first-authorization-boundary.md), [ADR-0002](docs/adr/0002-log-only-is-not-enforcement.md), and [ADR-0007](docs/adr/0007-enforce-activation-sequence.md).

1. Every mutation of a cloud resource goes through the AgentCore Gateway and is authorized by Cedar. The application never authorizes itself with a prompt, memory, UI state, or an application boolean.
2. `forbid` always overrides `permit`.
3. Default deny: with no matching `permit`, the answer is deny.
4. Mutations are allowed only on targets tagged `CCGDemo=true` and are always denied on targets tagged `Environment=prod`.
5. `LOG_ONLY` is not enforcement (ADR-0002). Enforcement is activated only through the audited sequence in ADR-0007.
6. Tests for forbid-overrides-permit and default-deny must exist and pass.

Cost and runtime constraints (serverless, under $150/month, voice off by default, Python 3.15 only per [ADR-0008](docs/adr/0008-python-315-latest-only-baseline.md)) are in `CONTRIBUTING.md` and the ADRs.

## Policy-change process

A change to Cedar policies (`policies/`), IAM policy modules, the Gateway or authorization code, or deployment roles is a policy change. It requires:

1. **An ADR** in `docs/adr/` (new, or an update to the relevant one) explaining the behavior change, alternatives, and consequences.
2. **A Cedar test diff** showing the added or changed tests, including that forbid-overrides-permit and default-deny still hold.
3. **Two approvals**, at least one from a security owner.
4. **No self-approval.** The author's approval never counts toward the two.
5. A loosened policy (anything that permits more than before) is called out as a breaking change in the release notes ([release policy](docs/RELEASE_POLICY.md)).

## Emergency changes

If a change must ship before the process above can complete (for example, closing an active exposure):

- Make the smallest change that addresses it; prefer tightening over loosening.
- Record in the pull request why the process was bypassed and who approved.
- Open a retrospective ADR within **5 business days** documenting the change, what was skipped, and follow-up work. An emergency change without a retrospective ADR by then is reverted unless a security owner records an extension.

## Related documents

- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODEOWNERS](CODEOWNERS)
- [docs/RELEASE_POLICY.md](docs/RELEASE_POLICY.md)
- [docs/CUSTOMER_CLONE_CHECKLIST.md](docs/CUSTOMER_CLONE_CHECKLIST.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
