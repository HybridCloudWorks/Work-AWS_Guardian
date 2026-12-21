# Release policy

How CCG versions are numbered, announced, and consumed. This is a proof of concept; no release is a certified or production-hardened artifact. Roles are defined in [GOVERNANCE.md](../GOVERNANCE.md).

## Versioning

- Releases use [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH` (for example `v0.2.0`).
- While the major version is `0`, minor releases may include breaking changes; they are always labelled as such in the changelog.
- **Breaking change** includes: removed or renamed Terraform variables/outputs, changed state addresses, changed Cedar action or entity names, any change to API contracts, and **any loosened policy** (a Cedar or IAM change that permits more than the previous release). A loosened policy is always recorded under "Breaking changes" with the ADR that approved it ([GOVERNANCE.md](../GOVERNANCE.md)).
- Raising the runtime floor is a breaking change. The runtime baseline is Python 3.15 only ([ADR-0008](adr/0008-python-315-latest-only-baseline.md)).

## Changelog

Each release has notes listing Added, Changed, Deprecated, Removed, Security, and Breaking changes, each linking to the pull request and, for policy behavior, the ADR ([ADR-0001](adr/0001-cedar-first-authorization-boundary.md), [ADR-0007](adr/0007-enforce-activation-sequence.md)). A change that moves a policy toward enforcement is described per ADR-0007; `LOG_ONLY` is never described as enforcement ([ADR-0002](adr/0002-log-only-is-not-enforcement.md)).

## Deprecation window

Deprecated features are announced in a release's notes and remain for at least one subsequent minor release before removal. Security fixes that tighten policy may take effect without a deprecation window and are noted under "Security".

## Supported versions

Only the latest tagged release receives security fixes (see [SECURITY.md](../SECURITY.md)).

## How customers consume releases

- Pin a **tag** or, for stronger guarantees, a **full 40-character commit SHA**. Do not track a branch.
- Sync from upstream by tag as described in [CUSTOMER_CLONE_CHECKLIST.md](CUSTOMER_CLONE_CHECKLIST.md).
- Read the release notes, especially "Breaking changes", before moving to a new tag, then run a reviewed `terraform plan` before any apply.

## Release verification (intended process; not yet implemented)

**Status: not implemented.** There is currently no release workflow that produces checksums or build attestations; tracking issue #88. Until it exists, the only integrity guarantees are the Git tag and the commit SHA you pin. Once implemented, the intended process is:

1. A release workflow builds the Lambda package reproducibly, publishes SHA-256 checksums with the release, and generates a build provenance attestation.
2. Customers verify the checksum of any downloaded artifact and verify the attestation (for example with `gh attestation verify`) before use.
3. This document will be updated with exact commands when the workflow lands. Do not rely on this section until then.

## Who can release

Maintainers listed in [CODEOWNERS](../CODEOWNERS). A release that contains a policy change needs the approvals required by [GOVERNANCE.md](../GOVERNANCE.md).
