# Customer clone checklist

For teams taking their own copy of CCG. CCG is a proof of concept and not production-hardened; this checklist makes no compliance or certification claim. Tracking issue #87. Related: [RELEASE_POLICY.md](RELEASE_POLICY.md), [GOVERNANCE.md](../GOVERNANCE.md), [DEPLOY_RUNBOOK.md](DEPLOY_RUNBOOK.md), [TEARDOWN_RUNBOOK.md](TEARDOWN_RUNBOOK.md).

## 1. Create your copy

- [ ] Use a **private** fork or a private repository created from a template/clone. Do not make your copy public.
- [ ] Add this project as a remote: `git remote add upstream <upstream URL>`.
- [ ] Sync **by tag**, not by branch: `git fetch upstream --tags`, then merge or check out a specific `vX.Y.Z` tag or full commit SHA. Read the release notes (breaking changes, loosened policy) first.

## 2. Repository protections (in your repository)

- [ ] Enable secret scanning and **push protection**.
- [ ] Add a branch ruleset on the default branch: pull requests required, passing CI required, code-owner review required, no force pushes.
- [ ] Replace `CODEOWNERS` handles with your own, naming at least two people for security-sensitive paths so that independent review is possible.

## 3. Never commit

- [ ] `*.tfvars` and `*.auto.tfvars` (these are git-ignored; keep it that way).
- [ ] Terraform state (`*.tfstate`). HCP Terraform is the intended backend.
- [ ] `backend.tf` (operator-owned; start from `backend.tf.example`).
- [ ] Keys, tokens, `.env` files, account IDs, recordings, or real audit data.

## 4. Credentials

- [ ] Use OIDC (HCP Terraform workload identity / GitHub OIDC) and IAM roles. **No static access keys.** See [ADR-0005](adr/0005-terraform-provider-pin-hcp-oidc.md).
- [ ] Supply any `ExternalId` from a Terraform variable marked `sensitive = true`; never put it in a committed file or log.
- [ ] Review the bootstrap role in `deploy/bootstrap-role.yaml` before creating it, and keep its scope to your sandbox account.

## 5. Safety posture

- [ ] Use a dedicated sandbox account. Tag only demo resources `CCGDemo=true`. Never tag production resources that way; anything tagged `Environment=prod` is always denied.
- [ ] Leave all `enable_*` flags at their default `false` until you have reviewed the capability record and [ADR-0007](adr/0007-enforce-activation-sequence.md). `LOG_ONLY` is not enforcement ([ADR-0002](adr/0002-log-only-is-not-enforcement.md)).
- [ ] Leave voice **off** (default). Enable only deliberately and with consent.
- [ ] Keep the budget under **$150/month**; set a budget alert in your account. No NAT Gateway, provisioned DynamoDB, always-on compute, or multi-AZ.

## 6. Before the first plan

- [ ] Run the offline demo first (no cloud access): see [DEMO_REHEARSAL.md](DEMO_REHEARSAL.md) and `src/ccg/demo.py`.
- [ ] Run the test suite and linters locally or in your CI.
- [ ] Review: Terraform provider versions and `.terraform.lock.hcl` (tracked, do not delete), IAM policy modules in `modules/iam-policies/`, Cedar files in `policies/` (note placeholder markers that block activation), and [THREAT_MODEL.md](THREAT_MODEL.md).
- [ ] Run `terraform plan` only, read the whole plan, and confirm the account, region, and tags before any apply. Applying is your decision and outside this checklist.

## 7. Teardown

Follow [TEARDOWN_RUNBOOK.md](TEARDOWN_RUNBOOK.md). In outline: deactivate permits and reconcile, clean up seeded demo findings, review a destroy plan, then destroy in the documented order, retaining evidence as needed. Logs expire after 7 days and S3 audit data after 30 days by default.
