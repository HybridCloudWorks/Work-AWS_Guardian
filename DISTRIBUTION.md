# Distributing Continuous Compliance Guardian (CCG)

**Model: Option 1 — customer-deployed Terraform module.** CCG runs in the
customer's own AWS account; its findings and audit records stay in that account.
This path avoids hardcoded values, manual scripts, and pasted IAM policies.

> Status: packaging groundwork for a proof of concept. Not a production release.
> Read [What a default apply creates](#what-a-default-terraform-apply-creates)
> before running anything. Before cloning for a customer, see
> [`docs/CUSTOMER_CLONE_CHECKLIST.md`](docs/CUSTOMER_CLONE_CHECKLIST.md); release
> and versioning rules are in [`docs/RELEASE_POLICY.md`](docs/RELEASE_POLICY.md);
> ownership is in [`GOVERNANCE.md`](GOVERNANCE.md).

## What a default `terraform apply` creates

The `enable_*` flags default to `false`, but several modules in `main.tf` are
unconditional. A default apply creates:

- the audit S3 bucket (`audit_storage`), with 30-day expiration and access logging
- the findings DynamoDB table (`findings_store`), on-demand, deletion protection on
- the CloudWatch log group (`observability`), 7-day retention
- the AgentCore Gateway execution role (`agentcore_gateway`; the Gateway itself needs `enable_agentcore_gateway`)

Not created by default: the four execution roles (`enable_identity_roles`), the
discovery Lambda and schedule (`enable_discovery`), the remediation tool Lambdas
(`enable_remediation_tools`), the Gateway and policy engine
(`enable_agentcore_gateway`), the console API and its Cognito user pool and
app client (`enable_console`; the pool is created only when `enable_console =
true`, task 8.10), the voice adapter (`enable_voice`), and the static console
hosting (`enable_console_hosting`: private S3 bucket, CloudFront `PriceClass_100`
with Origin Access Control, and a security response headers policy).

The audit bucket is **append-only in shape, not immutable**. Its bucket policy
denies the five application roles (`discovery`, `tool-exec`, `ctrl-plane`,
`audit-reader`, `api`) `s3:DeleteObject`, `s3:DeleteObjectVersion`, any
`s3:PutObject` without `If-None-Match` (so an existing key cannot be
overwritten), and changes to the bucket policy, versioning and lifecycle. It does
not stop an account administrator or the deploy role, and there is no S3 Object
Lock. Lifecycle expiration still deletes objects after 30 days, because the S3
service performs it.

## Teardown summary

The full procedure is `docs/TEARDOWN_RUNBOOK.md`. Two resources block a plain
destroy, and the order matters:

1. Set `cognito_deletion_protection = "INACTIVE"` and apply **before** setting
   `enable_console = false`. Otherwise the destroy of the Cognito user pool
   fails.
2. Set `enable_findings_deletion_protection = false` and apply.
3. Empty the versioned audit bucket, **including every object version and delete
   marker**, as a human operator or the deploy role (the application roles are
   denied deletion). Removing current objects alone is not enough.
4. Flip the remaining `enable_*` flags off and run the reviewed destroy.

Everything above is derived from reading `main.tf` and `variables.tf`; it has not
been confirmed by a live apply.

## Prerequisites outside this repository

Discovery reads findings from **AWS Config** and **AWS Security Hub**. Both must
be enabled in the target account and region by the customer. Their charges (Config
recorder and rule evaluations, Security Hub findings and checks) are billed by AWS
to the customer and are **not** included in this repository's cost estimates.
CloudTrail is also a discovery source where used. Without these services,
`enable_discovery` has nothing to read.

## How a customer deploys it

1. **Create a permissions boundary.** An administrator creates a customer-managed
   IAM policy to cap every role CCG creates. It must not allow `iam:*`,
   `organizations:*`, `account:*`, or wildcard data access, and it must not be
   editable by the deploy role. Its ARN becomes `PermissionsBoundaryArn`. The
   exact contents depend on the runtime actions of the CCG execution roles and are
   not yet finalized (issue #78).

2. **Launch the bootstrap stack** (`deploy/bootstrap-role.yaml`). It creates one
   IAM role, `ccg-deploy` by default, so the stack must be created with
   `--capabilities CAPABILITY_NAMED_IAM` (console: acknowledge IAM resource
   creation with custom names):
   ```bash
   aws cloudformation deploy \
     --stack-name ccg-bootstrap \
     --template-file deploy/bootstrap-role.yaml \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides \
       TrustedPrincipalArn=<IAM role ARN> \
       PermissionsBoundaryArn=<policy ARN> \
       ExternalId=<random 16+ characters> \
       NamePrefix=<same as var.name_prefix> Region=<same as var.aws_region>
   ```
   There are no default values for `TrustedPrincipalArn`, `ExternalId`, or
   `PermissionsBoundaryArn`. `TrustedPrincipalArn` must be an IAM **role** ARN;
   `*`, account roots (`:root`), and users are rejected. `ExternalId` is a
   confused-deputy guard, not a secret: it is readable in the role's trust policy.
   Keep it out of Git and out of shared logs.

3. **Point Terraform at the role without editing `main.tf`.** `main.tf` already
   declares the default `provider "aws"`; do **not** add a second default provider
   block. Two options:
   - **Module inputs (issue #87):** set `assume_role_arn` to the `ccg-deploy` role
     ARN and supply the external ID through the `sensitive`
     `assume_role_external_id` variable, for example
     `export TF_VAR_assume_role_external_id=...` or a sensitive HCP workspace
     variable. The provider then emits an `assume_role` block. `assume_role_arn`
     is validated as an IAM role ARN; leaving it `null` (the default) keeps the
     ambient credential chain unchanged.
   - **Environment configuration:** an AWS CLI profile in `~/.aws/config` with
     `role_arn`, `external_id`, and `source_profile` (or `credential_source`),
     then `export AWS_PROFILE=<profile>`.

   Either way, keep the external ID in a local file, environment variable or CI
   secret store, never in committed HCL or `.tfvars`. HCP Terraform OIDC dynamic
   credentials (`TFC_AWS_PROVIDER_AUTH`, `TFC_AWS_RUN_ROLE_ARN`) use a
   web-identity trust; the bootstrap template trusts an IAM role through
   `sts:AssumeRole` and does not create an OIDC trust, so an OIDC trust for the
   deploy role is still not provided.
   No backend is baked in: copy `backend.tf.example` to `backend.tf` (gitignored)
   and pick a backend.

4. **Set inputs and apply in stages.** Set `name_prefix`, `environment`,
   `aws_region`, and `tags` in a `terraform.tfvars` you do not commit, then enable
   components incrementally:
   ```hcl
   name_prefix           = "acme-ccg"
   environment           = "sandbox"
   enable_identity_roles = true
   enable_discovery      = true
   # enable_agentcore_gateway = true   # only after the capability-capture gate
   ```
   ```bash
   terraform init
   terraform plan
   terraform apply
   ```

## Why not a direct AWS Marketplace "1-click product" (yet)

Marketplace's clean delivery paths are AMI, container, and SaaS. A multi-resource
IAM/Lambda/AgentCore stack fits Marketplace only via CloudFormation delivery,
which would require porting this Terraform to CloudFormation/CDK, and AgentCore
CloudFormation coverage is uneven. So:

- **Now:** ship as a Terraform module (git tag) plus the bootstrap-role template.
- **Later (design toward):** a SaaS/cross-account model where the customer runs
  only the bootstrap stack and CCG operates from a central account. That is a
  larger product change (multi-tenant isolation, billing) and out of scope.

## Privileges of the deploy role

The deploy role is **boundary-constrained and cannot escalate itself through its
written policy**. It is not "never admin" by assertion: its safety depends on the
customer's boundary policy and on the action list below, which is still a draft.

What the template enforces (static reading of `deploy/bootstrap-role.yaml`; not
yet tested in an account):

| Control | Detail |
|---|---|
| Role creation | `iam:CreateRole` only for `role/${prefix}-*` and only with `iam:PermissionsBoundary` equal to `PermissionsBoundaryArn`; an explicit deny covers a missing or different boundary |
| Inline policies | `iam:PutRolePolicy`/`DeleteRolePolicy` only on `role/${prefix}-*` and only with the boundary; no `AttachRolePolicy`/`DetachRolePolicy` (Terraform here uses inline policies) |
| Self-protection | Explicit deny of IAM writes and `PassRole` on the deploy role's own ARN; deny of `Put/DeleteRolePermissionsBoundary` on every role; deny of edits to the boundary policy; deny of `UpdateAssumeRolePolicy` outside the prefix |
| PassRole | Only `role/${prefix}-*`, only to `lambda.amazonaws.com` and `bedrock-agentcore.amazonaws.com` |
| Regional resources | Lambda, DynamoDB, Logs, EventBridge, AgentCore, Cognito and API Gateway ARNs use the `Region` parameter |
| Hard denies | any `Environment=prod`-tagged resource; user and access-key creation; `organizations:*`; `account:*` |

Known limits that remain:

- **API Gateway** is scoped to the region and API collections, not to individual
  APIs. It can manage all APIs in that region.
- **Cognito** user pool creation cannot be resource-scoped; it is gated on a
  `Project=comp_guardian` request tag, which is unverified.
- **S3** bucket ARNs have no region, and there is no region deny for global
  services.
- **A Lambda running as a `${prefix}-*` role is bounded only by your boundary
  policy.** A weak boundary reopens the escalation path through Lambda and
  EventBridge. Review it as a security control.
- The **final action list must be derived from a sandbox apply and destroy** (for
  example by reading CloudTrail for the actions Terraform actually called). Until
  then, assume the list is incomplete or too broad in places. Tracked in issue #78.

Runtime read-only access to Config, Security Hub and CloudTrail is granted by the
CCG execution roles the module creates, not by the deploy role.

## Pre-distribution checklist (not yet done)

- [ ] Derive and finalize the deploy-role action list from a sandbox apply/destroy (#78).
- [x] Add a sensitive role-ARN/external-ID path for the provider (#87: `assume_role_arn`, `assume_role_external_id`). An OIDC trust for the deploy role is still open.
- [ ] Validate the console CSP (`modules/console-hosting`) against a real `next build` in a browser before enabling `enable_console_hosting`.
- [ ] Lambda packaging: modules reference a locally built package; confirm the Python 3.15 runtime is available in the deploy region (ADR-0008) before a consumable release.
- [ ] Tag a module version per [`docs/RELEASE_POLICY.md`](docs/RELEASE_POLICY.md).
- [ ] Verify each `enable_*` path applies cleanly in a real sandbox.
- [ ] Add a "Launch Stack" URL for `bootstrap-role.yaml` once hosted.
