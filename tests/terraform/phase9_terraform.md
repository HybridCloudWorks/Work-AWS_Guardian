# Task 9.6 Terraform checks (issues #82, #86, #87, #89)

Plan-mode, credential-free. `tests/phase9_terraform.tftest.hcl` uses `mock_provider "aws"`; the IAM-role invoke denies are asserted on rendered policy JSON in `tests/iam_negative_permissions.tftest.hcl` (offline provider with fake keys).

| ID | Issue | What is asserted | Run |
|---|---|---|---|
| P1-P2 | #87 | `assume_role_arn` rejects a user ARN and `*` | `root_rejects_non_role_assume_role_arn`, `root_rejects_wildcard_assume_role_arn` |
| P3-P5 | #89 | `console_origin` rejects `*`, a path, and a wildcard subdomain | `console_api_rejects_*` |
| C1-C4 | #89 | CORS allows exactly one configured origin, credentials only with that exact origin, and the `x-ccg-request-id` header | `console_api_exact_origin_cors` |
| C5, D1 | #89 | no CORS when the origin is empty; Cognito deletion protection still defaults to `ACTIVE` | `console_api_no_origin_no_cors` |
| D2-D3 | teardown | `cognito_deletion_protection = "INACTIVE"` is accepted; other values are rejected | `console_api_cognito_protection_*` |
| L1-L2 | #82 | each tool Lambda permission names only the Gateway execution role; never `*` and no function URL | `tool_lambda_permission_gateway_role_only` |
| L3 | #82 | a non-role `gateway_execution_role_arn` is rejected | `tool_lambda_permission_rejects_non_role_principal` |
| T1-T3 | #82 | all five application-role documents Deny `lambda:InvokeFunction` on `ccg-poc-tool-*`, none Allow it, and the Gateway document still Allows it | `application_roles_deny_direct_tool_invoke` |
| A1-A5 | #86 | the audit bucket policy denies the five application roles object/version deletion, `PutObject` without `If-None-Match`, and bucket policy/versioning/lifecycle changes; lifecycle expiration is unchanged | `audit_bucket_application_role_denies` |
| H1 | #89 | console hosting creates nothing by default | `console_hosting_disabled_by_default` |
| H2-H9 | #89 | exact CSP string, nosniff, `Referrer-Policy: no-referrer`, `Permissions-Policy: microphone=(), camera=()`, HSTS of at least one year, `PriceClass_100`, HTTPS redirect, private bucket with OAC | `console_hosting_enabled_headers` |
| H10 | #89 | without `api_origin`, `connect-src` is `'self'` only | `console_hosting_connect_src_self_only_without_api` |

## What these tests do not prove

- **Provider role assumption:** the `null` default emitting no `assume_role` block is covered by `terraform validate` and by reading the code. A positive root plan is not possible under the mock provider (see the note in `storage_retention.tftest.hcl`), and no real `sts:AssumeRole` call was made.
- **Bucket-policy effect:** the tests check the configured statements, not how AWS evaluates them. Whether `s3:if-none-match` denies an overwrite as intended, and whether a principal-ARN-scoped deny leaves lifecycle expiration unaffected, needs a sandbox check.
- **Lambda resource policy with a role principal:** AWS accepts an IAM role ARN as the `principal` of `lambda:AddPermission`. Whether AgentCore Gateway invokes the target as its execution role (which the role-principal permission requires) is not confirmed by a live capture.
- **CSP:** the policy has to be checked against a real `next build` in a browser. A default Next.js build can emit inline scripts that `script-src 'self'` blocks.
