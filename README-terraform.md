# Terraform layout

The deployable configuration lives at the repository root (`main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`), with reusable modules under `modules/`.

No backend is declared in source so this configuration is consumable as a module; the operator chooses a backend by copying `backend.tf.example` to `backend.tf` (gitignored) - local, S3, or their own HCP workspace. When run under HCP Terraform, AWS authentication uses OIDC dynamic credentials via the `TFC_AWS_PROVIDER_AUTH` and `TFC_AWS_RUN_ROLE_ARN` workspace variables; otherwise either set `assume_role_arn` (validated IAM role ARN) and the sensitive `assume_role_external_id` (via `TF_VAR_assume_role_external_id` or a sensitive workspace variable, never a committed file) so the provider assumes the `ccg-deploy` role from `deploy/bootstrap-role.yaml`, or use an AWS CLI profile (`AWS_PROFILE`) that assumes it. With `assume_role_arn = null` (default) the provider behaves as before (issue #87). The bootstrap role trusts an IAM role via `sts:AssumeRole`, not an OIDC web-identity provider. See DISTRIBUTION.md.

Optional console inputs: `enable_console_hosting` (default `false`) creates `modules/console-hosting` (private S3 + CloudFront OAC + CSP and security headers; validate the CSP against a real `next build` before relying on it). `console_origin` (default empty) sets exact-origin CORS with credentials on the HTTP API; wildcards are rejected. Teardown order and blockers are in `docs/TEARDOWN_RUNBOOK.md`.

Tests are plan-mode with mock or offline providers (`terraform test`); none call AWS.

```powershell
terraform init
terraform plan
```

Never commit state or credentials. Applies are triggered by the VCS-driven workflow after a reviewed plan.
