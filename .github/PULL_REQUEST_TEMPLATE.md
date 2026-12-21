## Summary

## Validation
- [ ] Tests and linters pass
- [ ] Terraform validation passes
- [ ] Cedar validation passes where applicable
- [ ] No secrets, state, or production data included
- [ ] Remediation changes include deny/idempotency tests

## Security-sensitive changes
- [ ] This PR touches Cedar policy, IAM, or the Gateway boundary (requires security-owner review; see GOVERNANCE.md)
- [ ] Forbid-overrides-permit and default-deny tests pass
- [ ] Remediation changes include deny-path and idempotency tests
- [ ] No secrets, Terraform state, `*.tfvars`, or `backend.tf` committed

## Cost and documentation
- [ ] Cost impact considered (stays under $150/month; no NAT Gateway, provisioned DynamoDB, always-on compute, or multi-AZ)
- [ ] Cost impact: none / describe:
- [ ] ADR added or updated if policy behavior changed
