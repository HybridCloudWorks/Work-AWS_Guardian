# Rules of Engagement Template (DRAFT)

> **Status: DRAFT template. Do not fill in real account IDs, credentials, or secrets in a file committed to Git.** Complete a copy outside the repository and keep the signed original there. **Every field is required. A blank or "N/A" field makes this document invalid and no testing is authorized.** Nothing here claims compliance or certification. No test has been run.

Related: [PENTEST_PLAN_DRAFT.md](PENTEST_PLAN_DRAFT.md), [SECURITY_ASSESSMENT_PLAN.md](SECURITY_ASSESSMENT_PLAN.md), issues #90 and #91.

The repository is AWS-only today. Azure subscriptions may be listed in section 3 only after Azure scope has been defined and recorded in an ADR.

## 1. Named authority

- Name:
- Role:
- Organization:
- Contact:

## 2. Statement of control

The named authority states that they own or control every target below and may authorize testing.

- Statement:
- Evidence of control (reference, not a secret):

## 3. Targets

- AWS accounts (exact IDs):
- AWS regions (exact):
- Azure subscriptions (exact, only if Azure scope has been defined; otherwise write "none, Azure not in scope"):
- URLs and endpoints (exact):
- Resource identification rule (must include `CCGDemo=true`; must exclude `Environment=prod`):

## 4. Exclusions

- Excluded accounts, regions, URLs, resources:
- Excluded technique classes:

## 5. Window

- Start (date and time):
- End (date and time):
- Time zone:

## 6. Permitted test IDs

List catalogue IDs from PENTEST_PLAN_DRAFT.md that are permitted. Anything not listed is prohibited.

- Permitted IDs:

## 7. Prohibited techniques

- Prohibited list (at minimum: denial of service beyond the ceiling, social engineering, persistence, data exfiltration, use of real credentials):

## 8. Identities

| Identity | Purpose | Permissions | Issued by | Expiry |
|----------|---------|-------------|-----------|--------|
| | | | | |

All identities must expire no later than the end of the window and be removed at cleanup.

## 9. Data handling

- Data permitted to be accessed:
- Evidence storage location (outside Git):
- Redaction rules:
- Hashing (SHA-256 per evidence file):
- Retention period and deletion date:

## 10. Stop conditions

- Stop conditions (must include everything in PENTEST_PLAN_DRAFT.md section 3):
- Who may order a stop:

## 11. Contacts

- Primary contact (name, channel):
- Emergency contact (name, channel, availability during window):
- Testing lead:

## 12. Provider testing-policy confirmation

- Provider policy reviewed (name, date, reference):
- Confirmation that every permitted test is allowed by that policy:
- Confirmed by:

## 13. Cost ceiling

- Maximum spend during the window (must keep monthly cost under the $150 POC budget):
- Monitoring method and who watches it:

## 14. Signatures

| Role | Name | Signature | Date |
|------|------|-----------|------|
| Named authority | | | |
| Testing lead | | | |
| Reviewer | | | |
