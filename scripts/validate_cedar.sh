#!/usr/bin/env bash
# validate_cedar.sh — Cedar policy + schema validation gate for CCG
#
# Usage:
#   ./scripts/validate_cedar.sh
#
# CI use:
#   - Run after any change to policies/ or the schema file.
#   - Exits non-zero if `cedar validate` finds any errors.
#   - A <GATEWAY_ARN> placeholder warning is informational only (exit 0).
#   - Requires the `cedar` CLI from https://github.com/cedar-policy/cedar
#     (install: cargo install cedar-policy-cli  OR  brew install cedar-policy/tap/cedar)
#
# Missing-CLI behavior:
#   - A missing `cedar` CLI is ALWAYS a hard failure (exit 1). There is no soft
#     skip: Cedar validation is a mandatory gate (issue #79). CI installs the
#     pinned CLI with `cargo install --locked cedar-policy-cli --version <v>`.
#   - When CEDAR_EXPECTED_VERSION is set (CI sets it from CEDAR_CLI_VERSION), the
#     installed CLI version must match it exactly, otherwise exit 1.
#
# Schema format: policies/ccg-schema.cedarschema holds a JSON-format Cedar schema
# (it starts with `{ "AgentCore": {`), so validation passes `--schema-format json`.
# Passing `--schema-format cedar` fails to parse it. The file keeps its name to
# avoid changing every reference; the format is stated explicitly here.
## Expected files (relative to repo root):
#   policies/guardrails.cedar
#   policies/remediation-permits.cedar
#   policies/ccg-schema.cedarschema

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCHEMA="${REPO_ROOT}/policies/ccg-schema.cedarschema"
GUARDRAILS="${REPO_ROOT}/policies/guardrails.cedar"
PERMITS="${REPO_ROOT}/policies/remediation-permits.cedar"

# ---------------------------------------------------------------------------
# 1. Check cedar CLI availability
# ---------------------------------------------------------------------------
if ! command -v cedar &>/dev/null; then
  echo "[ERROR] 'cedar' CLI not found. Cedar validation is mandatory." >&2
  echo "        Install: cargo install --locked cedar-policy-cli --version <pinned>" >&2
  exit 1
fi

if [[ -n "${CEDAR_EXPECTED_VERSION:-}" ]]; then
  cedar_version_line="$(cedar --version 2>&1 | head -1)"
  if [[ "${cedar_version_line}" != *"${CEDAR_EXPECTED_VERSION}"* ]]; then
    echo "[ERROR] cedar version mismatch: expected ${CEDAR_EXPECTED_VERSION}," \
         "got '${cedar_version_line}'." >&2
    exit 1
  fi
fi
echo "[INFO] cedar CLI found: $(cedar --version 2>&1 | head -1)"
echo "[INFO] Schema: ${SCHEMA}"

# ---------------------------------------------------------------------------
# 2. Warn (but do not fail) if <GATEWAY_ARN> placeholder is still present
# ---------------------------------------------------------------------------
placeholder_files=()
for f in "$GUARDRAILS" "$PERMITS"; do
  if grep -q '<GATEWAY_ARN>' "$f" 2>/dev/null; then
    placeholder_files+=("$f")
  fi
done

if [[ ${#placeholder_files[@]} -gt 0 ]]; then
  echo ""
  echo "[WARN] <GATEWAY_ARN> placeholder is still present in:"
  for f in "${placeholder_files[@]}"; do
    echo "       $f"
  done
  echo "       Replace it with the deployed gateway ARN before any ACTIVE policy"
  echo "       activation. Placeholder policies can only be activated with"
  echo "       validationMode=IGNORE_ALL_FINDINGS (LOG_ONLY shadow testing)."
  echo ""
fi

# ---------------------------------------------------------------------------
# 3. Validate each policy file against the schema
# ---------------------------------------------------------------------------
FAIL=0

validate_policy() {
  local label="$1"
  local policy_file="$2"
  echo "[INFO] Validating ${label}..."
  if cedar validate \
       --schema "${SCHEMA}" \
       --schema-format json \
       --policies "${policy_file}" 2>&1; then
    echo "[OK]   ${label} passed validation."
  else
    echo "[FAIL] ${label} failed validation." >&2
    FAIL=1
  fi
  echo ""
}

validate_policy "guardrails.cedar"          "$GUARDRAILS"
validate_policy "remediation-permits.cedar" "$PERMITS"

# ---------------------------------------------------------------------------
# 4. Summary and exit
# ---------------------------------------------------------------------------
if [[ $FAIL -ne 0 ]]; then
  echo "[ERROR] One or more policy files failed Cedar validation. Fix errors" >&2
  echo "        above before proceeding with any policy activation." >&2
  exit 1
fi

echo "[INFO] All Cedar policy files passed schema validation."
echo "[INFO] Note: placeholder ARNs must be replaced before live activation."
echo "[INFO] Run the policy analyzer (validationMode=FAIL_ON_ANY_FINDINGS)"
echo "[INFO] against the deployed Gateway schema before activating any permit."
exit 0
