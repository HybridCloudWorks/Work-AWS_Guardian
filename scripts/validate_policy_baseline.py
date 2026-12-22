#!/usr/bin/env python3
"""Static safety checks for the Cedar intent files.

The live AgentCore analyzer remains mandatory once the Gateway schema exists,
and the Cedar CLI is not run here. This script is a text-level tripwire that
fails when the repository reintroduces a known-unsafe policy shape:

* a permit whose principal pattern lacks the ``/`` before the trailing ``*``
  (prefix collision, e.g. ``ccg-remediator-admin``), or lacks a principal
  condition, or has more than one wildcard;
* a broad permit (``permit(principal, action, resource)``) or a permit whose
  action is not pinned with ``action == ...``;
* an optional ``context.input`` attribute read without a preceding
  ``context.input has <attr>`` guard in the same policy;
* missing open-internet CIDR / make_public / non-tool forbids, or forbids
  that lost their coverage of ``/0`` spellings;
* any ``permit`` in guardrails or ``forbid`` in the permits file;
* any permit naming the confirmed access-key rotation action, or a missing
  unconditional forbid / schema entry for it (ADR-0004, task 9.3);
* placeholders removed while the header still claims "Intent stubs" (or the
  reverse), because placeholders are deliberate activation blockers (ADR-0007).

Cedar ``like`` only supports ``*``; canonical CIDR parsing is enforced in
src/ccg/authz.py and the tool layer, not here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PERMITS = ROOT / "policies" / "remediation-permits.cedar"
GUARDRAILS = ROOT / "policies" / "guardrails.cedar"
SCHEMA = ROOT / "policies" / "ccg-schema.cedarschema"

#: Confirmed access-key rotation (ADR-0004). Must never be permitted.
CONFIRMED_ROTATION_ACTION = "RemediationTarget___access_key_rotation_confirmed"

_POLICY_START = re.compile(r"\b(permit|forbid)\s*\(")
_PLACEHOLDER = re.compile(r"<[A-Z][A-Z0-9_]*>")
_INPUT_ATTR = re.compile(r"context\.input\.([A-Za-z_][A-Za-z0-9_]*)")
_PRINCIPAL_LIKE = re.compile(r'principal\.id\s+like\s+"((?:[^"\\]|\\.)*)"')
_ACTION_PINNED = re.compile(r'action\s*==\s*AgentCore::Action::"[A-Za-z0-9_]+"')
_BROAD_PERMIT = re.compile(r"permit\s*\(\s*principal\s*,\s*action\s*,\s*resource\s*\)")
_BROAD_ACTION_WILDCARD = re.compile(r"""action\s*==\s*AgentCore::Action::"[^"]*\*""")

# Substrings the open-internet forbid must keep covering.
_REQUIRED_CIDR_MARKERS = (
    '"0.0.0.0/0"',
    '"::/0"',
    'like "*/0*"',
    'like "0.0.0.0*"',
)


def strip_comments(text: str) -> str:
    """Remove ``//`` comments that start outside a string literal."""
    out: list[str] = []
    for line in text.splitlines():
        in_str = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == "\\" and in_str:
                i += 2
                continue
            if ch == '"':
                in_str = not in_str
            elif ch == "/" and not in_str and line.startswith("//", i):
                cut = i
                break
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def split_policies(code: str) -> list[tuple[str, str]]:
    """Return (kind, body) pairs; each body runs to the next policy start."""
    starts = list(_POLICY_START.finditer(code))
    blocks: list[tuple[str, str]] = []
    for idx, match in enumerate(starts):
        end = starts[idx + 1].start() if idx + 1 < len(starts) else len(code)
        blocks.append((match.group(1), code[match.start():end]))
    return blocks


def optional_input_attrs(schema_text: str) -> set[str]:
    """Names declared optional (and never required) under any action's context.input."""
    schema = json.loads(schema_text)
    optional: set[str] = set()
    required: set[str] = set()
    for ns in schema.values():
        for action in ns.get("actions", {}).values():
            ctx = action.get("appliesTo", {}).get("context", {})
            attrs = ctx.get("attributes", {}).get("input", {}).get("attributes", {})
            for name, spec in attrs.items():
                (required if spec.get("required", False) else optional).add(name)
    return optional - required


def _placeholder_errors(name: str, raw: str, code: str) -> list[str]:
    claims_stub = "Intent stubs" in raw
    has_placeholder = bool(_PLACEHOLDER.search(code))
    errors: list[str] = []
    if claims_stub and not has_placeholder:
        errors.append(
            f"{name}: placeholders were removed but the header still claims 'Intent stubs'"
        )
    if has_placeholder and not claims_stub:
        errors.append(
            f"{name}: placeholders present but the header no longer states SCHEMA STATUS: Intent stubs"
        )
    if has_placeholder and "ACTIVATION GATE" not in raw:
        errors.append(f"{name}: placeholders present but ACTIVATION GATE comment is missing")
    return errors


def check_permits(raw: str) -> list[str]:
    code = strip_comments(raw)
    errors = _placeholder_errors("remediation-permits.cedar", raw, code)
    if _BROAD_PERMIT.search(code):
        errors.append("wildcard remediation permit is forbidden")
    blocks = split_policies(code)
    permits = [body for kind, body in blocks if kind == "permit"]
    if not permits:
        errors.append("remediation-permits.cedar: no permit policies found")
    if any(kind == "forbid" for kind, _ in blocks):
        errors.append("remediation-permits.cedar: forbid belongs in guardrails.cedar")
    for n, body in enumerate(permits, 1):
        if not _ACTION_PINNED.search(body) or _BROAD_ACTION_WILDCARD.search(body):
            errors.append(f"permit #{n}: action must be pinned with action == AgentCore::Action::\"...\"")
        patterns = _PRINCIPAL_LIKE.findall(body)
        if not patterns:
            errors.append(f"permit #{n}: missing principal.id like \"...\" condition")
        for pat in patterns:
            if not pat.endswith("/*"):
                errors.append(
                    f"permit #{n}: principal pattern must end with '/*' (prefix collision risk): {pat}"
                )
            if pat.count("*") != 1:
                errors.append(f"permit #{n}: principal pattern must have exactly one trailing '*': {pat}")
    return errors


def check_guardrails(raw: str, optional_attrs: set[str]) -> list[str]:
    code = strip_comments(raw)
    errors = _placeholder_errors("guardrails.cedar", raw, code)
    blocks = split_policies(code)
    if any(kind == "permit" for kind, _ in blocks):
        errors.append("guardrails.cedar: permit policies are not allowed")
    forbids = [body for kind, body in blocks if kind == "forbid"]
    if not forbids:
        errors.append("guardrails.cedar: forbid policies are missing")

    sg = [b for b in forbids if "security_group_correction" in b]
    if not sg:
        errors.append("missing security-group open-ingress forbid")
    for marker in _REQUIRED_CIDR_MARKERS:
        if not any(marker in b for b in sg):
            errors.append(f"missing global-open-ingress guardrail: {marker}")

    s3 = [b for b in forbids if "s3_encryption_enablement" in b and "make_public" in b]
    if not s3:
        errors.append("missing make_public forbid on s3_encryption_enablement")

    if not any(
        re.search(r"action\s*,", b) and "unless" in b and 'AgentCore::Action::"CallTool"' in b
        for b in forbids
    ):
        errors.append("missing forbid-unless-CallTool catch-all")

    for n, body in enumerate(forbids, 1):
        for match in _INPUT_ATTR.finditer(body):
            attr = match.group(1)
            if attr not in optional_attrs:
                continue
            guard = re.search(rf"context\.input\s+has\s+{re.escape(attr)}\b", body)
            if guard is None or guard.start() > match.start():
                errors.append(
                    f"forbid #{n}: optional attribute context.input.{attr} is read without a preceding "
                    f"'context.input has {attr} &&' guard"
                )
    return errors


def check_confirmed_rotation(permits_text: str, guardrails_text: str, schema_text: str) -> list[str]:
    """ADR-0004: the confirmed-rotation action is never permitted.

    * no permit in either file may mention the confirmed action;
    * guardrails.cedar keeps an unconditional forbid pinned to it;
    * the schema declares it, so the forbid type-checks.
    """
    errors: list[str] = []
    for name, raw in (("remediation-permits.cedar", permits_text), ("guardrails.cedar", guardrails_text)):
        for kind, body in split_policies(strip_comments(raw)):
            if kind == "permit" and CONFIRMED_ROTATION_ACTION in body:
                errors.append(f"{name}: a permit names {CONFIRMED_ROTATION_ACTION}; it must never be permitted")
    forbids = [
        body for kind, body in split_policies(strip_comments(guardrails_text)) if kind == "forbid"
    ]
    pinned = re.compile(
        rf'action\s*==\s*AgentCore::Action::"{re.escape(CONFIRMED_ROTATION_ACTION)}"'
    )
    if not any(
        pinned.search(b) and not re.search(r"\b(when|unless)\b", b) for b in forbids
    ):
        errors.append(
            f"guardrails.cedar: missing unconditional forbid for {CONFIRMED_ROTATION_ACTION}"
        )
    actions = json.loads(schema_text).get("AgentCore", {}).get("actions", {})
    if CONFIRMED_ROTATION_ACTION not in actions:
        errors.append(f"ccg-schema.cedarschema: {CONFIRMED_ROTATION_ACTION} is not declared")
    return errors


def run_checks(permits_text: str, guardrails_text: str, schema_text: str) -> list[str]:
    return (
        check_permits(permits_text)
        + check_guardrails(guardrails_text, optional_input_attrs(schema_text))
        + check_confirmed_rotation(permits_text, guardrails_text, schema_text)
    )


def main() -> int:
    errors = run_checks(
        PERMITS.read_text(encoding="utf-8"),
        GUARDRAILS.read_text(encoding="utf-8"),
        SCHEMA.read_text(encoding="utf-8"),
    )
    if errors:
        raise SystemExit("policy baseline check failed:\n- " + "\n- ".join(errors))
    print("policy baseline static safety checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
