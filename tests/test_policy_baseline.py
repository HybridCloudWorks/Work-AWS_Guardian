"""Tests for scripts/validate_policy_baseline.py (task 8.5, issue #79).

Static text checks only; the Cedar CLI is not run. The glob helper below models
Cedar ``like`` (only ``*`` is special) so the real patterns can be exercised.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "validate_policy_baseline", ROOT / "scripts" / "validate_policy_baseline.py"
)
assert _spec and _spec.loader
vpb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vpb)

PERMITS = (ROOT / "policies" / "remediation-permits.cedar").read_text(encoding="utf-8")
GUARDRAILS = (ROOT / "policies" / "guardrails.cedar").read_text(encoding="utf-8")
SCHEMA = (ROOT / "policies" / "ccg-schema.cedarschema").read_text(encoding="utf-8")


def like(pattern: str, value: str) -> bool:
    regex = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(regex, value, re.DOTALL) is not None


def errors(permits: str = PERMITS, guardrails: str = GUARDRAILS) -> list[str]:
    return vpb.run_checks(permits, guardrails, SCHEMA)


def test_repository_policies_pass() -> None:
    assert errors() == []


def test_optional_attrs_come_from_schema() -> None:
    attrs = vpb.optional_input_attrs(SCHEMA)
    assert "make_public" in attrs
    assert "proposed_cidr" not in attrs


# --- principal anchoring -------------------------------------------------

def _principal_patterns() -> list[str]:
    return vpb._PRINCIPAL_LIKE.findall(vpb.strip_comments(PERMITS))


def test_every_permit_pattern_is_slash_anchored_and_rejects_prefix_collision() -> None:
    patterns = _principal_patterns()
    assert len(patterns) == 4
    for pat in patterns:
        concrete = pat.replace("<ACCOUNT_ID>", "111122223333").replace(
            "<REMEDIATOR_ROLE_NAME>", "ccg-remediator"
        )
        base = "arn:aws:sts::111122223333:assumed-role/"
        assert like(concrete, base + "ccg-remediator/session-1")
        assert not like(concrete, base + "ccg-remediator-admin/session-1")
        assert not like(concrete, base + "ccg-remediator")


def test_prefix_collision_fixture_is_rejected() -> None:
    bad = PERMITS.replace("<REMEDIATOR_ROLE_NAME>/*", "<REMEDIATOR_ROLE_NAME>*")
    result = errors(permits=bad)
    assert any("must end with '/*'" in e for e in result)


def test_permit_without_principal_condition_is_rejected() -> None:
    # Replace the last real condition (header comments also mention the syntax).
    last = list(re.finditer(r'principal\.id like "[^"]*"', PERMITS))[-1]
    bad = PERMITS[: last.start()] + "true" + PERMITS[last.end():]
    assert any("missing principal.id like" in e for e in errors(permits=bad))


def test_extra_wildcard_in_principal_pattern_is_rejected() -> None:
    old = 'assumed-role/<REMEDIATOR_ROLE_NAME>/*"'
    head, _, tail = PERMITS.rpartition(old)  # last occurrence is a real policy
    bad = head + 'assumed-role/*/*"' + tail
    assert any("exactly one trailing" in e for e in errors(permits=bad))


# --- broad permits ---------------------------------------------------------

def test_broad_permit_is_rejected() -> None:
    bad = PERMITS + "\npermit(principal, action, resource);\n"
    assert any("wildcard remediation permit" in e for e in errors(permits=bad))


def test_permit_with_unpinned_action_is_rejected() -> None:
    bad = PERMITS + '\npermit(principal, action in AgentCore::Action::"CallTool", resource);\n'
    assert any("action must be pinned" in e for e in errors(permits=bad))


def test_forbid_in_permits_and_permit_in_guardrails_are_rejected() -> None:
    assert errors(permits=PERMITS + "\nforbid(principal, action, resource);\n")
    extra = '\npermit(principal, action == AgentCore::Action::"X", resource);\n'
    assert any("permit policies are not allowed" in e for e in errors(guardrails=GUARDRAILS + extra))


# --- has-guard ---------------------------------------------------------------

def test_removing_has_guard_is_rejected() -> None:
    bad = GUARDRAILS.replace("context.input has make_public &&", "")
    assert any("without a preceding" in e for e in errors(guardrails=bad))


def test_guard_after_use_is_rejected() -> None:
    bad = GUARDRAILS.replace(
        "context.input has make_public &&\n  context.input.make_public == true",
        "context.input.make_public == true &&\n  context.input has make_public",
    )
    assert any("without a preceding" in e for e in errors(guardrails=bad))


def test_guard_in_a_comment_does_not_count() -> None:
    bad = GUARDRAILS.replace(
        "context.input has make_public &&",
        "// context.input has make_public &&",
    )
    assert any("without a preceding" in e for e in errors(guardrails=bad))


# --- forbids present and CIDR coverage ---------------------------------------

def test_missing_forbids_are_rejected() -> None:
    assert any("forbid policies are missing" in e for e in errors(guardrails="// nothing\n"))


@pytest.mark.parametrize("marker", ['"::/0"', 'like "*/0*"', 'like "0.0.0.0*"'])
def test_cidr_forbid_losing_coverage_is_rejected(marker: str) -> None:
    bad = GUARDRAILS.replace(marker, '"x"')
    assert any("global-open-ingress" in e for e in errors(guardrails=bad))


def test_cidr_patterns_cover_zero_spellings_and_leave_specific_cidrs() -> None:
    code = vpb.strip_comments(GUARDRAILS)
    patterns = re.findall(r'proposed_cidr like "([^"]*)"', code)
    exact = re.findall(r'proposed_cidr == "([^"]*)"', code)

    def blocked(value: str) -> bool:
        return value in exact or any(like(p, value) for p in patterns)

    for value in (
        "0.0.0.0/0", "0.0.0.0/00", "10.0.0.0/0", "::/0", "0:0:0:0:0:0:0:0/0",
        "::", "0.0.0.0", "0.0.0.0/0 ", " 0.0.0.0/0", "10.0.0.0/8,0.0.0.0/0",
    ):
        assert blocked(value), value
    for value in ("10.0.0.0/8", "192.168.1.0/24", "203.0.113.5/32"):
        assert not blocked(value), value


# --- placeholders (ADR-0007) -------------------------------------------------

def test_removed_placeholders_with_stub_header_are_rejected() -> None:
    bad = GUARDRAILS.replace("<GATEWAY_ARN>", "arn:aws:bedrock-agentcore:us-east-1:1:gateway/g")
    assert any("still claims 'Intent stubs'" in e for e in errors(guardrails=bad))
    badp = PERMITS.replace("<GATEWAY_ARN>", "arn:x").replace("<ACCOUNT_ID>", "1").replace(
        "<REMEDIATOR_ROLE_NAME>", "r"
    ).replace("<PLACEHOLDER_ACTION_ID>", "a")
    assert any("still claims 'Intent stubs'" in e for e in errors(permits=badp))


def test_placeholders_in_comments_do_not_satisfy_the_check() -> None:
    bad = GUARDRAILS.replace('"<GATEWAY_ARN>"', '"arn:x"')
    assert any("still claims 'Intent stubs'" in e for e in errors(guardrails=bad))


def test_missing_activation_gate_comment_is_rejected() -> None:
    bad = PERMITS.replace("ACTIVATION GATE", "NOTE")
    assert any("ACTIVATION GATE" in e for e in errors(permits=bad))


# --- confirmed access-key rotation is never permitted (ADR-0004, task 9.3) ----

CONFIRMED = 'AgentCore::Action::"RemediationTarget___access_key_rotation_confirmed"'
_GW = 'AgentCore::Gateway::"<GATEWAY_ARN>"'


def test_permit_for_confirmed_rotation_is_rejected() -> None:
    bad = PERMITS + (
        f"\npermit(\n  principal is AgentCore::IamEntity,\n  action == {CONFIRMED},\n"
        f"  resource == {_GW}\n) when {{\n"
        '  principal.id like "arn:aws:sts::<ACCOUNT_ID>:assumed-role/<REMEDIATOR_ROLE_NAME>/*"\n};\n'
    )
    assert any("must never be permitted" in e for e in errors(permits=bad))


def test_removing_confirmed_rotation_forbid_is_rejected() -> None:
    block = f"forbid(\n  principal,\n  action == {CONFIRMED},\n  resource == {_GW}\n);"
    assert block in GUARDRAILS.replace("\r\n", "\n")
    bad = GUARDRAILS.replace("\r\n", "\n").replace(block, "")
    assert any("missing unconditional forbid" in e for e in errors(guardrails=bad))


def test_conditional_confirmed_rotation_forbid_is_rejected() -> None:
    block = f"  resource == {_GW}\n);"
    text = GUARDRAILS.replace("\r\n", "\n")
    idx = text.index(CONFIRMED)
    end = text.index(block, idx) + len(block)
    bad = text[:end - 2] + ") when { context.input has confirm };" + text[end:]
    assert any("missing unconditional forbid" in e for e in errors(guardrails=bad))


def test_schema_must_declare_confirmed_rotation() -> None:
    import json

    schema = json.loads(SCHEMA)
    del schema["AgentCore"]["actions"]["RemediationTarget___access_key_rotation_confirmed"]
    result = vpb.run_checks(PERMITS, GUARDRAILS, json.dumps(schema))
    assert any("is not declared" in e for e in result)
