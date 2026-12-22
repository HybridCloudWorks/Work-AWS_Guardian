import unittest

from ccg.authz import decide, normalize_cidr, to_cedar_action_id
from ccg.contracts import Decision, RemediationRequest, TargetRef
from ccg.tools import REGISTERED_TOOLS


def req(*, tool="s3_encryption_enablement", tags=None, parameters=None) -> RemediationRequest:
    return RemediationRequest(
        request_id="req-1",
        correlation_id="corr-1",
        actor="admin",
        tool=tool,
        target=TargetRef("arn:aws:s3:::ccg-demo", "s3_bucket", tags if tags is not None else {"CCGDemo": "true"}),
        parameters=parameters or {},
        idempotency_key="idem-1",
    )


def decide_with(request, *, permit_active):
    return decide(
        request,
        permit_active=permit_active,
        registered_tools=REGISTERED_TOOLS,
        policy_set_version="test-v1",
    )


class AuthzOrderingTests(unittest.TestCase):
    def test_inactive_permit_denies(self) -> None:
        d = decide_with(req(), permit_active=False)
        self.assertEqual(d.decision, Decision.DENY)
        self.assertEqual(d.matched_policy_ids, ("default-deny-permits-inactive",))

    def test_active_permit_allows_eligible_target(self) -> None:
        d = decide_with(req(), permit_active=True)
        self.assertEqual(d.decision, Decision.ALLOW)
        self.assertEqual(d.matched_policy_ids, ("permit-s3_encryption_enablement",))

    def test_forbid_overrides_active_permit_for_prod(self) -> None:
        d = decide_with(req(tags={"CCGDemo": "true", "Environment": "prod"}), permit_active=True)
        self.assertEqual(d.decision, Decision.DENY)
        self.assertEqual(d.matched_policy_ids, ("always-deny-production-target",))

    def test_missing_demo_tag_denies_even_with_permit(self) -> None:
        d = decide_with(req(tags={"Environment": "sandbox"}), permit_active=True)
        self.assertEqual(d.decision, Decision.DENY)
        self.assertEqual(d.matched_policy_ids, ("always-deny-missing-demo-tag",))

    def test_global_open_ingress_forbidden_even_with_permit(self) -> None:
        d = decide_with(
            req(tool="security_group_correction", parameters={"proposed_cidr": "0.0.0.0/0"}),
            permit_active=True,
        )
        self.assertEqual(d.decision, Decision.DENY)
        self.assertEqual(d.matched_policy_ids, ("always-deny-global-open-ingress",))

    def test_unregistered_tool_denies_first(self) -> None:
        d = decide_with(req(tool="disable_cloudtrail"), permit_active=True)
        self.assertEqual(d.decision, Decision.DENY)
        # unregistered is checked before the more specific cloudtrail forbid
        self.assertEqual(d.matched_policy_ids, ("always-deny-unregistered-tool",))

    def test_decision_evidence_is_populated(self) -> None:
        d = decide_with(req(), permit_active=True)
        # action_id must carry the full Cedar action ID for audit evidence
        self.assertEqual(d.action_id, to_cedar_action_id("s3_encryption_enablement"))
        self.assertEqual(d.target_arn, "arn:aws:s3:::ccg-demo")
        self.assertEqual(d.policy_set_version, "test-v1")
        self.assertTrue(d.reason)

    def test_action_id_format(self) -> None:
        """Full Cedar action ID format is stable and matches policy files."""
        self.assertEqual(
            to_cedar_action_id("s3_encryption_enablement"),
            'AgentCore::Action::"RemediationTarget___s3_encryption_enablement"',
        )
        self.assertEqual(
            to_cedar_action_id("security_group_correction"),
            'AgentCore::Action::"RemediationTarget___security_group_correction"',
        )

    def test_action_id_used_in_deny_decisions(self) -> None:
        """Denied decisions also carry the full Cedar action ID."""
        d = decide_with(req(), permit_active=False)
        self.assertEqual(d.action_id, to_cedar_action_id("s3_encryption_enablement"))
        self.assertEqual(d.decision, Decision.DENY)


class ConfirmedRotationTests(unittest.TestCase):
    """Task 9.3 / ADR-0004: confirmed rotation is a separate action with no permit."""

    def _rot(self, **params):
        return req(tool="access_key_rotation", parameters=params)

    def test_confirmed_rotation_denied_even_with_active_permit(self) -> None:
        d = decide_with(self._rot(confirm=True), permit_active=True)
        self.assertEqual(d.decision, Decision.DENY)
        self.assertEqual(d.matched_policy_ids, ("always-deny-confirmed-access-key-rotation",))
        self.assertEqual(d.action_id, to_cedar_action_id("access_key_rotation_confirmed"))

    def test_dry_run_rotation_stays_on_existing_action(self) -> None:
        for params in ({}, {"confirm": False}):
            with self.subTest(params=params):
                d = decide_with(self._rot(**params), permit_active=True)
                self.assertEqual(d.decision, Decision.ALLOW)
                self.assertEqual(d.action_id, to_cedar_action_id("access_key_rotation"))

    def test_prod_forbid_still_wins_for_confirmed_rotation(self) -> None:
        d = decide_with(
            req(tool="access_key_rotation", tags={"CCGDemo": "true", "Environment": "prod"},
                parameters={"confirm": True}),
            permit_active=True,
        )
        self.assertEqual(d.decision, Decision.DENY)


class GlobalOpenIngressNormalizationTests(unittest.TestCase):
    """Issue #82: any /0 spelling, or an unparseable CIDR, hits the global-open forbid."""

    DENIED = (
        " 0.0.0.0/0 ",
        "0.0.0.0/00",
        "::0/0",
        "0:0:0:0:0:0:0:0/0",
        "::/0",
        "0.0.0.0/0",
        "garbage",
        "",
        "10.0.0.1/8",  # host bits set: unparseable under strict parsing, fails closed
        "1.0.0.0/1",
        5,  # non-string
    )

    def test_variants_denied_by_forbid_even_with_permit(self) -> None:
        for cidr in self.DENIED:
            with self.subTest(cidr=cidr):
                d = decide_with(
                    req(tool="security_group_correction", parameters={"proposed_cidr": cidr}), permit_active=True
                )
                self.assertEqual(d.decision, Decision.DENY)
                self.assertEqual(d.matched_policy_ids, ("always-deny-global-open-ingress",))

    def test_compliant_cidrs_still_allowed(self) -> None:
        for cidr in ("10.0.0.0/16", " 10.0.0.0/24 ", "2001:db8::/32"):
            with self.subTest(cidr=cidr):
                d = decide_with(
                    req(tool="security_group_correction", parameters={"proposed_cidr": cidr}), permit_active=True
                )
                self.assertEqual(d.decision, Decision.ALLOW)

    def test_normalize_cidr_collapses_equivalent_spellings(self) -> None:
        self.assertEqual(normalize_cidr("::0/0"), normalize_cidr("0:0:0:0:0:0:0:0/0"))
        self.assertEqual(normalize_cidr(" 10.0.0.0/16 ").prefixlen, 16)
        for bad in ("garbage", "10.0.0.1/8", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_cidr(bad)


if __name__ == "__main__":
    unittest.main()
