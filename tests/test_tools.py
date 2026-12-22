import unittest

from ccg.contracts import RemediationRequest, TargetRef, ToolOutcome
from ccg.tools import (
    TOOL_ACCESS_KEY_ROTATION,
    TOOL_S3_ENCRYPTION,
    TOOL_SECURITY_GROUP,
    TOOL_TAGGING,
    DryRunEffector,
    ToolInputError,
    _request_from_event,
    _run_tool_handler,
    access_key_rotation,
    compliant_tagging,
    s3_encryption_enablement,
    security_group_correction,
    tagging_handler,
)


SG_ARN = "arn:aws:ec2:us-east-1:000000000000:security-group/sg-1"
IAM_ARN = "arn:aws:iam::000000000000:user/ccg-demo"


def req(tool: str, *, tags=None, parameters=None, arn="arn:aws:s3:::ccg-demo", rtype="s3_bucket") -> RemediationRequest:
    return RemediationRequest(
        request_id="req-1",
        correlation_id="corr-1",
        actor="admin",
        tool=tool,
        target=TargetRef(arn, rtype, tags if tags is not None else {"CCGDemo": "true"}),
        parameters=parameters or {},
        idempotency_key="idem-1",
    )


class SafetyRecheckTests(unittest.TestCase):
    def test_missing_demo_tag_fails_regardless_of_gateway(self) -> None:
        result = s3_encryption_enablement(req(TOOL_S3_ENCRYPTION, tags={}, parameters={"algorithm": "AES256"}))
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        self.assertFalse(result.changed)

    def test_prod_tag_fails_regardless_of_gateway(self) -> None:
        result = s3_encryption_enablement(
            req(TOOL_S3_ENCRYPTION, tags={"CCGDemo": "true", "Environment": "prod"}, parameters={"algorithm": "AES256"})
        )
        self.assertEqual(result.outcome, ToolOutcome.FAILED)


class SecurityGroupTests(unittest.TestCase):
    def test_corrects_non_compliant_rule(self) -> None:
        eff = DryRunEffector()
        result = security_group_correction(
            req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                parameters={"rule_id": "ingress-1", "proposed_cidr": "10.0.0.0/24", "current_cidr": "0.0.0.0/0"}),
            eff,
        )
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)
        self.assertEqual(len(eff.performed), 1)

    def test_already_compliant_is_noop(self) -> None:
        eff = DryRunEffector()
        result = security_group_correction(
            req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                parameters={"rule_id": "ingress-1", "proposed_cidr": "10.0.0.0/24", "current_cidr": "10.0.0.0/24"}),
            eff,
        )
        self.assertEqual(result.outcome, ToolOutcome.NOOP)
        self.assertEqual(eff.performed, [])

    def test_global_open_cidr_is_rejected(self) -> None:
        result = security_group_correction(
            req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                parameters={"rule_id": "ingress-1", "proposed_cidr": "0.0.0.0/0"}),
        )
        self.assertEqual(result.outcome, ToolOutcome.FAILED)


class S3EncryptionTests(unittest.TestCase):
    def test_enables_encryption(self) -> None:
        result = s3_encryption_enablement(req(TOOL_S3_ENCRYPTION, parameters={"algorithm": "AES256"}))
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)

    def test_already_encrypted_is_noop(self) -> None:
        params = {"algorithm": "AES256", "currently_encrypted": True, "current_algorithm": "AES256"}
        result = s3_encryption_enablement(req(TOOL_S3_ENCRYPTION, parameters=params))
        self.assertEqual(result.outcome, ToolOutcome.NOOP)

    def test_make_public_is_rejected(self) -> None:
        params = {"algorithm": "AES256", "make_public": True}
        result = s3_encryption_enablement(req(TOOL_S3_ENCRYPTION, parameters=params))
        self.assertEqual(result.outcome, ToolOutcome.FAILED)


class TaggingTests(unittest.TestCase):
    def test_applies_missing_tags(self) -> None:
        result = compliant_tagging(req(TOOL_TAGGING, parameters={"desired_tags": {"Owner": "team-sec"}}))
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)

    def test_already_tagged_is_noop(self) -> None:
        result = compliant_tagging(
            req(
                TOOL_TAGGING,
                tags={"CCGDemo": "true", "Owner": "team-sec"},
                parameters={"desired_tags": {"Owner": "team-sec"}},
            )
        )
        self.assertEqual(result.outcome, ToolOutcome.NOOP)

    def test_cannot_set_prod(self) -> None:
        result = compliant_tagging(req(TOOL_TAGGING, parameters={"desired_tags": {"Environment": "prod"}}))
        self.assertEqual(result.outcome, ToolOutcome.FAILED)

    def test_cannot_weaken_demo_tag(self) -> None:
        result = compliant_tagging(req(TOOL_TAGGING, parameters={"desired_tags": {"CCGDemo": "false"}}))
        self.assertEqual(result.outcome, ToolOutcome.FAILED)


class AccessKeyRotationTests(unittest.TestCase):
    def test_dry_run_by_default_performs_no_mutation(self) -> None:
        eff = DryRunEffector()
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                parameters={"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE"}),
            eff,
        )
        self.assertEqual(result.outcome, ToolOutcome.NOOP)
        self.assertTrue(result.details["dry_run"])
        self.assertEqual(eff.performed, [])

    def test_confirm_true_with_dry_run_effector_is_labelled_dry_run(self) -> None:
        # Authorization of confirm=true is denied at the Cedar boundary
        # (test_policy_scenarios); this checks only the tool-layer labelling.
        eff = DryRunEffector()
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                parameters={"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE", "confirm": True}),
            eff,
        )
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)
        self.assertFalse(result.changed)
        self.assertIs(result.details["dry_run"], True)
        self.assertEqual(len(eff.performed), 1)

    def test_non_boolean_confirm_is_rejected(self) -> None:
        eff = DryRunEffector()
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                parameters={"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE", "confirm": "true"}),
            eff,
        )
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        self.assertEqual(eff.performed, [])

    def test_no_secret_material_in_result(self) -> None:
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                parameters={"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE", "confirm": True}),
        )
        serialized = result.to_json()
        self.assertNotIn("SecretAccessKey", serialized)
        self.assertNotIn("secret", serialized.casefold())


class IngressCidrHardeningTests(unittest.TestCase):
    """Issue #82: CIDR variants are normalized and fail closed at the tool layer."""

    REJECTED = (
        " 0.0.0.0/0 ",
        "0.0.0.0/00",
        "::0/0",
        "0:0:0:0:0:0:0:0/0",
        "::/0",
        "0.0.0.0/0",
        "garbage",
        "10.0.0.1/8",  # host bits set
        "1.0.0.0/1",  # host bits set and too broad
        "128.0.0.0/1",  # too broad (split half of the internet)
        "0.0.0.0/7",  # shorter than the IPv4 minimum
        "2000::/16",  # shorter than the IPv6 minimum
    )
    ACCEPTED = (("10.0.0.0/16", "10.0.0.0/16"), (" 10.0.0.0/8 ", "10.0.0.0/8"), ("2001:db8::/32", "2001:db8::/32"))

    def _run(self, cidr):
        eff = DryRunEffector()
        result = security_group_correction(
            req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                parameters={"rule_id": "ingress-1", "proposed_cidr": cidr}),
            eff,
        )
        return result, eff

    def test_rejected_variants_fail_without_mutation(self) -> None:
        for cidr in self.REJECTED:
            with self.subTest(cidr=cidr):
                result, eff = self._run(cidr)
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertFalse(result.changed)
                self.assertEqual(eff.performed, [])

    def test_acceptable_cidrs_still_apply_in_canonical_form(self) -> None:
        for raw, canonical in self.ACCEPTED:
            with self.subTest(cidr=raw):
                result, eff = self._run(raw)
                self.assertEqual(result.outcome, ToolOutcome.APPLIED)
                self.assertEqual(eff.performed[0]["change"]["cidr"], canonical)


class LiveTagRecheckTests(unittest.TestCase):
    """Issue #82 / task 9.3: live tags are re-read immediately before mutation."""

    BUCKET = "arn:aws:s3:::ccg-demo"

    def _s3(self, eff, tags=None):
        return s3_encryption_enablement(
            req(TOOL_S3_ENCRYPTION, tags=tags, parameters={"algorithm": "AES256"}), eff
        )

    def test_spoofed_request_tags_against_live_prod_are_refused(self) -> None:
        for env in ("prod", "PROD", "Prod", " prod "):
            with self.subTest(env=env):
                eff = DryRunEffector(live_tags={self.BUCKET: {"CCGDemo": "true", "Environment": env}})
                result = self._s3(eff, tags={"CCGDemo": "true", "Environment": "sandbox"})
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertFalse(result.changed)
                self.assertEqual(result.details["error"], "live_tag_recheck")
                self.assertEqual(eff.performed, [])

    def test_live_target_without_demo_tag_is_refused(self) -> None:
        for live in ({}, {"CCGDemo": "false"}, {"CCGDemo": "TRUE"}, {"Environment": "sandbox"}):
            with self.subTest(live=live):
                eff = DryRunEffector(live_tags={self.BUCKET: live})
                result = self._s3(eff)
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertEqual(eff.performed, [])

    def test_retag_between_discovery_and_execution_is_refused(self) -> None:
        live = {self.BUCKET: {"CCGDemo": "true"}}
        eff = DryRunEffector(live_tags=live)
        first = self._s3(eff)
        self.assertEqual(first.outcome, ToolOutcome.APPLIED)
        # Someone retags the resource to prod after discovery; the request
        # still carries the discovery-time tags.
        live[self.BUCKET] = {"CCGDemo": "true", "Environment": "prod"}
        eff.performed.clear()
        second = self._s3(eff)
        self.assertEqual(second.outcome, ToolOutcome.FAILED)
        self.assertEqual(eff.performed, [])

    def test_failed_live_read_fails_closed(self) -> None:
        eff = DryRunEffector(live_tags={})  # target unknown to the fake
        result = self._s3(eff)
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        self.assertEqual(eff.performed, [])

    def test_effector_without_live_read_fails_closed(self) -> None:
        class ApplyOnly:
            dry_run = True

            def __init__(self) -> None:
                self.performed = []

            def apply(self, action, target_arn, change) -> None:
                self.performed.append(change)

        eff = ApplyOnly()
        result = self._s3(eff)
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        self.assertEqual(eff.performed, [])

    def test_every_mutating_tool_rechecks_live_tags(self) -> None:
        cases = (
            (security_group_correction, req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                                            parameters={"rule_id": "ingress-0", "proposed_cidr": "10.0.0.0/16"})),
            (s3_encryption_enablement, req(TOOL_S3_ENCRYPTION, parameters={"algorithm": "AES256"})),
            (compliant_tagging, req(TOOL_TAGGING, parameters={"desired_tags": {"Owner": "x"}})),
            (access_key_rotation, req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                                      parameters={"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE",
                                                  "confirm": True})),
        )
        for handler, request in cases:
            with self.subTest(tool=request.tool):
                eff = DryRunEffector(live_tags={request.target.arn: {"CCGDemo": "true", "Environment": "prod"}})
                result = handler(request, eff)
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertEqual(eff.performed, [])


class DryRunLabellingTests(unittest.TestCase):
    """Task 9.3: dry-run results report changed=False and details.dry_run=true."""

    def test_dry_run_effector_results_are_not_claimed_as_changes(self) -> None:
        cases = (
            (security_group_correction, req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                                            parameters={"rule_id": "ingress-0", "proposed_cidr": "10.0.0.0/16"})),
            (s3_encryption_enablement, req(TOOL_S3_ENCRYPTION, parameters={"algorithm": "AES256"})),
            (compliant_tagging, req(TOOL_TAGGING, parameters={"desired_tags": {"Owner": "x"}})),
        )
        for handler, request in cases:
            with self.subTest(tool=request.tool):
                result = handler(request, DryRunEffector())
                self.assertEqual(result.outcome, ToolOutcome.APPLIED)
                self.assertFalse(result.changed)
                self.assertIs(result.details["dry_run"], True)

    def test_live_effector_reports_changed(self) -> None:
        class LiveFake:
            dry_run = False

            def __init__(self) -> None:
                self.performed = []

            def read_live_tags(self, target_arn):
                return {"CCGDemo": "true"}

            def apply(self, action, target_arn, change) -> None:
                self.performed.append(change)

        result = s3_encryption_enablement(req(TOOL_S3_ENCRYPTION, parameters={"algorithm": "AES256"}), LiveFake())
        self.assertTrue(result.changed)
        self.assertNotIn("dry_run", result.details)


class ParameterBindingTests(unittest.TestCase):
    """Issue #85 F20: identity, old_access_key_id and rule_id bind to the target ARN."""

    def _rotate(self, *, arn=IAM_ARN, identity="ccg-demo", key="AKIAEXAMPLE", eff=None):
        eff = eff or DryRunEffector()
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=arn, rtype="iam_user",
                parameters={"identity": identity, "old_access_key_id": key, "confirm": True}),
            eff,
        )
        return result, eff

    def test_identity_mismatch_is_refused(self) -> None:
        for identity in ("other-user", "ccg-demo2", "CCG-DEMO", "ccg-dem"):
            with self.subTest(identity=identity):
                result, eff = self._rotate(identity=identity)
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertEqual(eff.performed, [])

    def test_identity_mismatch_refused_even_in_dry_run(self) -> None:
        result = access_key_rotation(
            req(TOOL_ACCESS_KEY_ROTATION, arn=IAM_ARN, rtype="iam_user",
                parameters={"identity": "other-user", "old_access_key_id": "AKIAEXAMPLE"}),
        )
        self.assertEqual(result.outcome, ToolOutcome.FAILED)

    def test_non_iam_user_target_is_refused(self) -> None:
        result, eff = self._rotate(arn="arn:aws:s3:::ccg-demo")
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        result, eff = self._rotate(arn="arn:aws:iam::000000000000:role/ccg-demo")
        self.assertEqual(result.outcome, ToolOutcome.FAILED)

    def test_user_with_path_binds_to_final_segment(self) -> None:
        result, _ = self._rotate(arn="arn:aws:iam::000000000000:user/team/ccg-demo")
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)

    def test_malformed_old_key_id_is_refused(self) -> None:
        for key in ("akia-lower", "AKIA EXAMPLE", "AK"):
            with self.subTest(key=key):
                result, eff = self._rotate(key=key)
                self.assertEqual(result.outcome, ToolOutcome.FAILED)

    def test_old_key_not_owned_by_target_user_is_refused(self) -> None:
        eff = DryRunEffector(live_access_key_ids={IAM_ARN: frozenset({"AKIAOWNED"})})
        result, eff = self._rotate(key="AKIAOTHERUSER", eff=eff)
        self.assertEqual(result.outcome, ToolOutcome.FAILED)
        self.assertEqual(eff.performed, [])
        eff = DryRunEffector(live_access_key_ids={IAM_ARN: frozenset({"AKIAOWNED"})})
        result, _ = self._rotate(key="AKIAOWNED", eff=eff)
        self.assertEqual(result.outcome, ToolOutcome.APPLIED)

    def test_rule_of_another_group_is_refused(self) -> None:
        for rule in ("sg-2:ingress-0", "sg-2/ingress-0", "r1", "sg-1:", "sg-1:a b", ""):
            with self.subTest(rule=rule):
                eff = DryRunEffector()
                result = security_group_correction(
                    req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                        parameters={"rule_id": rule, "proposed_cidr": "10.0.0.0/16"}),
                    eff,
                )
                self.assertEqual(result.outcome, ToolOutcome.FAILED)
                self.assertEqual(eff.performed, [])

    def test_rule_of_target_group_is_accepted(self) -> None:
        for rule in ("ingress-0", "sg-1:sgr-0abc", "sg-1/ingress-3"):
            with self.subTest(rule=rule):
                result = security_group_correction(
                    req(TOOL_SECURITY_GROUP, arn=SG_ARN, rtype="security_group",
                        parameters={"rule_id": rule, "proposed_cidr": "10.0.0.0/16"}),
                )
                self.assertEqual(result.outcome, ToolOutcome.APPLIED)

    def test_sg_tool_against_non_sg_target_is_refused(self) -> None:
        result = security_group_correction(
            req(TOOL_SECURITY_GROUP, parameters={"rule_id": "ingress-0", "proposed_cidr": "10.0.0.0/16"}),
        )
        self.assertEqual(result.outcome, ToolOutcome.FAILED)


class MalformedEventTests(unittest.TestCase):
    """Issue #85: malformed envelopes return a typed FAILED result, never raise."""

    @staticmethod
    def _event(**overrides):
        event = {
            "request_id": "req-1",
            "correlation_id": "corr-1",
            "actor": "admin",
            "tool": TOOL_TAGGING,
            "target": {"arn": "arn:aws:s3:::ccg-demo", "resource_type": "s3_bucket", "tags": {"CCGDemo": "true"}},
            "parameters": {"desired_tags": {"Owner": "team-sec"}},
            "idempotency_key": "idem-1",
        }
        event.update(overrides)
        return event

    def test_well_formed_event_still_works(self) -> None:
        self.assertEqual(tagging_handler(self._event())["outcome"], ToolOutcome.APPLIED.value)

    def test_malformed_shapes_fail_with_typed_error(self) -> None:
        good_target = {"arn": "arn:aws:s3:::ccg-demo", "resource_type": "s3_bucket"}
        cases = {
            "tags as list": {"target": {**good_target, "tags": ["CCGDemo"]}},
            "tags as string": {"target": {**good_target, "tags": "CCGDemo=true"}},
            "tags as null": {"target": {**good_target, "tags": None}},
            "parameters as list": {"parameters": ["x"]},
            "parameters as string": {"parameters": "x"},
            "target as list": {"target": []},
            "target as string": {"target": "arn"},
        }
        for name, overrides in cases.items():
            with self.subTest(case=name):
                out = tagging_handler(self._event(**overrides))
                self.assertEqual(out["outcome"], ToolOutcome.FAILED.value)
                self.assertIs(out["changed"], False)
                self.assertEqual(out["error"], "input_validation")

    def test_missing_target_fails_with_typed_error(self) -> None:
        event = self._event()
        del event["target"]
        out = tagging_handler(event)
        self.assertEqual(out["outcome"], ToolOutcome.FAILED.value)
        self.assertEqual(out["error"], "input_validation")

    def test_request_from_event_raises_tool_input_error(self) -> None:
        with self.assertRaises(ToolInputError):
            _request_from_event(self._event(parameters=["x"]))

    def test_type_error_from_event_is_caught(self) -> None:
        def boom(request, effector):
            raise TypeError("unexpected shape")

        out = _run_tool_handler(boom, self._event(), None)
        self.assertEqual(out["outcome"], ToolOutcome.FAILED.value)
        self.assertEqual(out["error"], "input_validation")


if __name__ == "__main__":
    unittest.main()
