"""Task 9.3 (issue #85 F20): finding_rules binds parameters to the target ARN."""

import unittest

from ccg.finding_rules import FindingRuleError, validate_command_against_rule

IAM_ARN = "arn:aws:iam::000000000000:user/ccg-demo"
SG_ARN = "arn:aws:ec2:us-east-1:000000000000:security-group/sg-1"


class FindingRuleBindingTests(unittest.TestCase):
    def test_matching_identity_and_rule_are_accepted(self) -> None:
        validate_command_against_rule(
            "access-key-age",
            "access_key_rotation",
            {"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE"},
            target_arn=IAM_ARN,
        )
        validate_command_against_rule(
            "security-group-open-ingress",
            "security_group_correction",
            {"rule_id": "sg-1:sgr-1", "proposed_cidr": "10.0.0.0/16"},
            target_arn=SG_ARN,
        )

    def test_identity_target_mismatch_is_rejected(self) -> None:
        with self.assertRaises(FindingRuleError):
            validate_command_against_rule(
                "access-key-age",
                "access_key_rotation",
                {"identity": "someone-else", "old_access_key_id": "AKIAEXAMPLE"},
                target_arn=IAM_ARN,
            )

    def test_malformed_old_key_is_rejected(self) -> None:
        with self.assertRaises(FindingRuleError):
            validate_command_against_rule(
                "access-key-age",
                "access_key_rotation",
                {"identity": "ccg-demo", "old_access_key_id": "not a key"},
                target_arn=IAM_ARN,
            )

    def test_rule_target_mismatch_is_rejected(self) -> None:
        with self.assertRaises(FindingRuleError):
            validate_command_against_rule(
                "security-group-open-ingress",
                "security_group_correction",
                {"rule_id": "sg-2:sgr-1", "proposed_cidr": "10.0.0.0/16"},
                target_arn=SG_ARN,
            )

    def test_non_boolean_confirm_is_rejected(self) -> None:
        with self.assertRaises(FindingRuleError):
            validate_command_against_rule(
                "access-key-age",
                "access_key_rotation",
                {"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE", "confirm": "true"},
            )

    def test_existing_tool_mismatch_still_rejected(self) -> None:
        with self.assertRaises(FindingRuleError):
            validate_command_against_rule(
                "s3-encryption-missing",
                "access_key_rotation",
                {"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE"},
                target_arn=IAM_ARN,
            )


if __name__ == "__main__":
    unittest.main()
