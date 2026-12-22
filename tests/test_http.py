import json
import unittest

from ccg.api import AuthenticatedPrincipal, ComplianceApi
from ccg.audit import AuditWriteError
from ccg.gateway_core import AmbiguousDecisionError
from ccg.http import ApiHttpAdapter
from ccg.policy import InMemoryPolicyControlPlane, PolicyActivationService
from ccg.testing import InMemoryCedarGateway, InMemoryFindingRepository, RecordingAuditSink
from tests.fakes_auth import STATE_CHANGING_HEADERS


class HttpAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        audit = RecordingAuditSink()
        self.gateway = InMemoryCedarGateway(audit)
        policy = PolicyActivationService(InMemoryPolicyControlPlane(), audit)
        self.adapter = ApiHttpAdapter(
            ComplianceApi(self.gateway, policy, InMemoryFindingRepository()),
            lambda event: AuthenticatedPrincipal("admin", frozenset({"CCGAdmin"})),
        )

    def test_policy_read_returns_json(self) -> None:
        response = self.adapter.handle({"httpMethod": "GET", "path": "/policy"})
        self.assertEqual(response["statusCode"], 200)
        body = json.loads(response["body"])
        self.assertEqual(body["enforcement_mode"], "LOG_ONLY")

    def test_malformed_remediation_is_client_error(self) -> None:
        response = self.adapter.handle(
            {
                "httpMethod": "POST",
                "path": "/remediation",
                "headers": {**STATE_CHANGING_HEADERS, "x-correlation-id": "corr-1"},
                "body": json.dumps({"tool": "unknown"}),
            }
        )
        self.assertEqual(response["statusCode"], 400)


def _activation_body(**overrides: object) -> str:
    body: dict[str, object] = {
        "requested_version": "v1",
        "expected_generation": 0,
        "reason": "test",
        "activate": False,
    }
    body.update(overrides)
    return json.dumps(body)


class HttpHardeningTests(unittest.TestCase):
    def _adapter(self, principal: AuthenticatedPrincipal) -> ApiHttpAdapter:
        audit = RecordingAuditSink()
        policy = PolicyActivationService(InMemoryPolicyControlPlane(), audit)
        service = ComplianceApi(InMemoryCedarGateway(audit), policy, InMemoryFindingRepository())
        return ApiHttpAdapter(service, lambda event: principal)

    def _admin(self) -> ApiHttpAdapter:
        return self._adapter(AuthenticatedPrincipal("admin", frozenset({"CCGAdmin"})))

    def _post_activation(self, adapter: ApiHttpAdapter, body: str, headers=None) -> dict:
        return adapter.handle(
            {
                "httpMethod": "POST",
                "path": "/policy/activation",
                "headers": {**STATE_CHANGING_HEADERS, **(headers or {})},
                "body": body,
            }
        )

    def test_expected_generation_rejects_bool_float_and_numeric_string(self) -> None:
        for bad in (True, False, 1.5, 1.0, "1"):
            with self.subTest(value=bad):
                response = self._post_activation(
                    self._admin(), _activation_body(expected_generation=bad)
                )
                self.assertEqual(response["statusCode"], 400)
                self.assertEqual(
                    json.loads(response["body"])["error"], "invalid request: ValueError"
                )

    def test_request_id_format_and_length_are_enforced(self) -> None:
        too_long = "a" * 129
        for bad in ("", "has space", "line\nbreak", "ctl\x00char", "semi;colon", too_long, 5):
            with self.subTest(request_id=bad):
                response = self._post_activation(
                    self._admin(), _activation_body(request_id=bad)
                )
                self.assertEqual(response["statusCode"], 400)

    def test_valid_request_id_is_accepted(self) -> None:
        response = self._post_activation(
            self._admin(), _activation_body(request_id="req.1:abc_DEF-9")
        )
        self.assertNotEqual(response["statusCode"], 400)

    def test_correlation_header_format_and_length_are_enforced(self) -> None:
        for bad in ("a" * 129, "bad id", "x\r\ny"):
            with self.subTest(header=bad):
                response = self._post_activation(
                    self._admin(), _activation_body(), headers={"X-Correlation-Id": bad}
                )
                self.assertEqual(response["statusCode"], 400)
        ok = self._post_activation(
            self._admin(), _activation_body(), headers={"x-correlation-id": "c" * 128}
        )
        self.assertNotEqual(ok["statusCode"], 400)

    def test_unauthenticated_is_rejected_before_body_is_parsed(self) -> None:
        adapter = self._adapter(AuthenticatedPrincipal("anonymous", frozenset(), authenticated=False))
        for path in ("/policy/activation", "/remediation"):
            with self.subTest(path=path):
                response = adapter.handle(
                    {"httpMethod": "POST", "path": path, "body": "{not valid json"}
                )
                self.assertEqual(response["statusCode"], 403)
                self.assertEqual(json.loads(response["body"]), {"error": "forbidden"})

    def test_forbidden_body_does_not_name_missing_role(self) -> None:
        adapter = self._adapter(AuthenticatedPrincipal("viewer", frozenset({"CCGViewer"})))
        response = self._post_activation(adapter, _activation_body())
        self.assertEqual(response["statusCode"], 403)
        self.assertEqual(json.loads(response["body"]), {"error": "forbidden"})
        self.assertNotIn("CCGAdmin", response["body"])

    def test_audit_write_and_ambiguous_decision_map_to_generic_5xx(self) -> None:
        for exc in (AuditWriteError("db-secret-detail"), AmbiguousDecisionError("no policy")):
            with self.subTest(exc=type(exc).__name__):

                class Failing:
                    def get_policy_state(self, principal, error=exc):
                        raise error

                adapter = ApiHttpAdapter(
                    Failing(),  # type: ignore[arg-type]
                    lambda event: AuthenticatedPrincipal("admin", frozenset({"CCGAdmin"})),
                )
                response = adapter.handle(
                    {
                        "httpMethod": "GET",
                        "path": "/policy",
                        "headers": {"x-correlation-id": "corr-5xx"},
                    }
                )
                self.assertEqual(response["statusCode"], 500)
                self.assertEqual(
                    json.loads(response["body"]),
                    {"error": "internal error", "correlation_id": "corr-5xx"},
                )
                self.assertNotIn("secret-detail", response["body"])


if __name__ == "__main__":
    unittest.main()
