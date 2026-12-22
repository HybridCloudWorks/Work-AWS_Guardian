"""Task 9.2 (issues #80, #83, #89): claim re-assertion, CSRF header, content type."""

from __future__ import annotations

from collections.abc import Mapping
import json

import pytest

from ccg import api_handler
from ccg.api import ComplianceApi
from ccg.auth import (
    ENV_CLIENT_ID,
    ENV_CLOCK_SKEW,
    ENV_ISSUER,
    ENV_TOKEN_USE,
    AuthConfig,
    AuthConfigError,
    ClaimsPrincipalResolver,
)
from ccg.http import ApiHttpAdapter
from ccg.policy import InMemoryPolicyControlPlane, PolicyActivationService
from ccg.testing import InMemoryCedarGateway, InMemoryFindingRepository, RecordingAuditSink
from tests.fakes_auth import STATE_CHANGING_HEADERS

ISSUER = "https://cognito-idp.eu-west-1.amazonaws.com/pool-1"
CLIENT = "client-1"
NOW = 1_800_000_000.0

ENV = {
    ENV_ISSUER: ISSUER,
    ENV_CLIENT_ID: CLIENT,
    ENV_TOKEN_USE: "access",
    ENV_CLOCK_SKEW: "30",
}


def _claims(**overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "sub": "user-1",
        "iss": ISSUER,
        "client_id": CLIENT,
        "token_use": "access",
        "exp": NOW + 600,
        "cognito:groups": "[CCGAdmin]",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def _event(claims: Mapping[str, object], method="GET", path="/policy", headers=None, body=None):
    event: dict[str, object] = {
        "requestContext": {
            "http": {"method": method},
            "authorizer": {"jwt": {"claims": dict(claims)}},
        },
        "rawPath": path,
        "headers": headers or {},
    }
    if body is not None:
        event["body"] = body
    return event


def _service() -> ComplianceApi:
    audit = RecordingAuditSink()
    policy = PolicyActivationService(InMemoryPolicyControlPlane(), audit)
    return ComplianceApi(InMemoryCedarGateway(audit), policy, InMemoryFindingRepository())


def _status(event, env=ENV, clock=lambda: NOW) -> int:
    config = AuthConfig.from_env(env)
    resolver = ClaimsPrincipalResolver(config, clock)
    return ApiHttpAdapter(_service(), resolver).handle(event)["statusCode"]


def test_valid_claims_are_accepted_for_reads_and_expose_attributes() -> None:
    assert _status(_event(_claims())) == 200
    principal = ClaimsPrincipalResolver(AuthConfig.from_env(ENV), lambda: NOW)(_event(_claims()))
    assert principal.authenticated and principal.roles == {"CCGAdmin"}
    assert dict(principal.attributes)["issuer"] == ISSUER


def test_id_token_uses_aud_claim() -> None:
    env = {**ENV, ENV_TOKEN_USE: "id"}
    ok = _claims(token_use="id", aud=CLIENT, client_id=None)
    assert _status(_event(ok), env) == 200
    # client_id is not accepted in place of aud for id tokens
    assert _status(_event(_claims(token_use="id")), env) == 403


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.example/pool-1"},
        {"client_id": "other-client"},
        {"client_id": None, "aud": CLIENT},  # aud where client_id is required
        {"token_use": "id"},
        {"token_use": None},
        {"exp": NOW - 31},  # expired beyond skew
        {"exp": None},
        {"exp": "soon"},
        {"nbf": NOW + 31},  # not yet valid beyond skew
        {"nbf": "later"},
        {"cognito:groups": None},
        {"cognito:groups": "[]"},
        {"cognito:groups": "[SomeOtherGroup]"},
        {"sub": None},
    ],
    ids=lambda o: ",".join(f"{k}={v}" for k, v in o.items()),
)
def test_bad_claims_are_denied_with_generic_403(overrides) -> None:
    resolver = ClaimsPrincipalResolver(AuthConfig.from_env(ENV), lambda: NOW)
    response = ApiHttpAdapter(_service(), resolver).handle(_event(_claims(**overrides)))
    assert response["statusCode"] == 403
    assert json.loads(response["body"]) == {"error": "forbidden"}


def test_wrong_aud_for_id_token_is_denied() -> None:
    env = {**ENV, ENV_TOKEN_USE: "id"}
    claims = _claims(token_use="id", aud="other", client_id=None)
    assert _status(_event(claims), env) == 403


def test_claims_within_skew_are_accepted() -> None:
    assert _status(_event(_claims(exp=NOW - 29, nbf=NOW + 29))) == 200


def test_no_authorizer_context_is_denied() -> None:
    assert _status({"rawPath": "/policy", "requestContext": {"http": {"method": "GET"}}}) == 403


@pytest.mark.parametrize(
    "bad_env",
    [
        {},
        {**ENV, ENV_ISSUER: ""},
        {**ENV, ENV_CLIENT_ID: ""},
        {**ENV, ENV_TOKEN_USE: ""},
        {**ENV, ENV_TOKEN_USE: "refresh"},
        {**ENV, ENV_CLOCK_SKEW: ""},
        {**ENV, ENV_CLOCK_SKEW: "9999"},
        {**ENV, ENV_CLOCK_SKEW: "-1"},
    ],
)
def test_missing_or_invalid_config_raises_and_handler_denies(bad_env) -> None:
    with pytest.raises(AuthConfigError):
        AuthConfig.from_env(bad_env)
    response = api_handler.handle_event(_event(_claims()), _service(), bad_env)
    assert response["statusCode"] == 403


def test_handler_with_valid_config_serves_request() -> None:
    assert api_handler.handle_event(_event(_claims()), _service(), ENV)["statusCode"] == 200


def _activation_event(headers, body=None):
    body = body if body is not None else json.dumps(
        {"requested_version": "v1", "expected_generation": 0, "reason": "t", "activate": False}
    )
    return _event(_claims(), "POST", "/policy/activation", headers, body)


def test_missing_csrf_header_is_denied() -> None:
    headers = {"content-type": "application/json"}
    response = api_handler.handle_event(_activation_event(headers), _service(), ENV)
    assert response["statusCode"] == 403
    assert json.loads(response["body"]) == {"error": "forbidden"}


def test_malformed_csrf_header_is_denied() -> None:
    headers = {**STATE_CHANGING_HEADERS, "x-ccg-request-id": "bad id\n"}
    assert api_handler.handle_event(_activation_event(headers), _service(), ENV)["statusCode"] == 403


@pytest.mark.parametrize("content_type", [None, "text/plain", "application/x-www-form-urlencoded"])
def test_non_json_content_type_is_rejected(content_type) -> None:
    headers = {"x-ccg-request-id": "req-1"}
    if content_type:
        headers["content-type"] = content_type
    response = api_handler.handle_event(_activation_event(headers), _service(), ENV)
    assert response["statusCode"] == 400
    assert json.loads(response["body"]) == {"error": "invalid request"}


def test_json_content_type_with_charset_and_valid_header_is_accepted() -> None:
    headers = {"Content-Type": "application/json; charset=utf-8", "X-CCG-Request-Id": "req-1"}
    response = api_handler.handle_event(_activation_event(headers), _service(), ENV)
    assert response["statusCode"] == 200


def test_unwired_lambda_handler_still_returns_503_without_data() -> None:
    assert api_handler.lambda_handler({"rawPath": "/findings"})["statusCode"] == 503
