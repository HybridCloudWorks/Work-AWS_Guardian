"""Small HTTP/Lambda-neutral adapter for the typed compliance API.

A deployment adapter can pass API Gateway events into this class. It does not
contain AWS clients or local authorization decisions for remediation.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import re
from uuid import uuid4

from .api import AuthenticatedPrincipal, ComplianceApi, UnauthorizedError
from .audit import AuditWriteError
from .auth import PrincipalResolver, TokenVerifier
from .contracts import PolicyActivationRequest, RemediationCommand
from .gateway_core import AmbiguousDecisionError

#: Accepted shape for ``request_id`` and ``x-correlation-id``: 1-128 characters
#: from ``A-Za-z0-9._:-``. Anything else (control characters, whitespace, other
#: punctuation, over-length values) is rejected with a 400 so untrusted ids never
#: reach logs or audit records. Matched with ``fullmatch`` (no trailing newline).
_ID_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,128}")


class _InvalidContentTypeError(Exception):
    """State-changing request without an ``application/json`` content type."""


class ApiHttpAdapter:
    def __init__(
        self,
        service: ComplianceApi,
        principal_resolver: Callable[[Mapping[str, object]], AuthenticatedPrincipal],
    ) -> None:
        self._service = service
        self._principal_resolver = principal_resolver

    @classmethod
    def with_cognito_auth(
        cls,
        service: ComplianceApi,
        verifier: TokenVerifier,
    ) -> "ApiHttpAdapter":
        """Build an adapter whose principal is resolved from a Cognito JWT.

        The ``verifier`` validates the bearer token (RS256 signature against the
        Cognito JWKS plus ``iss``/``aud``/``exp`` in production). A failed or
        missing token resolves to an unauthenticated principal, which the
        service rejects — the adapter fails closed with a 403.
        """
        return cls(service, PrincipalResolver(verifier))

    def handle(self, event: Mapping[str, object]) -> dict[str, object]:
        correlation_id: str | None = None
        try:
            principal = self._principal_resolver(event)
            # Authenticate before parsing any body or header-derived ids so an
            # unauthenticated caller gets 403, never a 400 that leaks parsing
            # behaviour.
            if not principal.authenticated:
                raise UnauthorizedError("authentication is required")
            correlation_id = self._correlation_id(event)
            method, path = self._method_and_path(event)
            if method not in {"GET", "HEAD", "OPTIONS"}:
                self._require_state_changing_headers(event)
            if method == "GET" and path == "/policy":
                return self._response(200, self._service.get_policy_state(principal).to_record())
            if method == "GET" and path == "/findings":
                findings = [finding.to_record() for finding in self._service.get_findings(principal)]
                return self._response(200, {"findings": findings})
            if method == "GET" and path == "/decisions":
                query = self._query(event)
                finding_id = query.get("finding_id")
                request_id = query.get("request_id")
                if request_id:
                    self._validated_id(request_id, "request_id")
                evidence = self._service.get_decision_evidence(
                    principal,
                    finding_id=str(finding_id) if finding_id else None,
                    request_id=str(request_id) if request_id else None,
                )
                return self._response(
                    200, {"decisions": [record.to_record() for record in evidence]}
                )
            if method == "POST" and path == "/policy/activation":
                body = self._body(event)
                request = PolicyActivationRequest(
                    request_id=self._request_id(body),
                    correlation_id=correlation_id,
                    actor=principal.actor,
                    requested_version=str(body["requested_version"]),
                    expected_generation=self._strict_int(body["expected_generation"]),
                    reason=str(body["reason"]),
                    activate=self._strict_bool(body["activate"]),
                )
                return self._response(200, self._service.change_policy_state(principal, request).to_record())
            if method == "POST" and path == "/remediation":
                body = self._body(event)
                parameters = body.get("parameters", {})
                if not isinstance(parameters, Mapping):
                    raise ValueError("parameters must be an object")
                command = RemediationCommand(
                    request_id=self._request_id(body),
                    correlation_id=correlation_id,
                    actor=principal.actor,
                    finding_id=str(body["finding_id"]),
                    tool=str(body["tool"]),
                    parameters=dict(parameters),
                    idempotency_key=str(body["idempotency_key"]),
                    expected_finding_version=self._strict_int(body["expected_finding_version"]),
                )
                result = self._service.request_remediation(principal, command)
                return self._response(200, result.to_record())
            return self._response(404, {"error": "not found"})
        except _InvalidContentTypeError:
            return self._response(400, {"error": "invalid request"})
        except UnauthorizedError:
            # Generic body: never name the missing role or the failed check.
            return self._response(403, {"error": "forbidden"})
        except (AuditWriteError, AmbiguousDecisionError):
            # Fail closed without detail; the correlation id lets operators find
            # the server-side record.
            return self._response(
                500,
                {"error": "internal error", "correlation_id": correlation_id or str(uuid4())},
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            return self._response(400, {"error": f"invalid request: {type(exc).__name__}"})

    @staticmethod
    def _header(event: Mapping[str, object], wanted: str) -> object:
        headers = event.get("headers")
        if isinstance(headers, Mapping):
            for name, value in headers.items():
                if isinstance(name, str) and name.casefold() == wanted:
                    return value
        return None

    @classmethod
    def _require_state_changing_headers(cls, event: Mapping[str, object]) -> None:
        """CSRF and content-type gate for every non-read request.

        A missing or malformed ``X-CCG-Request-Id`` is a 403 (a cross-site form
        post cannot set custom headers); a non-JSON content type is a 400.
        Bodies stay generic so nothing about the check is disclosed.
        """
        request_id = cls._header(event, "x-ccg-request-id")
        if not isinstance(request_id, str) or _ID_PATTERN.fullmatch(request_id) is None:
            raise UnauthorizedError("missing or invalid request id header")
        content_type = cls._header(event, "content-type")
        media_type = str(content_type).split(";", 1)[0].strip().casefold() if content_type else ""
        if media_type != "application/json":
            raise _InvalidContentTypeError("content type must be application/json")

    @staticmethod
    def _method_and_path(event: Mapping[str, object]) -> tuple[str, str]:
        """Accept REST (``httpMethod``/``path``) and HTTP API v2 events."""
        request_context = event.get("requestContext")
        http_ctx = request_context.get("http") if isinstance(request_context, Mapping) else None
        v2 = http_ctx if isinstance(http_ctx, Mapping) else {}
        method = event.get("httpMethod") or v2.get("method") or ""
        path = event.get("path") or event.get("rawPath") or ""
        return str(method).upper(), str(path)

    @staticmethod
    def _validated_id(value: object, name: str) -> str:
        if not isinstance(value, str) or _ID_PATTERN.fullmatch(value) is None:
            raise ValueError(f"{name} must match [A-Za-z0-9._:-]{{1,128}}")
        return value

    @classmethod
    def _request_id(cls, body: Mapping[str, object]) -> str:
        if "request_id" not in body:
            return str(uuid4())
        return cls._validated_id(body["request_id"], "request_id")

    @staticmethod
    def _body(event: Mapping[str, object]) -> dict[str, object]:
        raw_body = event.get("body", {})
        if isinstance(raw_body, str):
            parsed = json.loads(raw_body)
        else:
            parsed = raw_body
        if not isinstance(parsed, dict):
            raise ValueError("body must be an object")
        return parsed

    @staticmethod
    def _query(event: Mapping[str, object]) -> Mapping[str, object]:
        params = event.get("queryStringParameters") or {}
        if not isinstance(params, Mapping):
            raise ValueError("queryStringParameters must be an object")
        return params

    @staticmethod
    def _correlation_id(event: Mapping[str, object]) -> str:
        headers = event.get("headers", {})
        if isinstance(headers, Mapping):
            for name, value in headers.items():
                if isinstance(name, str) and name.casefold() == "x-correlation-id" and value:
                    return ApiHttpAdapter._validated_id(value, "x-correlation-id")
        return str(uuid4())

    @staticmethod
    def _response(status_code: int, body: Mapping[str, object]) -> dict[str, object]:
        return {
            "statusCode": status_code,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(body, sort_keys=True, separators=(",", ":")),
        }

    @staticmethod
    def _strict_bool(value: object) -> bool:
        if not isinstance(value, bool):
            raise ValueError("boolean value required")
        return value

    @staticmethod
    def _strict_int(value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("integer value required")
        return value
