"""AWS Lambda entrypoint for the read/control-plane API.

Invoked by API Gateway (modules/console-api). Wraps :class:`ccg.api.ComplianceApi`.
The API performs NO local authorization of mutations and cannot invoke tool
Lambdas directly — remediation is delegated to the AgentCore Gateway port, and
activation goes through the audited control plane.

SCOPE NOTE (gate-0.2): the live DynamoDB finding resolver, the AgentCore Gateway
transport, and the policy control-plane transport are injected here once their
contracts are captured. Until then the handler returns a structured
"not yet wired" response rather than fabricating AWS behavior.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from typing import Any

from .api import ComplianceApi
from .auth import AuthConfig, AuthConfigError, ClaimsPrincipalResolver
from .http import ApiHttpAdapter


def _build_service() -> ComplianceApi | None:
    """Return the live service once its transports are wired (gate-0.2).

    ``None`` means not wired yet; the handler then answers 503 and exposes no
    data and performs no mutation.
    """
    return None


def handle_event(event: Mapping[str, Any], service: ComplianceApi, env: Mapping[str, str]) -> dict:
    """Authenticate and route one API Gateway event through the HTTP adapter.

    Claims are re-asserted from ``requestContext.authorizer.jwt.claims`` against
    configuration read from ``env``. Missing or invalid configuration denies
    every request (403 from the adapter).
    """
    try:
        config: AuthConfig | None = AuthConfig.from_env(env)
    except AuthConfigError:
        config = None
    adapter = ApiHttpAdapter(service, ClaimsPrincipalResolver(config))
    return adapter.handle(event)


def lambda_handler(event=None, context=None) -> dict:
    event = event or {}
    service = _build_service()
    if service is None:
        path = event.get("rawPath") or event.get("path") or "/"
        return {
            "statusCode": 503,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(
                {
                    "status": "not_yet_wired",
                    "detail": "API Lambda deployed; live transports connected at gate-0.2.",
                    "path": path,
                    "user_pool": os.environ.get("USER_POOL_ID", ""),
                }
            ),
        }
    return handle_event(event, service, os.environ)