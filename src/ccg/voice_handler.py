"""AWS Lambda entrypoint for the read-only Nova Sonic voice adapter.

Invoked by the console (modules/voice-adapter), OFF by default (CCG-REQ-032).
Provides read-only finding summaries only; exposes no mutation tool and cannot
reach the Gateway mutation surface. Raw audio is not retained.

Consent comes only from the authenticated session claims
(``requestContext.authorizer.jwt.claims``), never from the request body. The
response never echoes environment values or the request path.

SCOPE NOTE (gate-0.3): the live Nova Sonic bidirectional stream + browser
transport are wired here once the model/region/quota contract is verified.
Until then the handler returns a disabled/unavailable response.
"""

from __future__ import annotations

import json

from .voice import session_grants_voice_consent


def session_claims_from_event(event: object) -> dict:
    """Return the verified JWT claims from an HTTP API event, or ``{}``."""
    try:
        claims = event["requestContext"]["authorizer"]["jwt"]["claims"]  # type: ignore[index]
    except (KeyError, TypeError):
        return {}
    return dict(claims) if isinstance(claims, dict) else {}


def lambda_handler(event=None, context=None) -> dict:
    """Return a safe fixed response until gate-0.3 wires Nova Sonic."""
    if not session_grants_voice_consent(session_claims_from_event(event)):
        status, detail = "voice_disabled", "Voice requires explicit session consent."
    else:
        status, detail = "voice_unavailable", "Voice adapter deployed but off."
    return {
        "statusCode": 503,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"status": status, "detail": detail}),
    }
