"""Test-only authentication doubles (issue #80).

Lives under ``tests/`` so it can never be packaged into the Lambda zip.
"""

from __future__ import annotations

from collections.abc import Mapping

from ccg.auth import InvalidTokenError, TokenVerifier

#: Headers every state-changing request must carry (CSRF / content-type gate).
STATE_CHANGING_HEADERS: Mapping[str, str] = {
    "content-type": "application/json",
    "x-ccg-request-id": "req-test-1",
}


class FakeTokenVerifier(TokenVerifier):
    """Deterministic token verifier for tests (no crypto, no network).

    Seeded with a mapping of opaque token strings to the claims a real Cognito
    verifier would return after validating the signature and standard claims.
    An unknown token raises :class:`InvalidTokenError`, exactly as an invalid
    signature or expired token would in production.
    """

    def __init__(self, tokens: Mapping[str, Mapping[str, object]] | None = None) -> None:
        self._tokens: dict[str, Mapping[str, object]] = dict(tokens or {})

    def add(self, token: str, claims: Mapping[str, object]) -> None:
        self._tokens[token] = dict(claims)

    def verify(self, token: str) -> Mapping[str, object]:
        try:
            return self._tokens[token]
        except KeyError as exc:
            raise InvalidTokenError("token is unknown, expired, or has an invalid signature") from exc
