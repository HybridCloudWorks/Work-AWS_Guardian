"""Cognito JWT authentication seam for the API control plane.

The API service (``api.ComplianceApi``) is framework-neutral and authorizes on
an :class:`~ccg.api.AuthenticatedPrincipal`. This module provides the seam that
turns an inbound bearer token into that principal, mapping verified Cognito
claims (``sub`` -> actor, ``cognito:groups`` -> roles) onto it.

Trust boundary / seam design
-----------------------------
Token verification is injected via the :class:`TokenVerifier` protocol so no
live JWKS fetch or key material is hardcoded here. There are two intended
implementations:

* **Production** (not in this file — it is a gate-0.2/live-AWS concern): a
  verifier that validates the **RS256 signature** of the JWT against the Cognito
  User Pool **JWKS** (``https://cognito-idp.<region>.amazonaws.com/<poolId>/.well-known/jwks.json``),
  and checks the standard claims — ``iss`` (matches the pool), ``aud``/``client_id``
  (matches the app client), ``token_use`` (``id`` or ``access`` as required),
  and ``exp``/``nbf`` (not expired, not stale). Any failure raises
  :class:`InvalidTokenError`. No boto3 or network call lives in this module.

* **Tests** (``tests/fakes_auth.py``, never packaged): a deterministic verifier
  seeded with known tokens -> claims, so authorization tests need no crypto or
  network.

Handler-side claim re-assertion
-------------------------------
Behind API Gateway's HTTP API JWT authorizer (which verifies the signature),
:class:`ClaimsPrincipalResolver` re-asserts the claims found in
``requestContext.authorizer.jwt.claims`` against :class:`AuthConfig`. The config
comes from environment variables with no permissive defaults: any missing or
invalid setting makes every request unauthenticated.

Fail-closed posture
--------------------
A missing/malformed ``Authorization`` header, an unverifiable token, or claims
that cannot be mapped to a non-empty actor all resolve to an *unauthenticated*
principal (``authenticated=False``) rather than raising at the HTTP boundary.
The service then rejects it with :class:`~ccg.api.UnauthorizedError`. This keeps
the HTTP adapter uniform (a 403 for every auth failure) and never fails open.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import re
import time
from typing import Protocol

from .api import AuthenticatedPrincipal

ENV_ISSUER = "CCG_AUTH_ISSUER"
ENV_CLIENT_ID = "CCG_AUTH_CLIENT_ID"
ENV_TOKEN_USE = "CCG_AUTH_TOKEN_USE"
ENV_CLOCK_SKEW = "CCG_AUTH_CLOCK_SKEW_SECONDS"
#: Upper bound on the accepted clock skew; larger configured values are invalid.
MAX_CLOCK_SKEW_SECONDS = 120

#: Cognito group -> CCG role mapping. Groups the API does not recognise are
#: ignored (least privilege: an unknown group grants nothing).
_GROUP_TO_ROLE: Mapping[str, str] = {
    "CCGAdmin": "CCGAdmin",
    "CCGRemediator": "CCGRemediator",
    "CCGViewer": "CCGViewer",
}


class InvalidTokenError(Exception):
    """Raised by a :class:`TokenVerifier` when a token cannot be trusted."""


class TokenVerifier(Protocol):
    """Verifies a bearer token and returns its trusted claims.

    A production implementation validates the RS256 signature against the
    Cognito JWKS and checks ``iss``/``aud``/``token_use``/``exp``. On any
    failure it MUST raise :class:`InvalidTokenError` rather than returning
    partial or unverified claims.
    """

    def verify(self, token: str) -> Mapping[str, object]:
        ...


class PrincipalResolver:
    """Resolves an API Gateway event to an :class:`AuthenticatedPrincipal`.

    Extracts the bearer token from the ``Authorization`` header, delegates
    verification to the injected :class:`TokenVerifier`, and maps the verified
    claims onto a principal. Any failure yields an unauthenticated principal so
    the service fails closed.
    """

    def __init__(self, verifier: TokenVerifier) -> None:
        self._verifier = verifier

    def resolve(self, event: Mapping[str, object]) -> AuthenticatedPrincipal:
        token = self._bearer_token(event)
        if token is None:
            return _unauthenticated()
        try:
            claims = self._verifier.verify(token)
        except InvalidTokenError:
            return _unauthenticated()
        return self._principal_from_claims(claims)

    # callable form so it can be passed where a resolver callable is expected
    def __call__(self, event: Mapping[str, object]) -> AuthenticatedPrincipal:
        return self.resolve(event)

    @staticmethod
    def _bearer_token(event: Mapping[str, object]) -> str | None:
        headers = event.get("headers")
        if not isinstance(headers, Mapping):
            return None
        raw = headers.get("authorization") or headers.get("Authorization")
        if not isinstance(raw, str) or not raw.strip():
            return None
        value = raw.strip()
        if value.lower().startswith("bearer "):
            value = value[len("bearer ") :].strip()
        return value or None

    @staticmethod
    def _principal_from_claims(claims: Mapping[str, object]) -> AuthenticatedPrincipal:
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            return _unauthenticated()
        roles = _roles_from_groups(claims.get("cognito:groups"))
        return AuthenticatedPrincipal(
            actor=subject.strip(),
            roles=frozenset(roles),
            authenticated=True,
        )


class AuthConfigError(Exception):
    """Authentication configuration is missing or invalid (fail closed)."""


@dataclass(frozen=True, slots=True)
class AuthConfig:
    issuer: str
    client_id: str
    token_use: str  # "id" or "access"
    clock_skew_seconds: int

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "AuthConfig":
        """Build from environment variables; no defaults for issuer/client/use."""
        issuer = (env.get(ENV_ISSUER) or "").strip()
        client_id = (env.get(ENV_CLIENT_ID) or "").strip()
        token_use = (env.get(ENV_TOKEN_USE) or "").strip()
        raw_skew = (env.get(ENV_CLOCK_SKEW) or "").strip()
        if not issuer or not client_id:
            raise AuthConfigError("issuer and client id must be configured")
        if token_use not in {"id", "access"}:
            raise AuthConfigError("token use must be configured as id or access")
        if not raw_skew.isdigit() or not 0 <= int(raw_skew) <= MAX_CLOCK_SKEW_SECONDS:
            raise AuthConfigError("clock skew must be configured within the allowed bound")
        return cls(issuer, client_id, token_use, int(raw_skew))


class ClaimsPrincipalResolver:
    """Resolve a principal from authorizer-verified JWT claims, re-asserting them.

    ``config`` may be ``None`` (configuration missing/invalid): every request
    then resolves to an unauthenticated principal.
    """

    def __init__(
        self,
        config: AuthConfig | None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._clock = clock

    def __call__(self, event: Mapping[str, object]) -> AuthenticatedPrincipal:
        return self.resolve(event)

    def resolve(self, event: Mapping[str, object]) -> AuthenticatedPrincipal:
        config = self._config
        claims = self._claims(event)
        if config is None or claims is None or not self._claims_valid(config, claims):
            return _unauthenticated()
        subject = claims.get("sub")
        roles = _roles_from_groups(claims.get("cognito:groups"))
        # At least one CCG group is required for every route, reads included.
        if not isinstance(subject, str) or not subject.strip() or not roles:
            return _unauthenticated()
        return AuthenticatedPrincipal(
            actor=subject.strip(),
            roles=frozenset(roles),
            authenticated=True,
            attributes=(
                ("client_id", config.client_id),
                ("issuer", config.issuer),
                ("token_use", config.token_use),
            ),
        )

    @staticmethod
    def _claims(event: Mapping[str, object]) -> Mapping[str, object] | None:
        node: object = event
        for key in ("requestContext", "authorizer", "jwt", "claims"):
            if not isinstance(node, Mapping):
                return None
            node = node.get(key)
        return node if isinstance(node, Mapping) else None

    def _claims_valid(self, config: AuthConfig, claims: Mapping[str, object]) -> bool:
        if claims.get("iss") != config.issuer:
            return False
        if claims.get("token_use") != config.token_use:
            return False
        # ID tokens carry the client in ``aud``; access tokens in ``client_id``.
        client_claim = "aud" if config.token_use == "id" else "client_id"
        if claims.get(client_claim) != config.client_id:
            return False
        now = self._clock()
        skew = config.clock_skew_seconds
        exp = _numeric_date(claims.get("exp"))
        if exp is None or exp + skew <= now:
            return False
        if "nbf" in claims:
            nbf = _numeric_date(claims.get("nbf"))
            if nbf is None or nbf - skew > now:
                return False
        return True


def _numeric_date(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and re.fullmatch(r"\d{1,12}(\.\d+)?", value):
        return float(value)  # API Gateway stringifies numeric claims
    return None


def _roles_from_groups(groups: object) -> set[str]:
    if isinstance(groups, str):
        # HTTP API stringifies list claims as "[a b]".
        raw_groups: list[str] = [g for g in re.split(r"[\s,\[\]]+", groups) if g]
    elif isinstance(groups, (list, tuple)):
        raw_groups = [str(group) for group in groups]
    else:
        raw_groups = []
    return {_GROUP_TO_ROLE[group] for group in raw_groups if group in _GROUP_TO_ROLE}


def _unauthenticated() -> AuthenticatedPrincipal:
    # A placeholder actor keeps the contract's non-empty invariant; the
    # ``authenticated=False`` flag is what the service rejects on.
    return AuthenticatedPrincipal(actor="anonymous", roles=frozenset(), authenticated=False)
