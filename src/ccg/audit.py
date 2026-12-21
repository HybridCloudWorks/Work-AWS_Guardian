"""Structured, redacted audit sinks."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import re
from typing import TextIO, cast

from .contracts import AuditEvent, JsonValue
from .observability import Metric, MetricSink, NullMetricSink
from .ports import AuditSink

_SENSITIVE_KEY_PARTS = (
    "password",
    "secret",
    "token",
    "authorization",
    "credential",
    "privatekey",
    "cookie",
    "audio",
    "transcript",
    "apikey",
    "passwd",
    "pwd",
    "bearer",
    "signature",
    "sessionid",
    "connectionstring",
)

# Note (M7): "accesskey" is deliberately absent from the parts above. An
# ``AccessKeyId`` is a non-secret identifier operators legitimately need in
# evidence, so it is preserved; its secret counterparts (``SecretAccessKey``,
# session tokens) still redact via the "secret"/"token" parts.


def _redact(value: JsonValue, key: str | None = None) -> JsonValue:
    if key is not None:
        normalized_key = "".join(character for character in key.casefold() if character.isalnum())
        if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
            return "[REDACTED]"
        # M7 + 8.4: a value stored under an ``AccessKeyId`` key is a non-secret
        # identifier, so the value-level AKIA pattern must not mask it either.
        # The same pattern still masks key IDs that appear in free text.
        if normalized_key == "accesskeyid" and type(value) is str:
            return value
    # Contract details are frozen (mappingproxy / tuple), so match the abstract
    # types; otherwise secrets nested in frozen containers would escape.
    if isinstance(value, Mapping):
        return {item_key: _redact(item, item_key) for item_key, item in value.items()}
    # List elements recurse with the parent key as context, so a list of scalars
    # under a sensitive key redacts element-wise and dicts inside lists still
    # apply their own key rules (M7).
    if isinstance(value, (list, tuple)):
        return [_redact(item, key) for item in value]
    # Value-level pass: secret-shaped substrings inside otherwise innocuous
    # string values (including strings nested in lists/dicts) are masked too, so
    # every sink that calls ``redact_details`` benefits (CCG-REQ-028/035).
    # Exact ``str`` only: str-valued enums (e.g. enforcement modes) keep identity.
    if type(value) is str:
        return redact_text(value)
    return value


def redact_details(details: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Redact sensitive keys and secret-shaped string values in event details.

    Key-based redaction masks whole values under sensitive keys; value-level
    redaction (:func:`redact_text`) then masks secret-shaped substrings in every
    remaining string. Public for reuse.
    """
    return cast(dict[str, JsonValue], _redact(details))


# Patterns for secret-shaped tokens embedded in otherwise free-form text. The
# key-based ``redact_details`` cannot see these because free text has no key, so
# a value-level pass is needed for any text that is handed to a downstream
# consumer such as the voice briefing (CCG-REQ-035).
_SECRET_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    # AWS access key IDs: AKIA/ASIA/AGPA/AIDA/AROA... followed by 16 base32 chars.
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    # AWS secret access keys: 40-char base64-ish run.
    re.compile(r"\b[A-Za-z0-9/+]{40}\b"),
    # Bearer / generic credential assignments: token=..., secret: ..., bearer x,
    # "password is hunter2", "Authorization: Bearer opaque123". The joiner is
    # ``:``/``=``, the word "is", or whitespace; an optional ``Bearer`` scheme
    # word after the joiner is consumed so the token value itself is masked.
    re.compile(
        r"(?i)\b(?:authorization|bearer|token|secret|password|passwd|pwd|api[_-]?key)\b"
        r"(?:\s*[:=]\s*|\s+is\s+|\s+)(?:bearer\s+)?\S+"
    ),
    # PEM private-key blocks (header through matching END footer).
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    # JWT-shaped tokens: three dot-separated base64url segments.
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
)

_REDACTED_TEXT = "[REDACTED]"


def redact_text(text: str) -> str:
    """Mask secret-shaped substrings in free-form text.

    Complements :func:`redact_details` (which is key-based) for content that
    travels as a plain string with no surrounding key, such as the voice
    briefing passed to the Nova Sonic transport and the summary it returns.
    Raw audio never reaches this function: the voice adapter never retains or
    forwards audio frames (CCG-REQ-035).
    """
    redacted = text
    for pattern in _SECRET_TEXT_PATTERNS:
        redacted = pattern.sub(_REDACTED_TEXT, redacted)
    return redacted


class JsonLineAuditSink(AuditSink):
    """Writes one redacted JSON object per line to a configured sink."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def record(self, event: AuditEvent) -> None:
        redacted_details = redact_details(dict(event.details))
        self._stream.write(replace(event, details=redacted_details).to_json())
        self._stream.write("\n")
        self._stream.flush()


class AuditWriteError(RuntimeError):
    """Raised when an audit event could not be durably recorded.

    Decision and audit evidence must never be silently discarded (design §7).
    The caller (Gateway/tool/control-plane) treats this as fail-closed: a
    mutation must not be reported as successful if its evidence was lost.
    """


class FailClosedAuditSink(AuditSink):
    """Wraps a sink so a storage failure surfaces instead of being swallowed.

    On failure the event is buffered in `dead_letter` for operator inspection
    and an `AuditWriteError` is raised. This models the requirement that a
    mutation cannot proceed without its decision/audit path (CCG-REQ-005,
    design failure behavior). It does not retry; retry/backoff belongs to the
    durable transport implementation added at gate 0.2.
    """

    def __init__(self, inner: AuditSink, metrics: MetricSink | None = None) -> None:
        self._inner = inner
        self._metrics = metrics or NullMetricSink()
        self.dead_letter: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        try:
            self._inner.record(event)
        except Exception as exc:  # noqa: BLE001 - reclassify as a fail-closed audit error.
            self.dead_letter.append(event)
            # The event_type is a stable, low-cardinality label (no secret/ARN).
            self._metrics.increment(
                Metric.AUDIT_WRITE_FAILURE, dimensions={"event_type": event.event_type}
            )
            raise AuditWriteError(
                f"failed to record audit event '{event.event_type}' ({event.event_id})"
            ) from exc


class MultiplexAuditSink(AuditSink):
    """Fans one event out to several sinks (e.g. current-state log + S3 audit).

    Writes are attempted for every sink; if any sink fails the others still
    receive the event and a single `AuditWriteError` is raised afterward so the
    failure is never masked.
    """

    def __init__(self, *sinks: AuditSink) -> None:
        if not sinks:
            raise ValueError("at least one sink is required")
        self._sinks = sinks

    def record(self, event: AuditEvent) -> None:
        failures: list[str] = []
        for sink in self._sinks:
            try:
                sink.record(event)
            except Exception as exc:  # noqa: BLE001 - collect and re-raise below.
                failures.append(type(exc).__name__)
        if failures:
            raise AuditWriteError(
                f"audit fan-out failed for {len(failures)} of {len(self._sinks)} sinks: {failures}"
            )
