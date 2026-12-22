"""Production-neutral in-memory port implementations that ship in the Lambda zip.

These hold state only in process memory and make no authorization decisions.
They are what the packaged handlers (for example ``discovery_handler``) use
until the live DynamoDB/S3 adapters are wired (gate-0.2).

Cedar/Gateway test doubles (``InMemoryCedarGateway``) and anything that could
be mistaken for an authorizer MUST NOT live here; they stay in ``ccg.testing``,
which the package build excludes. ``ccg.testing`` re-exports these classes so
existing test imports keep working.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import threading

from .contracts import AuditEvent, Finding, TargetRef, ToolOutcome, ToolResult
from .ports import (
    AuditSink,
    DiscoveryRunRecord,
    FindingRepository,
    ReservationLostError,
    ReserveKind,
    ReserveOutcome,
)

__all__ = [
    "DEFAULT_IDEMPOTENCY_STUCK_AFTER",
    "DEFAULT_IDEMPOTENCY_TTL",
    "InMemoryDiscoveryRunStore",
    "InMemoryFindingRepository",
    "InMemoryIdempotencyStore",
    "InMemoryPolicyGenerationStore",
    "InMemoryToolOutcomeLedger",
    "RecordingAuditSink",
]

#: How long a completed (or reserved) idempotency record is retained.
DEFAULT_IDEMPOTENCY_TTL = timedelta(hours=24)
#: An IN_PROGRESS reservation older than this is treated as stuck (never taken over).
DEFAULT_IDEMPOTENCY_STUCK_AFTER = timedelta(minutes=5)


class RecordingAuditSink(AuditSink):
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)


class InMemoryFindingRepository(FindingRepository):
    def __init__(self) -> None:
        self.findings: dict[str, Finding] = {}

    def get(self, finding_id: str) -> Finding | None:
        return self.findings.get(finding_id)

    def upsert(self, finding: Finding) -> None:
        self.findings[finding.finding_id] = finding

    def resolve_finding(self, finding_id: str) -> Finding | None:
        return self.findings.get(finding_id)

    def resolve_target(self, finding_id: str) -> TargetRef | None:
        finding = self.resolve_finding(finding_id)
        return finding.target if finding is not None else None

    def list_findings(self) -> list[Finding]:
        return list(self.findings.values())


@dataclass(frozen=True, slots=True)
class _IdempotencyEntry:
    digest: str
    reservation_id: str
    completed: bool
    reserved_at: datetime
    expires_at: datetime
    result: ToolResult | None = None


class InMemoryIdempotencyStore:
    """Thread-safe, process-local idempotency store with conditional reserve.

    Semantics match the DynamoDB adapter: ``reserve`` is atomic, records carry a
    TTL, and a stale IN_PROGRESS reservation is reported as STUCK rather than
    taken over (the earlier attempt may already have mutated).
    """

    def __init__(
        self,
        *,
        ttl: timedelta = DEFAULT_IDEMPOTENCY_TTL,
        stuck_after: timedelta = DEFAULT_IDEMPOTENCY_STUCK_AFTER,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if ttl <= timedelta(0) or stuck_after <= timedelta(0):
            raise ValueError("ttl and stuck_after must be positive")
        self._ttl = ttl
        self._stuck_after = stuck_after
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._entries: dict[str, _IdempotencyEntry] = {}

    def reserve(self, scoped_key: str, digest: str, reservation_id: str) -> ReserveOutcome:
        with self._lock:
            now = self._clock()
            entry = self._entries.get(scoped_key)
            if entry is not None and entry.expires_at <= now:
                del self._entries[scoped_key]
                entry = None
            if entry is None:
                self._entries[scoped_key] = _IdempotencyEntry(
                    digest=digest,
                    reservation_id=reservation_id,
                    completed=False,
                    reserved_at=now,
                    expires_at=now + self._ttl,
                )
                return ReserveOutcome(ReserveKind.RESERVED)
            if entry.digest != digest:
                return ReserveOutcome(ReserveKind.CONFLICT)
            if entry.completed:
                return ReserveOutcome(ReserveKind.REPLAY, entry.result)
            if now - entry.reserved_at > self._stuck_after:
                return ReserveOutcome(ReserveKind.STUCK)
            return ReserveOutcome(ReserveKind.IN_PROGRESS)

    def complete(self, scoped_key: str, reservation_id: str, result: ToolResult) -> None:
        with self._lock:
            entry = self._entries.get(scoped_key)
            if entry is None or entry.completed or entry.reservation_id != reservation_id:
                raise ReservationLostError("idempotency reservation is not owned by this caller")
            self._entries[scoped_key] = replace(
                entry, completed=True, result=result, expires_at=self._clock() + self._ttl
            )

    def release(self, scoped_key: str, reservation_id: str) -> None:
        with self._lock:
            entry = self._entries.get(scoped_key)
            if entry is None or entry.completed or entry.reservation_id != reservation_id:
                raise ReservationLostError("idempotency reservation is not owned by this caller")
            del self._entries[scoped_key]


class InMemoryPolicyGenerationStore:
    """Process-local policy generation with an atomic compare-and-advance."""

    def __init__(self, initial: int = 0) -> None:
        if initial < 0:
            raise ValueError("initial generation must be non-negative")
        self._generation = initial
        self._lock = threading.Lock()

    def get(self) -> int:
        with self._lock:
            return self._generation

    def advance(self, expected: int) -> bool:
        with self._lock:
            if self._generation != expected:
                return False
            self._generation = expected + 1
            return True


class InMemoryDiscoveryRunStore:
    def __init__(self) -> None:
        self._records: dict[str, DiscoveryRunRecord] = {}
        self._lock = threading.Lock()

    def save(self, record: DiscoveryRunRecord) -> None:
        with self._lock:
            self._records[record.run.run_id] = record

    def get(self, run_id: str) -> DiscoveryRunRecord | None:
        with self._lock:
            return self._records.get(run_id)


class InMemoryToolOutcomeLedger:
    def __init__(self) -> None:
        self._outcomes: dict[str, tuple[ToolOutcome, datetime]] = {}
        self._lock = threading.Lock()

    def record(self, finding_id: str, outcome: ToolOutcome, at: datetime) -> None:
        with self._lock:
            self._outcomes[finding_id] = (outcome, at)

    def get(self, finding_id: str) -> tuple[ToolOutcome, datetime] | None:
        with self._lock:
            return self._outcomes.get(finding_id)
