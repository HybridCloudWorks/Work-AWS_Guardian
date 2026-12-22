"""Ports for AWS, AgentCore, persistence, and audit adapters."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from .contracts import (
    AuditEvent,
    DecisionEvidence,
    DiscoveryRun,
    DiscoverySignal,
    Finding,
    InvocationResult,
    RemediationRequest,
    TargetRef,
    ToolOutcome,
    ToolResult,
)

class GatewayInvocationPort(Protocol):
    """End-to-end mutation boundary.

    A production implementation must send the request to AgentCore Gateway.
    It must not make a local allow/deny decision and then call an AWS SDK tool.
    """

    def invoke(self, request: RemediationRequest) -> InvocationResult:
        ...


class DiscoverySource(Protocol):
    name: str

    def collect(self, correlation_id: str) -> Iterable[DiscoverySignal]:
        ...


class FindingRepository(Protocol):
    def get(self, finding_id: str) -> Finding | None:
        """Return the current stored finding, or None if it has never been seen."""
        ...

    def upsert(self, finding: Finding) -> None:
        ...


class FindingTargetResolver(Protocol):
    def resolve_finding(self, finding_id: str) -> Finding | None:
        ...

    def resolve_target(self, finding_id: str) -> TargetRef | None:
        ...

    def list_findings(self) -> list[Finding]:
        ...


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None:
        ...


class DecisionEvidenceRepository(Protocol):
    """Read/append store for durable Gateway decision evidence (§4.2).

    A production implementation is backed by the audit S3/DynamoDB store. The
    API exposes a *read-only, authenticated* view of it (``get_decision_evidence``);
    the Gateway invocation path records evidence into it. The port is deliberately
    append + query: the API never mutates stored evidence.
    """

    def record(self, evidence: DecisionEvidence, finding_id: str | None = None) -> None:
        """Append decision evidence, optionally associating it with a finding.

        ``finding_id`` is not a field on :class:`DecisionEvidence` (that record
        is target-centric, mirroring the Gateway view); callers that know the
        originating finding pass it so the read path can retrieve evidence by
        finding as well as by request.
        """
        ...

    def by_request_id(self, request_id: str) -> list[DecisionEvidence]:
        ...

    def by_finding_id(self, finding_id: str) -> list[DecisionEvidence]:
        ...


# ---------------------------------------------------------------------------
# Durable idempotency (issue #84, CCG-REQ-041)
# ---------------------------------------------------------------------------


class ReserveKind(StrEnum):
    """Result class of a conditional idempotency reservation."""

    #: This caller now owns the key (IN_PROGRESS) and may execute exactly once.
    RESERVED = "RESERVED"
    #: The key already completed with the same digest; ``result`` is replayable.
    REPLAY = "REPLAY"
    #: The key exists with a different payload digest; never execute.
    CONFLICT = "CONFLICT"
    #: Another caller holds a recent IN_PROGRESS reservation; never execute.
    IN_PROGRESS = "IN_PROGRESS"
    #: An IN_PROGRESS reservation is older than the stuck threshold. The earlier
    #: execution may or may not have mutated, so it is NOT taken over; the record
    #: becomes reusable only when its TTL expires.
    STUCK = "STUCK"


@dataclass(frozen=True, slots=True)
class ReserveOutcome:
    kind: ReserveKind
    result: ToolResult | None = None


class ReservationLostError(RuntimeError):
    """The caller no longer owns the reservation it tried to complete/release."""


class IdempotencyStore(Protocol):
    """Conditional-reserve idempotency store.

    ``scoped_key`` already binds the actor to the caller's key (a hash, never the
    raw key). ``digest`` binds the executed payload. ``reservation_id`` is a
    per-attempt token: ``complete``/``release`` succeed only for its owner.
    Implementations MUST make ``reserve`` atomic (conditional write).
    """

    def reserve(self, scoped_key: str, digest: str, reservation_id: str) -> ReserveOutcome:
        ...

    def complete(self, scoped_key: str, reservation_id: str, result: ToolResult) -> None:
        """Mark COMPLETED with the replayable result (raises ReservationLostError)."""
        ...

    def release(self, scoped_key: str, reservation_id: str) -> None:
        """Drop an owned reservation so a retry may execute (nothing replayable)."""
        ...


# ---------------------------------------------------------------------------
# Durable policy generation (issue #84)
# ---------------------------------------------------------------------------


class PolicyGenerationStore(Protocol):
    """Durable optimistic-concurrency token for the policy control plane."""

    def get(self) -> int:
        ...

    def advance(self, expected: int) -> bool:
        """Atomically set generation ``expected`` -> ``expected + 1``.

        Returns ``False`` (and changes nothing) when the stored generation is not
        ``expected``.
        """
        ...


# ---------------------------------------------------------------------------
# Discovery run store and tool-outcome ledger (issue #76 offline half)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DiscoveryRunRecord:
    """Stored evidence of one discovery run.

    ``examined_arns`` are the resources the run actually read (declared by the
    sources plus every resource a signal was emitted for). ``observed_finding_ids``
    are the findings whose drift the run observed. Drift for a finding is derived
    from these stored observations, never supplied by the caller.
    """

    run: DiscoveryRun
    examined_arns: frozenset[str] = field(default_factory=frozenset)
    observed_finding_ids: frozenset[str] = field(default_factory=frozenset)


class DiscoveryRunStore(Protocol):
    def save(self, record: DiscoveryRunRecord) -> None:
        ...

    def get(self, run_id: str) -> DiscoveryRunRecord | None:
        ...


class ScopedDiscoverySource(Protocol):
    """Optional source capability: which resources the source reads in full."""

    def examined_resources(self) -> frozenset[str]:
        ...


class ToolOutcomeLedger(Protocol):
    """Records when a tool outcome was reported for a finding."""

    def record(self, finding_id: str, outcome: ToolOutcome, at: datetime) -> None:
        ...

    def get(self, finding_id: str) -> tuple[ToolOutcome, datetime] | None:
        ...
