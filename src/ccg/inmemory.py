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

from .contracts import AuditEvent, Finding, TargetRef
from .ports import AuditSink, FindingRepository

__all__ = ["InMemoryFindingRepository", "RecordingAuditSink"]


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
