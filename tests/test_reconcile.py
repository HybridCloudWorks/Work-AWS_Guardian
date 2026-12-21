from datetime import datetime, timezone
import unittest

from ccg.contracts import (
    DiscoveryRun,
    Finding,
    FindingStatus,
    Severity,
    TargetRef,
    ToolOutcome,
)
from ccg.reconcile import (
    IllegalTransitionError,
    ReconcileContext,
    ReconciliationError,
    ReconciliationService,
    UncorroboratedResolutionError,
    is_allowed_transition,
)
from ccg.testing import InMemoryFindingRepository, RecordingAuditSink

NOW = datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc)


def open_finding(finding_id: str = "f-1") -> Finding:
    return Finding(
        finding_id=finding_id,
        rule_id="s3-encryption",
        source="config",
        target=TargetRef("arn:aws:s3:::ccg-demo", "s3_bucket", {"CCGDemo": "true"}),
        severity=Severity.HIGH,
        title="missing encryption",
        evidence_refs=("config:f-1",),
        status=FindingStatus.OPEN,
        first_seen_at=NOW,
        last_seen_at=NOW,
        correlation_id="corr-1",
    )


class TransitionRuleTests(unittest.TestCase):
    def test_legal_and_illegal_transitions(self) -> None:
        self.assertTrue(is_allowed_transition(FindingStatus.OPEN, FindingStatus.REMEDIATION_REQUESTED))
        self.assertTrue(is_allowed_transition(FindingStatus.REMEDIATION_SUCCEEDED, FindingStatus.RESOLVED))
        self.assertFalse(is_allowed_transition(FindingStatus.OPEN, FindingStatus.RESOLVED))
        self.assertFalse(is_allowed_transition(FindingStatus.REMEDIATION_FAILED, FindingStatus.RESOLVED))


class ReconciliationServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = InMemoryFindingRepository()
        self.audit = RecordingAuditSink()
        self.svc = ReconciliationService(self.repo, self.audit)
        self.repo.upsert(open_finding())

    def _ctx(self, correlation_id="corr-1", request_id="req-1") -> ReconcileContext:
        return ReconcileContext(actor="admin", correlation_id=correlation_id, request_id=request_id)

    def _confirm_ctx(self) -> ReconcileContext:
        return ReconcileContext(actor="discovery-agent", correlation_id="corr-2", request_id="rec-1")

    def _run(self, *, correlation_id: str = "corr-2", failures: tuple[str, ...] = ()) -> DiscoveryRun:
        return DiscoveryRun(
            run_id="run-2",
            correlation_id=correlation_id,
            started_at=NOW,
            completed_at=NOW,
            signals_seen=0,
            findings_upserted=0,
            failures=failures,
        )

    def test_mark_requested_records_status(self) -> None:
        result = self.svc.mark_requested("f-1", self._ctx())
        self.assertEqual(result.status, FindingStatus.REMEDIATION_REQUESTED)
        self.assertEqual(self.audit.events[-1].event_type, "reconcile.requested")

    def test_success_needs_confirming_read_to_resolve(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        after_tool = self.svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())
        self.assertEqual(after_tool.status, FindingStatus.REMEDIATION_SUCCEEDED)  # not RESOLVED yet

        resolved = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run=self._run(), drift_still_present=False
        )
        self.assertEqual(resolved.status, FindingStatus.RESOLVED)
        resolved_event = self.audit.events[-1]
        self.assertEqual(resolved_event.event_type, "reconcile.resolved")
        self.assertEqual(resolved_event.details["discovery_run_id"], "run-2")
        self.assertEqual(resolved_event.details["discovery_correlation_id"], "corr-2")

    def test_drift_still_present_does_not_resolve(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        self.svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())
        still = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run=self._run(), drift_still_present=True
        )
        self.assertEqual(still.status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_failed_outcome_never_resolves_on_clean_read(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        self.svc.record_tool_outcome("f-1", ToolOutcome.FAILED, self._ctx())
        result = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run=self._run(), drift_still_present=False
        )
        self.assertEqual(result.status, FindingStatus.REMEDIATION_FAILED)

    def test_noop_outcome_resolves_on_clean_read(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        self.svc.record_tool_outcome("f-1", ToolOutcome.NOOP, self._ctx())
        result = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run=self._run(), drift_still_present=False
        )
        self.assertEqual(result.status, FindingStatus.RESOLVED)

    # -- evidence-bound resolution (M1 / CCG-REQ-042 / ACC-17) -------------

    def _drive_to_resolvable(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        self.svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())

    def test_confirmation_without_run_reference_is_rejected_and_audited(self) -> None:
        self._drive_to_resolvable()
        with self.assertRaises(UncorroboratedResolutionError):
            self.svc.confirm_from_discovery(
                "f-1", self._confirm_ctx(), run=None, drift_still_present=False
            )
        self.assertEqual(self.audit.events[-1].event_type, "reconcile.resolution_rejected")
        self.assertEqual(self.audit.events[-1].outcome, "REJECTED")
        self.assertEqual(self.audit.events[-1].details["reason"], "missing_discovery_run_reference")
        self.assertEqual(self.repo.get("f-1").status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_partial_run_reference_is_rejected(self) -> None:
        self._drive_to_resolvable()
        partial = self._run(failures=("config: SourceThrottledError",))
        self.assertTrue(partial.partial)  # derived from failures by the contract
        with self.assertRaises(UncorroboratedResolutionError):
            self.svc.confirm_from_discovery(
                "f-1", self._confirm_ctx(), run=partial, drift_still_present=False
            )
        self.assertEqual(self.audit.events[-1].details["reason"], "partial_discovery_run")
        self.assertEqual(self.repo.get("f-1").status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_correlation_mismatch_is_rejected(self) -> None:
        self._drive_to_resolvable()
        other_run = self._run(correlation_id="corr-unrelated")
        with self.assertRaises(UncorroboratedResolutionError):
            self.svc.confirm_from_discovery(
                "f-1", self._confirm_ctx(), run=other_run, drift_still_present=False
            )
        self.assertEqual(self.audit.events[-1].details["reason"], "discovery_correlation_mismatch")
        self.assertEqual(self.repo.get("f-1").status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_illegal_transition_is_rejected(self) -> None:
        # OPEN -> SUCCEEDED is not a legal step (must go through REQUESTED).
        with self.assertRaises(IllegalTransitionError):
            self.svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())

    def test_repeated_request_is_idempotent_no_audit_noise(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        events_after_first = len(self.audit.events)
        self.svc.mark_requested("f-1", self._ctx())  # same status again
        self.assertEqual(len(self.audit.events), events_after_first)

    def test_missing_finding_raises(self) -> None:
        with self.assertRaises(ReconciliationError):
            self.svc.mark_requested("does-not-exist", self._ctx())


if __name__ == "__main__":
    unittest.main()
