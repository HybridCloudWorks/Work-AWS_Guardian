from datetime import datetime, timedelta, timezone
import unittest

from ccg.contracts import (
    DiscoveryRun,
    Finding,
    FindingStatus,
    Severity,
    TargetRef,
    ToolOutcome,
)
from ccg.ports import DiscoveryRunRecord
from ccg.reconcile import (
    IllegalTransitionError,
    ReconcileContext,
    ReconciliationError,
    ReconciliationService,
    UncorroboratedResolutionError,
    is_allowed_transition,
)
from ccg.testing import (
    InMemoryDiscoveryRunStore,
    InMemoryFindingRepository,
    RecordingAuditSink,
)

NOW = datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc)
TARGET_ARN = "arn:aws:s3:::ccg-demo"


def open_finding(finding_id: str = "f-1") -> Finding:
    return Finding(
        finding_id=finding_id,
        rule_id="s3-encryption",
        source="config",
        target=TargetRef(TARGET_ARN, "s3_bucket", {"CCGDemo": "true"}),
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
        self.runs = InMemoryDiscoveryRunStore()
        self.svc = ReconciliationService(self.repo, self.audit, run_store=self.runs)
        self.repo.upsert(open_finding())

    def _ctx(self, correlation_id="corr-1", request_id="req-1") -> ReconcileContext:
        return ReconcileContext(actor="admin", correlation_id=correlation_id, request_id=request_id)

    def _confirm_ctx(self) -> ReconcileContext:
        return ReconcileContext(actor="discovery-agent", correlation_id="corr-2", request_id="rec-1")

    def _store_run(
        self,
        *,
        run_id: str = "run-2",
        correlation_id: str = "corr-2",
        failures: tuple[str, ...] = (),
        examined: tuple[str, ...] = (TARGET_ARN,),
        observed: tuple[str, ...] = (),
        started_at: datetime | None = None,
    ) -> str:
        """Store a run that starts after "now" by default (i.e. after the outcome)."""
        started = started_at or datetime.now(timezone.utc) + timedelta(seconds=1)
        run = DiscoveryRun(
            run_id=run_id,
            correlation_id=correlation_id,
            started_at=started,
            completed_at=started + timedelta(seconds=1),
            signals_seen=0,
            findings_upserted=0,
            failures=failures,
        )
        self.runs.save(
            DiscoveryRunRecord(
                run=run,
                examined_arns=frozenset(examined),
                observed_finding_ids=frozenset(observed),
            )
        )
        return run_id

    def _drive_to_resolvable(self, outcome: ToolOutcome = ToolOutcome.APPLIED) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        self.svc.record_tool_outcome("f-1", outcome, self._ctx())

    def test_mark_requested_records_status(self) -> None:
        result = self.svc.mark_requested("f-1", self._ctx())
        self.assertEqual(result.status, FindingStatus.REMEDIATION_REQUESTED)
        self.assertEqual(self.audit.events[-1].event_type, "reconcile.requested")

    def test_success_needs_confirming_read_to_resolve(self) -> None:
        self.svc.mark_requested("f-1", self._ctx())
        after_tool = self.svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())
        self.assertEqual(after_tool.status, FindingStatus.REMEDIATION_SUCCEEDED)  # not RESOLVED yet

        resolved = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run_id=self._store_run()
        )
        self.assertEqual(resolved.status, FindingStatus.RESOLVED)
        resolved_event = self.audit.events[-1]
        self.assertEqual(resolved_event.event_type, "reconcile.resolved")
        self.assertEqual(resolved_event.details["discovery_run_id"], "run-2")
        self.assertEqual(resolved_event.details["discovery_correlation_id"], "corr-2")

    def test_drift_observed_by_stored_run_does_not_resolve(self) -> None:
        self._drive_to_resolvable()
        run_id = self._store_run(observed=("f-1",))
        still = self.svc.confirm_from_discovery("f-1", self._confirm_ctx(), run_id=run_id)
        self.assertEqual(still.status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_failed_outcome_never_resolves_on_clean_read(self) -> None:
        self._drive_to_resolvable(ToolOutcome.FAILED)
        result = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run_id=self._store_run()
        )
        self.assertEqual(result.status, FindingStatus.REMEDIATION_FAILED)

    def test_noop_outcome_resolves_on_clean_read(self) -> None:
        self._drive_to_resolvable(ToolOutcome.NOOP)
        result = self.svc.confirm_from_discovery(
            "f-1", self._confirm_ctx(), run_id=self._store_run()
        )
        self.assertEqual(result.status, FindingStatus.RESOLVED)

    # -- run-store-bound resolution (M1 / CCG-REQ-042 / ACC-17 / issue #76) ----

    def _assert_rejected(self, run_id: str, reason: str) -> None:
        with self.assertRaises(UncorroboratedResolutionError):
            self.svc.confirm_from_discovery("f-1", self._confirm_ctx(), run_id=run_id)
        self.assertEqual(self.audit.events[-1].event_type, "reconcile.resolution_rejected")
        self.assertEqual(self.audit.events[-1].outcome, "REJECTED")
        self.assertEqual(self.audit.events[-1].details["reason"], reason)
        self.assertEqual(self.repo.get("f-1").status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_unknown_run_id_is_rejected_and_audited(self) -> None:
        self._drive_to_resolvable()
        self._assert_rejected("run-does-not-exist", "unknown_discovery_run")

    def test_empty_run_id_is_rejected(self) -> None:
        self._drive_to_resolvable()
        self._assert_rejected("", "unknown_discovery_run")

    def test_service_without_run_store_rejects_every_confirmation(self) -> None:
        svc = ReconciliationService(self.repo, self.audit)
        svc.mark_requested("f-1", self._ctx())
        svc.record_tool_outcome("f-1", ToolOutcome.APPLIED, self._ctx())
        with self.assertRaises(UncorroboratedResolutionError):
            svc.confirm_from_discovery("f-1", self._confirm_ctx(), run_id="run-2")
        self.assertEqual(self.repo.get("f-1").status, FindingStatus.REMEDIATION_SUCCEEDED)

    def test_partial_run_is_rejected(self) -> None:
        self._drive_to_resolvable()
        run_id = self._store_run(failures=("config: SourceThrottledError",))
        self._assert_rejected(run_id, "partial_discovery_run")

    def test_correlation_mismatch_is_rejected(self) -> None:
        self._drive_to_resolvable()
        run_id = self._store_run(correlation_id="corr-unrelated")
        self._assert_rejected(run_id, "discovery_correlation_mismatch")

    def test_run_that_never_examined_the_resource_is_rejected(self) -> None:
        self._drive_to_resolvable()
        run_id = self._store_run(examined=("arn:aws:s3:::some-other-bucket",))
        self._assert_rejected(run_id, "resource_not_examined")

    def test_run_with_no_examined_resources_is_rejected(self) -> None:
        self._drive_to_resolvable()
        self._assert_rejected(self._store_run(examined=()), "resource_not_examined")

    def test_run_that_started_before_the_tool_outcome_is_rejected(self) -> None:
        self._drive_to_resolvable()
        stale_start = datetime.now(timezone.utc) - timedelta(hours=1)
        run_id = self._store_run(started_at=stale_start)
        self._assert_rejected(run_id, "run_predates_tool_outcome")

    def test_resolvable_finding_without_recorded_outcome_time_is_rejected(self) -> None:
        # A finding that reached a resolvable status without this service
        # recording the outcome time (for example set directly in the store)
        # cannot be corroborated against a run.
        succeeded = open_finding()
        self.repo.upsert(
            Finding(
                finding_id=succeeded.finding_id,
                rule_id=succeeded.rule_id,
                source=succeeded.source,
                target=succeeded.target,
                severity=succeeded.severity,
                title=succeeded.title,
                evidence_refs=succeeded.evidence_refs,
                status=FindingStatus.REMEDIATION_SUCCEEDED,
                first_seen_at=NOW,
                last_seen_at=NOW,
                correlation_id="corr-1",
            )
        )
        self._assert_rejected(self._store_run(), "tool_outcome_time_unknown")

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
