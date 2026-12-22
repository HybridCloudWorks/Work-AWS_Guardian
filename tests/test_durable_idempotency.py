"""Durable idempotency, actor scoping and audit-before-execute (issue #84).

Covers CCG-REQ-016/017/041: a repeated or concurrent identical request executes
once, replays survive a cold start (new skeleton, same store), the actor is part
of the key, a failed ``execution.started`` audit blocks execution, and stuck or
unavailable stores fail closed. The DynamoDB-shaped adapter is exercised through
a fake client (no boto3, no AWS).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading
import time
import unittest

from ccg.contracts import (
    AuditEvent,
    Decision,
    RemediationRequest,
    TargetRef,
    ToolOutcome,
    ToolResult,
)
from ccg.dynamodb_stores import DynamoDbIdempotencyStore, DynamoDbPolicyGenerationStore
from ccg.gateway_core import GatewayInvocationSkeleton
from ccg.inmemory import InMemoryIdempotencyStore, InMemoryPolicyGenerationStore
from ccg.ports import ReservationLostError, ReserveKind
from ccg.testing import InMemoryCedarGateway, RecordingAuditSink

TOOL = "s3_encryption_enablement"
TARGET = TargetRef("arn:aws:s3:::ccg-demo", "s3_bucket", {"CCGDemo": "true"})


def _request(
    *,
    actor: str = "admin",
    key: str = "idem-1",
    request_id: str = "req-1",
    algorithm: str = "AES256",
) -> RemediationRequest:
    return RemediationRequest(
        request_id=request_id,
        correlation_id="corr-1",
        actor=actor,
        tool=TOOL,
        target=TARGET,
        parameters={"algorithm": algorithm},
        idempotency_key=key,
        expected_finding_version=0,
    )


class CountingTool:
    def __init__(self, delay: float = 0.0, outcome: ToolOutcome = ToolOutcome.APPLIED) -> None:
        self.calls = 0
        self._delay = delay
        self._outcome = outcome
        self._lock = threading.Lock()

    def __call__(self, request: RemediationRequest) -> ToolResult:
        with self._lock:
            self.calls += 1
        if self._delay:
            time.sleep(self._delay)
        return ToolResult(
            outcome=self._outcome,
            tool=request.tool,
            target_arn=request.target.arn,
            changed=self._outcome is ToolOutcome.APPLIED,
            message=f"executed for {request.actor}",
            details={"actor": request.actor},
        )


def _gateway(store, tool: CountingTool, audit=None) -> tuple[InMemoryCedarGateway, RecordingAuditSink]:
    sink = audit or RecordingAuditSink()
    gateway = InMemoryCedarGateway(sink, idempotency_store=store)
    gateway.register(TOOL, tool)
    gateway.activate_permits("v1")
    return gateway, sink


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


class ConcurrencyAndReplayTests(unittest.TestCase):
    def test_two_concurrent_identical_requests_execute_once(self) -> None:
        tool = CountingTool(delay=0.2)
        gateway, _ = _gateway(InMemoryIdempotencyStore(), tool)
        barrier = threading.Barrier(2)
        results = []

        def worker() -> None:
            barrier.wait()
            results.append(gateway.invoke(_request()))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        self.assertEqual(tool.calls, 1)
        self.assertEqual(len(results), 2)
        executed = [
            r for r in results
            if r.tool_result.outcome is ToolOutcome.APPLIED and not r.tool_result.idempotency_replayed
        ]
        self.assertEqual(len(executed), 1)
        other = next(r for r in results if r is not executed[0])
        # The loser either replays the winner's result or is told it is in progress.
        self.assertTrue(
            other.tool_result.idempotency_replayed
            or other.tool_result.details.get("error_type") == "idempotency_in_progress"
        )
        self.assertFalse(other.tool_result.changed and not other.tool_result.idempotency_replayed)

    def test_many_concurrent_identical_requests_still_execute_once(self) -> None:
        tool = CountingTool(delay=0.1)
        gateway, _ = _gateway(InMemoryIdempotencyStore(), tool)
        n = 8
        barrier = threading.Barrier(n)

        def worker() -> None:
            barrier.wait()
            gateway.invoke(_request())

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(tool.calls, 1)

    def test_cold_start_replays_instead_of_re_executing(self) -> None:
        store = InMemoryIdempotencyStore()
        tool = CountingTool()
        first, _ = _gateway(store, tool)
        self.assertEqual(first.invoke(_request()).tool_result.outcome, ToolOutcome.APPLIED)

        # A brand-new gateway/skeleton instance (cold start) sharing only the store.
        second, _ = _gateway(store, tool)
        result = second.invoke(_request())
        self.assertEqual(tool.calls, 1)
        self.assertTrue(result.tool_result.idempotency_replayed)
        self.assertEqual(result.tool_result.outcome, ToolOutcome.APPLIED)

    def test_changed_payload_under_same_key_is_rejected_without_execution(self) -> None:
        store = InMemoryIdempotencyStore()
        tool = CountingTool()
        gateway, audit = _gateway(store, tool)
        gateway.invoke(_request())
        result = gateway.invoke(_request(algorithm="aws:kms"))
        self.assertEqual(tool.calls, 1)
        self.assertEqual(result.tool_result.outcome, ToolOutcome.FAILED)
        self.assertEqual(result.tool_result.details["error_type"], "idempotency_key_conflict")
        self.assertIn("remediation.idempotency_conflict", [e.event_type for e in audit.events])

    def test_failed_execution_is_not_replayable_and_may_retry(self) -> None:
        store = InMemoryIdempotencyStore()
        tool = CountingTool(outcome=ToolOutcome.FAILED)
        gateway, _ = _gateway(store, tool)
        gateway.invoke(_request())
        gateway.invoke(_request())
        self.assertEqual(tool.calls, 2)


class ActorScopingTests(unittest.TestCase):
    def test_same_key_from_two_actors_does_not_collide_or_leak(self) -> None:
        store = InMemoryIdempotencyStore()
        tool = CountingTool()
        gateway, _ = _gateway(store, tool)
        a = gateway.invoke(_request(actor="alice", request_id="req-a"))
        b = gateway.invoke(_request(actor="bob", request_id="req-b"))
        self.assertEqual(tool.calls, 2)
        self.assertFalse(b.tool_result.idempotency_replayed)
        self.assertEqual(a.tool_result.details["actor"], "alice")
        self.assertEqual(b.tool_result.details["actor"], "bob")
        # Each actor still replays only their own result.
        again = gateway.invoke(_request(actor="bob", request_id="req-b2"))
        self.assertTrue(again.tool_result.idempotency_replayed)
        self.assertEqual(again.tool_result.details["actor"], "bob")
        self.assertEqual(tool.calls, 2)

    def test_scoped_key_never_contains_the_raw_key_or_actor(self) -> None:
        scoped = GatewayInvocationSkeleton._scoped_key(_request(actor="alice", key="secret-key"))
        self.assertEqual(len(scoped), 64)
        self.assertNotIn("secret-key", scoped)
        self.assertNotIn("alice", scoped)


class FlakyAudit(RecordingAuditSink):
    def __init__(self, fail_type: str) -> None:
        super().__init__()
        self.fail_type = fail_type
        self.failing = True

    def record(self, event: AuditEvent) -> None:
        if self.failing and event.event_type == self.fail_type:
            raise RuntimeError("audit store unavailable")
        super().record(event)


class AuditBeforeExecuteTests(unittest.TestCase):
    def test_execution_started_is_recorded_before_the_tool_runs(self) -> None:
        order: list[str] = []
        audit = RecordingAuditSink()
        original = audit.record

        def record(event: AuditEvent) -> None:
            order.append(event.event_type)
            original(event)

        audit.record = record  # type: ignore[method-assign]

        def tool(request: RemediationRequest) -> ToolResult:
            order.append("tool")
            return ToolResult(ToolOutcome.APPLIED, request.tool, request.target.arn, True, "ok")

        gateway = InMemoryCedarGateway(audit, idempotency_store=InMemoryIdempotencyStore())
        gateway.register(TOOL, tool)
        gateway.activate_permits("v1")
        gateway.invoke(_request())
        self.assertEqual(order, ["gateway.decision", "execution.started", "tool", "remediation.execution"])

    def test_audit_failure_before_execution_prevents_execution(self) -> None:
        tool = CountingTool()
        audit = FlakyAudit("execution.started")
        gateway, _ = _gateway(InMemoryIdempotencyStore(), tool, audit)
        result = gateway.invoke(_request())
        self.assertEqual(tool.calls, 0)
        self.assertEqual(result.decision.decision, Decision.ALLOW)
        self.assertEqual(result.tool_result.outcome, ToolOutcome.FAILED)
        self.assertFalse(result.tool_result.changed)
        self.assertEqual(result.tool_result.details["error_type"], "audit_unavailable")
        self.assertNotIn("remediation.execution", [e.event_type for e in audit.events])

    def test_reservation_is_released_so_a_retry_executes_once_audit_recovers(self) -> None:
        tool = CountingTool()
        audit = FlakyAudit("execution.started")
        gateway, _ = _gateway(InMemoryIdempotencyStore(), tool, audit)
        gateway.invoke(_request())
        audit.failing = False
        retry = gateway.invoke(_request())
        self.assertEqual(tool.calls, 1)
        self.assertEqual(retry.tool_result.outcome, ToolOutcome.APPLIED)


class StuckAndUnavailableStoreTests(unittest.TestCase):
    def test_stuck_reservation_is_never_taken_over_until_ttl_expires(self) -> None:
        clock = FakeClock()
        store = InMemoryIdempotencyStore(
            ttl=timedelta(hours=1), stuck_after=timedelta(minutes=5), clock=clock
        )
        request = _request()
        # A previous attempt reserved the key and never finished (crash mid-run).
        outcome = store.reserve(
            GatewayInvocationSkeleton._scoped_key(request),
            GatewayInvocationSkeleton._payload_digest(request),
            "crashed-attempt",
        )
        self.assertEqual(outcome.kind, ReserveKind.RESERVED)

        tool = CountingTool()
        gateway, _ = _gateway(store, tool)
        clock.advance(timedelta(minutes=1))
        recent = gateway.invoke(request)
        self.assertEqual(recent.tool_result.details["error_type"], "idempotency_in_progress")

        clock.advance(timedelta(minutes=10))
        stuck = gateway.invoke(request)
        self.assertEqual(stuck.tool_result.details["error_type"], "idempotency_reservation_stuck")
        self.assertEqual(tool.calls, 0)

        clock.advance(timedelta(hours=2))  # TTL elapsed: the record is gone
        fresh = gateway.invoke(request)
        self.assertEqual(fresh.tool_result.outcome, ToolOutcome.APPLIED)
        self.assertEqual(tool.calls, 1)

    def test_unavailable_store_fails_closed_without_execution(self) -> None:
        class BrokenStore:
            def reserve(self, *args):
                raise RuntimeError("table unavailable")

            def complete(self, *args):
                raise AssertionError("must not be reached")

            def release(self, *args):
                raise AssertionError("must not be reached")

        tool = CountingTool()
        gateway, _ = _gateway(BrokenStore(), tool)
        result = gateway.invoke(_request())
        self.assertEqual(tool.calls, 0)
        self.assertEqual(result.tool_result.details["error_type"], "idempotency_store_unavailable")

    def test_deny_never_touches_the_idempotency_store(self) -> None:
        class ExplodingStore:
            def reserve(self, *args):
                raise AssertionError("a DENY must not reserve")

            complete = release = reserve

        tool = CountingTool()
        audit = RecordingAuditSink()
        gateway = InMemoryCedarGateway(audit, idempotency_store=ExplodingStore())
        gateway.register(TOOL, tool)  # permits never activated => default deny
        result = gateway.invoke(_request())
        self.assertEqual(result.decision.decision, Decision.DENY)
        self.assertEqual(tool.calls, 0)

    def test_in_memory_store_rejects_complete_and_release_by_a_non_owner(self) -> None:
        store = InMemoryIdempotencyStore()
        store.reserve("k", "d", "owner")
        result = ToolResult(ToolOutcome.APPLIED, TOOL, TARGET.arn, True, "ok")
        with self.assertRaises(ReservationLostError):
            store.complete("k", "intruder", result)
        with self.assertRaises(ReservationLostError):
            store.release("k", "intruder")
        store.complete("k", "owner", result)
        self.assertEqual(store.reserve("k", "d", "other").kind, ReserveKind.REPLAY)


# ---------------------------------------------------------------------------
# DynamoDB-shaped adapter against a fake low-level client (no boto3)
# ---------------------------------------------------------------------------


class FakeClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeDynamoDb:
    """Emulates exactly the conditional writes the adapters issue."""

    def __init__(self) -> None:
        self.items: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.calls: list[str] = []

    @staticmethod
    def _pk(key) -> str:
        return key["pk"]["S"]

    @staticmethod
    def _fail():
        raise FakeClientError("ConditionalCheckFailedException")

    def put_item(self, **kw):
        self.calls.append("put_item")
        with self.lock:
            pk = self._pk(kw["Item"])
            existing = self.items.get(pk)
            now = int(kw["ExpressionAttributeValues"][":now"]["N"])
            if existing is not None and int(existing["expires_at"]["N"]) > now:
                self._fail()
            self.items[pk] = dict(kw["Item"])

    def get_item(self, **kw):
        self.calls.append("get_item")
        with self.lock:
            item = self.items.get(self._pk(kw["Key"]))
            return {"Item": dict(item)} if item is not None else {}

    def update_item(self, **kw):
        self.calls.append("update_item")
        with self.lock:
            pk = self._pk(kw["Key"])
            values = kw["ExpressionAttributeValues"]
            item = self.items.get(pk)
            if ":rid" in values:  # idempotency complete
                if (
                    item is None
                    or item["reservation_id"]["S"] != values[":rid"]["S"]
                    or item["state"]["S"] != values[":inprog"]["S"]
                ):
                    self._fail()
                item["state"] = values[":done"]
                item["result"] = values[":result"]
                item["expires_at"] = values[":exp"]
                return
            # policy generation conditional advance
            expected = int(values[":exp"]["N"])
            current = int(item["generation"]["N"]) if item else None
            allow_missing = "attribute_not_exists" in kw["ConditionExpression"]
            if current is None and not allow_missing:
                self._fail()
            if current is not None and current != expected:
                self._fail()
            self.items[pk] = {"pk": {"S": pk}, "generation": values[":new"]}

    def delete_item(self, **kw):
        self.calls.append("delete_item")
        with self.lock:
            pk = self._pk(kw["Key"])
            values = kw["ExpressionAttributeValues"]
            item = self.items.get(pk)
            if (
                item is None
                or item["reservation_id"]["S"] != values[":rid"]["S"]
                or item["state"]["S"] != values[":inprog"]["S"]
            ):
                self._fail()
            del self.items[pk]


class DynamoDbAdapterTests(unittest.TestCase):
    def test_cold_start_replay_through_the_adapter(self) -> None:
        client = FakeDynamoDb()
        tool = CountingTool()
        first, _ = _gateway(DynamoDbIdempotencyStore(client, "ccg-idempotency"), tool)
        first.invoke(_request())
        second, _ = _gateway(DynamoDbIdempotencyStore(client, "ccg-idempotency"), tool)
        result = second.invoke(_request())
        self.assertEqual(tool.calls, 1)
        self.assertTrue(result.tool_result.idempotency_replayed)
        self.assertEqual(result.tool_result.details["actor"], "admin")
        self.assertTrue(all(k.startswith("idem#") for k in client.items))

    def test_concurrent_requests_through_the_adapter_execute_once(self) -> None:
        client = FakeDynamoDb()
        tool = CountingTool(delay=0.2)
        gateway, _ = _gateway(DynamoDbIdempotencyStore(client, "ccg-idempotency"), tool)
        barrier = threading.Barrier(2)

        def worker() -> None:
            barrier.wait()
            gateway.invoke(_request())

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(tool.calls, 1)

    def test_digest_conflict_and_actor_scoping_through_the_adapter(self) -> None:
        client = FakeDynamoDb()
        store = DynamoDbIdempotencyStore(client, "ccg-idempotency")
        tool = CountingTool()
        gateway, _ = _gateway(store, tool)
        gateway.invoke(_request(actor="alice"))
        conflict = gateway.invoke(_request(actor="alice", algorithm="aws:kms"))
        self.assertEqual(conflict.tool_result.details["error_type"], "idempotency_key_conflict")
        bob = gateway.invoke(_request(actor="bob"))
        self.assertFalse(bob.tool_result.idempotency_replayed)
        self.assertEqual(tool.calls, 2)

    def test_expired_record_can_be_reserved_again_and_ownership_is_enforced(self) -> None:
        clock = FakeClock()
        client = FakeDynamoDb()
        store = DynamoDbIdempotencyStore(
            client, "t", ttl=timedelta(hours=1), stuck_after=timedelta(minutes=5), clock=clock
        )
        self.assertEqual(store.reserve("k", "d", "r1").kind, ReserveKind.RESERVED)
        self.assertEqual(store.reserve("k", "d", "r2").kind, ReserveKind.IN_PROGRESS)
        clock.advance(timedelta(minutes=10))
        self.assertEqual(store.reserve("k", "d", "r2").kind, ReserveKind.STUCK)
        with self.assertRaises(ReservationLostError):
            store.complete("k", "r2", ToolResult(ToolOutcome.APPLIED, TOOL, TARGET.arn, True, "x"))
        with self.assertRaises(ReservationLostError):
            store.release("k", "r2")
        clock.advance(timedelta(hours=2))
        self.assertEqual(store.reserve("k", "d", "r3").kind, ReserveKind.RESERVED)

    def test_non_conditional_client_errors_propagate(self) -> None:
        class Throttled(FakeDynamoDb):
            def put_item(self, **kw):
                raise FakeClientError("ProvisionedThroughputExceededException")

        store = DynamoDbIdempotencyStore(Throttled(), "t")
        with self.assertRaises(FakeClientError):
            store.reserve("k", "d", "r")

    def test_generation_store_conditional_advance(self) -> None:
        client = FakeDynamoDb()
        a = DynamoDbPolicyGenerationStore(client, "t", "engine-1")
        b = DynamoDbPolicyGenerationStore(client, "t", "engine-1")
        self.assertEqual(a.get(), 0)
        self.assertTrue(a.advance(0))
        self.assertEqual(b.get(), 1)
        self.assertFalse(b.advance(0))  # stale writer loses
        self.assertTrue(b.advance(1))
        self.assertEqual(a.get(), 2)

    def test_in_memory_generation_store_matches_adapter_semantics(self) -> None:
        store = InMemoryPolicyGenerationStore()
        self.assertTrue(store.advance(0))
        self.assertFalse(store.advance(0))
        self.assertEqual(store.get(), 1)


if __name__ == "__main__":
    unittest.main()
