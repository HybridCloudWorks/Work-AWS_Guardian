"""Durable policy generation, effective-version verification, run store and
decision-carried evidence (issues #84 and #76, offline half)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4
import unittest

from ccg.contracts import (
    ActivationOutcome,
    Decision,
    DiscoverySignal,
    PolicyActivationRequest,
    PolicyEnforcementMode,
    RemediationRequest,
    Severity,
    TargetRef,
)
from ccg.control_plane import AgentCoreControlPlaneTransport
from ccg.discovery import DiscoveryCoordinator, derive_finding_id
from ccg.gateway import (
    AgentCoreGatewayClient,
    EffectivePolicyView,
    FaithfulAgentCoreEmulator,
    GatewayEnforcementMode,
)
from ccg.gateway_core import EvaluatedPolicyDecision
from ccg.policy import PolicyActivationService, StaleGenerationError
from ccg.testing import (
    InMemoryCedarGateway,
    InMemoryDiscoveryRunStore,
    InMemoryFindingRepository,
    InMemoryPolicyGenerationStore,
    RecordingAuditSink,
    StaticDiscoverySource,
)
from ccg.tools import default_tool_handlers
from tests.test_activation_control_plane import FakeControlPlaneClient


def _activation(
    *, generation: int, activate: bool = True, version: str = "v1", request_id: str | None = None
) -> PolicyActivationRequest:
    return PolicyActivationRequest(
        request_id=request_id or str(uuid4()),
        correlation_id="corr-dur",
        actor="admin",
        requested_version=version,
        expected_generation=generation,
        reason="durable generation test",
        activate=activate,
    )


def _instance(client, store, audit=None):
    transport = AgentCoreControlPlaneTransport(client, "pe-fake", generation_store=store)
    return transport, PolicyActivationService(transport, audit or RecordingAuditSink())


class DurableGenerationTests(unittest.TestCase):
    def test_stale_generation_on_a_fresh_control_plane_instance_is_rejected(self) -> None:
        client = FakeControlPlaneClient()
        store = InMemoryPolicyGenerationStore()
        _, first = _instance(client, store)
        self.assertEqual(first.apply(_activation(generation=0)).outcome, ActivationOutcome.ACTIVATED)

        # Cold start: a new transport and service over the same durable store.
        transport_b, second = _instance(client, store)
        self.assertEqual(transport_b.get_state().generation, 1)
        result = second.apply(_activation(generation=0))
        self.assertEqual(result.outcome, ActivationOutcome.REJECTED)
        self.assertEqual(result.message, "stale policy generation")
        self.assertEqual(client.update_calls, 1)  # the stale caller never reached UpdatePolicy

    def test_instance_that_read_the_generation_before_a_competing_change_loses_the_race(self) -> None:
        client = FakeControlPlaneClient()
        store = InMemoryPolicyGenerationStore()
        _, winner = _instance(client, store)
        transport_b, loser = _instance(client, store)

        stale_view = transport_b.get_state()  # generation 0 read before the winner commits
        self.assertEqual(winner.apply(_activation(generation=0)).outcome, ActivationOutcome.ACTIVATED)
        transport_b.get_state = lambda: stale_view  # type: ignore[method-assign]

        result = loser.apply(_activation(generation=0, version="v1"))
        self.assertEqual(result.outcome, ActivationOutcome.REJECTED)
        # The loser must not reconcile to deny-safe: the winner's activation stands.
        self.assertEqual(client.mode, PolicyEnforcementMode.ACTIVE.value)
        self.assertEqual(client.update_calls, 1)
        self.assertEqual(store.get(), 1)

    def test_transport_rejects_a_stale_generation_directly(self) -> None:
        client = FakeControlPlaneClient()
        store = InMemoryPolicyGenerationStore(initial=3)
        transport, _ = _instance(client, store)
        with self.assertRaises(StaleGenerationError):
            transport.update_policy_set(_activation(generation=2), PolicyEnforcementMode.ACTIVE)
        self.assertEqual(client.update_calls, 0)

    def test_generation_is_seeded_from_initial_generation_when_no_store_is_given(self) -> None:
        transport = AgentCoreControlPlaneTransport(
            FakeControlPlaneClient(), "pe-fake", initial_generation=4
        )
        self.assertEqual(transport.get_state().generation, 4)


class EffectiveVersionTests(unittest.TestCase):
    def test_effective_version_mismatch_after_propagation_fails_closed(self) -> None:
        class IgnoresVersion(FakeControlPlaneClient):
            def update_policy(self, enforcement_mode, policy_set_version=None):
                # Accepts the mode change but the engine keeps evaluating the old set.
                return super().update_policy(enforcement_mode, None)

        client = IgnoresVersion()
        audit = RecordingAuditSink()
        _, service = _instance(client, InMemoryPolicyGenerationStore(), audit)
        result = service.apply(_activation(generation=0, version="v1"))
        self.assertEqual(result.outcome, ActivationOutcome.FAILED)
        # Reconciled to the non-authorizing mode, never left ACTIVE.
        self.assertEqual(client.mode, PolicyEnforcementMode.LOG_ONLY.value)
        self.assertEqual(result.state.enforcement_mode, PolicyEnforcementMode.LOG_ONLY)
        failure = [e for e in audit.events if e.event_type == "policy.activation.result"][-1]
        self.assertEqual(failure.details["failure"], "version_mismatch")

    def test_matching_effective_version_activates(self) -> None:
        client = FakeControlPlaneClient()
        _, service = _instance(client, InMemoryPolicyGenerationStore())
        result = service.apply(_activation(generation=0, version="v1"))
        self.assertEqual(result.outcome, ActivationOutcome.ACTIVATED)
        self.assertEqual(result.state.policy_set_version, "v1")


# ---------------------------------------------------------------------------
# Run store written by discovery (the data the reconciler reads)
# ---------------------------------------------------------------------------

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
ARN = "arn:aws:s3:::ccg-demo"


def _signal(correlation_id: str) -> DiscoverySignal:
    return DiscoverySignal(
        signal_id="sig-1",
        rule_id="s3-encryption-missing",
        source="config",
        target=TargetRef(ARN, "s3_bucket", {"CCGDemo": "true"}),
        severity=Severity.HIGH,
        title="missing encryption",
        evidence_refs=("config:sig-1",),
        detected_at=T0,
        correlation_id=correlation_id,
        attributes={},
    )


class DiscoveryRunStoreTests(unittest.TestCase):
    def test_run_records_examined_resources_and_observed_drift(self) -> None:
        runs = InMemoryDiscoveryRunStore()
        repo = InMemoryFindingRepository()
        run = DiscoveryCoordinator(
            [StaticDiscoverySource("config", [_signal("c-1")])], repo, run_store=runs
        ).run("c-1")
        record = runs.get(run.run_id)
        self.assertIsNotNone(record)
        self.assertEqual(record.run, run)
        self.assertEqual(record.examined_arns, frozenset({ARN}))
        self.assertEqual(
            record.observed_finding_ids,
            frozenset({derive_finding_id("s3-encryption-missing", ARN)}),
        )

    def test_clean_run_examines_only_what_its_sources_declare(self) -> None:
        runs = InMemoryDiscoveryRunStore()
        repo = InMemoryFindingRepository()
        declared = DiscoveryCoordinator(
            [StaticDiscoverySource("config", [], examined_arns=[ARN])], repo, run_store=runs
        ).run("c-2")
        self.assertEqual(runs.get(declared.run_id).examined_arns, frozenset({ARN}))
        self.assertEqual(runs.get(declared.run_id).observed_finding_ids, frozenset())

        undeclared = DiscoveryCoordinator(
            [StaticDiscoverySource("config", [])], repo, run_store=runs
        ).run("c-3")
        self.assertEqual(runs.get(undeclared.run_id).examined_arns, frozenset())

    def test_unknown_run_is_absent(self) -> None:
        self.assertIsNone(InMemoryDiscoveryRunStore().get("nope"))


# ---------------------------------------------------------------------------
# Decision-carried enforcement mode / gateway id; confirmed rotation action id
# ---------------------------------------------------------------------------


def _rotation_request(*, confirm: bool) -> RemediationRequest:
    return RemediationRequest(
        request_id="req-rot",
        correlation_id="corr-rot",
        actor="admin",
        tool="access_key_rotation",
        target=TargetRef(
            "arn:aws:iam::111122223333:user/ccg-seed-test-user",
            "iam_user",
            {"CCGDemo": "true"},
        ),
        parameters={
            "identity": "ccg-seed-test-user",
            "old_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "confirm": confirm,
        },
        idempotency_key="idem-rot",
        expected_finding_version=0,
    )


class DecisionEvidenceCarryTests(unittest.TestCase):
    def test_in_memory_double_carries_mode_and_gateway_id(self) -> None:
        gateway = InMemoryCedarGateway(RecordingAuditSink(), gateway_id="double-1")
        for tool in default_tool_handlers():
            gateway.register(tool, lambda request: None)  # never executed on DENY
        denied = gateway.invoke(_rotation_request(confirm=False)).decision
        self.assertIsInstance(denied, EvaluatedPolicyDecision)
        self.assertEqual(denied.enforcement_mode, PolicyEnforcementMode.LOG_ONLY)
        self.assertEqual(denied.gateway_id, "double-1")

    def test_production_client_carries_the_engine_reported_mode_and_gateway(self) -> None:
        view = EffectivePolicyView()
        handlers = default_tool_handlers()
        emulator = FaithfulAgentCoreEmulator(
            policy_view=view, registered_tools=frozenset(handlers), gateway_id="emu-9"
        )
        client = AgentCoreGatewayClient(emulator, RecordingAuditSink())
        before = client.invoke(_rotation_request(confirm=False)).decision
        self.assertEqual(before.enforcement_mode, PolicyEnforcementMode.LOG_ONLY)
        self.assertEqual(before.gateway_id, "emu-9")
        view.propagate_activation(policy_set_version="v1", enforcement_mode=GatewayEnforcementMode.ENFORCE)
        after = client.invoke(_rotation_request(confirm=False)).decision
        self.assertEqual(after.enforcement_mode, PolicyEnforcementMode.ACTIVE)

    def test_confirmed_rotation_maps_to_its_own_denied_action_on_the_live_path(self) -> None:
        view = EffectivePolicyView()
        view.propagate_activation(policy_set_version="v1", enforcement_mode=GatewayEnforcementMode.ENFORCE)
        handlers = default_tool_handlers()
        emulator = FaithfulAgentCoreEmulator(policy_view=view, registered_tools=frozenset(handlers))
        client = AgentCoreGatewayClient(emulator, RecordingAuditSink())
        decision = client.invoke(_rotation_request(confirm=True)).decision
        self.assertEqual(decision.decision, Decision.DENY)
        self.assertIn("access_key_rotation_confirmed", decision.action_id)


if __name__ == "__main__":
    unittest.main()
