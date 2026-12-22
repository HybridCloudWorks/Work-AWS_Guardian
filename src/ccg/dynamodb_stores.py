"""DynamoDB-shaped adapters for the durable stores (seam; no boto3 import).

The adapters speak the low-level DynamoDB client request shape (the one boto3's
``client("dynamodb")`` accepts) through an injected :class:`DynamoDbClient`
protocol, so this process never imports an AWS SDK and tests use a fake. The
real client is wired at deploy time (gate 0.2). The table is expected to use
on-demand billing and a TTL attribute named ``expires_at`` (epoch seconds).

Atomicity comes only from DynamoDB conditional writes; there are no
read-modify-write sequences outside a condition expression.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
import json
from typing import Any, Protocol

from .contracts import ToolOutcome, ToolResult
from .inmemory import DEFAULT_IDEMPOTENCY_STUCK_AFTER, DEFAULT_IDEMPOTENCY_TTL
from .ports import ReservationLostError, ReserveKind, ReserveOutcome

_CONDITIONAL_FAILED = "ConditionalCheckFailedException"

_STATE_IN_PROGRESS = "IN_PROGRESS"
_STATE_COMPLETED = "COMPLETED"


class DynamoDbClient(Protocol):
    """Subset of the low-level DynamoDB client used by the adapters."""

    def put_item(self, **kwargs: Any) -> Any:
        ...

    def get_item(self, **kwargs: Any) -> Mapping[str, Any]:
        ...

    def update_item(self, **kwargs: Any) -> Any:
        ...

    def delete_item(self, **kwargs: Any) -> Any:
        ...


def _is_conditional_failure(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if not isinstance(response, Mapping):
        return False
    error = response.get("Error")
    return isinstance(error, Mapping) and error.get("Code") == _CONDITIONAL_FAILED


def _epoch(moment: datetime) -> int:
    return int(moment.timestamp())


def _serialize_result(result: ToolResult) -> str:
    return json.dumps(result.to_record(), sort_keys=True, separators=(",", ":"))


def _deserialize_result(raw: str) -> ToolResult:
    record = json.loads(raw)
    return ToolResult(
        outcome=ToolOutcome(record["outcome"]),
        tool=record["tool"],
        target_arn=record["target_arn"],
        changed=bool(record["changed"]),
        message=record["message"],
        idempotency_replayed=bool(record.get("idempotency_replayed", False)),
        details=record.get("details") or {},
    )


class DynamoDbIdempotencyStore:
    """Conditional-reserve idempotency store over a DynamoDB table (key ``pk``)."""

    def __init__(
        self,
        client: DynamoDbClient,
        table_name: str,
        *,
        ttl: timedelta = DEFAULT_IDEMPOTENCY_TTL,
        stuck_after: timedelta = DEFAULT_IDEMPOTENCY_STUCK_AFTER,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not table_name:
            raise ValueError("table_name is required")
        self._client = client
        self._table = table_name
        self._ttl = ttl
        self._stuck_after = stuck_after
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @staticmethod
    def _key(scoped_key: str) -> dict[str, dict[str, str]]:
        return {"pk": {"S": f"idem#{scoped_key}"}}

    def reserve(self, scoped_key: str, digest: str, reservation_id: str) -> ReserveOutcome:
        for _ in range(3):
            now = self._clock()
            item = {
                **self._key(scoped_key),
                "digest": {"S": digest},
                "state": {"S": _STATE_IN_PROGRESS},
                "reservation_id": {"S": reservation_id},
                "reserved_at": {"N": str(_epoch(now))},
                "expires_at": {"N": str(_epoch(now + self._ttl))},
            }
            try:
                self._client.put_item(
                    TableName=self._table,
                    Item=item,
                    ConditionExpression="attribute_not_exists(pk) OR expires_at <= :now",
                    ExpressionAttributeValues={":now": {"N": str(_epoch(now))}},
                )
                return ReserveOutcome(ReserveKind.RESERVED)
            except Exception as exc:  # noqa: BLE001 - classified below, others re-raised.
                if not _is_conditional_failure(exc):
                    raise
            existing = self._client.get_item(
                TableName=self._table, Key=self._key(scoped_key), ConsistentRead=True
            ).get("Item")
            if existing is None:
                continue  # deleted between the failed put and the read; try again
            if existing["digest"]["S"] != digest:
                return ReserveOutcome(ReserveKind.CONFLICT)
            if existing["state"]["S"] == _STATE_COMPLETED:
                return ReserveOutcome(
                    ReserveKind.REPLAY, _deserialize_result(existing["result"]["S"])
                )
            reserved_at = datetime.fromtimestamp(int(existing["reserved_at"]["N"]), timezone.utc)
            if now - reserved_at > self._stuck_after:
                return ReserveOutcome(ReserveKind.STUCK)
            return ReserveOutcome(ReserveKind.IN_PROGRESS)
        # Persistent contention with a vanishing record: refuse rather than guess.
        return ReserveOutcome(ReserveKind.IN_PROGRESS)

    def complete(self, scoped_key: str, reservation_id: str, result: ToolResult) -> None:
        expires = _epoch(self._clock() + self._ttl)
        try:
            self._client.update_item(
                TableName=self._table,
                Key=self._key(scoped_key),
                UpdateExpression="SET #s = :done, #r = :result, expires_at = :exp",
                ConditionExpression="reservation_id = :rid AND #s = :inprog",
                ExpressionAttributeNames={"#s": "state", "#r": "result"},
                ExpressionAttributeValues={
                    ":done": {"S": _STATE_COMPLETED},
                    ":inprog": {"S": _STATE_IN_PROGRESS},
                    ":rid": {"S": reservation_id},
                    ":result": {"S": _serialize_result(result)},
                    ":exp": {"N": str(expires)},
                },
            )
        except Exception as exc:  # noqa: BLE001
            if _is_conditional_failure(exc):
                raise ReservationLostError("idempotency reservation is not owned") from exc
            raise

    def release(self, scoped_key: str, reservation_id: str) -> None:
        try:
            self._client.delete_item(
                TableName=self._table,
                Key=self._key(scoped_key),
                ConditionExpression="reservation_id = :rid AND #s = :inprog",
                ExpressionAttributeNames={"#s": "state"},
                ExpressionAttributeValues={
                    ":inprog": {"S": _STATE_IN_PROGRESS},
                    ":rid": {"S": reservation_id},
                },
            )
        except Exception as exc:  # noqa: BLE001
            if _is_conditional_failure(exc):
                raise ReservationLostError("idempotency reservation is not owned") from exc
            raise


class DynamoDbPolicyGenerationStore:
    """Policy generation persisted in DynamoDB with a conditional advance."""

    def __init__(self, client: DynamoDbClient, table_name: str, policy_engine_id: str) -> None:
        if not table_name or not policy_engine_id:
            raise ValueError("table_name and policy_engine_id are required")
        self._client = client
        self._table = table_name
        self._key = {"pk": {"S": f"policy-generation#{policy_engine_id}"}}

    def get(self) -> int:
        item = self._client.get_item(
            TableName=self._table, Key=self._key, ConsistentRead=True
        ).get("Item")
        if item is None:
            return 0
        return int(item["generation"]["N"])

    def advance(self, expected: int) -> bool:
        condition = (
            "attribute_not_exists(generation) OR generation = :exp"
            if expected == 0
            else "generation = :exp"
        )
        try:
            self._client.update_item(
                TableName=self._table,
                Key=self._key,
                UpdateExpression="SET generation = :new",
                ConditionExpression=condition,
                ExpressionAttributeValues={
                    ":exp": {"N": str(expected)},
                    ":new": {"N": str(expected + 1)},
                },
            )
        except Exception as exc:  # noqa: BLE001
            if _is_conditional_failure(exc):
                return False
            raise
        return True
