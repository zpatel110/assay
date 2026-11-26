"""Task cancellation planning (LLD-08 §8)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

__all__ = ["CancellationPlan", "plan_cancellation"]

_WORKER_ACTORS = frozenset({"worker", "actorless", "mcp-worker"})


@dataclass(frozen=True)
class CancellationPlan:
    refused: str | None = None
    replay: bool = False
    conflict: bool = False
    events: tuple[str, ...] = ()
    escalation_ids: tuple[str, ...] = ()
    expectation_ids: tuple[str, ...] = ()
    outcome_ids: tuple[str, ...] = ()


def _ids_in(rows: Iterable[tuple[str, str]], states: frozenset[str]) -> tuple[str, ...]:
    return tuple(sorted(row_id for row_id, state in rows if state in states))


def plan_cancellation(
    *,
    actor: str,
    task_state: str,
    stored_reason: str | None,
    reason: str,
    escalations: Iterable[tuple[str, str]],
    expectations: Iterable[tuple[str, str]],
    outcomes: Iterable[tuple[str, str]],
) -> CancellationPlan:
    if actor in _WORKER_ACTORS:
        return CancellationPlan(refused="worker_forbidden")

    if task_state != "open":
        if stored_reason == reason:
            return CancellationPlan(replay=True)
        return CancellationPlan(conflict=True)

    escalation_ids = _ids_in(escalations, frozenset({"open"}))
    expectation_ids = _ids_in(expectations, frozenset({"pending"}))
    outcome_ids = _ids_in(outcomes, frozenset({"submitted", "unassessed"}))

    events = (
        ("task.cancelled",)
        + ("escalation.cancelled",) * len(escalation_ids)
        + ("readback.closed",) * len(expectation_ids)
        + ("outcome.withdrawn",) * len(outcome_ids)
    )
    return CancellationPlan(
        events=events,
        escalation_ids=escalation_ids,
        expectation_ids=expectation_ids,
        outcome_ids=outcome_ids,
    )
