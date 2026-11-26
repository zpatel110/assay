"""Pure reassessment planning: context reuse, judge budget, and bulk selection.

LLD-06 §8–§10. Nothing here reads a store or appends an event.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from assay.contract.entities import ContextValueRecord

_REUSE_FIELDS = frozenset({"value", "resolver", "source", "response_sha256"})


@dataclass(frozen=True, slots=True)
class ReassessmentPlan:
    dod_version: int
    record_dod_version: int
    reassessment_of: str
    supersedes: None
    events: tuple[str, ...]
    scorecard: bool
    audit: bool
    escalations: tuple[object, ...]
    blocked: str | None
    context: tuple[ContextValueRecord, ...]
    token_budget: int


def reuse_context(
    record_context: Iterable[Any],
    resolved_context: Iterable[Any],
    *,
    context_live: bool,
) -> tuple[ContextValueRecord, ...]:
    """Return resolved values in order, reusing unchanged record values (§10)."""

    resolved = tuple(_record(item) for item in resolved_context)
    if context_live:
        return tuple(_with_mode(item, "live") for item in resolved)
    recorded = {item.name: item for item in map(_record, record_context)}
    return tuple(
        _with_mode(recorded[item.name], "reused")
        if item.name in recorded and _unchanged(recorded[item.name], item)
        else _with_mode(item, "live")
        for item in resolved
    )


def reassessment_token_budget(token_budget: int, recorded_usage: int) -> int:
    """A reassessment has its own judge budget; recorded usage never reduces it."""

    del recorded_usage
    return token_budget


def latest_outcomes(outcomes: Iterable[Any]) -> tuple[Any, ...]:
    """Keep the latest outcome per worker, ordered by UTF-8 agent id (§10)."""

    latest: dict[str, Any] = {}
    for outcome in outcomes:
        agent_id = outcome.worker.agent_id
        kept = latest.get(agent_id)
        if kept is None or _recency(outcome) > _recency(kept):
            latest[agent_id] = outcome
    return tuple(
        latest[agent_id]
        for agent_id in sorted(latest, key=lambda agent_id: agent_id.encode("utf-8"))
    )


def plan_reassessment(
    *,
    record_verdict_id: str,
    record_dod_version: int,
    submission_dod_version: int,
    requested_dod_version: int,
    context_live: bool,
    record_context: Iterable[Any],
    resolved_context: Iterable[Any],
    token_budget: int,
    recorded_usage: int,
    signals: Iterable[str],
) -> ReassessmentPlan:
    """Plan one reassessment against the pinned submission-time DoD (§10)."""

    blocked: str | None = None
    if requested_dod_version <= record_dod_version:
        blocked = "dod_version_not_newer"
    elif "committed" in tuple(signals):
        blocked = "binding_executed"
    return ReassessmentPlan(
        dod_version=requested_dod_version,
        record_dod_version=submission_dod_version,
        reassessment_of=record_verdict_id,
        supersedes=None,
        events=() if blocked is not None else ("verdict.issued",),
        scorecard=False,
        audit=False,
        escalations=(),
        blocked=blocked,
        context=reuse_context(
            record_context, resolved_context, context_live=context_live
        ),
        token_budget=reassessment_token_budget(token_budget, recorded_usage),
    )


def _record(item: Any) -> ContextValueRecord:
    if isinstance(item, ContextValueRecord):
        return item
    return ContextValueRecord.model_validate(item, from_attributes=True)


def _with_mode(
    item: ContextValueRecord, mode: Literal["live", "reused"]
) -> ContextValueRecord:
    return item.model_copy(update={"mode": mode})


def _unchanged(recorded: ContextValueRecord, resolved: ContextValueRecord) -> bool:
    include = set(_REUSE_FIELDS)
    return recorded.model_dump(mode="json", include=include) == resolved.model_dump(
        mode="json", include=include
    )


def _recency(outcome: Any) -> tuple[Any, str]:
    return (outcome.submitted_at, outcome.outcome_id)


__all__ = [
    "ReassessmentPlan",
    "latest_outcomes",
    "plan_reassessment",
    "reassessment_token_budget",
    "reuse_context",
]
