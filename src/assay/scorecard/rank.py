"""Windowed agent rank over projected scorecard facts (LLD-09 §5)."""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from assay.contract.entities import (
    DeliveryReadings,
    DiscoveryReadings,
    RateReading,
    RatioReading,
    Scorecard,
)
from assay.contract.schema import RankComponents, RankedAgent, RankQuery, RankResult
from assay.events.payloads import ScorecardUpdatedV1
from assay.scorecard.metrics import (
    order_agents,
    rate_bp,
    select_window,
    wilson_half_width_bp,
)
from assay.store.models import ScorecardFact
from assay.store.sqlite import open_sqlite_store
from assay.stores import StateStore, StoreOpenRequest

_BUSY_TIMEOUT_MS = 5_000
_INLINE_MAX_BYTES = 1_048_576
_MIN_N = 5
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECONDS_PER_SECOND = 1_000_000
_SECONDS_PER_DAY = 86_400


@dataclass(frozen=True)
class _WindowedFact:
    agent_id: str
    effective_at: int
    event_seq: int
    fact: ScorecardFact


def _epoch_microseconds(moment: datetime) -> int:
    return (moment.astimezone(UTC) - _EPOCH) // timedelta(microseconds=1)


def _select(query: RankQuery, items: Iterable[_WindowedFact]) -> list[_WindowedFact]:
    if query.days is not None and query.last is None:
        cutoff = (
            int(time.time()) - query.days * _SECONDS_PER_DAY
        ) * _MICROSECONDS_PER_SECOND
        return [item for item in items if item.effective_at >= cutoff]
    return select_window(items, last=query.last, days=query.days)


@dataclass(frozen=True)
class _AgentRow:
    agent_id: str
    n: int
    first_pass: int | None
    post_failure: int
    cost: int | None
    facts: tuple[ScorecardFact, ...]
    first_pass_reading: RateReading


def _first_pass_reading(facts: list[ScorecardFact]) -> RateReading:
    first_attempts = [fact for fact in facts if fact.effective_attempt == 1]
    accepted = sum(1 for fact in first_attempts if fact.decision == "accepted")
    denominator = len(first_attempts)
    if denominator == 0:
        return RateReading(
            value=None,
            n=0,
            statistical_half_width=None,
            disagreement_penalty=None,
            confidence_half_width=None,
        )
    half_width = wilson_half_width_bp(accepted, denominator)
    return RateReading(
        value=rate_bp(accepted, denominator),
        n=denominator,
        statistical_half_width=half_width,
        disagreement_penalty=0,
        confidence_half_width=half_width,
    )


def _empty_rate() -> RateReading:
    return RateReading(value=None, n=0, confidence_half_width=None)


def _empty_ratio() -> RatioReading:
    return RatioReading(value=None, n=0, confidence_half_width=None)


def _readings(
    query: RankQuery, first_pass: RateReading
) -> DeliveryReadings | DiscoveryReadings:
    if query.work_type == "delivery":
        return DeliveryReadings(
            first_pass_acceptance=first_pass,
            human_needed=_empty_rate(),
            rework=_empty_rate(),
            mean_rubric_score=_empty_rate(),
            cost_ratio=_empty_ratio(),
            latency_ratio=_empty_ratio(),
            deadline_default_count=0,
            post_acceptance_failure=_empty_rate(),
        )
    return DiscoveryReadings(
        protocol_adherence=_empty_rate(),
        analysis_quality=_empty_rate(),
        post_acceptance_failure=_empty_rate(),
    )


def _event_seqs(store: StateStore) -> dict[str, int]:
    seqs: dict[str, int] = {}
    for event in store.events():
        if event.type != "scorecard.updated":
            continue
        payload = ScorecardUpdatedV1.model_validate(event.payload)
        seqs[payload.fact.verdict_id] = event.seq
    return seqs


def _facts(
    query: RankQuery, *, workspace: Path | None = None
) -> list[tuple[ScorecardFact, int]]:
    root = (Path.cwd() if workspace is None else workspace).expanduser().resolve()
    path = root / ".assay" / "assay.db"
    store = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=path,
            busy_timeout_ms=_BUSY_TIMEOUT_MS,
            inline_max_bytes=_INLINE_MAX_BYTES,
        )
    )
    facts = store.query(
        ScorecardFact, task_type=query.task_type, work_type=query.work_type
    )
    event_seqs = _event_seqs(store)
    return [
        (fact, event_seqs.get(fact.verdict_id, 0))
        for fact in facts
        if query.standard is None or fact.standard.hash == query.standard
    ]


def rank(query: RankQuery, *, workspace: Path | None = None) -> RankResult:
    """Rank every agent with a matching projected record fact in the query window."""
    grouped: dict[str, list[ScorecardFact]] = {}
    windowed = _select(
        query,
        (
            _WindowedFact(
                agent_id=fact.agent_id,
                effective_at=_epoch_microseconds(fact.effective_at),
                event_seq=event_seq,
                fact=fact,
            )
            for fact, event_seq in _facts(query, workspace=workspace)
        ),
    )
    for item in windowed:
        grouped.setdefault(item.agent_id, []).append(item.fact)
    rows = []
    for agent_id, facts in grouped.items():
        reading = _first_pass_reading(facts)
        rows.append(
            _AgentRow(
                agent_id=agent_id,
                n=len(facts),
                first_pass=reading.value,
                post_failure=0,
                cost=None,
                facts=tuple(facts),
                first_pass_reading=reading,
            )
        )
    agents = []
    for position, row in enumerate(order_agents(rows, min_n=_MIN_N), start=1):
        scorecard = Scorecard(
            agent_id=row.agent_id,
            task_type=query.task_type,
            work_type=query.work_type,
            standard=row.facts[0].standard,
            n=row.n,
            readings=_readings(query, row.first_pass_reading),
            low_sample=row.n < _MIN_N,
        )
        components = RankComponents(
            eligible_sample=row.n >= _MIN_N,
            first_pass_acceptance=row.first_pass_reading,
            post_acceptance_failure=_empty_rate(),
            cost_ratio=_empty_ratio(),
        )
        agents.append(
            RankedAgent(
                rank=position,
                scorecard=scorecard,
                components=components,
                composite_display=(
                    str(row.first_pass)
                    if query.work_type == "delivery" and isinstance(row.first_pass, int)
                    else None
                ),
            )
        )
    return RankResult(query=query, agents=tuple(agents))


__all__ = ["rank"]
