from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

from assay.contract.entities import ContextValueRecord


def _reassessment():
    from assay.pipeline.reassessment import (
        ReassessmentPlan,
        latest_outcomes,
        plan_reassessment,
        reassessment_token_budget,
        reuse_context,
    )

    return (
        ReassessmentPlan,
        latest_outcomes,
        plan_reassessment,
        reassessment_token_budget,
        reuse_context,
    )


_REPO = "c" * 64
_LANE = "d" * 64
_TOKEN = "e" * 64
_TOKEN_LIVE = "f" * 64
_FRESH = "a" * 64
_STALE = "b" * 64


def _value(
    name: str,
    value: object,
    digest: str,
    *,
    mode: str = "live",
) -> ContextValueRecord:
    return ContextValueRecord(
        name=name,
        value=value,
        resolver="static",
        source="declared",
        response_sha256=digest,
        mode=mode,
    )


def _view(items: tuple[ContextValueRecord, ...]) -> tuple[tuple[object, ...], ...]:
    return tuple(
        (
            item.name,
            item.value,
            item.resolver,
            item.source,
            item.response_sha256,
            item.mode,
        )
        for item in items
    )


def _contexts() -> tuple[
    tuple[ContextValueRecord, ...], tuple[ContextValueRecord, ...]
]:
    record_context = (
        _value("lane", "main", _LANE),
        _value("repo", 1, _REPO),
        _value("token", 3, _TOKEN),
        _value("stale", "old", _STALE),
    )
    resolved_context = (
        _value("lane", "side", _LANE),
        _value("repo", 1, _REPO, mode="reused"),
        _value("token", 3, _TOKEN_LIVE),
        _value("fresh", "new", _FRESH),
    )
    return record_context, resolved_context


def test_reuse_context_returns_resolved_values_live_when_context_is_live() -> None:
    *_, reuse_context = _reassessment()
    record_context, resolved_context = _contexts()

    reused = reuse_context(record_context, resolved_context, context_live=True)

    assert isinstance(reused, tuple)
    assert _view(reused) == (
        ("lane", "side", "static", "declared", _LANE, "live"),
        ("repo", 1, "static", "declared", _REPO, "live"),
        ("token", 3, "static", "declared", _TOKEN_LIVE, "live"),
        ("fresh", "new", "static", "declared", _FRESH, "live"),
    )


def test_reuse_context_reuses_only_unchanged_resolved_values() -> None:
    *_, reuse_context = _reassessment()
    record_context, resolved_context = _contexts()

    reused = reuse_context(record_context, resolved_context, context_live=False)

    assert isinstance(reused, tuple)
    assert _view(reused) == (
        ("lane", "side", "static", "declared", _LANE, "live"),
        ("repo", 1, "static", "declared", _REPO, "reused"),
        ("token", 3, "static", "declared", _TOKEN_LIVE, "live"),
        ("fresh", "new", "static", "declared", _FRESH, "live"),
    )


def test_reassessment_token_budget_keeps_the_full_budget() -> None:
    _, _, _, reassessment_token_budget, _ = _reassessment()
    assert reassessment_token_budget(250000, 249999) == 250000


def test_latest_outcomes_keeps_one_outcome_per_worker() -> None:
    # latest means the greatest submitted_at; a tie keeps the greatest outcome_id string.
    early = datetime(2026, 11, 1, tzinfo=UTC)
    later_at = datetime(2026, 11, 2, tzinfo=UTC)
    same = datetime(2026, 11, 3, tzinfo=UTC)
    only = SimpleNamespace(
        worker=SimpleNamespace(agent_id="worker-c"),
        submitted_at=early,
        outcome_id="only",
    )
    earlier = SimpleNamespace(
        worker=SimpleNamespace(agent_id="worker-b"),
        submitted_at=early,
        outcome_id="zzz",
    )
    later = SimpleNamespace(
        worker=SimpleNamespace(agent_id="worker-b"),
        submitted_at=later_at,
        outcome_id="aaa",
    )
    low_id = SimpleNamespace(
        worker=SimpleNamespace(agent_id="worker-a"),
        submitted_at=same,
        outcome_id="outcome-10",
    )
    high_id = SimpleNamespace(
        worker=SimpleNamespace(agent_id="worker-a"),
        submitted_at=same,
        outcome_id="outcome-2",
    )
    _, latest_outcomes, _, _, _ = _reassessment()

    kept = latest_outcomes((only, earlier, low_id, later, high_id))

    assert isinstance(kept, tuple)
    assert [item.worker.agent_id for item in kept] == sorted(
        ("worker-c", "worker-b", "worker-a"),
        key=lambda agent_id: agent_id.encode("utf-8"),
    )
    assert kept[0] is high_id
    assert kept[1] is later
    assert kept[2] is only


def test_plan_reassessment_uses_the_submission_dod_and_full_budget() -> None:
    record_context = (
        _value("repo", 1, _REPO),
        _value("lane", "main", _LANE),
        _value("stale", "old", _STALE),
    )
    resolved_context = (
        _value("repo", 1, _REPO),
        _value("lane", "side", _LANE),
    )
    submission_dod_version = 1
    ReassessmentPlan, _, plan_reassessment, _, reuse_context = _reassessment()

    plan = plan_reassessment(
        record_verdict_id="record-verdict",
        record_dod_version=1,
        submission_dod_version=submission_dod_version,
        requested_dod_version=2,
        context_live=False,
        record_context=record_context,
        resolved_context=resolved_context,
        token_budget=250000,
        recorded_usage=249999,
        signals=(),
    )

    assert isinstance(plan, ReassessmentPlan)
    assert plan.record_dod_version == submission_dod_version
    assert plan.dod_version == 2
    assert plan.reassessment_of == "record-verdict"
    assert plan.supersedes is None
    assert plan.events == ("verdict.issued",)
    assert plan.scorecard is False
    assert plan.audit is False
    assert plan.escalations == ()
    assert plan.blocked is None
    assert plan.context == reuse_context(
        record_context,
        resolved_context,
        context_live=False,
    )
    assert plan.token_budget == 250000


def test_plan_reassessment_blocks_a_committed_signal() -> None:
    _, _, plan_reassessment, _, _ = _reassessment()
    plan = plan_reassessment(
        record_verdict_id="record-verdict",
        record_dod_version=1,
        submission_dod_version=1,
        requested_dod_version=2,
        context_live=False,
        record_context=(),
        resolved_context=(),
        token_budget=250000,
        recorded_usage=249999,
        signals=("committed",),
    )

    assert plan.blocked == "binding_executed"
    assert plan.events == ()
    assert plan.supersedes is None


def test_plan_reassessment_blocks_a_dod_that_is_not_newer() -> None:
    _, _, plan_reassessment, _, _ = _reassessment()
    plan = plan_reassessment(
        record_verdict_id="record-verdict",
        record_dod_version=1,
        submission_dod_version=1,
        requested_dod_version=1,
        context_live=False,
        record_context=(),
        resolved_context=(),
        token_budget=250000,
        recorded_usage=249999,
        signals=(),
    )

    assert plan.blocked == "dod_version_not_newer"
    assert plan.events == ()
    assert plan.supersedes is None
