"""Task cancellation planning (LLD-08 §8)."""

from assay.pipeline.cancellation import plan_cancellation

_FORBIDDEN_EVENTS = (
    "verdict.issued",
    "readback.mismatch",
    "readback.duplicate",
    "readback.missing",
    "scorecard.fact",
)


def test_worker_cancel_is_forbidden() -> None:
    plan = plan_cancellation(
        actor="worker",
        task_state="open",
        stored_reason=None,
        reason="stop",
        escalations=(),
        expectations=(),
        outcomes=(),
    )

    assert plan.refused == "worker_forbidden"
    assert plan.events == ()
    assert plan.replay is False
    assert plan.conflict is False


def test_human_cancel_orders_open_rows_and_omits_terminal() -> None:
    plan = plan_cancellation(
        actor="human",
        task_state="open",
        stored_reason=None,
        reason="stop",
        escalations=(("e2", "open"), ("e1", "open"), ("e3", "resolved")),
        expectations=(("v2", "pending"), ("v1", "pending"), ("v3", "closed")),
        outcomes=(("s2", "submitted"), ("s1", "unassessed"), ("s3", "accepted")),
    )

    assert plan.events == (
        "task.cancelled",
        "escalation.cancelled",
        "escalation.cancelled",
        "readback.closed",
        "readback.closed",
        "outcome.withdrawn",
        "outcome.withdrawn",
    )
    assert plan.escalation_ids == ("e1", "e2")
    assert plan.expectation_ids == ("v1", "v2")
    assert plan.outcome_ids == ("s1", "s2")
    assert plan.refused is None
    assert plan.replay is False
    assert plan.conflict is False
    assert not any(name in plan.events for name in _FORBIDDEN_EVENTS)


def test_matching_stored_reason_replays_cancelled_task() -> None:
    plan = plan_cancellation(
        actor="human",
        task_state="cancelled",
        stored_reason="stop",
        reason="stop",
        escalations=(),
        expectations=(),
        outcomes=(),
    )

    assert plan.replay is True
    assert plan.events == ()
    assert plan.conflict is False
    assert plan.refused is None


def test_different_reason_conflicts_on_cancelled_task() -> None:
    plan = plan_cancellation(
        actor="human",
        task_state="cancelled",
        stored_reason="stop",
        reason="other",
        escalations=(),
        expectations=(),
        outcomes=(),
    )

    assert plan.conflict is True
    assert plan.events == ()
    assert plan.replay is False
    assert plan.refused is None
