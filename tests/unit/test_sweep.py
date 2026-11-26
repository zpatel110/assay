"""Eligible deadline sweep selection and default application."""

from dataclasses import dataclass

import pytest

from assay.pipeline.sweep import apply_sweep, sweep_eligible


@dataclass(frozen=True)
class OpenRow:
    """Open row submitted to the sweep. ``deadline`` is a unix second or None."""

    id: str
    kind: str
    deadline: int | None
    deadline_default: str | None
    criterion_id: str
    duration_seconds: int


@pytest.mark.parametrize(
    ("operation", "actor", "workspace_mode", "eligible"),
    [
        ("read", "human", "persistent", True),
        ("write", "human", "persistent", True),
        ("read", "orchestrator", "persistent", True),
        ("write", "orchestrator", "persistent", True),
        ("read", "worker", "persistent", False),
        ("write", "worker", "persistent", False),
        ("read", "actorless", "persistent", False),
        ("read", "mcp-worker", "persistent", False),
        ("export", "human", "persistent", False),
        ("verify", "human", "persistent", False),
        ("backup", "human", "persistent", False),
        ("read", "human", "ephemeral", False),
        ("write", "human", "ephemeral", False),
        ("read", "orchestrator", "ephemeral", False),
    ],
)
def test_sweep_eligible(operation, actor, workspace_mode, eligible):
    assert (
        sweep_eligible(
            operation=operation,
            actor=actor,
            workspace_mode=workspace_mode,
        )
        is eligible
    )


def test_reject_applies_each_due_row_once_per_call():
    now = 1_700_000_000
    at_deadline = OpenRow(
        id="a",
        kind="human",
        deadline=now,
        deadline_default="reject",
        criterion_id="criterion.human",
        duration_seconds=60,
    )
    earlier = OpenRow(
        id="z",
        kind="policy",
        deadline=now - 5,
        deadline_default="reject",
        criterion_id="criterion.policy",
        duration_seconds=60,
    )
    undated = OpenRow(
        id="leak",
        kind="missing",
        deadline=None,
        deadline_default=None,
        criterion_id="criterion.missing",
        duration_seconds=0,
    )
    upcoming = OpenRow(
        id="later",
        kind="binding",
        deadline=now + 1,
        deadline_default="reject",
        criterion_id="criterion.binding",
        duration_seconds=60,
    )

    once = apply_sweep([at_deadline], now=now, signer_locked=False)
    assert once.warning is None
    assert isinstance(once.applied, tuple)
    assert len(once.applied) == 1
    effect = once.applied[0]
    assert effect.id == at_deadline.id
    assert effect.state == "expired"
    assert effect.decision == "rejected"
    assert effect.effective_at == at_deadline.deadline
    assert effect.reopens is None

    again = apply_sweep([at_deadline], now=now, signer_locked=False)
    assert len(again.applied) == 1
    assert again.applied[0].id == at_deadline.id
    assert again.applied[0].state == "expired"
    assert again.applied[0].decision == "rejected"
    assert again.applied[0].effective_at == at_deadline.deadline
    assert again.applied[0].reopens is None

    selected = apply_sweep(
        [upcoming, at_deadline, undated, earlier],
        now=now,
        signer_locked=False,
    )
    assert isinstance(selected.applied, tuple)
    assert [item.id for item in selected.applied] == ["z", "a"]
    expired_earlier, expired_now = selected.applied
    assert expired_earlier.state == "expired"
    assert expired_earlier.decision == "rejected"
    assert expired_earlier.effective_at == earlier.deadline
    assert expired_earlier.effective_at != now
    assert expired_earlier.reopens is None
    assert expired_now.state == "expired"
    assert expired_now.decision == "rejected"
    assert expired_now.effective_at == at_deadline.deadline
    assert expired_now.reopens is None

    none_due = apply_sweep([undated, upcoming], now=now, signer_locked=False)
    assert none_due.warning is None
    assert none_due.applied == ()


def test_same_deadline_orders_reject_ids_by_id():
    now = 1_700_000_000
    row_b = OpenRow(
        id="b",
        kind="human",
        deadline=now,
        deadline_default="reject",
        criterion_id="criterion.human",
        duration_seconds=30,
    )
    row_a = OpenRow(
        id="a",
        kind="policy",
        deadline=now,
        deadline_default="reject",
        criterion_id="criterion.policy",
        duration_seconds=45,
    )
    result = apply_sweep([row_b, row_a], now=now, signer_locked=False)
    assert isinstance(result.applied, tuple)
    assert [effect.id for effect in result.applied] == ["a", "b"]
    assert [effect.effective_at for effect in result.applied] == [
        row_a.deadline,
        row_b.deadline,
    ]
    assert all(effect.state == "expired" for effect in result.applied)
    assert all(effect.decision == "rejected" for effect in result.applied)
    assert all(effect.reopens is None for effect in result.applied)


def test_signer_locked_returns_warning_and_applies_nothing():
    now = 1_700_000_000
    due = OpenRow(
        id="due",
        kind="human",
        deadline=now,
        deadline_default="reject",
        criterion_id="criterion.human",
        duration_seconds=60,
    )
    result = apply_sweep([due], now=now, signer_locked=True)
    assert result.warning == "signer_locked"
    assert result.applied == ()


def test_hold_reopens_expired_row_at_now_plus_duration():
    now = 1_700_000_000
    duration = 900
    row = OpenRow(
        id="hold-1",
        kind="binding",
        deadline=now - 10,
        deadline_default="hold",
        criterion_id="criterion.binding",
        duration_seconds=duration,
    )
    result = apply_sweep([row], now=now, signer_locked=False)
    assert result.warning is None
    assert isinstance(result.applied, tuple)
    assert len(result.applied) == 2

    expired = next(effect for effect in result.applied if effect.id == row.id)
    reopened = next(effect for effect in result.applied if effect.reopens == row.id)
    assert expired.state == "expired"
    assert expired.decision == "escalated"
    assert expired.effective_at == row.deadline
    assert expired.effective_at != now
    assert expired.reopens is None
    assert reopened.id != row.id
    assert reopened.reopens == row.id
    assert reopened.kind == row.kind
    assert reopened.criterion_id == row.criterion_id
    assert reopened.deadline_default == row.deadline_default
    assert reopened.deadline == now + duration
    assert reopened.state == "open"
