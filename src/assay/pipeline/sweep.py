"""Eligible deadline sweep selection and default application (LLD-08 §7)."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, Protocol

__all__ = ["SweepEffect", "SweepResult", "apply_sweep", "sweep_eligible"]

_ELIGIBLE_OPERATIONS = frozenset({"read", "write"})
_ELIGIBLE_ACTORS = frozenset({"human", "orchestrator"})
_REOPEN_SUFFIX = ":reopen"


class SweepRow(Protocol):
    """Open gate row as stored; ``deadline`` is a unix second or None."""

    @property
    def id(self) -> str: ...
    @property
    def kind(self) -> str: ...
    @property
    def deadline(self) -> int | None: ...
    @property
    def deadline_default(self) -> str | None: ...
    @property
    def criterion_id(self) -> str: ...
    @property
    def duration_seconds(self) -> int: ...


@dataclass(frozen=True)
class SweepEffect:
    id: str
    state: Literal["expired", "open"]
    decision: Literal["rejected", "escalated"] | None
    effective_at: int
    reopens: str | None = None
    kind: str | None = None
    criterion_id: str | None = None
    deadline_default: str | None = None
    deadline: int | None = None


@dataclass(frozen=True)
class SweepResult:
    applied: tuple[SweepEffect, ...]
    warning: Literal["signer_locked"] | None


def sweep_eligible(*, operation: str, actor: str, workspace_mode: str) -> bool:
    return (
        operation in _ELIGIBLE_OPERATIONS
        and actor in _ELIGIBLE_ACTORS
        and workspace_mode == "persistent"
    )


def _is_due(row: SweepRow, now: int) -> bool:
    deadline = row.deadline
    return (
        isinstance(deadline, int) and not isinstance(deadline, bool) and deadline <= now
    )


def apply_sweep(
    rows: Iterable[SweepRow], *, now: int, signer_locked: bool
) -> SweepResult:
    due = sorted(
        (row for row in rows if _is_due(row, now)),
        key=lambda row: (row.deadline, row.id),
    )
    if signer_locked:
        return SweepResult(applied=(), warning="signer_locked")

    effects: list[SweepEffect] = []
    for row in due:
        if row.deadline is None:
            continue
        if row.deadline_default == "reject":
            effects.append(_expired(row, "rejected"))
        elif row.deadline_default == "hold":
            effects.append(_expired(row, "escalated"))
            effects.append(
                SweepEffect(
                    id=row.id + _REOPEN_SUFFIX,
                    state="open",
                    decision=None,
                    effective_at=row.deadline,
                    reopens=row.id,
                    kind=row.kind,
                    criterion_id=row.criterion_id,
                    deadline_default=row.deadline_default,
                    deadline=now + row.duration_seconds,
                )
            )
        else:
            raise ValueError(
                f"sweep row {row.id!r} has unsupported deadline_default {row.deadline_default!r}"
            )
    return SweepResult(applied=tuple(effects), warning=None)


def _expired(row: SweepRow, decision: Literal["rejected", "escalated"]) -> SweepEffect:
    if row.deadline is None:
        raise ValueError("a due sweep row has a deadline")
    return SweepEffect(
        id=row.id,
        state="expired",
        decision=decision,
        effective_at=row.deadline,
        reopens=None,
    )
