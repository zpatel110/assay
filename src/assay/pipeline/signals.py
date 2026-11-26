"""Pure helpers for classifying outcome signals and resolving withdrawals."""

from collections.abc import Sequence
from typing import Protocol, TypeVar

__all__ = ["active_signals", "is_negative"]

_NEGATIVE_KINDS = frozenset({"reopened", "rolled_back", "complaint", "defect"})


class _Signal(Protocol):
    @property
    def signal_id(self) -> str: ...

    @property
    def withdraws(self) -> str | None: ...


_S = TypeVar("_S", bound=_Signal)


def is_negative(kind: str) -> bool:
    return kind in _NEGATIVE_KINDS


def active_signals(signals: Sequence[_S]) -> tuple[_S, ...]:
    withdrawn = {s.withdraws for s in signals if s.withdraws is not None}
    return tuple(
        s for s in signals if s.withdraws is None and s.signal_id not in withdrawn
    )
