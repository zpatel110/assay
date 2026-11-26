"""Integer basis-point scorecard metrics, windowing, and agent ordering (LLD-09 §5)."""

from __future__ import annotations

import time
from collections.abc import Iterable
from decimal import ROUND_HALF_UP, Decimal, localcontext
from typing import Protocol, TypeVar

_PRECISION = 28
_BASIS_POINTS = Decimal(10000)
_SECONDS_PER_DAY = 86400
_Z = Decimal("1.96")


class _WindowFact(Protocol):
    @property
    def agent_id(self) -> str: ...

    @property
    def effective_at(self) -> int: ...

    @property
    def event_seq(self) -> int: ...


class _OrderRow(Protocol):
    @property
    def agent_id(self) -> str: ...

    @property
    def n(self) -> int: ...

    @property
    def first_pass(self) -> int | None: ...

    @property
    def post_failure(self) -> int: ...

    @property
    def cost(self) -> int | None: ...


_FactT = TypeVar("_FactT", bound=_WindowFact)
_RowT = TypeVar("_RowT", bound=_OrderRow)


def _to_bp(value: Decimal) -> int:
    return int((value * _BASIS_POINTS).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def rate_bp(numerator: int, denominator: int) -> int | None:
    """Return numerator/denominator in basis points, or None for an empty sample."""
    if denominator == 0:
        return None
    with localcontext() as context:
        context.prec = _PRECISION
        return _to_bp(Decimal(numerator) / Decimal(denominator))


def wilson_half_width_bp(successes: int, n: int) -> int | None:
    """Return the 95% Wilson score half-width in basis points, or None when n is 0."""
    if n == 0:
        return None
    with localcontext() as context:
        context.prec = _PRECISION
        p = Decimal(successes) / Decimal(n)
        z_squared = _Z * _Z
        denom = 1 + z_squared / n
        radicand = p * (1 - p) / n + z_squared / (4 * n * n)
        margin = _Z * radicand.sqrt() / denom
        return _to_bp(margin)


def select_window(
    facts: Iterable[_FactT],
    *,
    last: int | None = None,
    days: int | None = None,
    now: int | None = None,
) -> list[_FactT]:
    """Keep the facts inside a last-N-per-agent or trailing-days window."""
    if last is not None and days is not None:
        raise ValueError("last and days are mutually exclusive")
    if days is not None:
        current = int(time.time()) if now is None else now
        cutoff = current - days * _SECONDS_PER_DAY
        return [fact for fact in facts if fact.effective_at >= cutoff]
    if last is None:
        return list(facts)
    grouped: dict[str, list[_FactT]] = {}
    for fact in facts:
        grouped.setdefault(fact.agent_id, []).append(fact)
    selected: list[_FactT] = []
    for group in grouped.values():
        ordered = sorted(group, key=lambda fact: (fact.effective_at, fact.event_seq))
        selected.extend(ordered[-last:] if last > 0 else ())
    return selected


def _order_key(
    row: _OrderRow, min_n: int
) -> tuple[int, tuple[int, int], int, tuple[int, int], bytes]:
    first_pass = (1, 0) if row.first_pass is None else (0, -row.first_pass)
    cost = (1, 0) if row.cost is None else (0, row.cost)
    return (
        0 if row.n >= min_n else 1,
        first_pass,
        row.post_failure,
        cost,
        row.agent_id.encode("utf-8"),
    )


def order_agents(rows: Iterable[_RowT], *, min_n: int = 5) -> list[_RowT]:
    """Order rank rows by eligibility, first pass, post-failure, cost, then agent_id."""
    return sorted(rows, key=lambda row: _order_key(row, min_n))


__all__ = ["order_agents", "rate_bp", "select_window", "wilson_half_width_bp"]
