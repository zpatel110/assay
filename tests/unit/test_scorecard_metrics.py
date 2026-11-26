from __future__ import annotations

from types import SimpleNamespace

import pytest


def _metrics():
    from assay.scorecard.metrics import (
        order_agents,
        rate_bp,
        select_window,
        wilson_half_width_bp,
    )

    return order_agents, rate_bp, select_window, wilson_half_width_bp


def _fact(
    agent_id: str, effective_at: int, event_seq: int, value: str
) -> SimpleNamespace:
    return SimpleNamespace(
        agent_id=agent_id,
        effective_at=effective_at,
        event_seq=event_seq,
        value=value,
    )


def _row(
    agent_id: str,
    *,
    n: int,
    first_pass: int,
    post_failure: int,
    cost: int | None,
) -> SimpleNamespace:
    return SimpleNamespace(
        agent_id=agent_id,
        n=n,
        first_pass=first_pass,
        post_failure=post_failure,
        cost=cost,
    )


def test_rate_bp_returns_none_when_denominator_is_zero() -> None:
    _, rate_bp, _, _ = _metrics()

    assert rate_bp(1, 0) is None


def test_rate_bp_one_over_two_is_5000() -> None:
    _, rate_bp, _, _ = _metrics()
    result = rate_bp(1, 2)

    assert result == 5000
    assert type(result) is int


def test_rate_bp_two_over_three_is_6667() -> None:
    _, rate_bp, _, _ = _metrics()
    result = rate_bp(2, 3)

    assert result == 6667
    assert type(result) is int


def test_wilson_half_width_bp_returns_none_when_n_is_zero() -> None:
    _, _, _, wilson_half_width_bp = _metrics()

    assert wilson_half_width_bp(0, 0) is None


def test_wilson_half_width_bp_known_widths_are_ints() -> None:
    _, _, _, wilson_half_width_bp = _metrics()
    one_of_two = wilson_half_width_bp(1, 2)
    zero_of_one = wilson_half_width_bp(0, 1)
    five_of_five = wilson_half_width_bp(5, 5)

    assert one_of_two == 4055
    assert zero_of_one == 3967
    assert five_of_five == 2172
    assert type(one_of_two) is int
    assert type(zero_of_one) is int
    assert type(five_of_five) is int


def test_select_window_last_keeps_the_greater_fact_per_agent() -> None:
    a_earlier = _fact("a", 5, 1, "a-earlier")
    a_later = _fact("a", 5, 4, "a-later")
    b_earlier = _fact("b", 3, 9, "b-earlier")
    b_later = _fact("b", 4, 1, "b-later")
    _, _, select_window, _ = _metrics()

    selected = list(select_window((a_earlier, b_later, b_earlier, a_later), last=1))

    assert len(selected) == 2
    assert a_later in selected
    assert b_later in selected
    assert a_earlier not in selected
    assert b_earlier not in selected


def test_select_window_days_keeps_facts_at_or_after_now_minus_one_day() -> None:
    now = 100000
    kept = _fact("kept", now - 86400, 1, "inside")
    dropped = _fact("dropped", now - 86400 - 1, 1, "outside")
    _, _, select_window, _ = _metrics()

    selected = list(select_window((dropped, kept), days=1, now=now))

    assert selected == [kept]


def test_select_window_rejects_last_and_days_together() -> None:
    fact = _fact("a", 1, 1, "value")
    _, _, select_window, _ = _metrics()

    with pytest.raises(ValueError):
        select_window((fact,), last=1, days=1)


def test_select_window_without_last_or_days_returns_every_fact() -> None:
    facts = (
        _fact("a", 1, 1, "one"),
        _fact("a", 2, 1, "two"),
        _fact("b", 3, 1, "three"),
    )
    _, _, select_window, _ = _metrics()

    assert list(select_window(facts)) == list(facts)


def test_order_agents_puts_lower_first_pass_and_small_n_later() -> None:
    strong = _row("b", n=5, first_pass=9000, post_failure=0, cost=0)
    weaker = _row("a", n=5, first_pass=8000, post_failure=0, cost=0)
    unproven = _row("A", n=1, first_pass=10000, post_failure=0, cost=0)
    order_agents, _, _, _ = _metrics()

    ordered = list(order_agents((unproven, weaker, strong), min_n=5))

    assert ordered == [strong, weaker, unproven]


def test_order_agents_smaller_post_failure_comes_first_when_first_pass_ties() -> None:
    higher_failure = _row("a", n=5, first_pass=9000, post_failure=2, cost=1)
    lower_failure = _row("z", n=5, first_pass=9000, post_failure=1, cost=1)
    order_agents, _, _, _ = _metrics()

    ordered = list(order_agents((higher_failure, lower_failure), min_n=5))

    assert ordered == [lower_failure, higher_failure]


def test_order_agents_null_cost_comes_after_numeric_cost_when_earlier_keys_tie() -> (
    None
):
    numeric = _row("z", n=5, first_pass=9000, post_failure=1, cost=0)
    missing = _row("a", n=5, first_pass=9000, post_failure=1, cost=None)
    order_agents, _, _, _ = _metrics()

    ordered = list(order_agents((missing, numeric), min_n=5))

    assert ordered == [numeric, missing]


def test_order_agents_breaks_ties_by_agent_id_utf8_ascending() -> None:
    upper = _row("B", n=5, first_pass=9000, post_failure=1, cost=1)
    lower = _row("a", n=5, first_pass=9000, post_failure=1, cost=1)
    accented = _row("ä", n=5, first_pass=9000, post_failure=1, cost=1)
    order_agents, _, _, _ = _metrics()

    ordered = list(order_agents((accented, lower, upper), min_n=5))

    assert [row.agent_id for row in ordered] == ["B", "a", "ä"]
    assert [row.agent_id.encode("utf-8") for row in ordered] == sorted(
        row.agent_id.encode("utf-8") for row in ordered
    )
