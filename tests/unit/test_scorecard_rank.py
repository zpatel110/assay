from __future__ import annotations

from types import SimpleNamespace


def test_last_one_keeps_only_the_later_fact_for_one_agent() -> None:
    from assay.scorecard.metrics import select_window

    earlier = SimpleNamespace(
        agent_id="agent-1",
        effective_at=1,
        event_seq=2,
        value="earlier",
    )
    later = SimpleNamespace(
        agent_id="agent-1",
        effective_at=2,
        event_seq=1,
        value="later",
    )
    selected = list(select_window((earlier, later), last=1))

    assert selected == [later]
