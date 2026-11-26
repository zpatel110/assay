"""R1-53: mismatch precedence and readback closure plans.

Imports fail until assay.pipeline.readback exists.
"""

from collections.abc import Sequence

import pytest

from assay.pipeline.readback import choose_mismatch, closure_plan


def _assert_at_most_one_mismatch(plan: tuple[str, ...]) -> None:
    mismatches = [token for token in plan if token.startswith("readback.mismatch")]
    assert len(mismatches) <= 1


@pytest.mark.parametrize(
    ("reasons", "expected"),
    [
        ((), None),
        ([], None),
        (("early",), "early"),
        (("evaluation_error",), "evaluation_error"),
        (("assertion_false",), "assertion_false"),
        (("assertion_false", "early"), "early"),
        (("early", "assertion_false"), "early"),
        (("evaluation_error", "assertion_false"), "evaluation_error"),
        (("assertion_false", "evaluation_error"), "evaluation_error"),
        (("early", "evaluation_error"), "early"),
        (("evaluation_error", "early"), "early"),
        (("assertion_false", "evaluation_error", "early"), "early"),
        (("early", "early"), "early"),
        (("evaluation_error", "evaluation_error"), "evaluation_error"),
        (("assertion_false", "assertion_false"), "assertion_false"),
    ],
)
def test_choose_mismatch_precedence(
    reasons: Sequence[str], expected: str | None
) -> None:
    assert choose_mismatch(reasons) == expected


@pytest.mark.parametrize(
    "reasons",
    [
        ("nope",),
        ("",),
        ("EARLY",),
        ("early", "bogus"),
        ("assertion_false", "unknown"),
    ],
)
def test_choose_mismatch_unknown_raises(reasons: Sequence[str]) -> None:
    with pytest.raises(ValueError):
        choose_mismatch(reasons)


def test_closure_plan_is_keyword_only() -> None:
    with pytest.raises(TypeError):
        closure_plan("committed", "pending", False, None)  # type: ignore[misc]


def test_committed_pending_without_mismatch_closes_committed() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="pending",
        first_signal=False,
        mismatch=None,
    )
    assert plan == ("signal.recorded", "readback.closed:committed")
    _assert_at_most_one_mismatch(plan)


def test_committed_pending_early_mismatch_closes_mismatch() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="pending",
        first_signal=False,
        mismatch="early",
    )
    assert plan == (
        "signal.recorded",
        "readback.mismatch:early",
        "escalation.opened:readback_mismatch",
        "readback.closed:mismatch",
    )
    _assert_at_most_one_mismatch(plan)


def test_committed_when_already_committed_is_duplicate() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="committed",
        first_signal=False,
        mismatch=None,
    )
    assert plan == (
        "signal.recorded",
        "readback.duplicate",
        "escalation.opened:readback_duplicate",
        "readback.closed:duplicate",
    )
    _assert_at_most_one_mismatch(plan)


def test_committed_after_not_executed_records_duplicate_and_one_mismatch() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="not_executed",
        first_signal=True,
        mismatch="assertion_false",
    )
    assert plan == (
        "signal.recorded",
        "readback.duplicate",
        "escalation.opened:readback_duplicate",
        "readback.mismatch:assertion_false",
        "escalation.opened:readback_mismatch",
        "readback.closed:mismatch",
    )
    assert sum(token.startswith("readback.mismatch") for token in plan) == 1


def test_leaked_with_origin_and_early_mismatch_does_not_close() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="leaked",
        first_signal=True,
        mismatch="early",
    )
    assert plan == (
        "signal.recorded",
        "readback.duplicate",
        "escalation.opened:readback_duplicate",
        "readback.mismatch:early",
        "escalation.opened:readback_mismatch",
    )
    assert not any(token.startswith("readback.closed") for token in plan)
    assert sum(token.startswith("readback.mismatch") for token in plan) == 1


def test_leaked_without_origin_records_signal_only() -> None:
    plan = closure_plan(
        kind="committed",
        pre_state="leaked",
        first_signal=False,
        mismatch=None,
    )
    assert plan == ("signal.recorded",)
    assert "readback.duplicate" not in plan
    _assert_at_most_one_mismatch(plan)


def test_not_executed_pending_closes_not_executed() -> None:
    plan = closure_plan(
        kind="not_executed",
        pre_state="pending",
        first_signal=False,
        mismatch=None,
    )
    assert plan == ("signal.recorded", "readback.closed:not_executed")
    _assert_at_most_one_mismatch(plan)


def test_not_executed_after_committed_raises() -> None:
    with pytest.raises(ValueError):
        closure_plan(
            kind="not_executed",
            pre_state="committed",
            first_signal=False,
            mismatch=None,
        )


def test_committed_from_cancelled_raises() -> None:
    with pytest.raises(ValueError):
        closure_plan(
            kind="committed",
            pre_state="cancelled",
            first_signal=False,
            mismatch=None,
        )


@pytest.mark.parametrize("mismatch", ["early", "evaluation_error", "assertion_false"])
def test_not_executed_with_mismatch_raises(mismatch: str) -> None:
    with pytest.raises(ValueError):
        closure_plan(
            kind="not_executed",
            pre_state="pending",
            first_signal=False,
            mismatch=mismatch,
        )
