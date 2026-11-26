"""Failing tests for assay.pipeline.signals (R1-48)."""

from types import SimpleNamespace

import pytest

from assay.pipeline.signals import active_signals, is_negative


def _signal(signal_id, kind="confirmed_good", withdraws=None):
    return SimpleNamespace(signal_id=signal_id, kind=kind, withdraws=withdraws)


@pytest.mark.parametrize(
    "kind",
    ["reopened", "rolled_back", "complaint", "defect"],
)
def test_is_negative_true_for_negative_kinds(kind):
    assert is_negative(kind) is True


@pytest.mark.parametrize(
    "kind",
    ["confirmed_good", "committed", "not_executed"],
)
def test_is_negative_false_for_non_negative_kinds(kind):
    assert is_negative(kind) is False


def test_active_signals_empty_stays_empty():
    assert active_signals(()) == ()


def test_active_signals_keeps_unreferenced_signals_in_input_order():
    first = _signal("s1", kind="confirmed_good")
    second = _signal("s2", kind="committed")
    third = _signal("s3", kind="defect")
    assert active_signals((first, second, third)) == (first, second, third)


def test_active_signals_drops_withdrawn_signal_and_the_withdrawal():
    kept = _signal("keep", kind="confirmed_good")
    withdrawn = _signal("gone", kind="defect")
    withdrawal = _signal("wd", kind="reopened", withdraws="gone")
    later = _signal("later", kind="committed")

    assert active_signals((kept, withdrawn, withdrawal, later)) == (kept, later)


def test_active_signals_withdrawal_is_not_returned_when_target_is_absent():
    stay = _signal("stay", kind="not_executed")
    withdrawal = _signal("wd", kind="complaint", withdraws="missing")

    assert active_signals((withdrawal, stay)) == (stay,)


def test_active_signals_withdrawal_before_target_still_removes_target():
    withdrawal = _signal("w", kind="rolled_back", withdraws="target")
    target = _signal("target", kind="defect")
    stay = _signal("stay", kind="confirmed_good")

    assert active_signals((withdrawal, target, stay)) == (stay,)


def test_active_signals_multiple_withdrawals_keep_only_unreferenced_in_order():
    first = _signal("a", kind="complaint")
    kept_early = _signal("b", kind="committed")
    third = _signal("c", kind="reopened")
    kept_late = _signal("d", kind="not_executed")
    withdraw_first = _signal("wa", kind="confirmed_good", withdraws="a")
    withdraw_third = _signal("wc", kind="defect", withdraws="c")

    result = active_signals(
        (first, kept_early, third, kept_late, withdraw_first, withdraw_third)
    )

    assert result == (kept_early, kept_late)
