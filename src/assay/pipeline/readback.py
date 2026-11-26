"""Readback mismatch precedence and closure plans."""

from collections.abc import Iterable

MISMATCH_PRECEDENCE: tuple[str, ...] = ("early", "evaluation_error", "assertion_false")

_KINDS = frozenset({"committed", "not_executed"})
_PRE_STATES = frozenset({"pending", "committed", "not_executed", "leaked", "cancelled"})


def choose_mismatch(reasons: Iterable[str]) -> str | None:
    """Return the highest-precedence mismatch reason present, or None."""
    present: set[str] = set()
    for reason in reasons:
        if reason not in MISMATCH_PRECEDENCE:
            raise ValueError(f"unknown mismatch reason: {reason!r}")
        present.add(reason)
    for reason in MISMATCH_PRECEDENCE:
        if reason in present:
            return reason
    return None


def _mismatch_pair(mismatch: str) -> tuple[str, ...]:
    return (f"readback.mismatch:{mismatch}", "escalation.opened:readback_mismatch")


_DUPLICATE = ("readback.duplicate", "escalation.opened:readback_duplicate")


def closure_plan(
    *,
    kind: str,
    pre_state: str,
    first_signal: bool,
    mismatch: str | None,
) -> tuple[str, ...]:
    """Return the event tokens a readback signal produces; appends nothing."""
    if kind not in _KINDS:
        raise ValueError(f"unknown readback kind: {kind!r}")
    if pre_state not in _PRE_STATES:
        raise ValueError(f"unknown pre_state: {pre_state!r}")
    if mismatch is not None and mismatch not in MISMATCH_PRECEDENCE:
        raise ValueError(f"unknown mismatch reason: {mismatch!r}")

    plan: list[str] = ["signal.recorded"]

    if kind == "not_executed":
        if mismatch is not None:
            raise ValueError("not_executed readback cannot carry a mismatch")
        if pre_state != "pending":
            raise ValueError(f"not_executed readback from {pre_state!r} is invalid")
        plan.append("readback.closed:not_executed")
        return tuple(plan)

    if pre_state == "cancelled":
        raise ValueError("committed readback from 'cancelled' is invalid")

    if pre_state == "pending":
        if mismatch is None:
            plan.append("readback.closed:committed")
        else:
            plan.extend(_mismatch_pair(mismatch))
            plan.append("readback.closed:mismatch")
        return tuple(plan)

    if pre_state == "leaked" and not first_signal:
        if mismatch is not None:
            plan.extend(_mismatch_pair(mismatch))
        return tuple(plan)

    plan.extend(_DUPLICATE)
    if mismatch is not None:
        plan.extend(_mismatch_pair(mismatch))
    if pre_state != "leaked":
        closed = "mismatch" if mismatch is not None else "duplicate"
        plan.append(f"readback.closed:{closed}")
    return tuple(plan)
