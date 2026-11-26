"""Gate 3 drafts, verdict decisions, and resolution reissue."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import pytest

from assay.pipeline.gate3 import (
    EscalationDraft,
    Reissue,
    escalation_drafts,
    reissue_from_resolution,
    verdict_decision,
)

_SUPERSEDES = "01ARZ3NDEKTSV4RRFFQ69G5FAV"


@dataclass(frozen=True, slots=True)
class Criterion:
    id: str
    check: str
    status: str
    gating: bool
    deadline_default: str
    budget_breached: bool
    signoff_required: bool


def _criterion(
    criterion_id: str,
    check: str,
    *,
    status: str = "open",
    gating: bool = True,
    deadline_default: str = "reject",
    budget_breached: bool = False,
    signoff_required: bool = False,
) -> Criterion:
    return Criterion(
        id=criterion_id,
        check=check,
        status=status,
        gating=gating,
        deadline_default=deadline_default,
        budget_breached=budget_breached,
        signoff_required=signoff_required,
    )


def _binding() -> Criterion:
    return _criterion(
        "bind",
        "binding",
        status="open",
        gating=True,
        deadline_default="reject",
    )


def _probe(calls: list[str]) -> Callable[[], None]:
    def probe() -> None:
        calls.append("called")

    return probe


def test_binding_criterion_escalates_record_and_is_never_accepted() -> None:
    drafts = escalation_drafts(
        (_binding(),),
        automated_gating_fail=False,
        kind="record",
    )

    assert isinstance(drafts, tuple)
    assert len(drafts) == 1
    draft = drafts[0]
    assert isinstance(draft, EscalationDraft)
    assert draft.kind == "binding"
    assert draft.criterion_id == "bind"
    assert draft.deadline_default == "reject"

    decision = verdict_decision(
        automated_gating_fail=False,
        drafts=drafts,
        kind="record",
    )
    assert decision == "escalated"
    assert decision != "accepted"


def test_draft_order_is_kind_then_sorted_criterion_id() -> None:
    criteria = (
        _criterion("rub", "rubric", status="open"),
        _criterion("h2", "human"),
        _criterion("bind", "binding", deadline_default="reject"),
        _criterion("pol", "policy", signoff_required=True),
        _criterion("h1", "human"),
    )

    drafts = escalation_drafts(
        criteria,
        automated_gating_fail=False,
        kind="record",
    )

    assert isinstance(drafts, tuple)
    assert tuple(draft.kind for draft in drafts) == (
        "human",
        "human",
        "policy",
        "binding",
        "open-rubric",
    )
    assert tuple(draft.criterion_id for draft in drafts) == (
        "h1",
        "h2",
        "pol",
        "bind",
        "rub",
    )
    assert all(draft.deadline_default == "reject" for draft in drafts)
    assert all(isinstance(draft, EscalationDraft) for draft in drafts)


def test_automated_gating_fail_rejects_without_drafts() -> None:
    drafts = escalation_drafts(
        (_binding(),),
        automated_gating_fail=True,
        kind="record",
    )

    assert drafts == ()
    assert (
        verdict_decision(
            automated_gating_fail=True,
            drafts=drafts,
            kind="record",
        )
        == "rejected"
    )


def test_reassessment_emits_no_drafts_and_escalates() -> None:
    criteria = (_binding(),)
    drafts = escalation_drafts(
        criteria,
        automated_gating_fail=False,
        kind="reassessment",
    )
    would_open = escalation_drafts(
        criteria,
        automated_gating_fail=False,
        kind="record",
    )

    assert drafts == ()
    assert tuple(draft.kind for draft in would_open) == ("binding",)
    assert (
        verdict_decision(
            automated_gating_fail=False,
            drafts=would_open,
            kind="reassessment",
        )
        == "escalated"
    )


def test_no_applicable_gate_is_accepted() -> None:
    criteria = (
        _criterion(
            "det",
            "deterministic",
            status="pass",
            gating=True,
            deadline_default="reject",
        ),
    )

    for kind in ("record", "reassessment"):
        drafts = escalation_drafts(
            criteria,
            automated_gating_fail=False,
            kind=kind,
        )
        assert drafts == ()
        assert (
            verdict_decision(
                automated_gating_fail=False,
                drafts=drafts,
                kind=kind,
            )
            == "accepted"
        )


def test_reissue_from_resolution_copies_stored_results_without_calling_probe() -> None:
    calls: list[str] = []
    reissue = reissue_from_resolution(
        option="accept",
        reason="checked",
        stored_results=("c1",),
        supersedes=_SUPERSEDES,
        probe=_probe(calls),
    )

    assert calls == []
    assert isinstance(reissue, Reissue)
    assert reissue.decision == "accepted"
    assert reissue.supersedes == _SUPERSEDES
    assert reissue.results == ("c1",)


def test_reissue_from_resolution_empty_reason_raises_and_skips_probe() -> None:
    calls: list[str] = []

    with pytest.raises(ValueError):
        reissue_from_resolution(
            option="accept",
            reason="",
            stored_results=("c1",),
            supersedes=_SUPERSEDES,
            probe=_probe(calls),
        )

    assert calls == []
