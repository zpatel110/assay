"""Gate 3 escalation drafts, verdict decisions, and resolution reissue."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

__all__ = [
    "EscalationDraft",
    "Reissue",
    "escalation_drafts",
    "reissue_from_resolution",
    "verdict_decision",
]

GateKind = Literal["human", "policy", "binding", "open-rubric"]
AssessmentKind = Literal["record", "reassessment"]
Decision = Literal["accepted", "rejected", "escalated"]
ResolutionOption = Literal["accept", "reject"]

_GATE_ORDER: tuple[GateKind, ...] = ("human", "policy", "binding", "open-rubric")
_ASSESSMENT_KINDS: frozenset[str] = frozenset({"record", "reassessment"})
_RESOLUTION_DECISIONS: dict[str, Decision] = {
    "accept": "accepted",
    "reject": "rejected",
}


class Gate3Criterion(Protocol):
    @property
    def id(self) -> str: ...
    @property
    def check(self) -> str: ...
    @property
    def status(self) -> str: ...
    @property
    def gating(self) -> bool: ...
    @property
    def deadline_default(self) -> str: ...
    @property
    def budget_breached(self) -> bool: ...
    @property
    def signoff_required(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class EscalationDraft:
    kind: GateKind
    criterion_id: str
    deadline_default: str


@dataclass(frozen=True, slots=True)
class Reissue:
    decision: Decision
    supersedes: str
    results: tuple[object, ...]


def _gate_kinds(criterion: Gate3Criterion) -> tuple[GateKind, ...]:
    kinds: list[GateKind] = []
    if criterion.check == "human":
        kinds.append("human")
    if criterion.signoff_required or criterion.budget_breached:
        kinds.append("policy")
    if criterion.check == "binding":
        if criterion.deadline_default not in ("reject", "hold"):
            raise ValueError(
                f"binding criterion {criterion.id!r} deadline_default must be reject or hold"
            )
        kinds.append("binding")
    if criterion.check == "rubric" and criterion.status == "open":
        kinds.append("open-rubric")
    return tuple(kinds)


def escalation_drafts(
    criteria: Iterable[Gate3Criterion],
    *,
    automated_gating_fail: bool,
    kind: AssessmentKind,
) -> tuple[EscalationDraft, ...]:
    if kind not in _ASSESSMENT_KINDS:
        raise ValueError(f"unknown assessment kind {kind!r}")
    if automated_gating_fail or kind == "reassessment":
        return ()
    drafts = [
        EscalationDraft(
            kind=gate,
            criterion_id=criterion.id,
            deadline_default=criterion.deadline_default,
        )
        for criterion in criteria
        for gate in _gate_kinds(criterion)
    ]
    drafts.sort(key=lambda draft: (_GATE_ORDER.index(draft.kind), draft.criterion_id))
    return tuple(drafts)


def verdict_decision(
    *,
    automated_gating_fail: bool,
    drafts: Sequence[EscalationDraft],
    kind: AssessmentKind,
) -> Decision:
    if kind not in _ASSESSMENT_KINDS:
        raise ValueError(f"unknown assessment kind {kind!r}")
    if automated_gating_fail:
        return "rejected"
    if drafts:
        return "escalated"
    return "accepted"


def reissue_from_resolution(
    *,
    option: ResolutionOption,
    reason: str,
    stored_results: Iterable[object],
    supersedes: str,
    probe: Callable[[], object],
) -> Reissue:
    # Resolution consumes stored results only; probe must never be called.
    del probe
    if not reason or not reason.strip():
        raise ValueError("resolution requires a non-empty reason")
    decision = _RESOLUTION_DECISIONS.get(option)
    if decision is None:
        raise ValueError(f"unknown resolution option {option!r}")
    return Reissue(
        decision=decision,
        supersedes=supersedes,
        results=tuple(stored_results),
    )
