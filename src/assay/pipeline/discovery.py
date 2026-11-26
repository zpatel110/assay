"""Discovery learning status, decision, follow-ups, and acknowledgement links.

A non-gating pass or fail becomes informational and keeps its reason; every
other status is kept. Only gating results affect the discovery decision.
Follow-ups are recorded only for an accepted discovery outcome when policy
allows them. This module does not append events, touch the store, or create
tasks.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, TypeVar

__all__ = [
    "acknowledgement_link",
    "discovery_decision",
    "learning_status",
    "record_followups",
    "signoff_decision",
]

_T = TypeVar("_T")


class _Result(Protocol):
    @property
    def status(self) -> str: ...

    @property
    def reason(self) -> str: ...

    @property
    def gating(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class LearningStatus:
    status: str
    reason: str
    gating: bool


def learning_status(result: _Result) -> LearningStatus:
    status = result.status
    if not result.gating and status in ("pass", "fail"):
        status = "informational"
    return LearningStatus(status=status, reason=result.reason, gating=result.gating)


def discovery_decision(results: Sequence[_Result]) -> str:
    gating = [r.status for r in results if r.gating]
    if "fail" in gating:
        return "rejected"
    if "open" in gating:
        return "escalated"
    return "accepted"


def record_followups(
    proposals: Sequence[_T],
    *,
    work_type: str,
    decision: str,
    allowed: bool,
) -> tuple[_T, ...]:
    if decision == "accepted" and work_type == "discovery" and allowed is True:
        return tuple(proposals)
    return ()


def signoff_decision(
    *,
    require_signoff: bool,
    proposals: Sequence[object],
    resolved: bool,
    automated: str,
) -> str:
    if automated == "rejected" or not require_signoff or not proposals or resolved:
        return automated
    return "escalated"


def acknowledgement_link(*, followup_id: str, task_id: str) -> tuple[str, str]:
    if not task_id.strip():
        raise ValueError("task_id must not be empty")
    return (followup_id, task_id)
