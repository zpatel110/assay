"""Recorders for the operation-complete record (LLD-01 §4.2, §10).

Each recorder writes to the ``OperationContext`` bound to the current ``contextvars``
context and is a no-op when none is bound, so direct library calls record nothing.
"""

from contextvars import ContextVar, Token
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from assay.actors import Actor
    from assay.results import OperationContext

_BOUND: "ContextVar[OperationContext | None]" = ContextVar(
    "assay_operation_context", default=None
)


def bind(context: "OperationContext") -> "Token[OperationContext | None]":
    return _BOUND.set(context)


def unbind(token: "Token[OperationContext | None]") -> None:
    _BOUND.reset(token)


def record_actor(actor: "Actor") -> None:
    context = _BOUND.get()
    if context is not None:
        context._record(**{"actor.kind": actor.kind, "actor.id": actor.id})


def record_workspace(*, mode: str, trust_tier: str) -> None:
    context = _BOUND.get()
    if context is not None:
        context._record(**{"workspace.mode": mode, "trust_tier": trust_tier})


def record_ids(
    *,
    task_id: str | None = None,
    outcome_id: str | None = None,
    verdict_id: str | None = None,
) -> None:
    context = _BOUND.get()
    if context is not None:
        context._record(task_id=task_id, outcome_id=outcome_id, verdict_id=verdict_id)


def add_events(count: int) -> None:
    context = _BOUND.get()
    if context is not None:
        context._add_events(count)
