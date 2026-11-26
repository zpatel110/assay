"""Test-only R1-02 probe: one library call that exercises every public convention.

Never shipped: the wheel packages only ``src/assay`` (LLD-01 §7.6).
"""

import json
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, model_validator

from assay import (
    ERROR_REGISTRY,
    Actor,
    DecisionError,
    ErrorCode,
    OperationSpec,
    caller_actor,
    effective_actor,
    require_actor,
)
from assay._internal.oplog import record_actor

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
DECISION_CODES = frozenset({"decision_rejected", "decision_escalated"})
_VECTORS = json.loads((FIXTURES / "error_registry_vectors.json").read_text("utf-8"))
SAMPLES = {v["code"]: v for v in _VECTORS["vectors"] if v["category"] != "decision"}

ProbeOutcome = Literal[
    "ok",
    "accepted",
    "rejected",
    "escalated",
    "crash",
    "interrupt",
    "defect_decision_error",
]
RETURNED_OUTCOMES = ("ok", "accepted", "rejected", "escalated")


def _reject_decision_codes(value: str) -> str:
    if value in DECISION_CODES:
        raise ValueError("decision codes are not injectable")
    return value


InjectableOutcome = Annotated[
    ProbeOutcome | ErrorCode, AfterValidator(_reject_decision_codes)
]


class ProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    outcome: InjectableOutcome
    note: str = ""
    write: bool = True
    partial: bool = False


class ProbeItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    ref: str
    count: int = 0


class ProbeInputRequest(BaseModel):
    """File-shaped probe request used for input decoding and validation pointers."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    outcome: InjectableOutcome
    note: str = ""
    items: list[ProbeItem] = []
    labels: dict[str, int] = {}

    @model_validator(mode="after")
    def _refs_unique(self) -> Self:
        refs = [item.ref for item in self.items]
        if len(refs) != len(set(refs)):
            raise ValueError("item refs must be unique")
        return self


class ProbeResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    outcome: str
    actor: Actor | None
    note: str


def _probe_decision(
    result: ProbeResult,
) -> Literal["accepted", "rejected", "escalated"] | None:
    if result.outcome == "accepted":
        return "accepted"
    if result.outcome == "rejected":
        return "rejected"
    if result.outcome == "escalated":
        return "escalated"
    return None


PROBE_SPEC = OperationSpec(
    id="test.probe", result_type=ProbeResult, decision=_probe_decision
)
PROBE_PARTIAL_SPEC = OperationSpec(
    id="test.probe_partial",
    result_type=ProbeResult,
    decision=_probe_decision,
    partial_on_assessment_failure=True,
)


def _run_probe(request: ProbeRequest, actor: Actor | None) -> ProbeResult:
    if actor is not None:
        record_actor(actor)
    if request.write:
        require_actor(actor, operation=PROBE_SPEC.id)
    outcome = request.outcome
    if outcome in RETURNED_OUTCOMES:
        return ProbeResult(outcome=outcome, actor=actor, note=request.note)
    if outcome == "crash":
        raise RuntimeError(request.note)
    if outcome == "interrupt":
        raise KeyboardInterrupt
    if outcome == "defect_decision_error":
        raise DecisionError("decision_rejected")
    sample = SAMPLES[outcome]
    partial = None
    if request.partial and outcome == "assessment_failed":
        partial = ProbeResult(outcome=outcome, actor=actor, note=request.note)
    raise ERROR_REGISTRY[outcome].error_class(
        outcome,
        context=sample["context"],
        retryable=sample["detail_retryable"]
        if sample["retryable"] == "cause"
        else None,
        partial=partial,
    )


class ProbeFacade:
    """Applies the LLD-01 §5 actor rules exactly as ``Assessor`` will."""

    def __init__(self, *, actor: Actor | str | None = None) -> None:
        self.default_actor = (
            None if actor is None else caller_actor(actor, source="assessor")
        )

    def probe(
        self, request: ProbeRequest, *, actor: Actor | str | None = None
    ) -> ProbeResult:
        resolved = effective_actor(call=actor, assessor_default=self.default_actor)
        return _run_probe(request, resolved)


class ProbeIntake:
    """Applies the LLD-01 §5 actor rules exactly as ``Intake`` will."""

    def __init__(
        self, facade: ProbeFacade, *, actor: Actor | str | None = None
    ) -> None:
        self._facade = facade
        self.default_actor = (
            None if actor is None else caller_actor(actor, source="intake")
        )

    def probe(
        self, request: ProbeRequest, *, actor: Actor | str | None = None
    ) -> ProbeResult:
        resolved = effective_actor(
            call=actor,
            intake_default=self.default_actor,
            assessor_default=self._facade.default_actor,
        )
        return _run_probe(request, resolved)
