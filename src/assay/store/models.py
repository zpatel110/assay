"""Store-neutral append models and read-model names (LLD-04 §7)."""

from __future__ import annotations

from typing import Literal, Self, TypeAlias

from pydantic import Field, model_validator

from assay.actors import ActorId
from assay.contract.primitives import (
    ContractModel,
    JsonValue,
    OutcomeId,
    Sha256Hex,
    TaskId,
    Ulid,
    UtcTimestamp,
)
from assay.events.models import Event, EventDraft
from assay.events.payloads import ScorecardFactV1, StandardRecordedV1

AppendConflictCode: TypeAlias = Literal[
    "outcome_replay",
    "record_verdict_current",
    "reassessment_exists",
    "escalation_not_open",
    "import_replay",
    "cancellation_replay",
    "readback_not_pending",
    "active_key_changed",
    "bootstrap_key_exists",
]
StateConflictCode: TypeAlias = Literal[
    "dod_version_stale",
    "standard_version_conflict",
    "no_record_verdict",
    "dod_version_not_newer",
    "binding_executed",
    "cancel_reason_changed",
    "target_closed",
    "task_metadata_changed",
    "template_body_mismatch",
]

RecordedStandard: TypeAlias = StandardRecordedV1
ScorecardFact: TypeAlias = ScorecardFactV1


class AppendBatch(ContractModel):
    """Event drafts one compare-and-append commits together."""

    events: tuple[EventDraft, ...] = Field(min_length=1)


class AppendOutcome(ContractModel):
    """A committed batch, or the returned conflict and its existing result."""

    committed: bool
    events: tuple[Event, ...] = ()
    conflict: AppendConflictCode | None = None
    existing: JsonValue | None = None

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        if self.committed:
            if (
                not self.events
                or self.conflict is not None
                or self.existing is not None
            ):
                raise ValueError("a committed append has events and no conflict")
        elif self.events or self.conflict is None or self.existing is None:
            raise ValueError("an uncommitted append has a conflict and no events")
        return self


class PreconditionResult(ContractModel):
    """Outcome of an append precondition; refusals are raised, not returned."""

    satisfied: bool
    conflict_code: AppendConflictCode | None = None
    existing: JsonValue | None = None

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        if self.satisfied:
            if self.conflict_code is not None or self.existing is not None:
                raise ValueError("a satisfied precondition carries no conflict")
        elif self.conflict_code is None or self.existing is None:
            raise ValueError("a conflict requires its code and existing result")
        return self


class AssessmentFailureCounter(ContractModel):
    """Consecutive assessment failures for one local outcome."""

    task_id: TaskId
    outcome_id: OutcomeId
    consecutive_count: int = Field(ge=0)
    last_failed_seq: int | None = Field(default=None, ge=1)
    reset_seq: int | None = Field(default=None, ge=1)


class SignedRequestNonce(ContractModel):
    """One accepted signed human request."""

    workspace_id: Sha256Hex
    nonce: Ulid
    command: str
    actor_id: ActorId
    issued_at: UtcTimestamp
    event_seq: int = Field(ge=1)


class ReadbackExpectation(ContractModel):
    """One binding verdict's readback expectation (LLD-08 §9)."""

    verdict_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    due_at: UtcTimestamp
    state: Literal["pending", "committed", "not_executed", "cancelled", "leaked"]
    first_signal_id: Ulid | None = None
    closed_reason: (
        Literal[
            "committed",
            "mismatch",
            "duplicate",
            "not_executed",
            "missing",
            "task_cancelled",
        ]
        | None
    ) = None
    closed_signal_id: Ulid | None = None
    closed_at: UtcTimestamp | None = None


class OutcomeSubmission(ContractModel):
    """The TD-18 idempotency key of one stored outcome (``outcomes`` columns)."""

    task_id: TaskId
    outcome_id: OutcomeId
    submission_request_hash: Sha256Hex


__all__ = [
    "AppendBatch",
    "AppendConflictCode",
    "AppendOutcome",
    "AssessmentFailureCounter",
    "OutcomeSubmission",
    "PreconditionResult",
    "ReadbackExpectation",
    "RecordedStandard",
    "ScorecardFact",
    "SignedRequestNonce",
    "StateConflictCode",
]
