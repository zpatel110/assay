"""Store-neutral append preconditions (LLD-04 §7, §8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, Protocol, TypeVar, cast

from pydantic import BaseModel

from assay.actors import Actor
from assay.contract.entities import (
    AuditReview,
    DefinitionOfDone,
    Escalation,
    Followup,
    Key,
    Outcome,
    OutcomeSignal,
    Task,
    Verdict,
)
from assay.contract.primitives import JsonValue
from assay.errors import (
    IdempotencyConflict,
    IntegrityFailure,
    InternalError,
    NotFound,
    OperationForbidden,
    SignatureError,
    StateConflict,
)
from assay.store.models import (
    AssessmentFailureCounter,
    OutcomeSubmission,
    PreconditionResult,
    ReadbackExpectation,
    RecordedStandard,
    SignedRequestNonce,
    StateConflictCode,
)
from assay.stores import CommitView

_TASK_FIELDS_A_VERSION_MAY_CHANGE: Final = frozenset(
    {"current_dod_version", "assigned_to", "state"}
)

T = TypeVar("T")


class StoreReader(Protocol):
    """The keyed read shared by ``CommitView`` and ``StateStore``."""

    def get(self, model: type[T], key: object) -> T | None: ...


class _Always:
    def check(self, view: CommitView) -> PreconditionResult:
        del view
        return PreconditionResult(satisfied=True)


class _NoActiveKey:
    def check(self, view: CommitView) -> PreconditionResult:
        if view.head.seq == 0:
            return PreconditionResult(satisfied=True)
        active = view.query(Key, active=True)
        if len(active) == 1:
            return PreconditionResult(
                satisfied=False,
                conflict_code="bootstrap_key_exists",
                existing=active[0].model_dump(mode="json", by_alias=True),
            )
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "genesis_invalid", "seq": 1},
        )


def _conflict(code: StateConflictCode) -> StateConflict:
    return StateConflict("state_conflict", context={"conflict": code})


@dataclass(frozen=True, slots=True)
class RegistrationPrecondition:
    """Admit the proposed task and DoD version against committed state."""

    task: Task
    dod: DefinitionOfDone
    template_body_hash: str | None
    allow_worker: bool = True

    def check(self, view: CommitView) -> PreconditionResult:
        stored = view.get(Task, self.task.task_id)
        author = self.dod.author
        assignees = {
            self.task.assigned_to,
            None if stored is None else stored.assigned_to,
        }
        if assignees & {author.id, str(author)}:
            raise OperationForbidden(
                "independence_violation", context={"rule": "author_is_assignee"}
            )
        if stored is None:
            if self.dod.version != 1:
                raise _conflict("dod_version_stale")
        else:
            if stored.state != "open":
                raise StateConflict(
                    "task_cancelled", context={"task_id": stored.task_id}
                )
            if self.dod.version != stored.current_dod_version + 1:
                raise _conflict("dod_version_stale")
            if self._immutable(self.task) != self._immutable(stored):
                raise _conflict("task_metadata_changed")
        standard = self.dod.standard
        if standard.ref is not None and standard.version is not None:
            recorded = view.query(
                RecordedStandard,
                standard_ref=standard.ref,
                standard_version=standard.version,
            )
            if recorded:
                if recorded[0].body_hash != self.template_body_hash:
                    raise _conflict("template_body_mismatch")
                if recorded[0].standard.hash != standard.hash:
                    raise _conflict("standard_version_conflict")
        if self.dod.author.kind == "worker" and not self.allow_worker:
            raise OperationForbidden(
                "operation_forbidden",
                context={
                    "operation": "task.register",
                    "actor_kind": "worker",
                    "rule": "strict_mode",
                },
            )
        return PreconditionResult(satisfied=True)

    @staticmethod
    def _immutable(task: Task) -> object:
        return task.model_dump(
            mode="json", by_alias=True, exclude=set(_TASK_FIELDS_A_VERSION_MAY_CHANGE)
        )


def worker_is_author(agent_id: str, author: Actor) -> bool:
    """The worker may not be the DoD author, by id or by ``KIND:ID``."""
    return agent_id in (author.id, str(author))


@dataclass(frozen=True, slots=True)
class OutcomeIntakePrecondition:
    """Admit a new outcome, replay an identical submission, or refuse (TD-18)."""

    task_id: str
    outcome_id: str
    submission_request_hash: str
    submission_dod_version: int
    worker_agent_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        return self.admit(view)

    def admit(self, reader: StoreReader) -> PreconditionResult:
        """Apply the intake rules to any reader; intake runs them before fetching."""
        task = reader.get(Task, self.task_id)
        if task is None:
            raise NotFound("not_found", context={"entity": "task", "id": self.task_id})
        if task.state != "open":
            raise StateConflict("task_cancelled", context={"task_id": self.task_id})
        stored = reader.get(OutcomeSubmission, (self.task_id, self.outcome_id))
        if stored is not None:
            if stored.submission_request_hash != self.submission_request_hash:
                raise IdempotencyConflict(
                    "idempotency_conflict",
                    context={"task_id": self.task_id, "outcome_id": self.outcome_id},
                )
            outcome = reader.get(Outcome, (self.task_id, self.outcome_id))
            if outcome is None:
                raise InternalError(
                    "internal_error",
                    context={"exception_type": "<outcome_projection_missing>"},
                )
            return PreconditionResult(
                satisfied=False,
                conflict_code="outcome_replay",
                existing=outcome.model_dump(mode="json", by_alias=True),
            )
        dod = reader.get(DefinitionOfDone, (self.task_id, self.submission_dod_version))
        if dod is not None and worker_is_author(self.worker_agent_id, dod.author):
            raise OperationForbidden(
                "independence_violation", context={"rule": "worker_is_author"}
            )
        return PreconditionResult(satisfied=True)


def _existing(model: BaseModel) -> JsonValue:
    return cast(JsonValue, model.model_dump(mode="json", by_alias=True))


def _current_record(view: CommitView, task_id: str, outcome_id: str) -> Verdict | None:
    found = view.query(
        Verdict,
        task_id=task_id,
        outcome_id=outcome_id,
        kind="record",
        current=True,
    )
    if len(found) > 1:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "projection_invalid", "seq": view.head.seq},
        )
    return found[0] if found else None


def _open_task(view: CommitView, task_id: str) -> Task:
    task = view.get(Task, task_id)
    if task is None:
        raise NotFound("not_found", context={"entity": "task", "id": task_id})
    if task.state != "open":
        raise StateConflict("task_cancelled", context={"task_id": task_id})
    return task


@dataclass(frozen=True, slots=True)
class RecordAssessmentPrecondition:
    """Admit a first record verdict for a submitted outcome."""

    task_id: str
    outcome_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        _open_task(view, self.task_id)
        if view.get(Outcome, (self.task_id, self.outcome_id)) is None:
            raise NotFound(
                "not_found", context={"entity": "outcome", "id": self.outcome_id}
            )
        current = _current_record(view, self.task_id, self.outcome_id)
        if current is not None:
            return PreconditionResult(
                satisfied=False,
                conflict_code="record_verdict_current",
                existing=_existing(current),
            )
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class ReassessmentPrecondition:
    """Admit a newer reassessment that has not executed its binding signal."""

    task_id: str
    outcome_id: str
    dod_version: int

    def check(self, view: CommitView) -> PreconditionResult:
        _open_task(view, self.task_id)
        current = _current_record(view, self.task_id, self.outcome_id)
        if current is None:
            raise _conflict("no_record_verdict")
        if self.dod_version <= current.dod_version:
            raise _conflict("dod_version_not_newer")
        same = view.query(
            Verdict,
            task_id=self.task_id,
            outcome_id=self.outcome_id,
            kind="reassessment",
            dod_version=self.dod_version,
        )
        if same:
            return PreconditionResult(
                satisfied=False,
                conflict_code="reassessment_exists",
                existing=_existing(same[0]),
            )
        if any(
            signal.kind == "committed"
            for signal in view.query(OutcomeSignal, verdict_id=current.verdict_id)
        ):
            raise _conflict("binding_executed")
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class OpenEscalationPrecondition:
    """Admit a resolve, re-issue, or expiry only while the escalation is open."""

    escalation_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        found = view.get(Escalation, self.escalation_id)
        if found is None:
            raise NotFound(
                "not_found", context={"entity": "escalation", "id": self.escalation_id}
            )
        if found.state != "open":
            return PreconditionResult(
                satisfied=False,
                conflict_code="escalation_not_open",
                existing=_existing(found),
            )
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class ImportVerdictPrecondition:
    """Admit an import, replay identical bytes, or refuse a second record."""

    verdict: Verdict

    def check(self, view: CommitView) -> PreconditionResult:
        stored = view.get(Verdict, self.verdict.verdict_id)
        if stored is not None:
            if _existing(stored) == _existing(self.verdict):
                return PreconditionResult(
                    satisfied=False,
                    conflict_code="import_replay",
                    existing=_existing(stored),
                )
            raise IdempotencyConflict(
                "idempotency_conflict",
                context={"verdict_id": self.verdict.verdict_id},
            )
        if (
            _current_record(view, self.verdict.task_id, self.verdict.outcome_id)
            is not None
        ):
            raise StateConflict(
                "record_verdict_exists",
                context={
                    "task_id": self.verdict.task_id,
                    "outcome_id": self.verdict.outcome_id,
                },
            )
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class FailureAppendPrecondition:
    """Admit the next assessment failure for a submitted outcome."""

    task_id: str
    outcome_id: str
    consecutive_failures: int

    def check(self, view: CommitView) -> PreconditionResult:
        _open_task(view, self.task_id)
        if view.get(Outcome, (self.task_id, self.outcome_id)) is None:
            raise NotFound(
                "not_found", context={"entity": "outcome", "id": self.outcome_id}
            )
        current = _current_record(view, self.task_id, self.outcome_id)
        if current is not None:
            return PreconditionResult(
                satisfied=False,
                conflict_code="record_verdict_current",
                existing=_existing(current),
            )
        counter = view.get(AssessmentFailureCounter, (self.task_id, self.outcome_id))
        previous = 0 if counter is None else counter.consecutive_count
        if previous + 1 != self.consecutive_failures:
            raise ValueError("consecutive failures do not match the counter")
        return PreconditionResult(satisfied=True)

    def needs_failure_escalation(self, view: CommitView) -> bool:
        """True when this failure must open the one assessment-failed escalation."""
        return not view.query(
            Escalation,
            task_id=self.task_id,
            outcome_id=self.outcome_id,
            trigger="assessment_failed",
            state="open",
        )


@dataclass(frozen=True, slots=True)
class CancellationCompanions:
    """Rows a cancellation batch closes, in query order."""

    escalations: tuple[Escalation, ...]
    readbacks: tuple[ReadbackExpectation, ...]
    outcomes: tuple[Outcome, ...]


@dataclass(frozen=True, slots=True)
class CancellationPrecondition:
    """Admit cancellation of an open task, or replay a cancelled task."""

    task_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        task = view.get(Task, self.task_id)
        if task is None:
            raise NotFound("not_found", context={"entity": "task", "id": self.task_id})
        if task.state == "cancelled":
            return PreconditionResult(
                satisfied=False,
                conflict_code="cancellation_replay",
                existing=_existing(task),
            )
        return PreconditionResult(satisfied=True)

    def companions(self, view: CommitView) -> CancellationCompanions:
        """Open escalations, pending readbacks, and submitted outcomes."""
        return CancellationCompanions(
            escalations=tuple(
                view.query(Escalation, task_id=self.task_id, state="open")
            ),
            readbacks=tuple(
                view.query(ReadbackExpectation, task_id=self.task_id, state="pending")
            ),
            outcomes=tuple(
                view.query(Outcome, task_id=self.task_id, state="submitted")
            ),
        )


@dataclass(frozen=True, slots=True)
class ReadbackSignalPrecondition:
    """Admit a committed or not-executed signal for the stored expectation."""

    verdict_id: str
    kind: Literal["committed", "not_executed"]

    def check(self, view: CommitView) -> PreconditionResult:
        row = view.get(ReadbackExpectation, self.verdict_id)
        if row is None:
            raise NotFound(
                "not_found", context={"entity": "readback", "id": self.verdict_id}
            )
        if self.kind == "committed" and row.state == "cancelled":
            raise StateConflict(
                "readback_cancelled", context={"verdict_id": self.verdict_id}
            )
        if self.kind == "not_executed" and row.state != "pending":
            raise StateConflict(
                "readback_already_closed",
                context={"verdict_id": self.verdict_id, "state": row.state},
            )
        if row.state == "pending" or (
            self.kind == "committed"
            and row.state in {"committed", "not_executed", "leaked"}
        ):
            return PreconditionResult(satisfied=True)
        raise ValueError("readback signal is not a legal transition")


@dataclass(frozen=True, slots=True)
class ReadbackMissingPrecondition:
    """Admit a missing sweep only for a due pending expectation."""

    verdict_id: str
    now: datetime

    def check(self, view: CommitView) -> PreconditionResult:
        row = view.get(ReadbackExpectation, self.verdict_id)
        if row is None:
            raise NotFound(
                "not_found", context={"entity": "readback", "id": self.verdict_id}
            )
        if (
            row.state != "pending"
            or row.first_signal_id is not None
            or row.due_at > self.now
        ):
            return PreconditionResult(
                satisfied=False,
                conflict_code="readback_not_pending",
                existing=_existing(row),
            )
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class AuditReviewPrecondition:
    """Admit a review of a pending audit."""

    audit_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        found = view.get(AuditReview, self.audit_id)
        if found is None:
            raise NotFound(
                "not_found", context={"entity": "audit", "id": self.audit_id}
            )
        if found.result is not None:
            raise _conflict("target_closed")
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class FollowupAckPrecondition:
    """Admit acknowledgement of an open follow-up."""

    followup_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        found = view.get(Followup, self.followup_id)
        if found is None:
            raise NotFound(
                "not_found", context={"entity": "followup", "id": self.followup_id}
            )
        if found.acked_task_id is not None:
            raise _conflict("target_closed")
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class SignedNoncePrecondition:
    """Refuse a nonce that this workspace has already accepted."""

    workspace_id: str
    nonce: str
    command: str

    def check(self, view: CommitView) -> PreconditionResult:
        if view.get(SignedRequestNonce, (self.workspace_id, self.nonce)) is not None:
            raise SignatureError(
                "signature_nonce_reused", context={"command": self.command}
            )
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class ActiveKeyPrecondition:
    """Admit rotation only while the expected key is the sole active key."""

    key_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        found = view.query(Key, active=True)
        if len(found) == 1 and found[0].key_id == self.key_id:
            return PreconditionResult(satisfied=True)
        if len(found) != 1:
            raise IntegrityFailure(
                "integrity_failure",
                context={"check": "key_multiple_active", "seq": view.head.seq},
            )
        return PreconditionResult(
            satisfied=False,
            conflict_code="active_key_changed",
            existing=_existing(found[0]),
        )


@dataclass(frozen=True, slots=True)
class ScorecardPrecondition:
    """Admit a scorecard only for the current record verdict."""

    task_id: str
    outcome_id: str
    verdict_id: str

    def check(self, view: CommitView) -> PreconditionResult:
        current = _current_record(view, self.task_id, self.outcome_id)
        if current is None or current.verdict_id != self.verdict_id:
            raise NotFound(
                "not_found", context={"entity": "verdict", "id": self.verdict_id}
            )
        return PreconditionResult(satisfied=True)


ALWAYS: Final = _Always()
NO_ACTIVE_KEY: Final = _NoActiveKey()

__all__ = [
    "ALWAYS",
    "NO_ACTIVE_KEY",
    "ActiveKeyPrecondition",
    "AuditReviewPrecondition",
    "CancellationCompanions",
    "CancellationPrecondition",
    "FailureAppendPrecondition",
    "FollowupAckPrecondition",
    "ImportVerdictPrecondition",
    "OpenEscalationPrecondition",
    "OutcomeIntakePrecondition",
    "ReadbackMissingPrecondition",
    "ReadbackSignalPrecondition",
    "ReassessmentPrecondition",
    "RecordAssessmentPrecondition",
    "RegistrationPrecondition",
    "ScorecardPrecondition",
    "SignedNoncePrecondition",
    "StoreReader",
    "worker_is_author",
]
