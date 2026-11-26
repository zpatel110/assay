"""Minimal R1-14 projection reducers and batch invariants (LLD-04 §6)."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Final, Protocol, cast

from pydantic import BaseModel

from assay.actors import Actor
from assay.contract.entities import (
    DefinitionOfDone,
    Escalation,
    EscalationResolution,
    Followup,
    Task,
)
from assay.contract.primitives import duration_milliseconds, serialize_utc_timestamp
from assay.errors import SignatureError, StateConflict
from assay.events.models import Event, EventActor
from assay.events.payloads import (
    AssessmentFailedV1,
    AuditRequestedV1,
    AuditReviewedV1,
    CalibrationExampleAddedV1,
    CalibrationRunCompletedV1,
    CalibrationRunFailedV1,
    CalibrationRunStartedV1,
    DodVersionRecordedV1,
    EscalationCancelledV1,
    EscalationExpiredV1,
    EscalationOpenedV1,
    EscalationResolvedV1,
    FollowupAcknowledgedV1,
    KeyCreatedV1,
    KeyRetiredV1,
    OutcomeSubmittedV1,
    OutcomeWithdrawnV1,
    ReadbackClosedV1,
    ReadbackDuplicateV1,
    ReadbackMismatchV1,
    ReadbackMissingV1,
    ScorecardUpdatedV1,
    SignalRecordedV1,
    SignedRequestProof,
    StandardRecordedV1,
    TaskCancelledV1,
    TaskRegisteredV1,
    VerdictImportedV1,
    VerdictIssuedV1,
    VerdictSupersededV1,
    WorkspaceOpenedV1,
)

_BOOTSTRAP_ACTOR: Final = EventActor(kind="assay", id="bootstrap", identity="asserted")
_GENESIS_TYPES: Final = ("key.created", "workspace.opened")
_APPEND_BATCHES: dict[int, list[tuple[Event, BaseModel]]] = {}
_TABLE_MAPS: dict[int, dict[str, str]] = {}


def bind_append_batch(
    connection: sqlite3.Connection, batch: list[tuple[Event, BaseModel]] | None
) -> None:
    """Remember the append that is projecting on this connection."""
    if batch is None:
        _APPEND_BATCHES.pop(id(connection), None)
        return
    _APPEND_BATCHES[id(connection)] = batch


def bind_projection_tables(
    connection: sqlite3.Connection, tables: dict[str, str] | None
) -> None:
    """Point projector SQL at rebuild shadow tables for this connection."""
    if tables is None:
        _TABLE_MAPS.pop(id(connection), None)
        return
    _TABLE_MAPS[id(connection)] = tables


def _record_signed_nonce(
    tx: _ProjectionTx, event: Event, proof: SignedRequestProof | None
) -> None:
    if proof is None:
        return
    request = proof.request
    if (
        tx.one(
            "SELECT 1 FROM signed_request_nonces WHERE workspace_id = ? AND nonce = ?",
            (request.workspace_id, request.nonce),
        )
        is not None
    ):
        raise SignatureError(
            "signature_nonce_reused", context={"command": request.command}
        )
    tx.execute(
        "INSERT INTO signed_request_nonces"
        "(workspace_id, nonce, command, actor_id, issued_at, event_seq) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            request.workspace_id,
            request.nonce,
            request.command,
            request.actor.id,
            request.model_dump(mode="json")["issued_at"],
            event.seq,
        ),
    )


def compact_json(value: object) -> str:
    """Serialize projection JSON compactly and deterministically."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _dump(model: BaseModel) -> Any:
    return model.model_dump(mode="json", by_alias=True)


def _optional_json(model: BaseModel | None) -> str | None:
    return None if model is None else compact_json(_dump(model))


class _ProjectionTx:
    __slots__ = ("_connection",)

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def execute(self, sql: str, params: Sequence[object] = ()) -> int:
        return self._connection.execute(self._sql(sql), params).rowcount

    def one(self, sql: str, params: Sequence[object] = ()) -> tuple[Any, ...] | None:
        return cast(
            tuple[Any, ...] | None,
            self._connection.execute(self._sql(sql), params).fetchone(),
        )

    def _sql(self, sql: str) -> str:
        mapping = _TABLE_MAPS.get(id(self._connection))
        if not mapping:
            return sql
        for name in sorted(mapping, key=len, reverse=True):
            sql = re.sub(rf"\b{name}\b", mapping[name], sql)
        return sql

    def batch_before(self, event: Event) -> list[tuple[Event, BaseModel]] | None:
        batch = _APPEND_BATCHES.get(id(self._connection))
        if batch is None:
            return None
        return [item for item in batch if item[0].seq < event.seq]


class Projector(Protocol):
    name: str
    version: int

    def handles(self, event_type: str) -> bool: ...

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None: ...


class _Workspace:
    name = "workspace"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type == "workspace.opened"

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        opened = cast(WorkspaceOpenedV1, payload)
        tx.execute(
            "INSERT INTO workspace_metadata"
            "(singleton, mode, trust_tier, metadata_json, opened_seq) "
            "VALUES (1, ?, ?, ?, ?)",
            (opened.mode, opened.trust_tier, compact_json(_dump(opened)), event.seq),
        )


class _Keys:
    name = "keys"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {"key.created", "key.retired"}

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, KeyRetiredV1):
            self._retire(tx, event, payload)
            return
        created = cast(KeyCreatedV1, payload)
        active = tx.one("SELECT count(*) FROM keys WHERE retired_seq IS NULL")
        if active is not None and active[0] > 1:
            raise ValueError("more than one key is already active")
        tx.execute(
            "INSERT INTO keys(key_id, public_key, backend, created_at, created_seq) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                created.key_id,
                created.public_key,
                created.backend,
                _dump(created)["created_at"],
                event.seq,
            ),
        )

    @staticmethod
    def _retire(tx: _ProjectionTx, event: Event, retired: KeyRetiredV1) -> None:
        old = tx.one(
            "SELECT created_seq FROM keys WHERE key_id = ? AND retired_seq IS NULL",
            (retired.key_id,),
        )
        replacement = tx.one(
            "SELECT created_seq FROM keys WHERE key_id = ? AND retired_seq IS NULL",
            (retired.replacement_key_id,),
        )
        if (
            old is None
            or replacement is None
            or old[0] >= event.seq
            or replacement[0] != event.seq - 1
        ):
            raise ValueError("retirement is not a contiguous key rotation")
        tx.execute(
            "UPDATE keys SET retired_at = ?, retired_seq = ? WHERE key_id = ?",
            (
                retired.model_dump(mode="json")["retired_at"],
                event.seq,
                retired.key_id,
            ),
        )


class _Tasks:
    name = "tasks"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {
            "standard.recorded",
            "task.registered",
            "dod.version_recorded",
            "task.cancelled",
        }

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, TaskCancelledV1):
            self._cancel(tx, event, payload)
            return
        if isinstance(payload, DodVersionRecordedV1):
            self._record_version(tx, event, payload)
            return
        if isinstance(payload, StandardRecordedV1):
            tx.execute(
                "INSERT INTO standards(standard_hash, standard_ref, standard_version, "
                "body_json, body_hash, first_event_seq) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    payload.standard.hash,
                    payload.standard.ref,
                    payload.standard.version,
                    compact_json(_dump(payload)["body"]),
                    payload.body_hash,
                    event.seq,
                ),
            )
            return
        registered = cast(TaskRegisteredV1, payload)
        task = registered.task
        dod = registered.dod
        task_dump = _dump(task)
        tx.execute(
            "INSERT INTO tasks(task_id, task_json, task_type, work_type, assigned_to, "
            "current_dod_version, state, registered_at, updated_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                task.task_id,
                compact_json(task_dump),
                task.task_type,
                task.work_type,
                task.assigned_to,
                task.current_dod_version,
                task.state,
                task_dump["registered_at"],
                event.seq,
            ),
        )
        self._insert_dod(tx, event, dod)

    def _record_version(
        self, tx: _ProjectionTx, event: Event, recorded: DodVersionRecordedV1
    ) -> None:
        row = tx.one(
            "SELECT task_json FROM tasks WHERE task_id = ?", (recorded.task_id,)
        )
        if row is None:
            raise ValueError("a DoD version names a registered task")
        task = Task.model_validate(json.loads(row[0]))
        if (
            task.state != "open"
            or task.current_dod_version != recorded.previous_version
            or recorded.dod.version != recorded.previous_version + 1
        ):
            raise ValueError("a DoD version follows the open task's current version")
        updated = task.model_copy(
            update={
                "current_dod_version": recorded.dod.version,
                "assigned_to": recorded.assigned_to,
            }
        )
        tx.execute(
            "UPDATE tasks SET task_json = ?, assigned_to = ?, current_dod_version = ?, "
            "updated_seq = ? WHERE task_id = ?",
            (
                compact_json(_dump(updated)),
                updated.assigned_to,
                updated.current_dod_version,
                event.seq,
                updated.task_id,
            ),
        )
        self._insert_dod(tx, event, recorded.dod)

    @staticmethod
    def _insert_dod(tx: _ProjectionTx, event: Event, dod: DefinitionOfDone) -> None:
        dod_dump = _dump(dod)
        tx.execute(
            "INSERT INTO dod_versions(task_id, version, body_json, body_hash, "
            "standard_hash, standard_ref, standard_version, author_json, reason, "
            "recorded_at, event_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                dod.task_id,
                dod.version,
                compact_json(dod_dump),
                dod.body_hash,
                dod.standard.hash,
                dod.standard.ref,
                dod.standard.version,
                compact_json(dod_dump["author"]),
                dod.reason,
                dod_dump["recorded_at"],
                event.seq,
            ),
        )

    @staticmethod
    def _cancel(tx: _ProjectionTx, event: Event, payload: TaskCancelledV1) -> None:
        row = tx.one(
            "SELECT task_json FROM tasks WHERE task_id = ?", (payload.task_id,)
        )
        if row is None:
            raise ValueError("cancellation names a registered task")
        task = Task.model_validate(json.loads(row[0]))
        if task.state != "open":
            raise ValueError("cancellation names an open task")
        cancelled = task.model_copy(update={"state": "cancelled"})
        tx.execute(
            "UPDATE tasks SET task_json = ?, state = 'cancelled', updated_seq = ? "
            "WHERE task_id = ?",
            (compact_json(_dump(cancelled)), event.seq, payload.task_id),
        )


class _Outcomes:
    name = "outcomes"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {"outcome.submitted", "outcome.withdrawn"}

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, OutcomeWithdrawnV1):
            self._withdraw(tx, event, payload)
            return
        submitted = cast(OutcomeSubmittedV1, payload)
        outcome = submitted.outcome
        if outcome.state != "submitted":
            raise ValueError("an intake records a submitted outcome")
        outcome_dump = _dump(outcome)
        tx.execute(
            "INSERT INTO outcomes(task_id, outcome_id, outcome_json, manifest_hash, "
            "submission_request_hash, submission_dod_version, worker_agent_id, "
            "attempt, state, submitted_at, event_seq, updated_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?, ?)",
            (
                outcome.task_id,
                outcome.outcome_id,
                compact_json(outcome_dump),
                outcome.manifest_hash,
                submitted.submission_request_hash,
                outcome.submission_dod_version,
                outcome.worker.agent_id,
                outcome.attempt,
                outcome_dump["submitted_at"],
                event.seq,
                event.seq,
            ),
        )
        for item in outcome.evidence:
            tx.execute(
                "INSERT INTO evidence_items(task_id, outcome_id, name, item_json, "
                "sha256, size_bytes, producer_json, fetch_state, source_match, "
                "fetch_error_json, extract_error_json, mutable) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    outcome.task_id,
                    outcome.outcome_id,
                    item.name,
                    compact_json(_dump(item)),
                    item.sha256,
                    item.size,
                    _optional_json(item.producer),
                    item.fetch_state,
                    item.source_match,
                    _optional_json(item.fetch_error),
                    _optional_json(item.extract_error),
                    int(item.mutable),
                ),
            )

    @staticmethod
    def _withdraw(tx: _ProjectionTx, event: Event, payload: OutcomeWithdrawnV1) -> None:
        row = tx.one(
            "SELECT state FROM outcomes WHERE task_id = ? AND outcome_id = ?",
            (payload.task_id, payload.outcome_id),
        )
        if row is None or row[0] != "submitted":
            raise ValueError("withdrawal requires a submitted outcome")
        tx.execute(
            "UPDATE outcomes SET state = 'withdrawn', updated_seq = ? "
            "WHERE task_id = ? AND outcome_id = ?",
            (event.seq, payload.task_id, payload.outcome_id),
        )


class _Verdicts:
    name = "verdicts"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {
            "verdict.issued",
            "verdict.superseded",
            "verdict.imported",
        }

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, VerdictSupersededV1):
            self._confirm_superseded(tx, event, payload)
            return
        if isinstance(payload, VerdictImportedV1):
            self._import(tx, event, payload)
            return
        verdict = cast(VerdictIssuedV1, payload).verdict
        subject = (verdict.task_id, verdict.outcome_id)
        if verdict.supersedes is not None:
            changed = tx.execute(
                "UPDATE verdicts SET superseded_by = ? WHERE verdict_id = ? "
                "AND task_id = ? AND outcome_id = ? AND dod_version = ? "
                "AND kind = 'record' AND superseded_by IS NULL",
                (
                    verdict.verdict_id,
                    verdict.supersedes,
                    verdict.task_id,
                    verdict.outcome_id,
                    verdict.dod_version,
                ),
            )
            if changed != 1:
                raise ValueError("re-issue supersedes the current record verdict")
        outcome = tx.one(
            "SELECT state FROM outcomes WHERE task_id = ? AND outcome_id = ?", subject
        )
        if outcome is None:
            raise ValueError("a local verdict names an existing local outcome")
        if (
            verdict.kind == "record"
            and verdict.supersedes is None
            and outcome[0] != "submitted"
        ):
            raise ValueError("a first record verdict assesses a submitted outcome")
        if (
            verdict.kind == "record"
            and verdict.supersedes is not None
            and outcome[0] != "assessed"
        ):
            raise ValueError("a re-issue assesses an already assessed outcome")
        if outcome[0] == "withdrawn":
            raise ValueError("a withdrawn outcome stays withdrawn")
        window = (
            self._readback_window(tx, verdict.task_id, verdict.dod_version)
            if verdict.kind == "record" and verdict.decision == "accepted"
            else None
        )
        verdict_dump = _dump(verdict)
        tx.execute(
            "INSERT INTO verdicts(verdict_id, task_id, outcome_id, dod_version, kind, "
            "decision, origin, verdict_json, supersedes, reassessment_of, "
            "effective_at, event_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, 'local', ?, ?, ?, ?, ?)",
            (
                verdict.verdict_id,
                verdict.task_id,
                verdict.outcome_id,
                verdict.dod_version,
                verdict.kind,
                verdict.decision,
                compact_json(verdict_dump),
                verdict.supersedes,
                verdict.reassessment_of,
                verdict_dump["effective_at"],
                event.seq,
            ),
        )
        if verdict.kind == "record":
            tx.execute(
                "UPDATE outcomes SET state = 'assessed', updated_seq = ? "
                "WHERE task_id = ? AND outcome_id = ?",
                (event.seq, *subject),
            )
        tx.execute(
            "UPDATE assessment_failure_counters SET consecutive_count = 0, "
            "reset_seq = ? WHERE task_id = ? AND outcome_id = ?",
            (event.seq, *subject),
        )
        self._followups(tx, event, verdict)
        if window is not None:
            due_at = serialize_utc_timestamp(
                verdict.effective_at
                + timedelta(milliseconds=duration_milliseconds(window))
            )
            tx.execute(
                "INSERT INTO readback_expectations(verdict_id, task_id, outcome_id, "
                "due_at, state, opened_seq, updated_seq) "
                "VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                (
                    verdict.verdict_id,
                    verdict.task_id,
                    verdict.outcome_id,
                    due_at,
                    event.seq,
                    event.seq,
                ),
            )

    @staticmethod
    def _confirm_superseded(
        tx: _ProjectionTx, event: Event, payload: VerdictSupersededV1
    ) -> None:
        issued = _issued_in_batch(tx, event, payload.replacement_verdict_id)
        row = tx.one(
            "SELECT superseded_by FROM verdicts WHERE verdict_id = ?",
            (payload.previous_verdict_id,),
        )
        if (
            issued is None
            or issued.supersedes != payload.previous_verdict_id
            or row is None
            or row[0] != payload.replacement_verdict_id
        ):
            raise ValueError("supersession confirms the re-issued verdict")

    @staticmethod
    def _followups(tx: _ProjectionTx, event: Event, verdict: Any) -> None:
        for proposal in verdict.followups:
            if (
                tx.one(
                    "SELECT 1 FROM followups WHERE followup_id = ?",
                    (proposal.followup_id,),
                )
                is not None
            ):
                continue
            followup = Followup(
                followup_id=proposal.followup_id,
                verdict_id=verdict.verdict_id,
                title=proposal.title,
                rationale=proposal.rationale,
                template=proposal.template,
            )
            tx.execute(
                "INSERT INTO followups(followup_id, verdict_id, followup_json, "
                "acked_task_id, event_seq, updated_seq) VALUES (?, ?, ?, NULL, ?, ?)",
                (
                    proposal.followup_id,
                    verdict.verdict_id,
                    compact_json(_dump(followup)),
                    event.seq,
                    event.seq,
                ),
            )

    def _import(
        self, tx: _ProjectionTx, event: Event, payload: VerdictImportedV1
    ) -> None:
        verdict = payload.verdict
        subject = (verdict.task_id, verdict.outcome_id)
        current = tx.one(
            "SELECT verdict_id FROM verdicts WHERE task_id = ? AND outcome_id = ? "
            "AND kind = 'record' AND superseded_by IS NULL",
            subject,
        )
        if current is not None:
            raise ValueError("an import occupies an outcome with no current record")
        local = tx.one(
            "SELECT state FROM outcomes WHERE task_id = ? AND outcome_id = ?", subject
        )
        verdict_dump = _dump(verdict)
        tx.execute(
            "INSERT INTO verdicts(verdict_id, task_id, outcome_id, dod_version, kind, "
            "decision, origin, verdict_json, supersedes, reassessment_of, "
            "effective_at, event_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, 'imported', ?, ?, ?, ?, ?)",
            (
                verdict.verdict_id,
                verdict.task_id,
                verdict.outcome_id,
                verdict.dod_version,
                verdict.kind,
                verdict.decision,
                compact_json(verdict_dump),
                verdict.supersedes,
                verdict.reassessment_of,
                verdict_dump["effective_at"],
                event.seq,
            ),
        )
        tx.execute(
            "INSERT INTO imported_subjects(verdict_id, task_id, outcome_id, "
            "subject_json, signed_attempt, effective_attempt, event_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                verdict.verdict_id,
                verdict.task_id,
                verdict.outcome_id,
                compact_json(_dump(verdict.subject)),
                payload.signed_attempt,
                payload.effective_attempt,
                event.seq,
            ),
        )
        if local is not None and local[0] == "submitted":
            tx.execute(
                "UPDATE outcomes SET state = 'assessed', updated_seq = ? "
                "WHERE task_id = ? AND outcome_id = ?",
                (event.seq, *subject),
            )
        if local is not None:
            tx.execute(
                "UPDATE assessment_failure_counters SET consecutive_count = 0, "
                "reset_seq = ? WHERE task_id = ? AND outcome_id = ?",
                (event.seq, *subject),
            )
        self._followups(tx, event, verdict)
        if (
            local is not None
            and verdict.kind == "record"
            and verdict.decision == "accepted"
        ):
            window = self._readback_window(
                tx, verdict.task_id, verdict.dod_version, required=False
            )
            if window is not None:
                due_at = serialize_utc_timestamp(
                    verdict.effective_at
                    + timedelta(milliseconds=duration_milliseconds(window))
                )
                tx.execute(
                    "INSERT INTO readback_expectations(verdict_id, task_id, outcome_id, "
                    "due_at, state, opened_seq, updated_seq) "
                    "VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                    (
                        verdict.verdict_id,
                        verdict.task_id,
                        verdict.outcome_id,
                        due_at,
                        event.seq,
                        event.seq,
                    ),
                )

    @staticmethod
    def _readback_window(
        tx: _ProjectionTx, task_id: str, dod_version: int, *, required: bool = True
    ) -> str | None:
        row = tx.one(
            "SELECT body_json FROM dod_versions WHERE task_id = ? AND version = ?",
            (task_id, dod_version),
        )
        if row is None:
            if not required:
                return None
            raise ValueError("an accepted verdict names a recorded definition of done")
        dod = DefinitionOfDone.model_validate(json.loads(row[0]))
        if not any(criterion.binding for criterion in dod.criteria):
            return None
        if dod.readback is None:
            raise ValueError("binding criteria require readback")
        return dod.readback.expected_within


class _Scorecards:
    name = "scorecards"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type == "scorecard.updated"

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        updated = cast(ScorecardUpdatedV1, payload)
        fact = updated.fact
        carrier = _carrier_in_batch(tx, event, fact.verdict_id)
        imported_fresh = (
            isinstance(carrier, VerdictImportedV1)
            and updated.replaces_verdict_id is None
        )
        if carrier is None or (
            not imported_fresh
            and updated.replaces_verdict_id != carrier.verdict.supersedes
        ):
            raise ValueError("replacement scorecard names the re-issued verdict")
        if updated.replaces_verdict_id is not None:
            deleted = tx.execute(
                "DELETE FROM scorecard_facts WHERE verdict_id = ?",
                (updated.replaces_verdict_id,),
            )
            if deleted != 1:
                raise ValueError("replacement scorecard names an existing fact")
        verdict = tx.one(
            "SELECT kind, superseded_by FROM verdicts WHERE verdict_id = ?",
            (fact.verdict_id,),
        )
        if verdict is None or verdict[0] != "record" or verdict[1] is not None:
            raise ValueError("a scorecard fact names the current record verdict")
        fact_dump = _dump(fact)
        tx.execute(
            "INSERT INTO scorecard_facts(verdict_id, agent_id, task_id, task_type, "
            "work_type, standard_hash, effective_at, origin, fact_json, event_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                fact.verdict_id,
                fact.agent_id,
                fact.task_id,
                fact.task_type,
                fact.work_type,
                fact.standard.hash,
                fact_dump["effective_at"],
                fact.origin,
                compact_json(fact_dump),
                event.seq,
            ),
        )


def _issued_in_batch(tx: _ProjectionTx, event: Event, verdict_id: str) -> Any:
    carrier = _carrier_in_batch(tx, event, verdict_id)
    return None if carrier is None else carrier.verdict


def _carrier_in_batch(
    tx: _ProjectionTx, event: Event, verdict_id: str
) -> VerdictIssuedV1 | VerdictImportedV1 | None:
    earlier = tx.batch_before(event)
    if earlier is None:
        return None
    found = None
    for _, body in earlier:
        if (
            isinstance(body, VerdictIssuedV1 | VerdictImportedV1)
            and body.verdict.verdict_id == verdict_id
        ):
            found = body
    return found


def _after_previous_closure(
    earlier: list[tuple[Event, BaseModel]], verdict_id: str
) -> list[tuple[Event, BaseModel]]:
    start = 0
    for index, (_, body) in enumerate(earlier):
        if isinstance(body, ReadbackClosedV1) and body.verdict_id == verdict_id:
            start = index + 1
    return earlier[start:]


def _next_readback_state(state: str, reason: str) -> str | None:
    if state == "pending" and reason in {
        "committed",
        "not_executed",
        "mismatch",
        "missing",
        "task_cancelled",
    }:
        return {
            "committed": "committed",
            "not_executed": "not_executed",
            "task_cancelled": "cancelled",
        }.get(reason, "leaked")
    if state in {"committed", "not_executed"} and reason in {"duplicate", "mismatch"}:
        return "leaked"
    return None


class _AssessmentFailures:
    name = "assessment_failures"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type == "assessment.failed"

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        failed = cast(AssessmentFailedV1, payload)
        outcome = tx.one(
            "SELECT state FROM outcomes WHERE task_id = ? AND outcome_id = ?",
            (failed.task_id, failed.outcome_id),
        )
        if outcome is None:
            raise ValueError("an assessment failure names an existing outcome")
        current = tx.one(
            "SELECT consecutive_count FROM assessment_failure_counters "
            "WHERE task_id = ? AND outcome_id = ?",
            (failed.task_id, failed.outcome_id),
        )
        previous = 0 if current is None else int(current[0])
        if previous + 1 != failed.consecutive_failures:
            raise ValueError("consecutive failures do not match the counter")
        if current is None:
            tx.execute(
                "INSERT INTO assessment_failure_counters(task_id, outcome_id, "
                "consecutive_count, last_failed_seq, reset_seq) "
                "VALUES (?, ?, ?, ?, NULL)",
                (
                    failed.task_id,
                    failed.outcome_id,
                    failed.consecutive_failures,
                    event.seq,
                ),
            )
            return
        tx.execute(
            "UPDATE assessment_failure_counters SET consecutive_count = ?, "
            "last_failed_seq = ? WHERE task_id = ? AND outcome_id = ?",
            (
                failed.consecutive_failures,
                event.seq,
                failed.task_id,
                failed.outcome_id,
            ),
        )


class _Signals:
    name = "signals"
    version = 2

    def handles(self, event_type: str) -> bool:
        return event_type == "signal.recorded"

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        recorded = cast(SignalRecordedV1, payload)
        signal = recorded.signal
        expectation = tx.one(
            "SELECT state FROM readback_expectations WHERE verdict_id = ?",
            (signal.verdict_id,),
        )
        if (
            expectation is not None
            and signal.kind == "committed"
            and expectation[0] == "cancelled"
        ):
            raise StateConflict(
                "readback_cancelled", context={"verdict_id": signal.verdict_id}
            )
        if (
            expectation is not None
            and signal.kind == "not_executed"
            and expectation[0] != "pending"
        ):
            raise StateConflict(
                "readback_already_closed",
                context={"verdict_id": signal.verdict_id, "state": expectation[0]},
            )
        dump = _dump(signal)
        tx.execute(
            "INSERT INTO outcome_signals(signal_id, verdict_id, kind, signal_json, "
            "at, withdraws, withdrawn_by, event_seq) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
            (
                signal.signal_id,
                signal.verdict_id,
                signal.kind,
                compact_json(dump),
                dump["at"],
                signal.withdraws,
                event.seq,
            ),
        )
        manifest = recorded.readback_manifest
        if manifest is not None:
            tx.execute(
                "INSERT INTO readback_evidence_manifests(signal_id, verdict_id, "
                "manifest_hash, manifest_json, event_seq) VALUES (?, ?, ?, ?, ?)",
                (
                    manifest.signal_id,
                    manifest.verdict_id,
                    manifest.manifest_hash,
                    compact_json(_dump(manifest)),
                    event.seq,
                ),
            )
        if signal.kind in {"committed", "not_executed"}:
            tx.execute(
                "UPDATE readback_expectations SET first_signal_id = ? "
                "WHERE verdict_id = ? AND first_signal_id IS NULL",
                (signal.signal_id, signal.verdict_id),
            )


class _Readback:
    name = "readback"
    version = 3

    def handles(self, event_type: str) -> bool:
        return event_type in {
            "readback.mismatch",
            "readback.duplicate",
            "readback.missing",
            "readback.closed",
        }

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, ReadbackMismatchV1):
            self._mismatch(tx, event, payload)
            return
        if isinstance(payload, ReadbackDuplicateV1):
            self._duplicate(tx, event, payload)
            return
        if isinstance(payload, ReadbackMissingV1):
            self._missing(tx, event, payload)
            return
        if isinstance(payload, ReadbackClosedV1):
            self._closed(tx, event, payload)
            return
        raise ValueError("event type is not projected by this store version")

    @staticmethod
    def _mismatch(tx: _ProjectionTx, event: Event, payload: ReadbackMismatchV1) -> None:
        tx.execute(
            "INSERT INTO readback_mismatches(signal_id, verdict_id, reason, "
            "diagnostics_json, escalation_id, event_seq) VALUES (?, ?, ?, ?, ?, ?)",
            (
                payload.signal_id,
                payload.verdict_id,
                payload.reason,
                compact_json(_dump(payload.diagnostics)),
                payload.escalation_id,
                event.seq,
            ),
        )

    @staticmethod
    def _duplicate(
        tx: _ProjectionTx, event: Event, payload: ReadbackDuplicateV1
    ) -> None:
        row = tx.one(
            "SELECT first_signal_id FROM readback_expectations WHERE verdict_id = ?",
            (payload.verdict_id,),
        )
        if row is None or row[0] is None or row[0] != payload.first_signal_id:
            raise ValueError("a duplicate requires the earlier first signal")
        tx.execute(
            "INSERT INTO readback_duplicates(signal_id, verdict_id, first_signal_id, "
            "escalation_id, event_seq) VALUES (?, ?, ?, ?, ?)",
            (
                payload.signal_id,
                payload.verdict_id,
                payload.first_signal_id,
                payload.escalation_id,
                event.seq,
            ),
        )

    @staticmethod
    def _missing(tx: _ProjectionTx, event: Event, payload: ReadbackMissingV1) -> None:
        row = tx.one(
            "SELECT state, due_at, first_signal_id FROM readback_expectations "
            "WHERE verdict_id = ?",
            (payload.verdict_id,),
        )
        due_at = serialize_utc_timestamp(payload.due_at)
        if (
            row is None
            or row[0] != "pending"
            or row[1] != due_at
            or row[2] is not None
            or serialize_utc_timestamp(event.effective_at) != due_at
        ):
            raise ValueError("a leaked expectation cannot emit missing")
        tx.execute(
            "INSERT INTO readback_missing(verdict_id, due_at, escalation_id, event_seq) "
            "VALUES (?, ?, ?, ?)",
            (payload.verdict_id, due_at, payload.escalation_id, event.seq),
        )

    @staticmethod
    def _closed(tx: _ProjectionTx, event: Event, payload: ReadbackClosedV1) -> None:
        row = tx.one(
            "SELECT state FROM readback_expectations WHERE verdict_id = ?",
            (payload.verdict_id,),
        )
        if row is None:
            raise ValueError("readback closure names an open expectation")
        pre_state = str(row[0])
        state = _next_readback_state(pre_state, payload.reason)
        if state is None or not _Readback._companion(tx, event, payload, pre_state):
            raise ValueError("readback closure is not a legal transition")
        tx.execute(
            "UPDATE readback_expectations SET state = ?, closed_reason = ?, "
            "closed_signal_id = ?, closed_at = ?, closed_seq = ?, updated_seq = ? "
            "WHERE verdict_id = ?",
            (
                state,
                payload.reason,
                payload.signal_id,
                serialize_utc_timestamp(event.effective_at),
                event.seq,
                event.seq,
                payload.verdict_id,
            ),
        )

    @staticmethod
    def _companion(
        tx: _ProjectionTx, event: Event, payload: ReadbackClosedV1, pre_state: str
    ) -> bool:
        earlier = tx.batch_before(event)
        if earlier is None:
            return False
        return _Readback._batch_companion(earlier, event, payload, pre_state)

    @staticmethod
    def _batch_companion(
        earlier: list[tuple[Event, BaseModel]],
        event: Event,
        payload: ReadbackClosedV1,
        pre_state: str,
    ) -> bool:
        window = _after_previous_closure(earlier, payload.verdict_id)
        relevant: list[tuple[str, Event, BaseModel]] = []
        for item, body in window:
            kind = _Readback._companion_kind(item, body, payload.verdict_id)
            if kind is not None:
                relevant.append((kind, item, body))
        kinds = [kind for kind, _, _ in relevant]
        reason = payload.reason
        if reason == "committed":
            return _Readback._signal_companion(
                relevant, payload, "committed", manifest=True
            )
        if reason == "not_executed":
            return _Readback._signal_companion(
                relevant, payload, "not_executed", manifest=False
            )
        if reason == "missing":
            return _Readback._missing_companion(relevant, event)
        if reason == "duplicate":
            return kinds == ["signal", "duplicate", "opened"] and _Readback._leak_ids(
                relevant, payload
            )
        if reason == "mismatch":
            expected = (
                ["signal", "mismatch", "opened"]
                if pre_state == "pending"
                else ["signal", "duplicate", "opened", "mismatch", "opened"]
            )
            return kinds == expected and _Readback._leak_ids(relevant, payload)
        if reason == "task_cancelled":
            return _Readback._cancellation_companion(relevant)
        return False

    @staticmethod
    def _companion_kind(event: Event, body: BaseModel, verdict_id: str) -> str | None:
        if isinstance(body, SignalRecordedV1) and body.signal.verdict_id == verdict_id:
            return "signal"
        if isinstance(body, ReadbackMismatchV1) and body.verdict_id == verdict_id:
            return "mismatch"
        if isinstance(body, ReadbackDuplicateV1) and body.verdict_id == verdict_id:
            return "duplicate"
        if isinstance(body, ReadbackMissingV1) and body.verdict_id == verdict_id:
            return "missing"
        if (
            isinstance(body, EscalationOpenedV1)
            and body.escalation.verdict_id == verdict_id
        ):
            return "opened"
        if (
            isinstance(body, TaskCancelledV1)
            and verdict_id in body.closed_readback_verdict_ids
        ):
            return "cancelled_task"
        if isinstance(body, EscalationCancelledV1):
            return "cancelled_escalation"
        del event
        return None

    @staticmethod
    def _signal_companion(
        relevant: list[tuple[str, Event, BaseModel]],
        payload: ReadbackClosedV1,
        kind: str,
        *,
        manifest: bool,
    ) -> bool:
        if [item[0] for item in relevant] != ["signal"]:
            return False
        body = relevant[0][2]
        if not isinstance(body, SignalRecordedV1):
            return False
        return (
            body.signal.kind == kind
            and body.signal.signal_id == payload.signal_id
            and (body.readback_manifest is not None) == manifest
        )

    @staticmethod
    def _missing_companion(
        relevant: list[tuple[str, Event, BaseModel]], event: Event
    ) -> bool:
        if [item[0] for item in relevant] != ["missing", "opened"]:
            return False
        missing_event, body = relevant[0][1], relevant[0][2]
        opened = relevant[1][2]
        if not isinstance(body, ReadbackMissingV1) or not isinstance(
            opened, EscalationOpenedV1
        ):
            return False
        due = serialize_utc_timestamp(body.due_at)
        return (
            opened.escalation.escalation_id == body.escalation_id
            and serialize_utc_timestamp(missing_event.effective_at) == due
            and serialize_utc_timestamp(event.effective_at) == due
        )

    @staticmethod
    def _leak_ids(
        relevant: list[tuple[str, Event, BaseModel]], payload: ReadbackClosedV1
    ) -> bool:
        signal = relevant[0][2]
        if not isinstance(signal, SignalRecordedV1):
            return False
        if signal.signal.kind != "committed" or signal.readback_manifest is None:
            return False
        if signal.signal.signal_id != payload.signal_id:
            return False
        leak_id: str | None = None
        for kind, _, body in relevant[1:]:
            if kind == "duplicate" and isinstance(body, ReadbackDuplicateV1):
                if body.signal_id != payload.signal_id or body.first_signal_id is None:
                    return False
                leak_id = body.escalation_id
                continue
            if kind == "mismatch" and isinstance(body, ReadbackMismatchV1):
                if body.signal_id != payload.signal_id:
                    return False
                leak_id = body.escalation_id
                continue
            if (
                kind == "opened"
                and isinstance(body, EscalationOpenedV1)
                and leak_id is not None
                and body.escalation.escalation_id == leak_id
            ):
                leak_id = None
                continue
            return False
        return leak_id is None

    @staticmethod
    def _cancellation_companion(
        relevant: list[tuple[str, Event, BaseModel]],
    ) -> bool:
        tasks = [
            body
            for kind, _, body in relevant
            if kind == "cancelled_task" and isinstance(body, TaskCancelledV1)
        ]
        if len(tasks) != 1:
            return False
        task = tasks[0]
        cancelled: list[str] = []
        for kind, _, body in relevant:
            if kind == "cancelled_task":
                continue
            if (
                kind == "cancelled_escalation"
                and isinstance(body, EscalationCancelledV1)
                and body.task_id == task.task_id
            ):
                cancelled.append(body.escalation_id)
                continue
            return False
        return tuple(cancelled) == task.cancelled_escalation_ids


class _Escalations:
    name = "escalations"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type.startswith("escalation.")

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, EscalationOpenedV1):
            row = payload.escalation
            tx.execute(
                "INSERT INTO escalations(escalation_id, task_id, outcome_id, "
                "verdict_id, criterion_id, trigger, escalation_json, state, deadline, "
                "reopens, opened_seq, updated_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row.escalation_id,
                    row.task_id,
                    row.outcome_id,
                    row.verdict_id,
                    row.criterion_id,
                    row.trigger,
                    compact_json(_dump(row)),
                    row.state,
                    _dump(row)["deadline"],
                    row.reopens,
                    event.seq,
                    event.seq,
                ),
            )
            return
        if isinstance(payload, EscalationResolvedV1):
            self._set_state(
                tx, event, payload.escalation_id, "resolved", payload.resolution
            )
            return
        if isinstance(payload, EscalationExpiredV1):
            self._set_state(
                tx,
                event,
                payload.escalation_id,
                "expired",
                EscalationResolution(
                    actor=Actor(kind="assay", id=event.actor.id),
                    decision=payload.default,
                    reason="deadline_default",
                    at=event.effective_at,
                ),
            )
            return
        if isinstance(payload, EscalationCancelledV1):
            self._set_state(tx, event, payload.escalation_id, "cancelled", None)
            return
        raise ValueError("event type is not projected by this store version")

    @staticmethod
    def _set_state(
        tx: _ProjectionTx,
        event: Event,
        escalation_id: str,
        state: str,
        resolution: EscalationResolution | None,
    ) -> None:
        row = tx.one(
            "SELECT escalation_json FROM escalations "
            "WHERE escalation_id = ? AND state = 'open'",
            (escalation_id,),
        )
        if row is None:
            raise ValueError("escalation transition names one open escalation")
        body = json.loads(row[0])
        body["state"] = state
        body["resolution"] = None if resolution is None else _dump(resolution)
        stored = Escalation.model_validate(body)
        changed = tx.execute(
            "UPDATE escalations SET escalation_json = ?, state = ?, updated_seq = ? "
            "WHERE escalation_id = ? AND state = 'open'",
            (compact_json(_dump(stored)), state, event.seq, escalation_id),
        )
        if changed != 1:
            raise ValueError("escalation transition names one open escalation")


class _Audits:
    name = "audits"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {"audit.requested", "audit.reviewed"}

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, AuditRequestedV1):
            review = payload.review
            tx.execute(
                "INSERT INTO audit_reviews(audit_id, verdict_id, review_json, state, "
                "requested_at, event_seq, updated_seq) VALUES (?, ?, ?, 'pending', ?, ?, ?)",
                (
                    review.audit_id,
                    review.verdict_id,
                    compact_json(_dump(review)),
                    _dump(review)["requested_at"],
                    event.seq,
                    event.seq,
                ),
            )
            return
        reviewed = cast(AuditReviewedV1, payload).review
        changed = tx.execute(
            "UPDATE audit_reviews SET review_json = ?, state = 'resolved', updated_seq = ? "
            "WHERE audit_id = ? AND state = 'pending'",
            (compact_json(_dump(reviewed)), event.seq, reviewed.audit_id),
        )
        if changed != 1:
            raise ValueError("audit review resolves one pending review")


class _Followups:
    name = "followups"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type == "followup.acknowledged"

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        acknowledged = cast(FollowupAcknowledgedV1, payload)
        row = tx.one(
            "SELECT followup_json, acked_task_id FROM followups WHERE followup_id = ?",
            (acknowledged.followup_id,),
        )
        if row is None or row[1] is not None:
            raise ValueError("follow-up acknowledgement names an open follow-up")
        body = json.loads(row[0])
        body["acked_task_id"] = acknowledged.task_id
        tx.execute(
            "UPDATE followups SET followup_json = ?, acked_task_id = ?, updated_seq = ? "
            "WHERE followup_id = ?",
            (
                compact_json(body),
                acknowledged.task_id,
                event.seq,
                acknowledged.followup_id,
            ),
        )


class _Calibration:
    name = "calibration"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type.startswith("calibration.")

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        if isinstance(payload, CalibrationExampleAddedV1):
            example = payload.example
            tx.execute(
                "INSERT INTO calibration_examples(example_id, rubric_id, example_json, "
                "event_seq) VALUES (?, ?, ?, ?)",
                (
                    example.example_id,
                    example.rubric_id,
                    compact_json(_dump(example)),
                    event.seq,
                ),
            )
            return
        if isinstance(payload, CalibrationRunStartedV1):
            tx.execute(
                "INSERT INTO calibration_runs(run_id, rubric_id, run_json, state, "
                "started_at, event_seq, updated_seq) VALUES (?, ?, ?, 'started', ?, ?, ?)",
                (
                    payload.run_id,
                    payload.rubric_id,
                    compact_json(_dump(payload)),
                    _dump(payload)["started_at"],
                    event.seq,
                    event.seq,
                ),
            )
            return
        if isinstance(payload, CalibrationRunCompletedV1):
            changed = tx.execute(
                "UPDATE calibration_runs SET run_json = ?, state = 'completed', "
                "completed_at = ?, updated_seq = ? WHERE run_id = ? AND state = 'started'",
                (
                    compact_json(_dump(payload)),
                    _dump(payload)["completed_at"],
                    event.seq,
                    payload.run_id,
                ),
            )
        else:
            failed = cast(CalibrationRunFailedV1, payload)
            changed = tx.execute(
                "UPDATE calibration_runs SET run_json = ?, state = 'failed', "
                "completed_at = ?, updated_seq = ? WHERE run_id = ? AND state = 'started'",
                (
                    compact_json(_dump(failed)),
                    _dump(failed)["failed_at"],
                    event.seq,
                    failed.run_id,
                ),
            )
        if changed != 1:
            raise ValueError("calibration completion names one started run")


class _SignedRequests:
    name = "signed_requests"
    version = 1

    def handles(self, event_type: str) -> bool:
        return event_type in {
            "task.registered",
            "dod.version_recorded",
            "task.cancelled",
            "escalation.resolved",
            "audit.reviewed",
        }

    def apply(self, tx: _ProjectionTx, event: Event, payload: BaseModel) -> None:
        _record_signed_nonce(tx, event, getattr(payload, "signed_request", None))


PROJECTORS: Final[tuple[Projector, ...]] = (
    _Workspace(),
    _Keys(),
    _Tasks(),
    _Outcomes(),
    _AssessmentFailures(),
    _Verdicts(),
    _Escalations(),
    _Scorecards(),
    _Audits(),
    _Signals(),
    _Followups(),
    _Readback(),
    _Calibration(),
    _SignedRequests(),
)


def project(connection: sqlite3.Connection, event: Event, payload: BaseModel) -> None:
    """Apply every handling projector in registry order, refusing unhandled types."""
    handlers = [projector for projector in PROJECTORS if projector.handles(event.type)]
    if not handlers:
        raise ValueError("event type is not projected by this store version")
    tx = _ProjectionTx(connection)
    for projector in handlers:
        projector.apply(tx, event, payload)


def validate_batch(batch: Sequence[tuple[Event, BaseModel]]) -> None:
    """Check the cross-event shape rules R1-14 reducers rely on."""
    events = [event for event, _ in batch]
    if events[0].seq == 1 and (
        tuple(event.type for event in events) != _GENESIS_TYPES
        or events[0].actor != _BOOTSTRAP_ACTOR
    ):
        raise ValueError("the genesis batch is key.created then workspace.opened")
    for index, (_, payload) in enumerate(batch):
        if isinstance(payload, StandardRecordedV1):
            following = batch[index + 1][1] if index + 1 < len(batch) else None
            if not (
                isinstance(following, TaskRegisteredV1 | DodVersionRecordedV1)
                and following.standard_recorded
                and following.dod.standard == payload.standard
            ):
                raise ValueError("a recorded standard precedes its registration")
        if (
            isinstance(payload, TaskRegisteredV1 | DodVersionRecordedV1)
            and payload.standard_recorded
        ):
            preceding = batch[index - 1][1] if index > 0 else None
            if not (
                isinstance(preceding, StandardRecordedV1)
                and preceding.standard == payload.dod.standard
            ):
                raise ValueError("a registration names its recorded standard")
    for index, (event, payload) in enumerate(batch):
        if event.type != "key.created" or event.seq == 1:
            continue
        next_event = batch[index + 1] if index + 1 < len(batch) else None
        if (
            next_event is None
            or next_event[0].type != "key.retired"
            or not isinstance(payload, KeyCreatedV1)
            or not isinstance(next_event[1], KeyRetiredV1)
            or next_event[1].replacement_key_id != payload.key_id
        ):
            raise ValueError("key rotation is key.created then key.retired")


__all__ = ["PROJECTORS", "compact_json", "project", "validate_batch"]
