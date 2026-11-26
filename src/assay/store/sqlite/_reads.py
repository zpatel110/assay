"""Static read-model registry for get/query (LLD-04 §7 reads)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeVar, cast

from pydantic import BaseModel, ValidationError

from assay.contract.entities import (
    AuditReview,
    CalibrationExample,
    DefinitionOfDone,
    Escalation,
    EvidenceItem,
    Followup,
    Key,
    Outcome,
    OutcomeSignal,
    ReadbackEvidenceManifest,
    Task,
    Verdict,
)
from assay.contract.schema import ChainHead
from assay.errors import IntegrityFailure
from assay.events.models import Event
from assay.signing.canonical import GENESIS_HASH
from assay.store.models import (
    AssessmentFailureCounter,
    ReadbackExpectation,
    RecordedStandard,
    ScorecardFact,
    SignedRequestNonce,
)

T = TypeVar("T")
_FilterKind = Literal["text", "integer", "present", "absent"]
_Row = Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _Filter:
    column: str
    kind: _FilterKind


@dataclass(frozen=True, slots=True)
class _ReadSpec:
    source: str
    key: tuple[tuple[str, type], ...]
    filters: Mapping[str, _Filter]
    order: str
    value: Callable[[_Row], object]


def _json(column: str) -> Callable[[_Row], object]:
    return lambda row: json.loads(row[column])


def _outcome(row: _Row) -> object:
    return json.loads(row["outcome_json"]) | {"state": row["state"]}


def _recorded_standard(row: _Row) -> object:
    return {
        "standard": {
            "ref": row["standard_ref"],
            "version": row["standard_version"],
            "hash": row["standard_hash"],
        },
        "template_ref": row["standard_ref"],
        "template_version": row["standard_version"],
        "body": json.loads(row["body_json"]),
        "body_hash": row["body_hash"],
    }


def _columns(*names: str) -> Callable[[_Row], object]:
    return lambda row: {name: row[name] for name in names}


def _key(row: _Row) -> object:
    return {
        "key_id": row["key_id"],
        "public_key": row["public_key"],
        "backend": row["backend"],
        "created_at": row["created_at"],
        "retired_at": row["retired_at"],
    }


def _text(column: str) -> _Filter:
    return _Filter(column, "text")


_READS: Mapping[type, _ReadSpec] = {
    Task: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM tasks",
        key=(("task_id", str),),
        filters={name: _text(name) for name in ("task_type", "work_type", "state")},
        order="task_id",
        value=_json("task_json"),
    ),
    DefinitionOfDone: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM dod_versions",
        key=(("task_id", str), ("version", int)),
        filters={name: _text(name) for name in ("task_id", "standard_hash")},
        order="task_id, version",
        value=_json("body_json"),
    ),
    RecordedStandard: _ReadSpec(
        source="SELECT *, first_event_seq AS row_seq FROM standards",
        key=(("standard_ref", str), ("standard_version", str)),
        filters={
            name: _text(name)
            for name in ("standard_ref", "standard_version", "standard_hash")
        },
        order="first_event_seq",
        value=_recorded_standard,
    ),
    Outcome: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM outcomes",
        key=(("task_id", str), ("outcome_id", str)),
        filters={name: _text(name) for name in ("task_id", "state", "worker_agent_id")},
        order="task_id, submitted_at, outcome_id",
        value=_outcome,
    ),
    EvidenceItem: _ReadSpec(
        source=(
            "SELECT evidence_items.*, outcomes.event_seq AS row_seq "
            "FROM evidence_items JOIN outcomes USING (task_id, outcome_id)"
        ),
        key=(("task_id", str), ("outcome_id", str), ("name", str)),
        filters={name: _text(name) for name in ("task_id", "outcome_id")},
        order="task_id, outcome_id, name",
        value=_json("item_json"),
    ),
    Verdict: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM verdicts",
        key=(("verdict_id", str),),
        filters={
            **{
                name: _text(name)
                for name in ("task_id", "outcome_id", "kind", "origin")
            },
            "dod_version": _Filter("dod_version", "integer"),
            "current": _Filter("superseded_by", "absent"),
        },
        order="event_seq",
        value=_json("verdict_json"),
    ),
    Key: _ReadSpec(
        source=("SELECT *, coalesce(retired_seq, created_seq) AS row_seq FROM keys"),
        key=(("key_id", str),),
        filters={"active": _Filter("retired_seq", "absent")},
        order="created_seq",
        value=_key,
    ),
    ScorecardFact: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM scorecard_facts",
        key=(("verdict_id", str),),
        filters={
            name: _text(name)
            for name in ("agent_id", "task_type", "work_type", "standard_hash")
        },
        order="effective_at, event_seq",
        value=_json("fact_json"),
    ),
    Escalation: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM escalations",
        key=(("escalation_id", str),),
        filters={
            name: _text(name) for name in ("task_id", "outcome_id", "state", "trigger")
        },
        order="deadline, escalation_id",
        value=_json("escalation_json"),
    ),
    ReadbackExpectation: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM readback_expectations",
        key=(("verdict_id", str),),
        filters={name: _text(name) for name in ("task_id", "state")},
        order="due_at, verdict_id",
        value=_columns(
            "verdict_id",
            "task_id",
            "outcome_id",
            "due_at",
            "state",
            "first_signal_id",
            "closed_reason",
            "closed_signal_id",
            "closed_at",
        ),
    ),
    AssessmentFailureCounter: _ReadSpec(
        source=(
            "SELECT *, coalesce(last_failed_seq, reset_seq) AS row_seq "
            "FROM assessment_failure_counters"
        ),
        key=(("task_id", str), ("outcome_id", str)),
        filters={},
        order="task_id, outcome_id",
        value=_columns(
            "task_id",
            "outcome_id",
            "consecutive_count",
            "last_failed_seq",
            "reset_seq",
        ),
    ),
    SignedRequestNonce: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM signed_request_nonces",
        key=(("workspace_id", str), ("nonce", str)),
        filters={},
        order="workspace_id, nonce",
        value=_columns(
            "workspace_id",
            "nonce",
            "command",
            "actor_id",
            "issued_at",
            "event_seq",
        ),
    ),
    OutcomeSignal: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM outcome_signals",
        key=(("signal_id", str),),
        filters={"verdict_id": _text("verdict_id")},
        order="at, signal_id",
        value=_json("signal_json"),
    ),
    ReadbackEvidenceManifest: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM readback_evidence_manifests",
        key=(("signal_id", str),),
        filters={"verdict_id": _text("verdict_id")},
        order="event_seq",
        value=_json("manifest_json"),
    ),
    AuditReview: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM audit_reviews",
        key=(("audit_id", str),),
        filters={name: _text(name) for name in ("verdict_id", "state")},
        order="requested_at, audit_id",
        value=_json("review_json"),
    ),
    Followup: _ReadSpec(
        source="SELECT *, updated_seq AS row_seq FROM followups",
        key=(("followup_id", str),),
        filters={"verdict_id": _text("verdict_id")},
        order="followup_id",
        value=_json("followup_json"),
    ),
    CalibrationExample: _ReadSpec(
        source="SELECT *, event_seq AS row_seq FROM calibration_examples",
        key=(("example_id", str),),
        filters={"rubric_id": _text("rubric_id")},
        order="example_id",
        value=_json("example_json"),
    ),
}


def _spec(model: object) -> _ReadSpec:
    spec = _READS.get(model) if isinstance(model, type) else None
    if spec is None:
        raise TypeError("model is not a supported read model")
    return spec


def _is_type(value: object, expected: type) -> bool:
    return isinstance(value, expected) and not isinstance(value, bool)


def _key_clause(spec: _ReadSpec, key: object) -> tuple[str, tuple[object, ...]]:
    parts = key if len(spec.key) > 1 else (key,)
    if not isinstance(parts, tuple) or len(parts) != len(spec.key):
        raise TypeError("key shape does not match the read model")
    for value, (_, expected) in zip(parts, spec.key, strict=True):
        if not _is_type(value, expected):
            raise TypeError("key shape does not match the read model")
    clause = " AND ".join(f"{column} = ?" for column, _ in spec.key)
    return clause, parts


def _filter_clause(
    spec: _ReadSpec, filters: Mapping[str, object]
) -> tuple[str, tuple[object, ...]]:
    clauses: list[str] = []
    params: list[object] = []
    for name, value in filters.items():
        selected = spec.filters.get(name)
        if selected is None:
            raise TypeError("filter is not supported for the read model")
        if selected.kind in {"present", "absent"}:
            if not isinstance(value, bool):
                raise TypeError("filter value has the wrong type")
            null = (selected.kind == "absent") == value
            clauses.append(f"{selected.column} IS {'' if null else 'NOT '}NULL")
            continue
        expected = int if selected.kind == "integer" else str
        if not _is_type(value, expected):
            raise TypeError("filter value has the wrong type")
        clauses.append(f"{selected.column} = ?")
        params.append(value)
    return " AND ".join(clauses) or "1", tuple(params)


def _validate(model: type[T], spec: _ReadSpec, row: _Row) -> T:
    try:
        value = spec.value(row)
        return cast(T, cast(type[BaseModel], model).model_validate(value))
    except (ValidationError, ValueError, TypeError) as error:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "projection_invalid", "seq": row["row_seq"]},
        ) from error


def event_from_row(row: _Row) -> Event:
    """Rebuild one stored event, refusing a row that fails envelope validation."""
    try:
        sealed = row["sealed_json"]
        return Event.model_validate(
            {
                "schema": row["schema_id"],
                "event_id": row["event_id"],
                "type": row["type"],
                "type_version": row["type_version"],
                "at": row["at"],
                "effective_at": row["effective_at"],
                "actor": {
                    "kind": row["actor_kind"],
                    "id": row["actor_id"],
                    "identity": row["actor_identity"],
                },
                "payload": json.loads(row["payload_json"]),
                "sealed": None if sealed is None else json.loads(sealed),
                "seq": row["seq"],
                "prev_hash": row["prev_hash"],
                "hash": row["hash"],
            }
        )
    except (ValidationError, ValueError, TypeError) as error:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "event_invalid", "seq": row["seq"]},
        ) from error


class Reader:
    """Read models and chain head through one connection's current transaction."""

    __slots__ = ("_connection",)

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def rows(self, sql: str, params: tuple[object, ...]) -> list[dict[str, Any]]:
        cursor = self._connection.execute(sql, params)
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, values, strict=True)) for values in cursor]

    def head(self) -> ChainHead:
        row = self._connection.execute(
            "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return ChainHead(seq=0, hash=GENESIS_HASH)
        return ChainHead(seq=row[0], hash=row[1])

    def get(self, model: type[T], key: object) -> T | None:
        spec = _spec(model)
        clause, params = _key_clause(spec, key)
        rows = self.rows(f"SELECT * FROM ({spec.source}) WHERE {clause}", params)
        return _validate(model, spec, rows[0]) if rows else None

    def query(self, model: type[T], **filters: object) -> list[T]:
        spec = _spec(model)
        clause, params = _filter_clause(spec, filters)
        rows = self.rows(
            f"SELECT * FROM ({spec.source}) WHERE {clause} ORDER BY {spec.order}",
            params,
        )
        return [_validate(model, spec, row) for row in rows]


__all__ = ["Reader", "event_from_row"]
