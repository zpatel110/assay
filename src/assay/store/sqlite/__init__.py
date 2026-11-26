"""Built-in SQLite state store (LLD-04 §3, §7, §8)."""

from __future__ import annotations

import functools
import re
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Final, TypeVar, cast

from pydantic import BaseModel

from assay._internal import oplog
from assay.contract.entities import Key
from assay.contract.schema import BackupReport, ChainHead, RebuildReport
from assay.errors import AssayError, IntegrityFailure, InternalError
from assay.events.models import Event, EventDraft
from assay.events.registry import validate_event_payload
from assay.signing.canonical import GENESIS_HASH, canonical_event_object, event_hash
from assay.store.models import (
    AppendBatch,
    AppendOutcome,
    OutcomeSubmission,
    PreconditionResult,
)
from assay.store.preconditions import ALWAYS
from assay.store.sqlite._connection import connect, map_failure, rollback
from assay.store.sqlite._migrations import apply_migrations
from assay.store.sqlite._projectors import (
    PROJECTORS,
    bind_append_batch,
    bind_projection_tables,
    compact_json,
    project,
    validate_batch,
)
from assay.store.sqlite._reads import Reader, event_from_row
from assay.store.upcasters import upcast_to_current
from assay.stores import AppendPrecondition, CommitView, StoreOpenRequest

T = TypeVar("T")
_PAGE_SIZE: Final = 1_000
_DIRECTORY_MODE: Final = 0o700
_PROJECTION_TABLES: Final = (
    "tasks",
    "dod_versions",
    "standards",
    "outcomes",
    "evidence_items",
    "verdicts",
    "imported_subjects",
    "escalations",
    "scorecard_facts",
    "keys",
    "outcome_signals",
    "readback_evidence_manifests",
    "readback_mismatches",
    "readback_duplicates",
    "readback_missing",
    "audit_reviews",
    "followups",
    "calibration_examples",
    "calibration_runs",
    "readback_expectations",
    "assessment_failure_counters",
    "workspace_metadata",
    "signed_request_nonces",
)
_BACKUP_PAGES: Final = 32


def _defect(marker: str) -> InternalError:
    return InternalError("internal_error", context={"exception_type": f"<{marker}>"})


def _get(reader: Reader, model: type[T], key: object) -> T | None:
    if model is not OutcomeSubmission:
        return reader.get(model, key)
    if not (
        isinstance(key, tuple)
        and len(key) == 2
        and all(isinstance(part, str) for part in key)
    ):
        raise TypeError("an OutcomeSubmission key is (task_id, outcome_id)")
    rows = list(
        reader.rows(
            "SELECT task_id, outcome_id, submission_request_hash FROM outcomes "
            "WHERE task_id = ? AND outcome_id = ?",
            key,
        )
    )
    if not rows:
        return None
    row = rows[0]
    return cast(
        T,
        OutcomeSubmission(
            task_id=row["task_id"],
            outcome_id=row["outcome_id"],
            submission_request_hash=row["submission_request_hash"],
        ),
    )


class _CommitView:
    """The SQLite CommitView; valid only while its callback runs."""

    __slots__ = ("_reader",)

    def __init__(self, reader: Reader) -> None:
        self._reader: Reader | None = reader

    def _active(self) -> Reader:
        if self._reader is None:
            raise _defect("commit_view_closed")
        return self._reader

    def _close(self) -> None:
        self._reader = None

    @property
    def head(self) -> ChainHead:
        return self._active().head()

    def get(self, model: type[T], key: object) -> T | None:
        return _get(self._active(), model, key)

    def query(self, model: type[T], **filters: object) -> list[T]:
        return self._active().query(model, **filters)


def _validate_request(request: StoreOpenRequest) -> None:
    for path in (request.workspace_root, request.path):
        if not isinstance(path, Path) or not path.is_absolute():
            raise ValueError("store paths must be absolute")
    for value, minimum in ((request.busy_timeout_ms, 0), (request.inline_max_bytes, 1)):
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ValueError("store limits are out of range")


def _seal(draft: EventDraft, head: ChainHead) -> Event:
    values = draft.model_dump(mode="json", by_alias=True) | {
        "seq": head.seq + 1,
        "prev_hash": head.hash,
        "hash": GENESIS_HASH,
    }
    provisional = Event.model_validate(values)
    return Event.model_validate(
        values | {"hash": event_hash(canonical_event_object(provisional))}
    )


def _insert_event(connection: sqlite3.Connection, event: Event) -> None:
    stored = event.model_dump(mode="json", by_alias=True)
    connection.execute(
        "INSERT INTO events(seq, event_id, schema_id, type, type_version, at, "
        "effective_at, actor_kind, actor_id, actor_identity, payload_json, "
        "sealed_json, prev_hash, hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            stored["seq"],
            stored["event_id"],
            stored["schema"],
            stored["type"],
            stored["type_version"],
            stored["at"],
            stored["effective_at"],
            stored["actor"]["kind"],
            stored["actor"]["id"],
            stored["actor"]["identity"],
            compact_json(stored["payload"]),
            None if stored["sealed"] is None else compact_json(stored["sealed"]),
            stored["prev_hash"],
            stored["hash"],
        ),
    )


class SqliteStateStore:
    """StateStore over one SQLite file with one short-lived connection per call."""

    def __init__(self, request: StoreOpenRequest) -> None:
        try:
            _validate_request(request)
            request.path.parent.mkdir(parents=True, exist_ok=True, mode=_DIRECTORY_MODE)
            with closing(
                connect(request.path, busy_timeout_ms=request.busy_timeout_ms)
            ) as connection:
                apply_migrations(connection)
        except AssayError:
            raise
        except Exception as error:
            timeout = request.busy_timeout_ms
            raise map_failure(
                error, busy_timeout_ms=timeout if isinstance(timeout, int) else 0
            ) from error
        self._workspace_root = request.workspace_root
        self._path = request.path
        self._busy_timeout_ms = request.busy_timeout_ms
        self._inline_max_bytes = request.inline_max_bytes

    @property
    def workspace_root(self) -> Path:
        return self._workspace_root

    def _connect(self) -> sqlite3.Connection:
        return connect(self._path, busy_timeout_ms=self._busy_timeout_ms)

    def _read(self, operation: Callable[[Reader], T], *, begin: str = "BEGIN") -> T:
        try:
            with closing(self._connect()) as connection:
                connection.execute(begin)
                try:
                    return operation(Reader(connection))
                finally:
                    rollback(connection)
        except AssayError:
            raise
        except Exception as error:
            raise map_failure(error, busy_timeout_ms=self._busy_timeout_ms) from error

    def append(self, draft: EventDraft) -> Event:
        outcome = self.compare_and_append(
            ALWAYS, lambda view: AppendBatch(events=(draft,))
        )
        if not outcome.committed or len(outcome.events) != 1:
            raise _defect("append_not_committed")
        return outcome.events[0]

    def compare_and_append(
        self,
        precondition: AppendPrecondition,
        build: Callable[[CommitView], AppendBatch],
    ) -> AppendOutcome:
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    outcome = self._append_locked(connection, precondition, build)
                except BaseException:
                    rollback(connection)
                    raise
        except AssayError:
            raise
        except Exception as error:
            raise map_failure(error, busy_timeout_ms=self._busy_timeout_ms) from error
        if outcome.committed:
            oplog.add_events(len(outcome.events))
        return outcome

    def _append_locked(
        self,
        connection: sqlite3.Connection,
        precondition: AppendPrecondition,
        build: Callable[[CommitView], AppendBatch],
    ) -> AppendOutcome:
        reader = Reader(connection)
        view = _CommitView(reader)
        try:
            result = precondition.check(view)
            if not isinstance(result, PreconditionResult):
                raise TypeError("a precondition returns PreconditionResult")
            if not result.satisfied:
                rollback(connection)
                return AppendOutcome(
                    committed=False,
                    conflict=result.conflict_code,
                    existing=result.existing,
                )
            head = reader.head()
            batch = build(view)
        finally:
            view._close()
        if not isinstance(batch, AppendBatch):
            raise TypeError("a build callback returns AppendBatch")
        appended: list[tuple[Event, BaseModel]] = []
        bind_append_batch(connection, appended)
        try:
            for draft in batch.events:
                validate_event_payload(draft)
                event = _seal(draft, head)
                _insert_event(connection, event)
                payload = upcast_to_current(event)
                appended.append((event, payload))
                project(connection, event, payload)
                head = ChainHead(seq=event.seq, hash=event.hash)
            validate_batch(appended)
            connection.execute("COMMIT")
        finally:
            bind_append_batch(connection, None)
        return AppendOutcome(
            committed=True, events=tuple(event for event, _ in appended)
        )

    def events(self, *, after_seq: int = 0) -> Iterator[Event]:
        try:
            if not isinstance(after_seq, int) or isinstance(after_seq, bool):
                raise TypeError("after_seq is an integer")
            if after_seq < 0:
                raise ValueError("after_seq must not be negative")
        except Exception as error:
            raise map_failure(error, busy_timeout_ms=self._busy_timeout_ms) from error
        return self._pages(after_seq)

    def _pages(self, after_seq: int) -> Iterator[Event]:
        cursor = after_seq
        while True:
            page = self._read(functools.partial(self._page, after_seq=cursor))
            yield from page
            if len(page) < _PAGE_SIZE:
                return
            cursor = page[-1].seq

    @staticmethod
    def _page(reader: Reader, *, after_seq: int) -> list[Event]:
        return [
            event_from_row(row)
            for row in reader.rows(
                "SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
                (after_seq, _PAGE_SIZE),
            )
        ]

    def get(self, model: type[T], key: object) -> T | None:
        return self._read(lambda reader: _get(reader, model, key))

    def query(self, model: type[T], **filters: object) -> list[T]:
        return self._read(lambda reader: reader.query(model, **filters))

    def observe_bootstrap(self) -> Key | None:
        """Read the active key in an empty write transaction and release it."""
        active = self._read(
            lambda reader: reader.query(Key, active=True), begin="BEGIN IMMEDIATE"
        )
        return active[0] if active else None

    def rebuild(self) -> RebuildReport:
        """Replay the verified chain into fresh projection tables."""
        try:
            with closing(self._connect()) as connection:
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute("BEGIN EXCLUSIVE")
                try:
                    report = _rebuild_locked(connection)
                    connection.execute("COMMIT")
                except BaseException:
                    rollback(connection)
                    raise
        except AssayError:
            raise
        except Exception as error:
            raise map_failure(error, busy_timeout_ms=self._busy_timeout_ms) from error
        return report

    def backup(self, destination: Path) -> BackupReport:
        """Copy a read snapshot and prove the copy has that same chain head."""
        resolved = _backup_destination(self._path, destination)
        try:
            with closing(self._connect()) as source:
                source.execute("BEGIN")
                try:
                    snapshot_count, snapshot_seq, snapshot_hash = _verify_chain(source)
                    _copy_snapshot(source, resolved)
                except BaseException:
                    rollback(source)
                    raise
                else:
                    rollback(source)
            with closing(sqlite3.connect(resolved)) as copied:
                if copied.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise IntegrityFailure(
                        "integrity_failure",
                        context={"check": "chain_hash", "seq": snapshot_seq},
                    )
                _, copied_seq, copied_hash = _verify_chain(copied)
            if (copied_seq, copied_hash) != (snapshot_seq, snapshot_hash):
                raise IntegrityFailure(
                    "integrity_failure",
                    context={"check": "chain_hash", "seq": snapshot_seq},
                )
            with closing(self._connect()) as source:
                _, after_seq, after_hash = _verify_chain(source)
        except AssayError:
            raise
        except Exception as error:
            raise map_failure(error, busy_timeout_ms=self._busy_timeout_ms) from error
        return BackupReport(
            destination=str(resolved),
            source_snapshot_seq=snapshot_seq,
            source_snapshot_hash=snapshot_hash,
            destination_seq=copied_seq,
            destination_hash=copied_hash,
            source_after_seq=after_seq,
            source_after_hash=after_hash,
            event_count=snapshot_count,
        )


def _verify_chain(connection: sqlite3.Connection) -> tuple[int, int, str]:
    connection.row_factory = sqlite3.Row
    previous = GENESIS_HASH
    seq = 0
    count = 0
    for row in connection.execute("SELECT * FROM events ORDER BY seq"):
        event = event_from_row(row)
        if event.seq != seq + 1 or event.prev_hash != previous:
            raise IntegrityFailure(
                "integrity_failure",
                context={"check": "chain_prev_hash", "seq": event.seq},
            )
        if event_hash(canonical_event_object(event)) != event.hash:
            raise IntegrityFailure(
                "integrity_failure",
                context={"check": "chain_hash", "seq": event.seq},
            )
        previous = event.hash
        seq = event.seq
        count += 1
    return count, seq, previous


def _shadow_sql(sql: str) -> str:
    rewritten = sql
    for name in sorted(_PROJECTION_TABLES, key=len, reverse=True):
        rewritten = re.sub(rf"\b{name}\b", f"_rebuild_{name}", rewritten)

    def _prefix_index(match: re.Match[str]) -> str:
        keyword, index_name = match.group(1), match.group(2)
        if index_name.startswith("_rebuild_"):
            return match.group(0)
        return f"{keyword} _rebuild_{index_name}"

    return re.sub(r"\b(UNIQUE INDEX|INDEX)\s+(\w+)", _prefix_index, rewritten, count=1)


def _append_batches(
    replayed: list[tuple[Event, BaseModel]],
) -> list[list[tuple[Event, BaseModel]]]:
    """Split a chain into the append batches LLD-03 §4.2 defines."""
    batches: list[list[tuple[Event, BaseModel]]] = []
    index = 0
    while index < len(replayed):
        size = _batch_size(replayed[index:])
        batches.append(replayed[index : index + size])
        index += size
    return batches


def _batch_size(events: list[tuple[Event, BaseModel]]) -> int:
    types = [event.type for event, _ in events]
    if types[0] == "key.created" and len(types) > 1 and types[1] == "workspace.opened":
        return 2
    if types[0] == "key.created" and len(types) > 1 and types[1] == "key.retired":
        return 2
    if (
        types[0] == "standard.recorded"
        and len(types) > 1
        and types[1]
        in {
            "task.registered",
            "dod.version_recorded",
        }
    ):
        return 2
    if types[0] == "task.cancelled":
        index = 1
        while index < len(types) and types[index] == "escalation.cancelled":
            index += 1
        while index < len(types) and types[index] == "readback.closed":
            index += 1
        while index < len(types) and types[index] == "outcome.withdrawn":
            index += 1
        return index
    if types[0] == "verdict.issued":
        index = 1
        while index < len(types) and types[index] in {
            "escalation.resolved",
            "escalation.expired",
        }:
            index += 1
        if index < len(types) and types[index] == "verdict.superseded":
            index += 1
        while index < len(types) and types[index] == "escalation.opened":
            index += 1
        if index < len(types) and types[index] == "scorecard.updated":
            index += 1
        while index < len(types) and types[index] == "audit.requested":
            index += 1
        return index
    if (
        types[0] == "verdict.imported"
        and len(types) > 1
        and types[1] == "scorecard.updated"
    ):
        return 2
    if (
        types[0] == "readback.missing"
        and len(types) > 2
        and types[1] == "escalation.opened"
        and types[2] == "readback.closed"
    ):
        return 3
    if types[0] == "signal.recorded":
        patterns = (
            (
                "signal.recorded",
                "readback.duplicate",
                "escalation.opened",
                "readback.mismatch",
                "escalation.opened",
                "readback.closed",
            ),
            (
                "signal.recorded",
                "readback.mismatch",
                "escalation.opened",
                "readback.closed",
            ),
            (
                "signal.recorded",
                "readback.duplicate",
                "escalation.opened",
                "readback.closed",
            ),
            (
                "signal.recorded",
                "readback.duplicate",
                "escalation.opened",
                "readback.mismatch",
                "escalation.opened",
            ),
            (
                "signal.recorded",
                "readback.mismatch",
                "escalation.opened",
            ),
            ("signal.recorded", "readback.duplicate", "escalation.opened"),
            (
                "signal.recorded",
                "readback.mismatch",
            ),
            ("signal.recorded", "readback.closed"),
        )
        for pattern in patterns:
            if tuple(types[: len(pattern)]) == pattern:
                return len(pattern)
    return 1


def _rebuild_locked(connection: sqlite3.Connection) -> RebuildReport:
    count, seq, digest = _verify_chain(connection)
    saved = [
        row
        for row in connection.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE sql IS NOT NULL AND type IN ('table', 'index')"
        )
        if row["tbl_name"] in _PROJECTION_TABLES
    ]
    for row in saved:
        if row["type"] == "table":
            connection.execute(_shadow_sql(str(row["sql"])))
    bind_projection_tables(
        connection, {name: f"_rebuild_{name}" for name in _PROJECTION_TABLES}
    )
    replayed: list[tuple[Event, BaseModel]] = []
    for row in connection.execute("SELECT * FROM events ORDER BY seq"):
        event = event_from_row(row)
        replayed.append((event, upcast_to_current(event)))
    try:
        for batch in _append_batches(replayed):
            bind_append_batch(connection, batch)
            validate_batch(batch)
            for event, payload in batch:
                project(connection, event, payload)
    finally:
        bind_append_batch(connection, None)
        bind_projection_tables(connection, None)
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "projection_invalid", "seq": seq},
        )
    for row in saved:
        if row["type"] == "index":
            name = str(row["name"])
            connection.execute(f'DROP INDEX "{name}"')
    for row in saved:
        if row["type"] == "table":
            name = str(row["name"])
            connection.execute(f'DROP TABLE "{name}"')
    for row in saved:
        if row["type"] == "table":
            name = str(row["name"])
            connection.execute(f'ALTER TABLE "_rebuild_{name}" RENAME TO "{name}"')
    for row in saved:
        if row["type"] == "index":
            connection.execute(str(row["sql"]))
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "projection_invalid", "seq": seq},
        )
    return RebuildReport(
        event_count=count,
        head_seq=seq,
        head_hash=digest,
        table_counts={
            table: connection.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
            for table in _PROJECTION_TABLES
        },
        projector_versions=dict(
            sorted((item.name, item.version) for item in PROJECTORS)
        ),
    )


def _backup_destination(database: Path, destination: Path) -> Path:
    resolved = destination.expanduser().resolve()
    source = database.resolve()
    companions = {
        source,
        source.with_name(source.name + "-wal"),
        source.with_name(source.name + "-shm"),
    }
    if resolved in companions or resolved.is_dir() or resolved.exists():
        raise _defect("backup_destination")
    return resolved


def _copy_snapshot(source: sqlite3.Connection, destination: Path) -> None:
    with closing(sqlite3.connect(destination)) as copied:
        source.backup(copied, pages=_BACKUP_PAGES)


def open_sqlite_store(request: StoreOpenRequest) -> SqliteStateStore:
    """Factory form of the built-in store."""
    return SqliteStateStore(request)


__all__ = ["SqliteStateStore", "open_sqlite_store"]
