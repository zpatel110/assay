"""SQLite connection contract and failure mapping (LLD-04 §3, §7)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Final

from assay.errors import AssayError, InternalError, StoreFailure
from assay.results import _exception_type

_SQLITE_BUSY: Final = frozenset({5, 6})
_SQLITE_REASONS: Final = {
    3: "open",
    23: "open",
    14: "open",
    10: "io",
    13: "full",
    8: "readonly",
    11: "corrupt",
    26: "corrupt",
}


def _primary_code(error: sqlite3.Error) -> int | None:
    code = getattr(error, "sqlite_errorcode", None)
    return code & 0xFF if isinstance(code, int) else None


def map_failure(error: Exception, *, busy_timeout_ms: int) -> AssayError:
    """Map any store-path exception to its typed error without SQL text."""
    if isinstance(error, AssayError):
        return error
    if isinstance(error, sqlite3.Error):
        primary = _primary_code(error)
        if primary in _SQLITE_BUSY:
            return StoreFailure(
                "store_busy",
                context={"busy_timeout_ms": busy_timeout_ms},
                cause=error,
            )
        reason = None if primary is None else _SQLITE_REASONS.get(primary)
        if reason is not None:
            return StoreFailure(
                "store_failure", context={"reason": reason}, cause=error
            )
    exception_type = _exception_type(error)
    return InternalError(
        "internal_error",
        context={"exception_type": exception_type} if exception_type else {},
        cause=error,
    )


def _pragma_failure() -> StoreFailure:
    return StoreFailure("store_failure", context={"reason": "pragma"})


def _apply_pragmas(connection: sqlite3.Connection, busy_timeout_ms: int) -> None:
    expected = (
        ("foreign_keys", "ON", 1),
        ("journal_mode", "WAL", "wal"),
        ("synchronous", "FULL", 2),
        ("busy_timeout", str(busy_timeout_ms), busy_timeout_ms),
        ("temp_store", "MEMORY", 2),
    )
    for name, value, verified in expected:
        try:
            connection.execute(f"PRAGMA {name} = {value}").fetchall()
            row = connection.execute(f"PRAGMA {name}").fetchone()
        except sqlite3.Error as error:
            if _primary_code(error) in _SQLITE_BUSY:
                raise
            raise _pragma_failure() from error
        if row is None or row[0] != verified:
            raise _pragma_failure()


def connect(path: Path, *, busy_timeout_ms: int) -> sqlite3.Connection:
    """Open one connection with the verified §3 pragmas applied."""
    connection = sqlite3.connect(
        path,
        timeout=busy_timeout_ms / 1000,
        isolation_level=None,
        check_same_thread=True,
    )
    try:
        _apply_pragmas(connection, busy_timeout_ms)
    except BaseException:
        connection.close()
        raise
    return connection


def rollback(connection: sqlite3.Connection) -> None:
    """Roll back an open transaction, keeping the original failure primary."""
    if connection.in_transaction:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass


__all__ = ["connect", "map_failure", "rollback"]
