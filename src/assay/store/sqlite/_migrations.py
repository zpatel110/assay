"""Ordered, checksummed schema migrations (LLD-04 §5)."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources

from assay.contract.primitives import serialize_utc_timestamp
from assay.errors import StoreFailure
from assay.store.sqlite._connection import rollback

_MIGRATION_NAME = re.compile(r"^(?P<version>[0-9]{3})_(?P<name>[a-z0-9_]+)\.sql$")


@dataclass(frozen=True, slots=True)
class _Migration:
    version: int
    name: str
    sha256: str
    sql: str


def _load_migrations() -> tuple[_Migration, ...]:
    migrations: list[_Migration] = []
    for entry in resources.files("assay.store.sqlite").joinpath("migrations").iterdir():
        matched = _MIGRATION_NAME.fullmatch(entry.name)
        if matched is None:
            continue
        data = entry.read_bytes()
        migrations.append(
            _Migration(
                version=int(matched["version"]),
                name=matched["name"],
                sha256=hashlib.sha256(data).hexdigest(),
                sql=data.decode("utf-8"),
            )
        )
    migrations.sort(key=lambda migration: migration.version)
    versions = [migration.version for migration in migrations]
    if versions != list(range(1, len(versions) + 1)):
        raise RuntimeError("migrations must be numbered contiguously from 001")
    return tuple(migrations)


MIGRATIONS = _load_migrations()


def _statements(sql: str) -> list[str]:
    statements: list[str] = []
    buffer = ""
    for line in sql.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statements.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        raise RuntimeError("migration ends with an incomplete statement")
    return statements


def _refuse(reason: str) -> StoreFailure:
    return StoreFailure("store_failure", context={"reason": reason})


def apply_migrations(connection: sqlite3.Connection) -> None:
    """Verify recorded migrations and apply the missing ones in one transaction."""
    connection.execute("BEGIN EXCLUSIVE")
    try:
        recorded = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'schema_migrations'"
        ).fetchone()
        applied: dict[int, tuple[str, str]] = {}
        if recorded is not None:
            applied = {
                version: (name, sha256)
                for version, name, sha256 in connection.execute(
                    "SELECT version, name, sha256 FROM schema_migrations"
                )
            }
        known = {migration.version: migration for migration in MIGRATIONS}
        if applied and max(applied) > max(known):
            raise _refuse("schema_newer")
        for version, (name, sha256) in applied.items():
            migration = known[version]
            if (migration.name, migration.sha256) != (name, sha256):
                raise _refuse("migration_checksum")
        for migration in MIGRATIONS:
            if migration.version in applied:
                continue
            for statement in _statements(migration.sql):
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations(version, name, sha256, applied_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    migration.version,
                    migration.name,
                    migration.sha256,
                    serialize_utc_timestamp(datetime.now(UTC)),
                ),
            )
        connection.execute("COMMIT")
    except BaseException:
        rollback(connection)
        raise


__all__ = ["MIGRATIONS", "apply_migrations"]
