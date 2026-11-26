"""Public store-neutral state store protocols (LLD-01 §6.1)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, TypeVar

from assay.contract.schema import BackupReport, ChainHead, RebuildReport
from assay.events.models import Event, EventDraft
from assay.store.models import AppendBatch, AppendOutcome, PreconditionResult

T = TypeVar("T")


class CommitView(Protocol):
    """Store-neutral read view inside one compare-and-append transaction."""

    @property
    def head(self) -> ChainHead: ...

    def get(self, model: type[T], key: object) -> T | None: ...

    def query(self, model: type[T], **filters: object) -> list[T]: ...


class AppendPrecondition(Protocol):
    """Check committed state before a batch is built."""

    def check(self, view: CommitView) -> PreconditionResult: ...


class StateStore(Protocol):
    """Append-only event store with projections and store-neutral reads."""

    def append(self, draft: EventDraft) -> Event: ...

    def compare_and_append(
        self,
        precondition: AppendPrecondition,
        build: Callable[[CommitView], AppendBatch],
    ) -> AppendOutcome: ...

    def events(self, *, after_seq: int = 0) -> Iterator[Event]: ...

    def get(self, model: type[T], key: object) -> T | None: ...

    def query(self, model: type[T], **filters: object) -> list[T]: ...

    def rebuild(self) -> RebuildReport: ...

    def backup(self, destination: Path) -> BackupReport: ...


@dataclass(frozen=True, slots=True)
class StoreOpenRequest:
    """Argument of every StateStore factory; built from the workspace and store.* config."""

    workspace_root: Path
    path: Path
    busy_timeout_ms: int
    inline_max_bytes: int


__all__ = [
    "AppendPrecondition",
    "CommitView",
    "StateStore",
    "StoreOpenRequest",
]
