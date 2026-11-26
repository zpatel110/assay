"""Request-scoped shared fetch cache for one ``submit --assess`` or assessment (LLD-05 §4).

A ``SharedFetch`` is created at orchestration ingress, passed explicitly, and closed
in that call's ``finally`` block. It is never stored on a facade, a plugin, or a
module-level registry, and it is never serialized.
"""

from __future__ import annotations

import hashlib
import io
import threading
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from typing import BinaryIO, Final, Literal, Protocol

from assay.contract.entities import ArtifactProducer, EvidenceItem, SourceDecl
from assay.contract.primitives import (
    ContractModel,
    ExtractedValue,
    Sha256Hex,
    UtcTimestamp,
)
from assay.extractors.models import extracted_jcs
from assay.resolvers.models import EvidenceContentError
from assay.signing.canonical import canonicalize

SOURCE_IDENTITY_PREIMAGE: Final = b"ASSAY-SHARED-SOURCE-V1\x00"
IMMUTABLE_TOKEN_PREIMAGE: Final = b"ASSAY-SHARED-IMMUTABLE-V1\x00"
SNAPSHOT_TOKEN_PREIMAGE: Final = b"ASSAY-SHARED-SNAPSHOT-V1\x00"


class SharedFetchClosed(RuntimeError):
    """Access to a closed request-scoped cache; ``code`` is ``shared_fetch_closed``."""

    code: Final = "shared_fetch_closed"

    def __init__(self) -> None:
        super().__init__("the shared fetch cache is closed")


class SharedFetchKey(ContractModel):
    source_identity: Sha256Hex
    kind: Literal["immutable", "mutable_snapshot"]
    material_token: Sha256Hex


class OwnedContent(Protocol):
    size: int

    def open(self) -> AbstractContextManager[BinaryIO]: ...

    def zeroize_and_close(self) -> None: ...


class BufferedContent:
    """Owned evidence bytes in a bounded ``bytearray``; never exposes a path."""

    def __init__(self, data: bytes) -> None:
        self._buffer: bytearray | None = bytearray(data)
        self.size = len(data)

    @contextmanager
    def open(self) -> Iterator[BinaryIO]:
        if self._buffer is None:
            raise SharedFetchClosed()
        yield io.BytesIO(bytes(self._buffer))

    def zeroize_and_close(self) -> None:
        if self._buffer is None:
            return
        for index in range(len(self._buffer)):
            self._buffer[index] = 0
        self._buffer = None


@dataclass(slots=True, eq=False)
class SharedFetchEntry:
    key: SharedFetchKey
    status: Literal["resolved", "content_failure"]
    raw_sha256: Sha256Hex | None
    size: int | None
    media_type: str
    producer: ArtifactProducer | None
    produced_at: UtcTimestamp | None
    produced_at_source: Literal["resolver", "worker"] | None
    immutable_content: OwnedContent | None
    mutable_snapshot: ExtractedValue | None
    snapshot_sha256: Sha256Hex | None
    content_error: EvidenceContentError | None

    def __post_init__(self) -> None:
        if (self.produced_at is None) != (self.produced_at_source is None):
            raise ValueError("produced_at and produced_at_source appear together")
        if self.status == "content_failure":
            if (
                self.content_error is None
                or self.immutable_content is not None
                or self.mutable_snapshot is not None
                or self.snapshot_sha256 is not None
            ):
                raise ValueError("a content failure carries only its content error")
            return
        if self.content_error is not None or (
            self.raw_sha256 is None or self.size is None or self.producer is None
        ):
            raise ValueError("a resolved entry carries complete raw metadata")
        if self.key.kind == "immutable":
            if (
                self.immutable_content is None
                or self.mutable_snapshot is not None
                or self.snapshot_sha256 is not None
            ):
                raise ValueError("a resolved immutable entry carries content only")
        elif self.immutable_content is not None or self.snapshot_sha256 is None:
            raise ValueError("a resolved mutable entry carries its snapshot only")


class SharedFetch:
    """Single-flight per-key cache owned by exactly one operation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str, str], Future[SharedFetchEntry]] = {}
        self._closed = False

    @staticmethod
    def _slot(key: SharedFetchKey) -> tuple[str, str, str]:
        return (key.source_identity, key.kind, key.material_token)

    @property
    def closed(self) -> bool:
        return self._closed

    def get(self, key: SharedFetchKey) -> SharedFetchEntry | None:
        with self._lock:
            if self._closed:
                raise SharedFetchClosed()
            future = self._entries.get(self._slot(key))
        if future is None:
            return None
        return future.result()

    def get_or_load(
        self,
        key: SharedFetchKey,
        loader: Callable[[], SharedFetchEntry],
    ) -> SharedFetchEntry:
        slot = self._slot(key)
        with self._lock:
            if self._closed:
                raise SharedFetchClosed()
            future = self._entries.get(slot)
            leader = future is None
            if future is None:
                future = Future()
                self._entries[slot] = future
        if not leader:
            return future.result()
        try:
            entry = loader()
            if not isinstance(entry, SharedFetchEntry) or entry.key != key:
                raise TypeError("a shared fetch loader returns the entry for its key")
        except BaseException as error:
            with self._lock:
                if self._entries.get(slot) is future:
                    del self._entries[slot]
            future.set_exception(error)
            raise
        future.set_result(entry)
        return entry

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            futures = tuple(self._entries.values())
            self._entries.clear()
        for future in futures:
            if not future.done() or future.exception() is not None:
                continue
            entry = future.result()
            if entry.immutable_content is not None:
                entry.immutable_content.zeroize_and_close()
                entry.immutable_content = None
            entry.mutable_snapshot = None
            entry.content_error = None


def source_identity(
    *,
    resolver: str,
    resolver_version: str,
    scheme: str,
    declaration: SourceDecl | None,
    undeclared_policy: Literal["accept", "reject"] | None,
    workspace_mode: Literal["persistent", "ephemeral"],
) -> str:
    preimage = canonicalize(
        {
            "resolver": resolver,
            "resolver_version": resolver_version,
            "scheme": scheme,
            "declaration": (
                None
                if declaration is None
                else declaration.model_dump(mode="json", by_alias=True)
            ),
            "undeclared_policy": undeclared_policy,
            "workspace_mode": workspace_mode,
        }
    )
    return hashlib.sha256(SOURCE_IDENTITY_PREIMAGE + preimage).hexdigest()


def immutable_token(normalized_ref: str, expected_sha256: str) -> str:
    return hashlib.sha256(
        IMMUTABLE_TOKEN_PREIMAGE
        + normalized_ref.encode("utf-8")
        + b"\x00"
        + bytes.fromhex(expected_sha256)
    ).hexdigest()


def snapshot_token(
    manifest_hash: str, evidence_name: str, snapshot_or_failure_sha256: str
) -> str:
    return hashlib.sha256(
        SNAPSHOT_TOKEN_PREIMAGE
        + bytes.fromhex(manifest_hash)
        + b"\x00"
        + evidence_name.encode("utf-8")
        + b"\x00"
        + bytes.fromhex(snapshot_or_failure_sha256)
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class RetainedFetch:
    """What one intake fetch can hand to the request's ``SharedFetch``."""

    source_identity: str
    normalized_ref: str
    content: bytes | None


def _entry_for(
    item: EvidenceItem, retained: RetainedFetch, manifest_hash: str
) -> SharedFetchEntry | None:
    def described(
        *,
        key: SharedFetchKey,
        status: Literal["resolved", "content_failure"],
        immutable_content: OwnedContent | None,
        mutable_snapshot: ExtractedValue | None,
        snapshot_sha256: str | None,
        content_error: EvidenceContentError | None,
    ) -> SharedFetchEntry:
        return SharedFetchEntry(
            key=key,
            status=status,
            raw_sha256=item.sha256,
            size=item.size,
            media_type=item.media_type,
            producer=item.producer,
            produced_at=item.produced_at,
            produced_at_source=item.produced_at_source,
            immutable_content=immutable_content,
            mutable_snapshot=mutable_snapshot,
            snapshot_sha256=snapshot_sha256,
            content_error=content_error,
        )

    if item.fetch_state == "resolved":
        if not item.mutable:
            if retained.content is None or item.sha256 is None:
                return None
            key = SharedFetchKey(
                source_identity=retained.source_identity,
                kind="immutable",
                material_token=immutable_token(retained.normalized_ref, item.sha256),
            )
            return described(
                key=key,
                status="resolved",
                immutable_content=BufferedContent(retained.content),
                mutable_snapshot=None,
                snapshot_sha256=None,
                content_error=None,
            )
        digest = hashlib.sha256(extracted_jcs(item.snapshot)).hexdigest()
        key = SharedFetchKey(
            source_identity=retained.source_identity,
            kind="mutable_snapshot",
            material_token=snapshot_token(manifest_hash, item.name, digest),
        )
        return described(
            key=key,
            status="resolved",
            immutable_content=None,
            mutable_snapshot=item.snapshot,
            snapshot_sha256=digest,
            content_error=None,
        )
    if item.fetch_state != "failed":
        return None
    error = item.fetch_error or item.extract_error
    assert error is not None
    content_error = EvidenceContentError.model_validate(
        {"code": error.code, "size": item.size}
    )
    if item.mutable:
        failure = hashlib.sha256(
            canonicalize(item.model_dump(mode="json", by_alias=True))
        ).hexdigest()
        key = SharedFetchKey(
            source_identity=retained.source_identity,
            kind="mutable_snapshot",
            material_token=snapshot_token(manifest_hash, item.name, failure),
        )
    elif item.sha256 is not None:
        key = SharedFetchKey(
            source_identity=retained.source_identity,
            kind="immutable",
            material_token=immutable_token(retained.normalized_ref, item.sha256),
        )
    else:
        return None
    return described(
        key=key,
        status="content_failure",
        immutable_content=None,
        mutable_snapshot=None,
        snapshot_sha256=None,
        content_error=content_error,
    )


def _return(entry: SharedFetchEntry) -> Callable[[], SharedFetchEntry]:
    return lambda: entry


def install_intake(
    shared_fetch: SharedFetch,
    manifest_hash: str,
    fetched: Sequence[tuple[EvidenceItem, RetainedFetch | None]],
) -> None:
    """Install retained bytes, snapshots and content failures under final keys."""
    for item, retained in fetched:
        if retained is None:
            continue
        entry = _entry_for(item, retained, manifest_hash)
        if entry is None:
            continue
        installed = shared_fetch.get_or_load(entry.key, _return(entry))
        if installed is not entry and entry.immutable_content is not None:
            entry.immutable_content.zeroize_and_close()


__all__ = [
    "IMMUTABLE_TOKEN_PREIMAGE",
    "SNAPSHOT_TOKEN_PREIMAGE",
    "SOURCE_IDENTITY_PREIMAGE",
    "BufferedContent",
    "OwnedContent",
    "RetainedFetch",
    "SharedFetch",
    "SharedFetchClosed",
    "SharedFetchEntry",
    "SharedFetchKey",
    "immutable_token",
    "install_intake",
    "snapshot_token",
    "source_identity",
]
