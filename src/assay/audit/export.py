"""Deterministic full and incremental audit bundle export (LLD-08 §7)."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from assay import __version__
from assay.contract.entities import (
    DefinitionOfDone,
    EvidenceManifest,
    StandardIdentity,
    Verdict,
)
from assay.contract.schema import ChainHead, ExportRequest, ExportResult, KeyTimeline
from assay.errors import InputError, IntegrityFailure, ValidationFailed
from assay.events.models import Event
from assay.signing.canonical import canonicalize
from assay.signing.verify import build_key_timeline, verify_chain
from assay.store.sqlite import open_sqlite_store
from assay.stores import StoreOpenRequest

MANIFEST_SCHEMA: Final = "assay.bundle.manifest/1"
MANIFEST_PATH: Final = "manifest.json"
EVENTS_PATH: Final = "events.jsonl"
KEYS_PATH: Final = "keys.json"
HEAD_PATH: Final = "head.json"
PREV_HEAD_PATH: Final = "prev_head.json"
DERIVED_CLASSES: Final = (
    "dod_versions/",
    "standards/",
    "evidence_manifests/",
    "verdicts/",
)
TRUST_TIERS: Final = frozenset({"co-located", "separated"})

_BLOCK: Final = 512
_NAME_MAX: Final = 100
_PREFIX_MAX: Final = 155
_SIZE_MAX: Final = 8**11 - 1
_ULID: Final = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
_MANIFEST_FIELDS: Final = tuple(
    field.alias or name for name, field in EvidenceManifest.model_fields.items()
)
_DOD_KEYS: Final = frozenset({"task_id", "version", "body_hash", "compilation"})
_EVIDENCE_KEYS: Final = frozenset({"manifest_hash", "submission_dod_version"})
_VERDICT_EVENTS: Final = frozenset({"verdict.issued", "verdict.imported"})
_BUSY_TIMEOUT_MS: Final = 5_000
_INLINE_MAX_BYTES: Final = 1_048_576


def utf8_key(value: str) -> bytes:
    """Sort key for UTF-8 byte order."""
    return value.encode("utf-8")


def jcs_file(value: object) -> bytes:
    """Return the RFC 8785 bytes of ``value`` plus exactly one LF."""
    return canonicalize(value) + b"\n"


def safe_id(value: str) -> str:
    """Return the 52-character lowercase unpadded base32 SHA-256 of ``value``."""
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=").lower()


def is_canonical_ulid(value: object) -> bool:
    return isinstance(value, str) and _ULID.fullmatch(value) is not None


def dod_path(task_id: str, version: int) -> str:
    return f"dod_versions/{safe_id(task_id)}/{version}.json"


def evidence_path(task_id: str, outcome_id: str) -> str:
    return f"evidence_manifests/{safe_id(task_id)}/{safe_id(outcome_id)}.json"


def event_line(event: Event) -> bytes:
    return jcs_file(event.model_dump(mode="json", by_alias=True))


def _octal(value: int, width: int) -> bytes:
    text = format(value, "o")
    if len(text) > width - 1:
        raise ValueError("value does not fit the ustar field")
    return text.rjust(width - 1, "0").encode("ascii") + b"\0"


def split_tar_path(path: str) -> tuple[bytes, bytes]:
    """Split ``path`` into ustar ``(name, prefix)`` at the last usable ``/``."""
    raw = path.encode("utf-8")
    if len(raw) <= _NAME_MAX:
        return raw, b""
    for index in range(len(raw) - 1, -1, -1):
        if raw[index] != 0x2F:
            continue
        name, prefix = raw[index + 1 :], raw[:index]
        if len(name) > _NAME_MAX:
            break
        if name and len(prefix) <= _PREFIX_MAX:
            return name, prefix
    raise ValueError("path cannot be split into ustar name and prefix")


def tar_header(path: str, size: int) -> bytes:
    """Return the one ustar header Assay writes for a regular file."""
    if not 0 <= size <= _SIZE_MAX:
        raise ValueError("entry is too large for ustar")
    name, prefix = split_tar_path(path)
    header = bytearray(_BLOCK)
    header[0 : len(name)] = name
    header[100:108] = _octal(0o644, 8)
    header[108:116] = _octal(0, 8)
    header[116:124] = _octal(0, 8)
    header[124:136] = _octal(size, 12)
    header[136:148] = _octal(0, 12)
    header[148:156] = b" " * 8
    header[156:157] = b"0"
    header[257:263] = b"ustar\0"
    header[263:265] = b"00"
    header[329:337] = _octal(0, 8)
    header[337:345] = _octal(0, 8)
    header[345 : 345 + len(prefix)] = prefix
    header[148:156] = _octal(sum(header), 7) + b" "
    return bytes(header)


def tar_bytes(files: Mapping[str, bytes]) -> bytes:
    """Return the deterministic ustar archive of ``files`` in UTF-8 path order."""
    parts: list[bytes] = []
    for path in sorted(files, key=utf8_key):
        data = files[path]
        parts.append(tar_header(path, len(data)))
        parts.append(data)
        parts.append(b"\0" * (-len(data) % _BLOCK))
    parts.append(b"\0" * (2 * _BLOCK))
    return b"".join(parts)


def _objects(value: object) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _objects(item)
    elif isinstance(value, list):
        for item in value:
            yield from _objects(item)


@dataclass(frozen=True)
class DerivedContent:
    """Bundle files that are a pure function of the exported events."""

    entries: dict[str, bytes]
    id_map: dict[str, str]
    trust_tier: str | None
    problems: tuple[tuple[str, int], ...]


def derive_content(
    events: Sequence[Event],
    timeline: KeyTimeline,
    head: ChainHead,
) -> DerivedContent:
    """Derive DoD, standard, evidence-manifest, verdict, key, and head files."""
    entries: dict[str, bytes] = {}
    id_map: dict[str, str] = {}
    problems: list[tuple[str, int]] = []
    trust_tier: str | None = None

    def map_id(value: str, seq: int) -> str:
        safe = safe_id(value)
        if id_map.setdefault(safe, value) != value:
            problems.append(("id_collision", seq))
        return safe

    def put(path: str, data: bytes, seq: int) -> None:
        existing = entries.get(path)
        if existing is None:
            entries[path] = data
        elif existing != data:
            problems.append(("entry_conflict", seq))

    def add_standard(value: object, seq: int) -> None:
        if not isinstance(value, dict):
            return
        try:
            standard = StandardIdentity.model_validate(value)
        except (ValidationError, ValueError, TypeError):
            return
        put(f"standards/{standard.hash}.json", jcs_file(value), seq)

    for event in events:
        payload = event.model_dump(mode="json", by_alias=True)["payload"]
        if (
            event.type == "workspace.opened"
            and isinstance(payload, dict)
            and payload.get("trust_tier") in TRUST_TIERS
        ):
            trust_tier = payload["trust_tier"]

        for item in _objects(payload):
            if not _DOD_KEYS <= item.keys():
                continue
            try:
                dod = DefinitionOfDone.model_validate(item)
            except (ValidationError, ValueError, TypeError):
                continue
            map_id(dod.task_id, event.seq)
            put(dod_path(dod.task_id, dod.version), jcs_file(item), event.seq)
            add_standard(item.get("standard"), event.seq)

        if event.type == "outcome.submitted":
            for item in _objects(payload):
                if not _EVIDENCE_KEYS <= item.keys():
                    continue
                projected = {
                    name: item[name] for name in _MANIFEST_FIELDS if name in item
                }
                try:
                    manifest = EvidenceManifest.model_validate(projected)
                except (ValidationError, ValueError, TypeError):
                    continue
                map_id(manifest.task_id, event.seq)
                map_id(manifest.outcome_id, event.seq)
                put(
                    evidence_path(manifest.task_id, manifest.outcome_id),
                    jcs_file(manifest.model_dump(mode="json", by_alias=True)),
                    event.seq,
                )

        if event.type in _VERDICT_EVENTS and isinstance(payload, dict):
            raw = payload.get("verdict")
            try:
                verdict = Verdict.model_validate(raw)
            except (ValidationError, ValueError, TypeError):
                problems.append(("verdict_invalid", event.seq))
                continue
            if not is_canonical_ulid(verdict.verdict_id):
                problems.append(("verdict_id", event.seq))
                continue
            put(f"verdicts/{verdict.verdict_id}.json", jcs_file(raw), event.seq)
            add_standard(
                raw.get("standard") if isinstance(raw, dict) else None, event.seq
            )

    entries[KEYS_PATH] = jcs_file(timeline.model_dump(mode="json", by_alias=True))
    entries[HEAD_PATH] = jcs_file(head.model_dump(mode="json", by_alias=True))
    return DerivedContent(
        entries=entries,
        id_map=id_map,
        trust_tier=trust_tier,
        problems=tuple(problems),
    )


def manifest_entries(files: Mapping[str, bytes]) -> list[dict[str, Any]]:
    """Return the sorted ``{path, size, sha256}`` rows for every non-manifest file."""
    return [
        {
            "path": path,
            "size": len(files[path]),
            "sha256": hashlib.sha256(files[path]).hexdigest(),
        }
        for path in sorted(files, key=utf8_key)
        if path != MANIFEST_PATH
    ]


def hashed_components(paths: Sequence[str]) -> set[str]:
    """Return every hashed caller-id component that appears in ``paths``."""
    components: set[str] = set()
    for path in paths:
        parts = path.split("/")
        if parts[0] == "dod_versions" and len(parts) == 3:
            components.add(parts[1])
        elif parts[0] in {"evidence_manifests", "provenance"} and len(parts) == 3:
            components.add(parts[1])
            components.add(parts[2].removesuffix(".json"))
    return components


def _manifest_document(
    files: Mapping[str, bytes],
    *,
    start_seq: int,
    head: ChainHead,
    previous_head: ChainHead | None,
    trust_tier: str | None,
    id_map: Mapping[str, str],
) -> dict[str, Any]:
    used = hashed_components(tuple(files))
    return {
        "schema": MANIFEST_SCHEMA,
        "assay_version": __version__,
        "range": {"start_seq": start_seq, "end_seq": head.seq},
        "entries": manifest_entries(files),
        "trust_tier": trust_tier,
        "head": head.model_dump(mode="json", by_alias=True),
        "previous_head": (
            None
            if previous_head is None
            else previous_head.model_dump(mode="json", by_alias=True)
        ),
        "id_map": [
            {"safe": safe, "id": id_map[safe]} for safe in sorted(used, key=utf8_key)
        ],
    }


def _io_reason(error: OSError) -> str:
    if isinstance(error, PermissionError):
        return "permission"
    if isinstance(error, IsADirectoryError | NotADirectoryError):
        return "not_file"
    return "missing"


def _since_out_of_range() -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field="/since_seq",
        context={
            "error_count": 1,
            "errors": ({"pointer": "/since_seq", "type": "range"},),
        },
    )


def _destination_outside() -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field="/destination",
        context={
            "error_count": 1,
            "errors": ({"pointer": "/destination", "type": "unsupported"},),
        },
    )


def _resolve_destination(root: Path, value: str | os.PathLike[str]) -> Path:
    destination = Path(value)
    if not destination.is_absolute():
        destination = root / destination
    resolved = destination.resolve()
    if root not in resolved.parents:
        raise _destination_outside()
    return resolved


def _read_events(workspace: Path) -> list[Event]:
    database = workspace / ".assay" / "assay.db"
    if not database.is_file():
        raise InputError(
            "input_unreadable",
            context={"parameter": "workspace", "reason": "missing"},
        )
    store = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=workspace,
            path=database,
            busy_timeout_ms=_BUSY_TIMEOUT_MS,
            inline_max_bytes=_INLINE_MAX_BYTES,
        )
    )
    return list(store.events())


def _write_atomically(destination: Path, data: bytes) -> None:
    parent = destination.parent
    try:
        staging = Path(tempfile.mkdtemp(prefix=".assay-export-", dir=parent))
    except OSError as error:
        raise InputError(
            "input_unreadable",
            context={"parameter": "destination", "reason": _io_reason(error)},
        ) from error
    try:
        staged = staging / "bundle.tar"
        with staged.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(staged, 0o644)
        os.replace(staged, destination)
        directory = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        raise InputError(
            "input_unreadable",
            context={"parameter": "destination", "reason": _io_reason(error)},
        ) from error
    finally:
        shutil.rmtree(staging, ignore_errors=True)


@dataclass(frozen=True)
class _Range:
    """Bundle files and manifest fields for one exported chain range."""

    files: dict[str, bytes]
    start_seq: int
    head: ChainHead
    previous_head: ChainHead | None
    trust_tier: str | None
    id_map: dict[str, str]


def _verdict_references(verdict: Verdict) -> tuple[str, ...]:
    return (
        dod_path(verdict.task_id, verdict.dod_version),
        f"standards/{verdict.standard.hash}.json",
        evidence_path(verdict.task_id, verdict.outcome_id),
    )


def _incremental_range(
    events: Sequence[Event],
    lines: Sequence[bytes],
    since_seq: int,
    full: DerivedContent,
) -> _Range:
    """Return the bundle for ``seq > since_seq`` chained to the prefix head."""
    pairs = list(zip(events, lines, strict=True))
    prefix = [(event, line) for event, line in pairs if event.seq <= since_seq]
    suffix = [(event, line) for event, line in pairs if event.seq > since_seq]
    prefix_events = [event for event, _ in prefix]
    suffix_events = [event for event, _ in suffix]

    prefix_chain = verify_chain(line[:-1] for _, line in prefix)
    previous_head = prefix_chain.head
    prefix_timeline = build_key_timeline(prefix_events, prefix_chain)
    chain = verify_chain(
        (line[:-1] for _, line in suffix), expected_start=previous_head
    )
    timeline = build_key_timeline(suffix_events, chain, prior=prefix_timeline)
    derived = derive_content(suffix_events, timeline, chain.head)
    if derived.problems:
        check, seq = derived.problems[0]
        raise IntegrityFailure(
            "integrity_failure", context={"check": check, "seq": seq}
        )

    files = dict(derived.entries)
    for event in suffix_events:
        if event.type not in _VERDICT_EVENTS:
            continue
        payload = event.model_dump(mode="json", by_alias=True)["payload"]
        verdict = Verdict.model_validate(payload["verdict"])
        for path in _verdict_references(verdict):
            if path not in full.entries:
                raise IntegrityFailure(
                    "integrity_failure",
                    context={"check": "missing_reference", "seq": event.seq},
                )
            files.setdefault(path, full.entries[path])
    files[EVENTS_PATH] = b"".join(line for _, line in suffix)
    files[PREV_HEAD_PATH] = jcs_file(
        previous_head.model_dump(mode="json", by_alias=True)
    )
    return _Range(
        files=files,
        start_seq=since_seq + 1,
        head=chain.head,
        previous_head=previous_head,
        trust_tier=derived.trust_tier,
        id_map={**full.id_map, **derived.id_map},
    )


def export(workspace: Path, request: ExportRequest) -> ExportResult:
    """Write the deterministic audit bundle for ``workspace`` at ``request.destination``.

    With ``request.since_seq`` set, the bundle holds only events after that
    seq and records the prefix head as its previous head.
    """
    root = Path(workspace).resolve()
    destination = _resolve_destination(root, request.destination)

    events = _read_events(root)
    lines = [event_line(event) for event in events]
    chain = verify_chain(line[:-1] for line in lines)
    if not chain.valid:
        first = chain.errors[0]
        raise IntegrityFailure(
            "integrity_failure", context={"check": first.code, "seq": first.seq}
        )
    if chain.first_seq is None or chain.last_seq is None:
        raise InputError(
            "input_unreadable",
            context={"parameter": "workspace", "reason": "missing"},
        )
    timeline = build_key_timeline(events, chain)
    if not timeline.valid:
        first = timeline.errors[0]
        raise IntegrityFailure(
            "integrity_failure", context={"check": first.code, "seq": first.seq}
        )
    derived = derive_content(events, timeline, chain.head)
    if derived.problems:
        check, seq = derived.problems[0]
        raise IntegrityFailure(
            "integrity_failure", context={"check": check, "seq": seq}
        )

    if request.since_seq is None:
        span = _Range(
            files={**derived.entries, EVENTS_PATH: b"".join(lines)},
            start_seq=chain.first_seq,
            head=chain.head,
            previous_head=None,
            trust_tier=derived.trust_tier,
            id_map=derived.id_map,
        )
    elif not 0 <= request.since_seq < chain.last_seq:
        raise _since_out_of_range()
    else:
        span = _incremental_range(events, lines, request.since_seq, derived)

    files = span.files
    for path in files:
        try:
            split_tar_path(path)
        except ValueError as error:
            raise IntegrityFailure(
                "integrity_failure",
                context={"check": "tar_path", "seq": span.head.seq},
            ) from error
    files[MANIFEST_PATH] = jcs_file(
        _manifest_document(
            files,
            start_seq=span.start_seq,
            head=span.head,
            previous_head=span.previous_head,
            trust_tier=span.trust_tier,
            id_map=span.id_map,
        )
    )
    archive = tar_bytes(files)
    _write_atomically(destination, archive)
    return ExportResult(
        path=str(destination),
        first_seq=span.start_seq,
        last_seq=chain.last_seq,
        head=span.head.hash,
        sha256=hashlib.sha256(archive).hexdigest(),
        entry_count=len(files),
    )


__all__ = ["export"]
