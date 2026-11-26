"""Offline audit bundle verification (LLD-08 §8)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import TypeAdapter, ValidationError

from assay.audit.export import (
    DERIVED_CLASSES,
    EVENTS_PATH,
    HEAD_PATH,
    KEYS_PATH,
    MANIFEST_PATH,
    MANIFEST_SCHEMA,
    PREV_HEAD_PATH,
    TRUST_TIERS,
    derive_content,
    evidence_path,
    hashed_components,
    jcs_file,
    manifest_entries,
    safe_id,
    tar_header,
    utf8_key,
)
from assay.contract.entities import EvidenceManifest, SafeError, Verdict
from assay.contract.schema import (
    ChainHead,
    ChainReport,
    KeyTimeline,
    LocatedReportError,
    SignatureReport,
    TrustedKeySet,
    VerifyReport,
)
from assay.errors import AssayError, InputError, validation_failed_from_pydantic
from assay.events.models import Event
from assay.signing.canonical import GENESIS_HASH, canonicalize
from assay.signing.verify import (
    build_key_timeline,
    verify_chain,
    verify_verdict,
)

_BLOCK: Final = 512
_ZERO_BLOCK: Final = b"\0" * _BLOCK
_SIZE_FIELD: Final = re.compile(rb"^[0-7]{11}\0$")
_SAFE: Final = r"[a-z2-7]{52}"
_ULID: Final = r"[0-7][0-9A-HJKMNP-TV-Z]{25}"
_KNOWN_PATHS: Final = frozenset(
    {MANIFEST_PATH, EVENTS_PATH, KEYS_PATH, HEAD_PATH, PREV_HEAD_PATH}
)
_KNOWN_CLASSES: Final = (
    re.compile(rf"^dod_versions/{_SAFE}/[1-9][0-9]*\.json$"),
    re.compile(r"^standards/[0-9a-f]{64}\.json$"),
    re.compile(rf"^evidence_manifests/{_SAFE}/{_SAFE}\.json$"),
    re.compile(rf"^verdicts/{_ULID}\.json$"),
)
_SKIPPED_CLASSES: Final = (
    re.compile(rf"^readback_manifests/{_ULID}/{_ULID}\.json$"),
    re.compile(rf"^provenance/{_SAFE}/{_SAFE}\.json$"),
)
_MANIFEST_KEYS: Final = frozenset(
    {
        "schema",
        "assay_version",
        "range",
        "entries",
        "trust_tier",
        "head",
        "previous_head",
        "id_map",
    }
)
_CHAIN_START_SUMMARY: Final = "Chain does not start at the expected position."
_TRUSTED_KEYS: TypeAdapter[TrustedKeySet] = TypeAdapter(TrustedKeySet)

Stage = Literal["integrity", "continuity", "authenticity", "limitation"]


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(key)
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def _strict_json(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_duplicates,
        parse_constant=_reject_constant,
    )


def _jcs_file_value(raw: bytes) -> tuple[bool, Any]:
    """Parse one JSON file and report whether it is exactly JCS plus one LF."""
    try:
        value = _strict_json(raw)
        return jcs_file(value) == raw, value
    except (UnicodeError, ValueError, TypeError):
        return False, None


@dataclass
class _Findings:
    stages: dict[Stage, list[SafeError]] = field(
        default_factory=lambda: {
            "integrity": [],
            "continuity": [],
            "authenticity": [],
            "limitation": [],
        }
    )
    order: list[SafeError] = field(default_factory=list)

    def add(self, stage: Stage, code: str, message: str) -> None:
        error = SafeError(code=code, message=message)
        if error not in self.stages[stage]:
            self.stages[stage].append(error)
            self.order.append(error)

    def clean(self, stage: Stage) -> bool:
        return not self.stages[stage]


@dataclass(frozen=True)
class _Archive:
    files: dict[str, bytes]
    manifest: dict[str, Any] | None


def _validate_pins(trusted_keys: object) -> TrustedKeySet | None:
    if trusted_keys is None:
        return None
    try:
        return _TRUSTED_KEYS.validate_python(trusted_keys)
    except ValidationError as error:
        raise validation_failed_from_pydantic(error, prefix="/trusted_keys") from None


def _read_file(path: Path, parameter: str) -> bytes:
    try:
        if not path.is_file():
            reason = "missing" if not path.exists() else "not_file"
            raise InputError(
                "input_unreadable", context={"parameter": parameter, "reason": reason}
            )
        data = path.read_bytes()
    except PermissionError as error:
        raise InputError(
            "input_unreadable", context={"parameter": parameter, "reason": "permission"}
        ) from error
    except OSError as error:
        raise InputError(
            "input_unreadable", context={"parameter": parameter, "reason": "missing"}
        ) from error
    return data


def _parse_header(block: bytes) -> tuple[str, int] | None:
    if not _SIZE_FIELD.fullmatch(block[124:136]):
        return None
    size = int(block[124:135], 8)
    name = block[0:100].split(b"\0", 1)[0]
    prefix = block[345:500].split(b"\0", 1)[0]
    try:
        path = (prefix + b"/" + name if prefix else name).decode("utf-8")
        expected = tar_header(path, size)
    except (UnicodeError, ValueError):
        return None
    return (path, size) if expected == block else None


def _path_is_safe(path: str) -> bool:
    if not path or path.startswith("/") or "\\" in path or "\0" in path:
        return False
    return all(part not in {"", ".", ".."} for part in path.split("/"))


def _read_tar(data: bytes, findings: _Findings) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    if not data or len(data) % _BLOCK:
        findings.add(
            "integrity",
            "tar_size_invalid",
            "The archive is empty or its length is not a multiple of 512 bytes.",
        )
        return files
    previous: bytes | None = None
    offset = 0
    while True:
        if offset + _BLOCK > len(data):
            findings.add(
                "integrity", "tar_truncated", "The archive ends inside an entry."
            )
            break
        block = data[offset : offset + _BLOCK]
        if block == _ZERO_BLOCK:
            rest = data[offset:]
            if len(rest) < 2 * _BLOCK or any(rest):
                findings.add(
                    "integrity",
                    "tar_trailer_invalid",
                    "The archive end-of-archive marker is not two zero blocks.",
                )
            break
        parsed = _parse_header(block)
        if parsed is None:
            findings.add(
                "integrity",
                "tar_header_invalid",
                "An archive header is not an Assay ustar regular-file header.",
            )
            break
        path, size = parsed
        start = offset + _BLOCK
        end = start + size
        padded = end + (-size % _BLOCK)
        if padded > len(data):
            findings.add(
                "integrity", "tar_truncated", "The archive ends inside an entry."
            )
            break
        if any(data[end:padded]):
            findings.add(
                "integrity",
                "tar_padding_invalid",
                "An archive entry has non-zero padding.",
            )
        offset = padded
        if not _path_is_safe(path):
            findings.add("integrity", "tar_path_unsafe", "An archive path is not safe.")
            continue
        key = utf8_key(path)
        if path in files:
            findings.add(
                "integrity",
                "tar_duplicate_entry",
                "An archive path appears more than once.",
            )
            continue
        if previous is not None and key < previous:
            findings.add(
                "integrity",
                "tar_order_invalid",
                "Archive entries are not sorted by UTF-8 path bytes.",
            )
        previous = key
        files[path] = data[start:end]
    return files


def _check_paths(files: Mapping[str, bytes], findings: _Findings) -> None:
    for path in files:
        if path in _KNOWN_PATHS or any(rule.fullmatch(path) for rule in _KNOWN_CLASSES):
            continue
        if any(rule.fullmatch(path) for rule in _SKIPPED_CLASSES):
            findings.add(
                "limitation",
                "entry_class_skipped",
                "Readback-manifest and provenance entries are not verified by this "
                "release.",
            )
            continue
        findings.add(
            "integrity", "entry_unexpected", "The bundle contains an unexpected entry."
        )


def _chain_head(value: object) -> ChainHead | None:
    try:
        return ChainHead.model_validate(value)
    except (ValidationError, ValueError, TypeError):
        return None


def _check_id_map(
    value: object, files: Mapping[str, bytes], findings: _Findings
) -> None:
    message = "The manifest id_map does not match the hashed path components."
    if not isinstance(value, list):
        findings.add("integrity", "manifest_id_map_invalid", message)
        return
    safes: list[str] = []
    for item in value:
        if (
            not isinstance(item, dict)
            or item.keys() != {"safe", "id"}
            or not isinstance(item["id"], str)
            or item["safe"] != safe_id(item["id"])
        ):
            findings.add("integrity", "manifest_id_map_invalid", message)
            return
        safes.append(item["safe"])
    ordered = sorted(set(safes), key=utf8_key)
    if safes != ordered or set(safes) != hashed_components(tuple(files)):
        findings.add("integrity", "manifest_id_map_invalid", message)


def _check_manifest(
    files: Mapping[str, bytes], findings: _Findings
) -> dict[str, Any] | None:
    raw = files.get(MANIFEST_PATH)
    if raw is None:
        findings.add(
            "integrity", "manifest_missing", "The bundle has no manifest.json."
        )
        return None
    canonical, value = _jcs_file_value(raw)
    if (
        not canonical
        or not isinstance(value, dict)
        or value.keys() != _MANIFEST_KEYS
        or value["schema"] != MANIFEST_SCHEMA
        or not isinstance(value["assay_version"], str)
        or value["trust_tier"] not in TRUST_TIERS | {None}
    ):
        findings.add(
            "integrity",
            "manifest_malformed",
            "manifest.json is not a canonical assay.bundle.manifest/1 document.",
        )
        return None
    if value["entries"] != manifest_entries(files):
        findings.add(
            "integrity",
            "manifest_entries_mismatch",
            "Manifest entry paths, sizes, or SHA-256 digests do not match the archive.",
        )
    head = _chain_head(value["head"])
    head_file = files.get(HEAD_PATH)
    if head is None or head_file is None or jcs_file(value["head"]) != head_file:
        findings.add(
            "integrity",
            "manifest_head_mismatch",
            "The manifest head does not equal head.json.",
        )
    previous = value["previous_head"]
    prev_file = files.get(PREV_HEAD_PATH)
    if previous is None:
        previous_ok = prev_file is None
    else:
        previous_ok = (
            _chain_head(previous) is not None
            and prev_file is not None
            and jcs_file(previous) == prev_file
        )
    if not previous_ok:
        findings.add(
            "integrity",
            "manifest_previous_head_mismatch",
            "The manifest previous_head does not equal prev_head.json.",
        )
    span = value["range"]
    if (
        not isinstance(span, dict)
        or span.keys() != {"start_seq", "end_seq"}
        or any(
            not isinstance(span[key], int) or isinstance(span[key], bool)
            for key in span
        )
    ):
        findings.add(
            "integrity", "manifest_range_mismatch", "The manifest range is malformed."
        )
    _check_id_map(value["id_map"], files, findings)
    return value


def _open_archive(data: bytes, findings: _Findings) -> _Archive:
    files = _read_tar(data, findings)
    _check_paths(files, findings)
    return _Archive(files=files, manifest=_check_manifest(files, findings))


def _event_lines(
    files: Mapping[str, bytes], findings: _Findings
) -> tuple[list[bytes], list[Event]] | None:
    raw = files.get(EVENTS_PATH)
    if raw is None or not raw.endswith(b"\n"):
        findings.add(
            "integrity",
            "events_missing",
            "events.jsonl is missing or does not end with LF.",
        )
        return None
    lines = raw[:-1].split(b"\n")
    events: list[Event] = []
    canonical = True
    for line in lines:
        try:
            value = _strict_json(line)
            canonical = canonical and canonicalize(value) == line
            events.append(Event.model_validate(value))
        except (UnicodeError, ValueError, TypeError):
            canonical = False
    if not canonical:
        findings.add(
            "integrity",
            "events_not_canonical",
            "An events.jsonl line is not one JCS value.",
        )
    return lines, events


def _blocked_chain(expected_start: ChainHead | None) -> ChainReport:
    start = expected_start or ChainHead(seq=0, hash=GENESIS_HASH)
    return ChainReport(
        valid=False,
        expected_start=expected_start,
        event_count=0,
        head=start,
        errors=(
            LocatedReportError(
                code="chain_start",
                summary=_CHAIN_START_SUMMARY,
                seq=0,
                event_id=None,
            ),
        ),
    )


@dataclass(frozen=True)
class _Predecessor:
    head: ChainHead
    timeline: KeyTimeline
    files: Mapping[str, bytes]


def _read_predecessor(preceding: Path, findings: _Findings) -> _Predecessor | None:
    """Rebuild the preceding bundle's chain, key timeline, and entries from its events."""
    data = _read_file(preceding, "preceding")
    inner = _Findings()
    archive = _open_archive(data, inner)
    files, manifest = archive.files, archive.manifest
    if not inner.clean("integrity") or manifest is None:
        findings.add(
            "continuity",
            "preceding_invalid",
            "The preceding bundle fails tar or manifest integrity.",
        )
        return None
    if manifest["previous_head"] is not None:
        findings.add(
            "continuity",
            "preceding_invalid",
            "The preceding bundle is incremental, so its chain and key timeline "
            "cannot be rebuilt from its own events.",
        )
        return None
    parsed = _event_lines(files, inner)
    if parsed is None or not inner.clean("integrity"):
        findings.add(
            "continuity",
            "preceding_invalid",
            "The preceding bundle events.jsonl is missing or not canonical.",
        )
        return None
    lines, events = parsed
    chain = verify_chain(lines, expected_start=None)
    timeline = build_key_timeline(events, chain)
    rebuilt_head = jcs_file(chain.head.model_dump(mode="json", by_alias=True))
    if (
        not chain.valid
        or not timeline.valid
        or files.get(HEAD_PATH) != rebuilt_head
        or jcs_file(manifest["head"]) != rebuilt_head
    ):
        findings.add(
            "continuity",
            "preceding_invalid",
            "The preceding bundle head does not equal the head rebuilt from its "
            "events.",
        )
        return None
    try:
        derived = derive_content(events, timeline, chain.head)
    except (AssayError, ValidationError, ValueError, TypeError):
        derived = None
    if derived is not None and not derived.problems:
        _check_derived(
            files,
            derived.entries,
            incremental=False,
            preceding_files=None,
            findings=inner,
        )
    if derived is None or derived.problems or not inner.clean("integrity"):
        findings.add(
            "continuity",
            "preceding_invalid",
            "The preceding bundle entries do not match the values rebuilt from its "
            "events.",
        )
        return None
    return _Predecessor(head=chain.head, timeline=timeline, files=files)


def _check_derived(
    files: Mapping[str, bytes],
    derived: Mapping[str, bytes],
    *,
    incremental: bool,
    preceding_files: Mapping[str, bytes] | None,
    findings: _Findings,
) -> None:
    for path, expected in derived.items():
        actual = files.get(path)
        if actual is None:
            if path.startswith("evidence_manifests/"):
                findings.add(
                    "integrity",
                    "missing_evidence_manifest",
                    "An evidence manifest referenced by the chain is missing.",
                )
            else:
                findings.add(
                    "integrity",
                    "entry_missing",
                    "An entry derived from the chain is missing.",
                )
        elif actual != expected:
            findings.add(
                "integrity",
                "entry_mismatch",
                "An entry does not match the value carried by the chain.",
            )
    for path, actual in files.items():
        if path in derived:
            if (
                incremental
                and preceding_files is not None
                and path.startswith(DERIVED_CLASSES)
                and path in preceding_files
                and preceding_files[path] != actual
            ):
                findings.add(
                    "integrity",
                    "entry_preceding_mismatch",
                    "An entry restated inside the exported range differs from the "
                    "preceding bundle.",
                )
            continue
        if not path.startswith(DERIVED_CLASSES):
            continue
        if not incremental:
            findings.add(
                "integrity",
                "entry_unexpected",
                "An entry is not derived from the exported chain.",
            )
        elif preceding_files is not None and preceding_files.get(path) != actual:
            findings.add(
                "integrity",
                "entry_preceding_mismatch",
                "An entry referenced from before the exported range is absent "
                "from or differs from the preceding bundle.",
            )


def _check_evidence_uses(
    verdict: Verdict, files: Mapping[str, bytes], findings: _Findings
) -> None:
    raw = files.get(evidence_path(verdict.task_id, verdict.outcome_id))
    if raw is None:
        findings.add(
            "integrity",
            "missing_evidence_manifest",
            "An evidence manifest referenced by a verdict is missing.",
        )
        return
    uses = [
        use
        for record in verdict.criteria
        for use in record.evidence
        if use.sha256 is not None
    ]
    if not uses:
        return
    try:
        manifest = EvidenceManifest.model_validate(_strict_json(raw))
    except (UnicodeError, ValidationError, ValueError, TypeError):
        findings.add(
            "integrity",
            "evidence_manifest_invalid",
            "An evidence manifest does not validate against its manifest_hash.",
        )
        return
    hashes = {(item.name, item.sha256) for item in manifest.evidence}
    if any((use.name, use.sha256) not in hashes for use in uses):
        findings.add(
            "integrity",
            "evidence_use_mismatch",
            "A verdict evidence use does not match its outcome evidence manifest.",
        )


def _signatures(
    events: list[Event],
    timeline: KeyTimeline,
    pins: TrustedKeySet | None,
    files: Mapping[str, bytes],
    findings: _Findings,
) -> tuple[SignatureReport, ...]:
    reports: list[SignatureReport] = []
    for event in events:
        if event.type not in {"verdict.issued", "verdict.imported"}:
            continue
        payload = event.model_dump(mode="json", by_alias=True)["payload"]
        try:
            verdict = Verdict.model_validate(
                payload.get("verdict") if isinstance(payload, dict) else None
            )
        except (ValidationError, ValueError, TypeError):
            findings.add(
                "authenticity",
                "verdict_invalid",
                "A verdict event does not carry a valid signed verdict.",
            )
            continue
        _check_evidence_uses(verdict, files, findings)
        if event.type == "verdict.imported":
            findings.add(
                "authenticity",
                "imported_verdict_unproven",
                "An imported verdict's chain position is not proven until its "
                "retained segment is verified.",
            )
            continue
        try:
            reports.append(verify_verdict(verdict, event, timeline, trusted_keys=pins))
        except (AssayError, ValidationError, ValueError, TypeError):
            findings.add(
                "authenticity",
                "signature_check_failed",
                "A verdict signature could not be checked.",
            )
    return tuple(reports)


def verify(
    bundle: Path,
    trusted_keys: TrustedKeySet | None = None,
    preceding: Path | None = None,
) -> VerifyReport:
    """Verify one audit bundle offline against its own chain and optional pins."""
    pins = _validate_pins(trusted_keys)
    data = _read_file(Path(bundle), "bundle")
    findings = _Findings()

    archive = _open_archive(data, findings)
    files, manifest = archive.files, archive.manifest
    previous_head = (
        _chain_head(manifest["previous_head"])
        if manifest is not None and manifest["previous_head"] is not None
        else None
    )
    incremental = previous_head is not None

    prior: KeyTimeline | None = None
    preceding_files: Mapping[str, bytes] | None = None
    consulted = False
    if incremental:
        if preceding is None:
            findings.add(
                "continuity",
                "preceding_missing",
                "An incremental bundle needs its preceding bundle for continuity.",
            )
        else:
            consulted = True
            predecessor = _read_predecessor(Path(preceding), findings)
            if predecessor is not None:
                prior = predecessor.timeline
                preceding_files = predecessor.files
                if predecessor.head != previous_head:
                    findings.add(
                        "continuity",
                        "preceding_head_mismatch",
                        "The bundle previous_head does not equal the preceding head.",
                    )
    if previous_head is not None and preceding_files is None:
        findings.add(
            "limitation",
            "preceding_required",
            "Continuity requires the preceding bundle whose head is seq "
            f"{previous_head.seq} hash {previous_head.hash}.",
        )
        findings.add(
            "integrity",
            "stage_blocked",
            "Historical entry checks are blocked by the continuity stage.",
        )

    parsed = _event_lines(files, findings)
    if parsed is None:
        chain = _blocked_chain(previous_head)
        events: list[Event] = []
    else:
        lines, events = parsed
        chain = verify_chain(lines, expected_start=previous_head)
    timeline = build_key_timeline(events, chain, prior=prior, trusted_keys=pins)
    if not chain.valid:
        findings.add(
            "authenticity",
            "stage_blocked",
            "Key timeline and signature checks are blocked by the chain stage.",
        )

    try:
        derived = derive_content(events, timeline, chain.head)
    except (AssayError, ValidationError, ValueError, TypeError):
        findings.add(
            "integrity",
            "entry_derivation_failed",
            "Bundle entries could not be rebuilt from the chain.",
        )
    else:
        if derived.problems:
            findings.add(
                "integrity",
                "chain_content_invalid",
                "A chain event carries a verdict or id that cannot be exported.",
            )
        _check_derived(
            files,
            derived.entries,
            incremental=incremental,
            preceding_files=preceding_files,
            findings=findings,
        )
        if manifest is not None and manifest["trust_tier"] != derived.trust_tier:
            findings.add(
                "integrity",
                "manifest_trust_tier_mismatch",
                "The manifest trust_tier does not match the chain.",
            )
    if manifest is not None:
        span = manifest["range"]
        if isinstance(span, dict) and (
            span.get("start_seq") != (chain.first_seq or chain.head.seq + 1)
            or span.get("end_seq") != chain.head.seq
        ):
            findings.add(
                "integrity",
                "manifest_range_mismatch",
                "The manifest range does not match the exported chain.",
            )
    if any(path.startswith("dod_versions/") for path in files):
        findings.add(
            "limitation",
            "dod_artifacts_not_rechecked",
            "Portable CEL artifacts and DoD hashes are bound to the verified chain "
            "but are not re-derived.",
        )

    signatures = _signatures(events, timeline, pins, files, findings)

    integrity = findings.clean("integrity")
    continuity = chain.valid and findings.clean("continuity")
    authenticity = (
        timeline.valid
        and findings.clean("authenticity")
        and all(report.valid for report in signatures)
    )
    trust_tier = manifest["trust_tier"] if manifest is not None else None
    trust_source: Literal["bundle-only", "pinned", "against", "pinned+against"]
    if pins is not None:
        trust_source = "pinned+against" if consulted else "pinned"
    else:
        trust_source = "against" if consulted else "bundle-only"
    return VerifyReport(
        valid=integrity and continuity and authenticity,
        integrity=integrity,
        authenticity=authenticity,
        continuity=continuity,
        trust_source=trust_source,
        trust_tier=trust_tier,
        head_seq=chain.head.seq,
        head_hash=chain.head.hash,
        chain=chain,
        key_timeline=timeline,
        signatures=signatures,
        trusted_keys=pins,
        errors=tuple(findings.order),
    )


__all__ = ["verify"]
