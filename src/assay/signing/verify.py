"""Hash-chain, key-timeline, trusted-key, and verdict verification."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import TypeAdapter, ValidationError

from assay.contract.entities import Verdict
from assay.contract.primitives import PositiveCount, Sha256Hex, Ulid
from assay.contract.schema import (
    ChainHead,
    ChainReport,
    KeyTimeline,
    KeyTimelineEntry,
    LocatedReportError,
    SignatureReport,
    SignatureReportError,
    TrustedKey,
    TrustedKeySet,
)
from assay.errors import InternalError, TrustFailure
from assay.events.models import Event
from assay.events.payloads import (
    KeyCreatedV1,
    KeyRetiredV1,
    VerdictImportedV1,
    VerdictIssuedV1,
)
from assay.events.registry import payload_model_for, validate_event_payload
from assay.signing.canonical import (
    GENESIS_HASH,
    canonical_event_object,
    event_hash,
    verdict_body_from_signed,
    verdict_signing_bytes,
)
from assay.signing.ed25519 import (
    decode_base64url_nopad,
    derive_key_id,
    encode_base64url_nopad,
    parse_openssh_public_key,
    verify_ed25519,
)

RawEventLine = bytes

_CHAIN_SUMMARIES = {
    "chain_start": "Chain does not start at the expected position.",
    "chain_gap": "Chain sequence has a gap.",
    "chain_prev_hash": "Previous hash does not match the prior event.",
    "chain_hash": "Event hash is invalid.",
    "duplicate_event_id": "Event id is duplicated.",
    "event_invalid": "Event envelope or payload is invalid.",
    "unsupported_event_version": "Event type or version is unsupported.",
}
_TIMELINE_SUMMARIES = {
    "key_encoding": "Key encoding is invalid.",
    "key_id_mismatch": "Key id does not match the raw public key.",
    "key_duplicate": "Key id or raw public key is duplicated.",
    "key_retirement_invalid": "Key retirement or replacement is invalid.",
    "key_multiple_active": "More than one key is active outside a rotation pair.",
    "key_timeline_head_mismatch": (
        "Key timeline head does not match the verified chain head."
    ),
    "genesis_invalid": "Genesis key and workspace events are invalid.",
}
_SIGNATURE_SUMMARIES = {
    "verdict_event_mismatch": "Verdict does not match its containing event.",
    "verdict_chain_position": (
        "Verdict chain position does not match its containing event."
    ),
    "import_event_mismatch": "Imported verdict does not match its import event.",
    "key_unknown": "Signing key is unknown.",
    "key_not_yet_created": "Signing key was not active at the signed position.",
    "key_retired": "Signing key was retired at the signed position.",
    "trusted_key_mismatch": "Signing key does not match the trusted key.",
    "signature_encoding": "Signature encoding is invalid.",
    "signature_invalid": "Verdict signature is invalid.",
}
_SIGNATURE_ORDER = {code: index for index, code in enumerate(_SIGNATURE_SUMMARIES)}
_TRUSTED_KEY_LINE = re.compile(
    rb"^([0-9a-f]{16}) (ssh-ed25519 "
    rb"AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42})$"
)
_POSITIVE_COUNT: TypeAdapter[int] = TypeAdapter(PositiveCount)
_ULID: TypeAdapter[str] = TypeAdapter(Ulid)
_SHA256_HEX: TypeAdapter[str] = TypeAdapter(Sha256Hex)


class _DuplicateKey(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(key)
        value[key] = item
    return value


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def _decode_raw_object(raw: bytes) -> dict[str, Any]:
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_object_without_duplicates,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(value, dict):
        raise TypeError("event line is not a JSON object")
    return value


def _validate_raw_event(value: dict[str, Any]) -> Event:
    event = Event.model_validate(value)
    if value != event.model_dump(mode="json", by_alias=True):
        raise ValueError("raw event does not exactly match its contract dump")
    return event


def _decode_raw_event(raw: bytes) -> tuple[dict[str, Any], Event]:
    value = _decode_raw_object(raw)
    return value, _validate_raw_event(value)


def _stored_field(adapter: TypeAdapter[Any], value: object) -> Any:
    try:
        return adapter.validate_python(value, strict=True)
    except ValidationError:
        return None


def _stored_position(
    value: dict[str, Any],
) -> tuple[int | None, str | None, ChainHead | None]:
    seq = _stored_field(_POSITIVE_COUNT, value.get("seq"))
    event_id = _stored_field(_ULID, value.get("event_id"))
    prev_hash = _stored_field(_SHA256_HEX, value.get("prev_hash"))
    stored_hash = _stored_field(_SHA256_HEX, value.get("hash"))
    link = (
        ChainHead(seq=seq, hash=stored_hash)
        if seq is not None and prev_hash is not None and stored_hash is not None
        else None
    )
    return seq, event_id, link


def _located_error(
    code: str,
    *,
    seq: int,
    event_id: str | None,
) -> LocatedReportError:
    summaries = _CHAIN_SUMMARIES | _TIMELINE_SUMMARIES
    return LocatedReportError.model_validate(
        {
            "code": code,
            "summary": summaries[code],
            "seq": seq,
            "event_id": event_id,
        }
    )


def verify_chain(
    events: Iterable[RawEventLine],
    *,
    expected_start: ChainHead | None = None,
) -> ChainReport:
    """Verify stored event bytes without rewriting or upcasting them."""

    errors: list[LocatedReportError] = []
    seen_event_ids: set[str] = set()
    start = expected_start or ChainHead(seq=0, hash=GENESIS_HASH)
    previous = start
    head = start
    first_seq: int | None = None
    last_seq: int | None = None
    event_count = 0

    for raw in events:
        event_count += 1
        try:
            value = _decode_raw_object(raw)
        except (UnicodeError, ValueError, TypeError):
            errors.append(_located_error("event_invalid", seq=0, event_id=None))
            continue
        try:
            event = _validate_raw_event(value)
        except (ValueError, TypeError):
            stored_seq, stored_id, link = _stored_position(value)
            errors.append(
                _located_error(
                    "event_invalid",
                    seq=stored_seq or 0,
                    event_id=stored_id if stored_seq is not None else None,
                )
            )
            if stored_seq is not None:
                if first_seq is None:
                    first_seq = stored_seq
                last_seq = stored_seq
            if link is not None:
                previous = link
            continue

        if first_seq is None:
            first_seq = event.seq
        last_seq = event.seq
        event_id = event.event_id

        model = payload_model_for(event.type, event.type_version)
        if model is None:
            errors.append(
                _located_error(
                    "unsupported_event_version",
                    seq=event.seq,
                    event_id=event_id,
                )
            )
        else:
            try:
                validate_event_payload(event)
            except ValueError:
                errors.append(
                    _located_error(
                        "event_invalid",
                        seq=event.seq,
                        event_id=event_id,
                    )
                )

        try:
            calculated_hash = event_hash(canonical_event_object(event))
        except (InternalError, TypeError, ValueError):
            calculated_hash = ""
        if calculated_hash != event.hash:
            errors.append(
                _located_error("chain_hash", seq=event.seq, event_id=event_id)
            )

        expected_seq = previous.seq + 1
        if event.seq != expected_seq:
            errors.append(
                _located_error(
                    "chain_start"
                    if previous == start and first_seq == event.seq
                    else "chain_gap",
                    seq=event.seq,
                    event_id=event_id,
                )
            )
        if event.prev_hash != previous.hash:
            errors.append(
                _located_error(
                    "chain_prev_hash",
                    seq=event.seq,
                    event_id=event_id,
                )
            )
        if event_id in seen_event_ids:
            errors.append(
                _located_error(
                    "duplicate_event_id",
                    seq=event.seq,
                    event_id=event_id,
                )
            )
        seen_event_ids.add(event_id)
        previous = ChainHead(seq=event.seq, hash=event.hash)
        head = previous

    ordered = tuple(sorted(errors, key=lambda item: (item.seq, item.code)))
    return ChainReport(
        valid=not ordered,
        expected_start=expected_start,
        first_seq=first_seq,
        last_seq=last_seq,
        event_count=event_count,
        head=head,
        errors=ordered,
    )


@dataclass
class _TimelineState:
    key_id: str
    raw_public_key: str
    raw: bytes
    backend: Literal["file", "keyring", "ci-secret"]
    created_seq: int
    created_at: object
    retired_seq: int | None = None
    retired_at: object | None = None
    replacement_key_id: str | None = None

    def entry(self) -> KeyTimelineEntry:
        return KeyTimelineEntry.model_validate(
            {
                "key_id": self.key_id,
                "raw_public_key": self.raw_public_key,
                "backend": self.backend,
                "created_seq": self.created_seq,
                "created_at": self.created_at,
                "retired_seq": self.retired_seq,
                "retired_at": self.retired_at,
                "replacement_key_id": self.replacement_key_id,
            }
        )


def _copy_timeline_entry(entry: KeyTimelineEntry) -> _TimelineState:
    raw = decode_base64url_nopad(entry.raw_public_key, expected_length=32)
    return _TimelineState(
        key_id=entry.key_id,
        raw_public_key=entry.raw_public_key,
        raw=raw,
        backend=entry.backend,
        created_seq=entry.created_seq,
        created_at=entry.created_at,
        retired_seq=entry.retired_seq,
        retired_at=entry.retired_at,
        replacement_key_id=entry.replacement_key_id,
    )


def build_key_timeline(
    events: Iterable[Event],
    chain: ChainReport,
    *,
    prior: KeyTimeline | None = None,
    trusted_keys: TrustedKeySet | None = None,
) -> KeyTimeline:
    """Build the chain-position-authoritative key lifecycle report."""

    del (
        trusted_keys
    )  # Pins are consumed by verdict verification, not timeline mutation.
    event_list = list(events)
    errors = list(chain.errors)
    states: dict[str, _TimelineState] = {}
    raw_to_id: dict[bytes, str] = {}
    if prior is not None:
        if chain.expected_start is None or prior.chain_head != chain.expected_start:
            location_seq = (
                event_list[-1].seq
                if event_list
                else (
                    chain.expected_start.seq if chain.expected_start is not None else 0
                )
            )
            location_id = event_list[-1].event_id if event_list else None
            errors.append(
                _located_error(
                    "key_timeline_head_mismatch",
                    seq=location_seq,
                    event_id=location_id,
                )
            )
        for entry in prior.entries:
            state = _copy_timeline_entry(entry)
            states[state.key_id] = state
            raw_to_id[state.raw] = state.key_id

    full_chain = chain.expected_start is None and prior is None
    if full_chain and (
        len(event_list) < 2
        or event_list[0].seq != 1
        or event_list[0].type != "key.created"
        or event_list[0].prev_hash != GENESIS_HASH
        or event_list[1].seq != 2
        or event_list[1].type != "workspace.opened"
    ):
        location = event_list[0] if event_list else None
        errors.append(
            _located_error(
                "genesis_invalid",
                seq=location.seq if location is not None else 0,
                event_id=location.event_id if location is not None else None,
            )
        )

    last_created: tuple[int, str] | None = None
    for event in event_list:
        if event.type == "key.created" and event.type_version == 1:
            payload_value = event.model_dump(mode="json", by_alias=True)["payload"]
            try:
                creation_payload = KeyCreatedV1.model_validate(payload_value)
                raw = parse_openssh_public_key(creation_payload.public_key)
            except (ValidationError, ValueError):
                errors.append(
                    _located_error(
                        "key_encoding",
                        seq=event.seq,
                        event_id=event.event_id,
                    )
                )
                last_created = None
                continue
            if derive_key_id(raw) != creation_payload.key_id:
                errors.append(
                    _located_error(
                        "key_id_mismatch",
                        seq=event.seq,
                        event_id=event.event_id,
                    )
                )
                last_created = None
                continue
            if creation_payload.key_id in states or raw in raw_to_id:
                errors.append(
                    _located_error(
                        "key_duplicate",
                        seq=event.seq,
                        event_id=event.event_id,
                    )
                )
                last_created = None
                continue
            state = _TimelineState(
                key_id=creation_payload.key_id,
                raw_public_key=encode_base64url_nopad(raw),
                raw=raw,
                backend=creation_payload.backend,
                created_seq=event.seq,
                created_at=creation_payload.created_at,
            )
            states[state.key_id] = state
            raw_to_id[raw] = state.key_id
            last_created = (event.seq, state.key_id)
            continue

        if event.type == "key.retired" and event.type_version == 1:
            payload_value = event.model_dump(mode="json", by_alias=True)["payload"]
            try:
                retirement_payload = KeyRetiredV1.model_validate(payload_value)
            except ValidationError:
                retirement_payload = None
            current = (
                None
                if retirement_payload is None
                else states.get(retirement_payload.key_id)
            )
            replacement = (
                None
                if retirement_payload is None
                else states.get(retirement_payload.replacement_key_id)
            )
            valid = (
                retirement_payload is not None
                and current is not None
                and replacement is not None
                and current.retired_seq is None
                and replacement.retired_seq is None
                and current.created_seq < event.seq
                and replacement.created_seq == event.seq - 1
                and last_created
                == (event.seq - 1, retirement_payload.replacement_key_id)
            )
            if not valid:
                errors.append(
                    _located_error(
                        "key_retirement_invalid",
                        seq=event.seq,
                        event_id=event.event_id,
                    )
                )
            else:
                assert retirement_payload is not None and current is not None
                current.retired_seq = event.seq
                current.retired_at = retirement_payload.retired_at
                current.replacement_key_id = retirement_payload.replacement_key_id
            last_created = None
            continue
        last_created = None

    active = [state for state in states.values() if state.retired_seq is None]
    if (full_chain or prior is not None) and len(active) > 1:
        location = event_list[-1] if event_list else None
        errors.append(
            _located_error(
                "key_multiple_active",
                seq=location.seq if location is not None else 0,
                event_id=location.event_id if location is not None else None,
            )
        )
    ordered_errors = tuple(sorted(errors, key=lambda item: (item.seq, item.code)))
    entries = tuple(
        state.entry()
        for state in sorted(states.values(), key=lambda item: item.created_seq)
    )
    return KeyTimeline(
        entries=entries,
        chain_head=chain.head,
        valid=not ordered_errors,
        errors=ordered_errors,
    )


def _trusted_keys_error(*, line: int) -> TrustFailure:
    return TrustFailure(
        "trusted_keys_invalid",
        context={"parameter": "trusted_keys", "line": line},
    )


def parse_trusted_keys(data: bytes) -> TrustedKeySet:
    """Parse the exact line-oriented trusted-key file grammar."""

    try:
        lines = data.split(b"\n")
        parsed: list[tuple[str, bytes, str]] = []
        seen_ids: set[str] = set()
        seen_raw: set[bytes] = set()
        for line_number, physical in enumerate(lines, start=1):
            if physical.endswith(b"\r"):
                physical = physical[:-1]
            if b"\r" in physical:
                raise _trusted_keys_error(line=line_number)
            if physical == b"" or physical.startswith(b"#"):
                continue
            matched = _TRUSTED_KEY_LINE.fullmatch(physical)
            if matched is None:
                raise _trusted_keys_error(line=line_number)
            key_id = matched.group(1).decode("ascii")
            openssh = matched.group(2).decode("ascii")
            try:
                raw = parse_openssh_public_key(openssh)
            except ValueError as error:
                raise _trusted_keys_error(line=line_number) from error
            if derive_key_id(raw) != key_id or key_id in seen_ids or raw in seen_raw:
                raise _trusted_keys_error(line=line_number)
            seen_ids.add(key_id)
            seen_raw.add(raw)
            parsed.append((key_id, raw, openssh))
    except TrustFailure:
        raise
    except (UnicodeError, ValueError) as error:
        raise _trusted_keys_error(line=1) from error
    if not parsed:
        raise _trusted_keys_error(line=1)
    parsed.sort(key=lambda item: item[0])
    canonical_lines = b"".join(
        f"{key_id} {openssh}\n".encode("ascii") for key_id, _, openssh in parsed
    )
    return TrustedKeySet(
        keys=tuple(
            TrustedKey(
                key_id=key_id,
                raw_public_key=encode_base64url_nopad(raw),
            )
            for key_id, raw, _ in parsed
        ),
        canonical_sha256=hashlib.sha256(
            b"ASSAY-TRUSTED-KEYS-V1\x00" + canonical_lines
        ).hexdigest(),
    )


def _signature_error(code: str) -> SignatureReportError:
    return SignatureReportError.model_validate(
        {"code": code, "summary": _SIGNATURE_SUMMARIES[code]}
    )


def _trusted_raw(
    trusted_keys: TrustedKeySet | None,
    key_id: str,
) -> bytes | None:
    if trusted_keys is None:
        return None
    for key in trusted_keys.keys:
        if key.key_id == key_id:
            return decode_base64url_nopad(key.raw_public_key, expected_length=32)
    return None


def _verify_signature(
    verdict: Verdict,
    raw_public_key: bytes | None,
    *,
    seq: int,
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    try:
        signature = decode_base64url_nopad(
            verdict.signature,
            expected_length=64,
        )
    except ValueError:
        return False, ["signature_encoding"]
    if raw_public_key is None:
        return False, errors
    try:
        body = verdict_body_from_signed(verdict, seq=seq)
        valid = verify_ed25519(
            raw_public_key,
            verdict_signing_bytes(body),
            signature,
        )
    except (TypeError, ValueError):
        valid = False
    if not valid:
        errors.append("signature_invalid")
    return valid, errors


def verify_verdict(
    verdict: Verdict,
    containing_event: Event,
    keys: KeyTimeline,
    *,
    trusted_keys: TrustedKeySet | None = None,
) -> SignatureReport:
    """Verify a local verdict against its containing event and key position."""

    codes: list[str] = []
    payload_verdict: Verdict | None = None
    stored_payload = containing_event.model_dump(mode="json", by_alias=True)["payload"]
    payload_exact = stored_payload == {
        "verdict": verdict.model_dump(mode="json", by_alias=True)
    }
    try:
        payload = VerdictIssuedV1.model_validate(stored_payload)
        payload_verdict = payload.verdict
    except ValidationError:
        pass
    if (
        containing_event.type != "verdict.issued"
        or not payload_exact
        or payload_verdict != verdict
    ):
        codes.append("verdict_event_mismatch")
    position_valid = (
        containing_event.seq == verdict.chain_seq + 1
        and containing_event.prev_hash == verdict.chain_head
    )
    if not position_valid:
        codes.append("verdict_chain_position")

    entry = next((item for item in keys.entries if item.key_id == verdict.key_id), None)
    pinned = _trusted_raw(trusted_keys, verdict.key_id)
    complete_history = any(item.created_seq == 1 for item in keys.entries) or any(
        error.code == "genesis_invalid" for error in keys.errors
    )
    raw_public_key: bytes | None = None
    key_source: Literal["chain", "trusted_keys"] = "chain"
    key_valid = True
    if entry is None:
        if pinned is None or complete_history:
            codes.append("key_unknown")
            key_valid = False
        else:
            raw_public_key = pinned
            key_source = "trusted_keys"
    else:
        raw_public_key = decode_base64url_nopad(
            entry.raw_public_key,
            expected_length=32,
        )
        if entry.created_seq > verdict.chain_seq:
            codes.append("key_not_yet_created")
            key_valid = False
        if entry.retired_seq is not None and entry.retired_seq <= verdict.chain_seq:
            codes.append("key_retired")
            key_valid = False
        if trusted_keys is not None:
            if pinned is None:
                codes.append("key_unknown")
                key_valid = False
            elif pinned != raw_public_key:
                codes.append("trusted_key_mismatch")
                key_valid = False

    signature_valid, signature_codes = _verify_signature(
        verdict,
        raw_public_key,
        seq=containing_event.seq,
    )
    codes.extend(signature_codes)
    unique_codes = tuple(sorted(set(codes), key=lambda code: _SIGNATURE_ORDER[code]))
    errors = tuple(_signature_error(code) for code in unique_codes)
    position: Literal["proven", "invalid"] = "proven" if position_valid else "invalid"
    valid = key_valid and signature_valid and position == "proven" and not errors
    return SignatureReport(
        verdict_id=verdict.verdict_id,
        key_id=verdict.key_id,
        chain_position=ChainHead(seq=verdict.chain_seq, hash=verdict.chain_head),
        origin="local",
        key_source=key_source,
        position=position,
        containing_event_seq=containing_event.seq,
        importing_event_seq=None,
        key_valid=key_valid,
        signature_valid=signature_valid,
        valid=valid,
        errors=errors,
    )


def verify_imported_verdict(
    verdict: Verdict,
    imported_event: Event,
    trusted_keys: TrustedKeySet,
    segment: Iterable[RawEventLine] | None,
) -> SignatureReport:
    """Verify an imported verdict and optional retained foreign chain segment."""

    codes: list[str] = []
    imported_payload: VerdictImportedV1 | None = None
    try:
        imported_payload = VerdictImportedV1.model_validate(
            imported_event.model_dump(mode="json", by_alias=True)["payload"]
        )
    except ValidationError:
        pass
    if (
        imported_event.type != "verdict.imported"
        or imported_payload is None
        or imported_payload.verdict != verdict
    ):
        codes.append("import_event_mismatch")

    raw_public_key: bytes | None = None
    key_valid = True
    if imported_payload is not None:
        try:
            raw_public_key = decode_base64url_nopad(
                imported_payload.trusted_public_key,
                expected_length=32,
            )
        except ValueError:
            key_valid = False
    pinned = _trusted_raw(trusted_keys, verdict.key_id)
    if pinned is None:
        codes.append("key_unknown")
        key_valid = False
    elif raw_public_key is not None and pinned != raw_public_key:
        codes.append("trusted_key_mismatch")
        key_valid = False

    containing_seq: int | None = None
    position: Literal["proven", "unproven", "invalid"] = "unproven"
    if segment is not None:
        raw_lines = tuple(segment)
        chain = verify_chain(raw_lines)
        if not chain.valid:
            first = chain.errors[0]
            raise TrustFailure(
                "chain_segment_invalid",
                context={"verdict_id": verdict.verdict_id, "check": first.code},
            )
        position = "invalid"
        for raw in raw_lines:
            try:
                _, source_event = _decode_raw_event(raw)
                payload = VerdictIssuedV1.model_validate(
                    source_event.model_dump(mode="json", by_alias=True)["payload"]
                )
            except (ValueError, ValidationError):
                continue
            if (
                source_event.type == "verdict.issued"
                and source_event.seq == verdict.chain_seq + 1
                and source_event.prev_hash == verdict.chain_head
                and payload.verdict == verdict
            ):
                containing_seq = source_event.seq
                position = "proven"
                break

    signature_valid, signature_codes = _verify_signature(
        verdict,
        raw_public_key,
        seq=imported_event.seq,
    )
    codes.extend(signature_codes)
    unique_codes = tuple(sorted(set(codes), key=lambda code: _SIGNATURE_ORDER[code]))
    errors = tuple(_signature_error(code) for code in unique_codes)
    valid = (
        key_valid
        and signature_valid
        and position in {"proven", "unproven"}
        and not errors
    )
    return SignatureReport(
        verdict_id=verdict.verdict_id,
        key_id=verdict.key_id,
        chain_position=ChainHead(seq=verdict.chain_seq, hash=verdict.chain_head),
        origin="imported",
        key_source="import_record",
        position=position,
        containing_event_seq=containing_seq,
        importing_event_seq=imported_event.seq,
        key_valid=key_valid,
        signature_valid=signature_valid,
        valid=valid,
        errors=errors,
    )


__all__ = [
    "RawEventLine",
    "build_key_timeline",
    "parse_trusted_keys",
    "verify_chain",
    "verify_imported_verdict",
    "verify_verdict",
]
