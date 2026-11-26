"""RFC 8785 bytes and domain-separated signing/hash inputs (LLD-03 §5)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any, cast

import rfc8785
from pydantic import BaseModel

from assay.contract.entities import Verdict, VerdictBody
from assay.contract.primitives import JsonValue
from assay.errors import IntegrityFailure, InternalError
from assay.events.models import Event

JCS_INTEGER_MAX = (1 << 53) - 1
GENESIS_HASH = "0" * 64
EVENT_HASH_KEYS = frozenset(
    {
        "schema",
        "seq",
        "event_id",
        "type",
        "type_version",
        "at",
        "effective_at",
        "actor",
        "payload",
        "sealed",
        "prev_hash",
    }
)


def assert_jcs_domain(value: object) -> None:
    """Recursively reject floats and integers outside the exact JCS domain."""

    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, float):
        raise TypeError("binary floats are outside the Assay JCS domain")
    if isinstance(value, int):
        if abs(value) > JCS_INTEGER_MAX:
            raise ValueError("integer is outside the exact Assay JCS domain")
        return
    if isinstance(value, BaseModel):
        for item in value.__dict__.values():
            assert_jcs_domain(item)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            assert_jcs_domain(key)
            assert_jcs_domain(item)
        return
    if isinstance(value, list | tuple):
        for item in value:
            assert_jcs_domain(item)


def canonicalize(value: object) -> bytes:
    """Return the RFC 8785 encoding after enforcing Assay's integer domain."""

    assert_jcs_domain(value)
    return rfc8785.dumps(cast(Any, value))


def canonical_event_object(event: Event) -> dict[str, JsonValue]:
    """Return exactly the eleven stored fields covered by an event hash."""

    value = event.model_dump(
        mode="json",
        by_alias=True,
        exclude={"hash"},
    )
    if value.keys() != EVENT_HASH_KEYS:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
        )
    assert_jcs_domain(value)
    return cast(dict[str, JsonValue], value)


def event_hash(event_without_hash: Mapping[str, JsonValue]) -> str:
    """Hash binary previous digest followed by the eleven-field JCS object."""

    if event_without_hash.keys() != EVENT_HASH_KEYS:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
        )
    assert_jcs_domain(event_without_hash)
    prev_hex = cast(str, event_without_hash["prev_hash"])
    try:
        previous = bytes.fromhex(prev_hex)
    except ValueError as error:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
            cause=error,
        ) from None
    if len(previous) != 32:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
        )
    return hashlib.sha256(previous + rfc8785.dumps(event_without_hash)).hexdigest()


def verdict_signing_bytes(body: VerdictBody) -> bytes:
    """Return the exact alias-mode JCS bytes of a signature-free verdict body."""

    if body.chain_seq < 1:
        raise ValueError("chain_seq must be at least 1 before signing")
    value = body.model_dump(mode="json", by_alias=True)
    assert_jcs_domain(value)
    return rfc8785.dumps(value)


def verdict_body_from_signed(verdict: Verdict, *, seq: int) -> VerdictBody:
    """Rebuild the signature-free body from a persisted signed verdict."""

    document = verdict.model_dump(mode="json", by_alias=True)
    signature = document.pop("signature", None)
    if signature is None:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "signature_encoding", "seq": seq},
        )
    return VerdictBody.model_validate(document)


__all__ = [
    "EVENT_HASH_KEYS",
    "GENESIS_HASH",
    "JCS_INTEGER_MAX",
    "assert_jcs_domain",
    "canonical_event_object",
    "canonicalize",
    "event_hash",
    "verdict_body_from_signed",
    "verdict_signing_bytes",
]
