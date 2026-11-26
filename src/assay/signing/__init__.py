"""Canonicalization, Ed25519 verification, and built-in signer backends."""

from assay.signing.canonical import (
    EVENT_HASH_KEYS,
    GENESIS_HASH,
    JCS_INTEGER_MAX,
    assert_jcs_domain,
    canonical_event_object,
    canonicalize,
    event_hash,
    verdict_body_from_signed,
    verdict_signing_bytes,
)
from assay.signing.ed25519 import (
    decode_base64url_nopad,
    derive_key_id,
    encode_base64url_nopad,
    parse_openssh_public_key,
    serialize_openssh_public_key,
    validate_ed25519_public_key,
    verify_ed25519,
)
from assay.signing.keyfile import FileSigner, create_file_signer, load_file_signer
from assay.signing.signer import self_check_signer

__all__ = [
    "EVENT_HASH_KEYS",
    "GENESIS_HASH",
    "JCS_INTEGER_MAX",
    "FileSigner",
    "assert_jcs_domain",
    "canonical_event_object",
    "canonicalize",
    "create_file_signer",
    "decode_base64url_nopad",
    "derive_key_id",
    "encode_base64url_nopad",
    "event_hash",
    "load_file_signer",
    "parse_openssh_public_key",
    "self_check_signer",
    "serialize_openssh_public_key",
    "validate_ed25519_public_key",
    "verdict_body_from_signed",
    "verdict_signing_bytes",
    "verify_ed25519",
]
