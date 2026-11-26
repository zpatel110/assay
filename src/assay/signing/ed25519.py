"""Strict Ed25519 and key-encoding helpers (LLD-03 §6)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_P: Final = (1 << 255) - 19
_D: Final = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_MINUS_ONE: Final = pow(2, (_P - 1) // 4, _P)
_L: Final = (1 << 252) + 27742317777372353535851937790883648493
_OPENSSH_PATTERN: Final = re.compile(
    r"^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$"
)
_BASE64URL_PATTERN: Final = re.compile(r"^[A-Za-z0-9_-]+$")
_SMALL_ORDER_ENCODINGS: Final = frozenset(
    bytes.fromhex(value)
    for value in (
        "00" * 32,
        ("00" * 31) + "80",
        "01" + ("00" * 31),
        "ec" + ("ff" * 30) + "7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    )
)

_Point = tuple[int, int, int, int]


def encode_base64url_nopad(raw: bytes) -> str:
    """Return the unique unpadded URL-safe RFC 4648 spelling."""

    if not isinstance(raw, bytes):
        raise TypeError("raw value must be bytes")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_base64url_nopad(
    value: str,
    *,
    expected_length: int | None = None,
) -> bytes:
    """Strictly decode canonical Base64UrlNoPad text."""

    if (
        not isinstance(value, str)
        or not value
        or "=" in value
        or _BASE64URL_PATTERN.fullmatch(value) is None
        or len(value) % 4 == 1
    ):
        raise ValueError("invalid Base64UrlNoPad encoding")
    try:
        encoded = value.encode("ascii")
        padded = encoded + (b"=" * ((4 - len(encoded) % 4) % 4))
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error) as error:
        raise ValueError("invalid Base64UrlNoPad encoding") from error
    if encode_base64url_nopad(raw) != value:
        raise ValueError("non-canonical Base64UrlNoPad encoding")
    if expected_length is not None and len(raw) != expected_length:
        raise ValueError(f"decoded value must have length {expected_length}")
    return raw


def _decode_point(encoded: bytes) -> _Point:
    if len(encoded) != 32:
        raise ValueError("Ed25519 point must be exactly 32 bytes")
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Ed25519 point has non-canonical y")
    y_squared = y * y % _P
    denominator = (_D * y_squared + 1) % _P
    if denominator == 0:
        raise ValueError("Ed25519 point is not on the curve")
    x_squared = (y_squared - 1) * pow(denominator, _P - 2, _P) % _P
    x = pow(x_squared, (_P + 3) // 8, _P)
    if x * x % _P != x_squared:
        x = x * _SQRT_MINUS_ONE % _P
    if x * x % _P != x_squared:
        raise ValueError("Ed25519 point is not on the curve")
    if x == 0 and sign:
        raise ValueError("Ed25519 point has a non-canonical sign bit")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def validate_ed25519_public_key(raw_public_key: bytes) -> bytes:
    """Validate a canonical, on-curve, non-small-order Ed25519 public key."""

    _decode_point(raw_public_key)
    if raw_public_key in _SMALL_ORDER_ENCODINGS:
        raise ValueError("Ed25519 public key has small order")
    return raw_public_key


def derive_key_id(raw_public_key: bytes) -> str:
    """Derive the stable 16-hex key id from a complete raw public key."""

    validate_ed25519_public_key(raw_public_key)
    return hashlib.sha256(raw_public_key).hexdigest()[:16]


def _wire_string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def serialize_openssh_public_key(raw_public_key: bytes) -> str:
    """Serialize one raw key using the packet's comment-free OpenSSH grammar."""

    validate_ed25519_public_key(raw_public_key)
    wire = _wire_string(b"ssh-ed25519") + _wire_string(raw_public_key)
    encoded = base64.b64encode(wire).decode("ascii")
    result = f"ssh-ed25519 {encoded}"
    if _OPENSSH_PATTERN.fullmatch(result) is None:
        raise ValueError("OpenSSH Ed25519 key is not canonical")
    return result


def parse_openssh_public_key(value: str) -> bytes:
    """Parse only the exact comment-free OpenSSH Ed25519 public-key spelling."""

    if not isinstance(value, str) or _OPENSSH_PATTERN.fullmatch(value) is None:
        raise ValueError("OpenSSH Ed25519 key has invalid grammar")
    encoded = value.removeprefix("ssh-ed25519 ")
    try:
        wire = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("OpenSSH Ed25519 key has invalid base64") from error
    if base64.b64encode(wire).decode("ascii") != encoded:
        raise ValueError("OpenSSH Ed25519 key has non-canonical base64")
    expected_length = 4 + len(b"ssh-ed25519") + 4 + 32
    if len(wire) != expected_length:
        raise ValueError("OpenSSH Ed25519 key has invalid wire length")
    algorithm_length = int.from_bytes(wire[:4], "big")
    algorithm_end = 4 + algorithm_length
    algorithm = wire[4:algorithm_end]
    key_length = int.from_bytes(wire[algorithm_end : algorithm_end + 4], "big")
    raw_public_key = wire[algorithm_end + 4 :]
    if algorithm != b"ssh-ed25519" or key_length != 32:
        raise ValueError("OpenSSH Ed25519 key has invalid wire values")
    validate_ed25519_public_key(raw_public_key)
    if serialize_openssh_public_key(raw_public_key) != value:
        raise ValueError("OpenSSH Ed25519 key is not canonical")
    return raw_public_key


def verify_ed25519(
    raw_public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Apply strict input checks before cryptography's Ed25519 verifier."""

    if not isinstance(message, bytes) or not isinstance(signature, bytes):
        return False
    try:
        validate_ed25519_public_key(raw_public_key)
        if len(signature) != 64:
            return False
        encoded_r = signature[:32]
        _decode_point(encoded_r)
        scalar_s = int.from_bytes(signature[32:], "little")
        if scalar_s >= _L:
            return False
        Ed25519PublicKey.from_public_bytes(raw_public_key).verify(signature, message)
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


__all__ = [
    "decode_base64url_nopad",
    "derive_key_id",
    "encode_base64url_nopad",
    "parse_openssh_public_key",
    "serialize_openssh_public_key",
    "validate_ed25519_public_key",
    "verify_ed25519",
]
