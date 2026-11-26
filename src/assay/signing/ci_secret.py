"""Ed25519 signer loaded from one base64 CI secret, never written to disk."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assay.errors import RuntimeConfigurationFailure
from assay.signers import Signer
from assay.signing.keyfile import FileSigner

_BACKEND: Final = "ci_secret"
_SECRET_PATTERN: Final = re.compile(r"[A-Za-z0-9+/]{43}=")
_KEY_LENGTH: Final = 32


def _signer_unavailable(
    reason: str, cause: BaseException | None = None
) -> RuntimeConfigurationFailure:
    return RuntimeConfigurationFailure(
        "signer_unavailable",
        context={"backend": _BACKEND, "reason": reason},
        cause=cause,
    )


def _strip_one_lf(value: str) -> str:
    if value.endswith("\n") and not value.endswith(("\r\n", "\n\n")):
        return value[:-1]
    return value


def load_ci_secret_signer(secret: object) -> Signer:
    """Build an in-memory signer from a standard-base64 32-byte Ed25519 seed."""
    if secret is None or secret == "":
        raise _signer_unavailable("absent")
    if not isinstance(secret, str):
        raise _signer_unavailable("malformed")
    encoded = _strip_one_lf(secret)
    if _SECRET_PATTERN.fullmatch(encoded) is None:
        raise _signer_unavailable("malformed")
    try:
        buffer = bytearray(base64.b64decode(encoded, validate=True))
    except (binascii.Error, ValueError) as exc:
        raise _signer_unavailable("malformed", exc) from None
    try:
        if len(buffer) != _KEY_LENGTH:
            raise _signer_unavailable("malformed")
        if base64.b64encode(buffer).decode("ascii") != encoded:
            raise _signer_unavailable("malformed")
        try:
            private_key = Ed25519PrivateKey.from_private_bytes(buffer)
        except (ValueError, TypeError) as exc:
            raise _signer_unavailable("malformed", exc) from None
    finally:
        buffer[:] = bytes(len(buffer))
    return FileSigner(private_key)


__all__ = ["load_ci_secret_signer"]
