"""Backend-independent signer self-checks (LLD-03 §7)."""

from __future__ import annotations

from assay.errors import RuntimeConfigurationFailure
from assay.signers import Signer
from assay.signing.ed25519 import derive_key_id, verify_ed25519

_SELF_CHECK_BYTES = b"ASSAY-SIGNER-SELF-CHECK-V1\x00"


def self_check_signer(
    signer: Signer,
    *,
    expected_key_id: str | None = None,
    backend: str = "file",
) -> str:
    """Validate key identity and one fixed sign/verify round trip."""

    try:
        raw_public_key = signer.public_key()
        key_id = derive_key_id(raw_public_key)
        if signer.key_id != key_id:
            raise ValueError("signer key id does not match its public key")
        if expected_key_id is not None and key_id != expected_key_id:
            raise ValueError("signer key id does not match the expected key")
        signature = signer.sign(_SELF_CHECK_BYTES)
        if len(signature) != 64 or not verify_ed25519(
            raw_public_key,
            _SELF_CHECK_BYTES,
            signature,
        ):
            raise ValueError("signer self-check signature is invalid")
    except Exception as error:
        if isinstance(error, RuntimeConfigurationFailure):
            raise
        raise RuntimeConfigurationFailure(
            "signer_unavailable",
            context={"backend": backend, "reason": "self_check_failed"},
            cause=error,
        ) from None
    return key_id


__all__ = ["self_check_signer"]
