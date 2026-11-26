"""Conformance of the file and CI-secret signers to the signer protocol."""

from __future__ import annotations

import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from assay.signing.ci_secret import load_ci_secret_signer
from assay.signing.ed25519 import derive_key_id, verify_ed25519
from assay.signing.keyfile import create_file_signer

_MESSAGE = b"assay-conformance"
_SURFACE = ("key_id", "unlock", "public_key", "sign")


def test_file_and_ci_secret_signers_conform(tmp_path: Path) -> None:
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes(
        Encoding.Raw,
        PrivateFormat.Raw,
        NoEncryption(),
    )
    secret = base64.b64encode(seed).decode("ascii")
    ci_signer = load_ci_secret_signer(secret)
    file_signer = create_file_signer(tmp_path)

    for signer in (file_signer, ci_signer):
        for name in _SURFACE:
            assert hasattr(signer, name)
        assert callable(signer.unlock)
        assert callable(signer.public_key)
        assert callable(signer.sign)
        assert signer.unlock() is None
        assert isinstance(signer.key_id, str)
        assert signer.key_id == derive_key_id(signer.public_key())

    file_public_key = file_signer.public_key()
    ci_public_key = ci_signer.public_key()
    assert ci_signer.public_key() == private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    file_signature = file_signer.sign(_MESSAGE)
    ci_signature = ci_signer.sign(_MESSAGE)

    assert verify_ed25519(file_public_key, _MESSAGE, file_signature)
    assert verify_ed25519(ci_public_key, _MESSAGE, ci_signature)
    assert verify_ed25519(ci_public_key, _MESSAGE, file_signature) is False
    assert verify_ed25519(file_public_key, _MESSAGE, ci_signature) is False
