"""Secure file-backed Ed25519 signer (LLD-03 §7)."""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assay.errors import RuntimeConfigurationFailure
from assay.signers import Signer
from assay.signing.ed25519 import (
    derive_key_id,
    parse_openssh_public_key,
    serialize_openssh_public_key,
)
from assay.signing.signer import self_check_signer

_PRIVATE_MODE: Final = 0o600
_PUBLIC_MODE: Final = 0o644
_DIRECTORY_MODE: Final = 0o700


class FileSigner:
    """An in-process Ed25519 signer loaded from one PKCS#8 file."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self._key_id = derive_key_id(self._public_key)

    @property
    def key_id(self) -> str:
        return self._key_id

    def unlock(self) -> None:
        """The unencrypted file backend has no interactive unlock step."""

    def public_key(self) -> bytes:
        return self._public_key

    def sign(self, canonical: bytes) -> bytes:
        if not isinstance(canonical, bytes):
            raise TypeError("signing input must be bytes")
        return self._private_key.sign(canonical)


def _signer_unavailable(error: BaseException) -> RuntimeConfigurationFailure:
    return RuntimeConfigurationFailure(
        "signer_unavailable",
        context={"backend": "file", "reason": "backend_load_failed"},
        cause=error,
    )


def _prepare_directory(key_dir: Path) -> None:
    try:
        key_dir.mkdir(parents=True, mode=_DIRECTORY_MODE, exist_ok=True)
        if not key_dir.is_dir():
            raise NotADirectoryError(key_dir)
        os.chmod(key_dir, _DIRECTORY_MODE)
    except OSError as error:
        raise _signer_unavailable(error) from None


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    temporary = path.parent / f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            mode,
        )
        os.fchmod(descriptor, mode)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        if path.exists():
            raise FileExistsError(path)
        os.rename(temporary, path)
        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_regular_file(path: Path) -> bytes:
    file_stat = path.lstat()
    if not stat.S_ISREG(file_stat.st_mode):
        raise OSError("key path is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    finally:
        os.close(descriptor)


def create_file_signer(key_dir: Path) -> Signer:
    """Generate and atomically persist one new file-backed signer."""

    _prepare_directory(key_dir)
    try:
        private_key = Ed25519PrivateKey.generate()
        signer = FileSigner(private_key)
        private_path = key_dir / f"ed25519-{signer.key_id}.key"
        public_path = key_dir / f"ed25519-{signer.key_id}.pub"
        private_bytes = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_bytes = serialize_openssh_public_key(signer.public_key()).encode("ascii")
        _atomic_write(private_path, private_bytes, _PRIVATE_MODE)
        try:
            _atomic_write(public_path, public_bytes, _PUBLIC_MODE)
        except BaseException:
            private_path.unlink(missing_ok=True)
            raise
        self_check_signer(signer)
        return signer
    except RuntimeConfigurationFailure:
        raise
    except (OSError, ValueError, TypeError) as error:
        raise _signer_unavailable(error) from None


def load_file_signer(key_dir: Path, *, key_id: str) -> Signer:
    """Load exactly the active timeline key; never scan for an alternative."""

    private_path = key_dir / f"ed25519-{key_id}.key"
    public_path = key_dir / f"ed25519-{key_id}.pub"
    try:
        private_mode = stat.S_IMODE(private_path.lstat().st_mode)
    except OSError as error:
        raise _signer_unavailable(error) from None
    if private_mode != _PRIVATE_MODE:
        raise RuntimeConfigurationFailure(
            "key_permissions",
            context={"key_id": key_id},
        )
    try:
        private_bytes = _read_regular_file(private_path)
        public_mode = stat.S_IMODE(public_path.lstat().st_mode)
        if public_mode != _PUBLIC_MODE:
            raise OSError("public key file mode is not 0644")
        public_bytes = _read_regular_file(public_path)
        loaded = serialization.load_pem_private_key(private_bytes, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise TypeError("private key is not Ed25519")
        signer = FileSigner(loaded)
        stored_public_key = parse_openssh_public_key(public_bytes.decode("ascii"))
        if signer.key_id != key_id or stored_public_key != signer.public_key():
            raise ValueError("private and public key material does not match")
        self_check_signer(signer, expected_key_id=key_id)
        return signer
    except RuntimeConfigurationFailure:
        raise
    except (OSError, UnicodeError, ValueError, TypeError) as error:
        raise _signer_unavailable(error) from None


def remove_file_key(key_dir: Path, *, key_id: str) -> None:
    """Delete one key pair the caller proved no event references."""

    try:
        for suffix in ("key", "pub"):
            (key_dir / f"ed25519-{key_id}.{suffix}").unlink(missing_ok=True)
    except OSError as error:
        raise _signer_unavailable(error) from None


def is_file_signer(value: object) -> bool:
    """Return whether ``value`` is the built-in file signer."""

    return isinstance(value, FileSigner)


__all__ = [
    "FileSigner",
    "create_file_signer",
    "is_file_signer",
    "load_file_signer",
    "remove_file_key",
]
