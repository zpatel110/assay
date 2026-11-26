"""Public byte-oriented signing protocol (LLD-01 §6.1)."""

from typing import Protocol


class Signer(Protocol):
    """Sign canonical bytes without exposing backend key material."""

    @property
    def key_id(self) -> str: ...

    def unlock(self) -> None: ...

    def public_key(self) -> bytes: ...

    def sign(self, canonical: bytes) -> bytes: ...


__all__ = ["Signer"]
