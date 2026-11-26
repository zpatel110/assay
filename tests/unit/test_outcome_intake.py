from __future__ import annotations

import hashlib
import importlib
import io
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from assay.contract.entities import ArtifactProducer
from assay.resolvers.models import EvidenceContentError
from assay.signing.canonical import canonicalize


def _shared_fetch_module() -> Any:
    return importlib.import_module("assay.intake.shared_fetch")


def _key(module: Any, *, kind: str = "immutable") -> Any:
    return module.SharedFetchKey(
        source_identity="a" * 64,
        kind=kind,
        material_token="b" * 64,
    )


def _content_failure_entry(module: Any, key: Any) -> Any:
    return module.SharedFetchEntry(
        key=key,
        status="content_failure",
        raw_sha256=None,
        size=None,
        media_type="application/json",
        producer=None,
        produced_at=None,
        produced_at_source=None,
        immutable_content=None,
        mutable_snapshot=None,
        snapshot_sha256=None,
        content_error=EvidenceContentError(code="malformed_json"),
    )


class _OwnedContentSpy:
    def __init__(self, spool_path: Path, data: bytes) -> None:
        self.size = len(data)
        self._bytes = bytearray(data)
        self._spool_path = spool_path
        self._spool_path.write_bytes(data)
        self.zeroized = False

    @contextmanager
    def open(self) -> Any:
        yield io.BytesIO(bytes(self._bytes))

    def zeroize_and_close(self) -> None:
        for idx in range(len(self._bytes)):
            self._bytes[idx] = 0
        if self._spool_path.exists():
            self._spool_path.unlink()
        self.zeroized = True

    @property
    def bytes_after_close(self) -> bytes:
        return bytes(self._bytes)


def test_shared_fetch_key_preimages_and_vectors() -> None:
    module = _shared_fetch_module()
    source_expected = hashlib.sha256(
        module.SOURCE_IDENTITY_PREIMAGE
        + canonicalize(
            {
                "resolver": "https",
                "resolver_version": "1",
                "scheme": "https",
                "declaration": None,
                "undeclared_policy": "accept",
                "workspace_mode": "persistent",
            }
        )
    ).hexdigest()
    assert (
        module.source_identity(
            resolver="https",
            resolver_version="1",
            scheme="https",
            declaration=None,
            undeclared_policy="accept",
            workspace_mode="persistent",
        )
        == source_expected
    )

    immutable_expected = hashlib.sha256(
        module.IMMUTABLE_TOKEN_PREIMAGE
        + b"inline:0123"
        + b"\x00"
        + bytes.fromhex("11" * 32)
    ).hexdigest()
    assert module.immutable_token("inline:0123", "11" * 32) == immutable_expected

    snapshot_expected = hashlib.sha256(
        module.SNAPSHOT_TOKEN_PREIMAGE
        + bytes.fromhex("22" * 32)
        + b"\x00"
        + b"evidence"
        + b"\x00"
        + bytes.fromhex("33" * 32)
    ).hexdigest()
    assert module.snapshot_token("22" * 32, "evidence", "33" * 32) == snapshot_expected


def test_shared_fetch_single_flight_per_key() -> None:
    module = _shared_fetch_module()
    fetch = module.SharedFetch()
    key = _key(module)
    gate = threading.Barrier(2)
    calls = 0

    def loader() -> Any:
        nonlocal calls
        calls += 1
        time.sleep(0.05)
        return _content_failure_entry(module, key)

    results: list[Any] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            gate.wait(timeout=1.0)
            results.append(fetch.get_or_load(key, loader))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    left = threading.Thread(target=worker)
    right = threading.Thread(target=worker)
    left.start()
    right.start()
    left.join(timeout=2.0)
    right.join(timeout=2.0)
    assert errors == []
    assert len(results) == 2
    assert results[0] is results[1]
    assert calls == 1
    assert fetch.get(key) is results[0]


def test_shared_fetch_reuses_deterministic_content_failure() -> None:
    module = _shared_fetch_module()
    fetch = module.SharedFetch()
    key = _key(module)
    calls = 0

    def loader() -> Any:
        nonlocal calls
        calls += 1
        return _content_failure_entry(module, key)

    first = fetch.get_or_load(key, loader)
    second = fetch.get_or_load(key, loader)
    assert calls == 1
    assert first is second
    assert first.status == "content_failure"
    assert first.content_error is not None
    assert first.content_error.code == "malformed_json"


def test_shared_fetch_close_is_idempotent_and_rejects_new_get_or_load() -> None:
    module = _shared_fetch_module()
    fetch = module.SharedFetch()
    key = _key(module)
    fetch.get_or_load(key, lambda: _content_failure_entry(module, key))
    assert fetch.closed is False

    fetch.close()
    fetch.close()
    assert fetch.closed is True

    with pytest.raises(Exception) as raised:
        fetch.get_or_load(key, lambda: _content_failure_entry(module, key))
    assert getattr(raised.value, "code", None) == "shared_fetch_closed"


def test_shared_fetch_close_zeroizes_and_removes_spool_content(tmp_path: Path) -> None:
    module = _shared_fetch_module()
    fetch = module.SharedFetch()
    key = _key(module)
    secret = b"token=super-secret"
    content = _OwnedContentSpy(tmp_path / "cache.bin", secret)

    entry = module.SharedFetchEntry(
        key=key,
        status="resolved",
        raw_sha256=hashlib.sha256(secret).hexdigest(),
        size=len(secret),
        media_type="application/octet-stream",
        producer=ArtifactProducer(kind="resolver", id="unit"),
        produced_at=None,
        produced_at_source=None,
        immutable_content=content,
        mutable_snapshot=None,
        snapshot_sha256=None,
        content_error=None,
    )
    fetch.get_or_load(key, lambda: entry)
    assert (tmp_path / "cache.bin").exists()

    fetch.close()

    assert content.zeroized is True
    assert content.bytes_after_close == b"\x00" * len(secret)
    assert not (tmp_path / "cache.bin").exists()
