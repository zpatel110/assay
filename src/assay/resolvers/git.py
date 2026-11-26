"""Local immutable git-blob evidence resolver (LLD-05 §6 Git)."""

from __future__ import annotations

import io
import os
import re
import select
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

from assay.contract.entities import ArtifactProducer, SourceDecl
from assay.errors import DependencyFailure
from assay.resolvers.match import source_matches
from assay.resolvers.models import (
    EvidenceRef,
    EvidenceResolveRequest,
    ResolvedEvidence,
    SafeErrorCode,
    resolver_failure,
)
from assay.resolvers.normalize import parse_git

_NAME = "git"
_COMMITTER = re.compile(r"^(?P<epoch>\d+) (?P<offset>[+-]\d{4})$")


def _fault(cause: SafeErrorCode, *, retryable: bool = False) -> DependencyFailure:
    return resolver_failure(cause, scheme="git", resolver=_NAME, retryable=retryable)


def _git_executable() -> str | None:
    return shutil.which("git")


class GitResolver:
    """Read one blob and its committer time from the workspace repository."""

    @property
    def name(self) -> str:
        return _NAME

    @property
    def version(self) -> str:
        return "1"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("git",)

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool:
        return source_matches(ref, source.source)

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence:
        if request.ref.scheme != "git":
            raise _fault("source_mismatch")
        try:
            object_id, path = parse_git(request.ref.normalized)
        except ValueError:
            raise _fault("source_mismatch") from None
        root = request.workspace_root.resolve(strict=True)
        started = time.monotonic()
        blob = _git(
            root,
            ["cat-file", "blob", f"{object_id}:{path}"],
            _remaining(request, started),
            limit=request.max_bytes + 1,
        )
        if blob.returncode != 0:
            raise _blob_fault(blob.stderr)
        produced_at = _committer_time(
            _git(
                root,
                ["cat-file", "commit", object_id],
                _remaining(request, started),
                limit=None,
            )
        )
        return ResolvedEvidence(
            stream=io.BytesIO(blob.stdout),
            size=None if len(blob.stdout) > request.max_bytes else len(blob.stdout),
            media_type="application/octet-stream",
            producer=ArtifactProducer(kind="git", id=object_id),
            produced_at=produced_at,
            effective_url=None,
        )


class _GitResult:
    def __init__(self, returncode: int, stdout: bytes, stderr: bytes) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _remaining(request: EvidenceResolveRequest, started: float) -> float:
    left = request.timeout_ms / 1000 - (time.monotonic() - started)
    if left <= 0:
        raise _fault("source_timeout")
    return left


def _git(
    root: Path, args: list[str], timeout: float, *, limit: int | None
) -> _GitResult:
    executable = _git_executable()
    if executable is None:
        raise _fault("source_unavailable")
    try:
        process = subprocess.Popen(
            [executable, "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={},
            shell=False,
        )
    except OSError:
        raise _fault("source_unavailable") from None
    stdout_pipe = process.stdout
    stderr_pipe = process.stderr
    if stdout_pipe is None or stderr_pipe is None:
        process.kill()
        raise _fault("source_unavailable")
    started = time.monotonic()
    try:
        if limit is None:
            stdout, stderr = process.communicate(timeout=timeout)
            return _GitResult(process.returncode, stdout, stderr)
        stdout = _read_bounded(stdout_pipe, limit, timeout)
        if len(stdout) == limit:
            process.kill()
            _wait(process, started, timeout)
            return _GitResult(0, stdout, b"")
        stderr = _read_bounded(stderr_pipe, 1_048_576, _left(started, timeout))
        returncode = _wait(process, started, timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise _fault("source_timeout") from None
    return _GitResult(returncode, stdout, stderr)


def _left(started: float, timeout: float) -> float:
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise subprocess.TimeoutExpired("git", timeout)
    return remaining


def _wait(process: subprocess.Popen[bytes], started: float, timeout: float) -> int:
    return process.wait(timeout=_left(started, timeout))


def _read_bounded(stream: IO[bytes], limit: int, timeout: float) -> bytes:
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout
    while total < limit:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired("git", timeout)
        ready, _, _ = select.select([stream], [], [], left)
        if not ready:
            raise subprocess.TimeoutExpired("git", timeout)
        chunk = os.read(stream.fileno(), min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _blob_fault(stderr: bytes) -> DependencyFailure:
    text = stderr.decode("utf-8", "replace").lower()
    missing = (
        "does not exist",
        "not a valid object",
        "bad object",
        "exists on disk, but not in",
    )
    if any(phrase in text for phrase in missing):
        return _fault("source_missing")
    return _fault("source_unavailable")


def _committer_time(result: _GitResult) -> datetime:
    if result.returncode != 0:
        raise _fault("source_unavailable")
    header = result.stdout.split(b"\n\n", 1)[0].decode("utf-8", "replace")
    lines = [line for line in header.split("\n") if line.startswith("committer ")]
    if len(lines) != 1:
        raise _fault("source_unavailable")
    matched = _COMMITTER.fullmatch(" ".join(lines[0].split(" ")[-2:]))
    if matched is None:
        raise _fault("source_unavailable")
    try:
        return datetime.fromtimestamp(int(matched.group("epoch")), UTC)
    except (OverflowError, OSError, ValueError):
        raise _fault("source_unavailable") from None


__all__ = ["GitResolver"]
