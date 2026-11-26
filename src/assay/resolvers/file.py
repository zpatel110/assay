"""Workspace-contained file evidence resolver (LLD-05 §5, §6 File)."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

from assay.contract.entities import ArtifactProducer, SourceDecl
from assay.errors import DependencyFailure
from assay.resolvers.match import segments_match, source_matches
from assay.resolvers.models import (
    EvidenceRef,
    EvidenceResolveRequest,
    ResolvedEvidence,
    SafeErrorCode,
    resolver_failure,
)
from assay.resolvers.normalize import (
    ReferenceNormalizationError,
    file_relative_path,
    normalize_pattern,
)

_NAME = "file"
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _fault(cause: SafeErrorCode, *, retryable: bool = False) -> DependencyFailure:
    return resolver_failure(cause, scheme="file", resolver=_NAME, retryable=retryable)


class FileResolver:
    """Open one regular file whose resolved path stays inside the workspace."""

    @property
    def name(self) -> str:
        return _NAME

    @property
    def version(self) -> str:
        return "1"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("file",)

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool:
        return source_matches(ref, source.source)

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence:
        if request.ref.scheme != "file":
            raise _fault("source_mismatch")
        root = request.workspace_root.resolve(strict=True)
        lexical = root / file_relative_path(request.ref)
        try:
            resolved = lexical.resolve(strict=True)
        except (FileNotFoundError, NotADirectoryError):
            raise _fault("source_missing") from None
        except (RuntimeError, OSError):
            raise _fault("source_mismatch") from None
        if not resolved.is_relative_to(root) or resolved == root:
            raise _fault("source_mismatch")
        relative = resolved.relative_to(root).as_posix()
        if request.source is not None and not _pattern_matches(
            relative, request.source.source, root
        ):
            raise _fault("source_mismatch")
        try:
            before = os.stat(resolved, follow_symlinks=False)
        except FileNotFoundError:
            raise _fault("source_missing") from None
        if not stat.S_ISREG(before.st_mode):
            raise _fault("source_missing")
        try:
            descriptor = os.open(resolved, _OPEN_FLAGS)
        except FileNotFoundError:
            raise _fault("source_missing") from None
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise _fault("source_mismatch") from None
            raise _fault("source_unavailable") from None
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (
            before.st_dev,
            before.st_ino,
        ) or not stat.S_ISREG(opened.st_mode):
            os.close(descriptor)
            raise _fault("source_mismatch")
        return ResolvedEvidence(
            stream=os.fdopen(descriptor, "rb"),
            size=opened.st_size,
            media_type="application/octet-stream",
            producer=ArtifactProducer(kind="resolver", id=_NAME),
            produced_at=None,
            effective_url=None,
        )


def _pattern_matches(relative: str, pattern: str, root: Path) -> bool:
    try:
        normalized = normalize_pattern(pattern, root)
    except ReferenceNormalizationError:
        return False
    if normalized.scheme != "file":
        return False
    return segments_match(
        relative.split("/"), file_relative_path(normalized).split("/")
    )


__all__ = ["FileResolver"]
