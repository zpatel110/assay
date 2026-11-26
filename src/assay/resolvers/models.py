"""Evidence resolver contracts and the LLD-05 safe-error registry (LLD-05 §4, §11)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, BinaryIO, Final, Literal, Protocol, get_args

from pydantic import Field, PrivateAttr

from assay.contract.entities import (
    ArtifactProducer,
    EvidenceItem,
    SafeError,
    SourceDecl,
)
from assay.contract.primitives import ContractModel, UtcTimestamp
from assay.errors import DependencyFailure

if TYPE_CHECKING:
    from assay.config.models import AssayConfig

EVIDENCE_RESOLVE_TIMEOUT_MS: Final = 60_000

SafeErrorCode = Literal[
    "source_mismatch",
    "source_missing",
    "evidence_too_large",
    "malformed_archive",
    "malformed_json",
    "malformed_yaml",
    "malformed_xml",
    "malformed_sarif",
    "malformed_csv",
    "malformed_otlp",
    "invalid_utf8",
    "unsupported_media_type",
    "source_redirect",
    "source_private_address",
    "source_timeout",
    "source_auth",
    "source_unavailable",
    "credential_missing",
]
ContentErrorCode = Literal[
    "source_missing",
    "evidence_too_large",
    "malformed_archive",
    "malformed_json",
    "malformed_yaml",
    "malformed_xml",
    "malformed_sarif",
    "malformed_csv",
    "malformed_otlp",
    "invalid_utf8",
    "unsupported_media_type",
]

LLD05_SAFE_ERROR_SUMMARIES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "source_mismatch": "Evidence reference does not match its declared source.",
        "source_missing": "Evidence is absent at its reference.",
        "evidence_too_large": "Evidence exceeds the configured size limit.",
        "malformed_archive": (
            "Artifact archive does not hold exactly one acceptable evidence entry."
        ),
        "malformed_json": "Evidence is not valid JSON.",
        "malformed_yaml": "Evidence is not valid YAML.",
        "malformed_xml": "Evidence is not valid JUnit XML.",
        "malformed_sarif": "Evidence is not valid SARIF.",
        "malformed_csv": "Evidence is not valid CSV.",
        "malformed_otlp": "Retained provenance is not valid OTLP JSON.",
        "invalid_utf8": "Evidence is not valid UTF-8.",
        "unsupported_media_type": "Evidence media type has no extractor.",
        "source_redirect": (
            "Evidence source answered with a redirect, which is not followed."
        ),
        "source_private_address": (
            "Evidence source resolved to an address that is not authorized."
        ),
        "source_timeout": "Evidence source did not respond before the deadline.",
        "source_auth": "Evidence source refused the configured credential.",
        "source_unavailable": "Evidence source could not be reached.",
        "credential_missing": "A configured credential variable is not set.",
    }
)
_FIXED_RETRYABLE: Final[Mapping[str, bool]] = MappingProxyType(
    {
        code: code == "source_timeout"
        for code in get_args(SafeErrorCode)
        if code != "source_unavailable"
    }
)


def safe_error(code: SafeErrorCode, *, retryable: bool | None = None) -> SafeError:
    """Build the registry form of one LLD-05 code; only ``source_unavailable`` varies."""
    if code == "source_unavailable":
        resolved = bool(retryable)
    else:
        if retryable is not None and retryable != _FIXED_RETRYABLE[code]:
            raise ValueError("retryable is fixed for this code")
        resolved = _FIXED_RETRYABLE[code]
    return SafeError(
        code=code,
        message=LLD05_SAFE_ERROR_SUMMARIES[code],
        retryable=resolved,
    )


def resolver_failure(
    cause: SafeErrorCode,
    *,
    scheme: str,
    resolver: str,
    retryable: bool = False,
) -> DependencyFailure:
    """Return the LLD-01 fault a resolver raises for an acquisition/dependency cause."""
    variable = retryable if cause == "source_unavailable" else None
    return DependencyFailure(
        "dependency_failure",
        context={"cause": cause, "scheme": scheme, "resolver": resolver},
        retryable=safe_error(cause, retryable=variable).retryable,
    )


def failure_cause(error: DependencyFailure) -> SafeErrorCode | None:
    cause = error.detail.context.get("cause")
    if isinstance(cause, str) and cause in LLD05_SAFE_ERROR_SUMMARIES:
        return cause  # type: ignore[return-value]
    return None


class EvidenceRef(ContractModel):
    original: str
    normalized: str
    scheme: Literal["file", "https", "git", "gh-artifact"]


class EvidenceResolveRequest(ContractModel):
    ref: EvidenceRef
    source: SourceDecl | None
    declared_hosts: tuple[str, ...]
    workspace_root: Path
    max_bytes: int = Field(ge=1)
    timeout_ms: int = Field(default=EVIDENCE_RESOLVE_TIMEOUT_MS, ge=1)
    workspace_mode: Literal["persistent", "ephemeral"]


@dataclass(frozen=True, slots=True)
class ResolvedEvidence:
    stream: BinaryIO
    size: int | None
    media_type: str
    producer: ArtifactProducer
    produced_at: UtcTimestamp | None
    effective_url: str | None


class EvidenceContentError(ContractModel):
    code: ContentErrorCode
    size: int | None = Field(default=None, ge=0)

    def to_safe_error(self) -> SafeError:
        return safe_error(self.code)


class EvidencePolicy(ContractModel):
    undeclared: Literal["accept", "reject"]
    max_bytes: int = Field(ge=1)
    max_snapshot_bytes: int = Field(ge=1)
    provenance_max_bytes: int = Field(ge=1)
    inline_max_bytes: int = Field(ge=0)
    redaction_patterns: tuple[str, ...]
    workspace_mode: Literal["persistent", "ephemeral"]

    _configured_max_bytes: int | None = PrivateAttr(default=None)

    @classmethod
    def from_config(cls, config: AssayConfig) -> EvidencePolicy:
        policy = cls(
            undeclared=config.evidence.undeclared,
            max_bytes=config.evidence.max_extract_bytes,
            max_snapshot_bytes=config.evidence.max_snapshot_bytes,
            provenance_max_bytes=config.provenance.max_bytes,
            inline_max_bytes=config.store.inline_max_bytes,
            redaction_patterns=config.redaction.patterns,
            workspace_mode=config.workspace.mode,
        )
        policy._configured_max_bytes = config.evidence.max_extract_bytes
        return policy

    @property
    def configured_max_bytes(self) -> int | None:
        """``evidence.max_extract_bytes`` when built by :meth:`from_config`."""
        return self._configured_max_bytes


class IntakeEvidenceResult(ContractModel):
    item: EvidenceItem | None = None
    refusal: SafeError | None = None


class EvidenceResolver(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def schemes(self) -> tuple[str, ...]: ...

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool: ...

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence: ...


__all__ = [
    "EVIDENCE_RESOLVE_TIMEOUT_MS",
    "LLD05_SAFE_ERROR_SUMMARIES",
    "ContentErrorCode",
    "EvidenceContentError",
    "EvidencePolicy",
    "EvidenceRef",
    "EvidenceResolveRequest",
    "EvidenceResolver",
    "IntakeEvidenceResult",
    "ResolvedEvidence",
    "SafeErrorCode",
    "failure_cause",
    "resolver_failure",
    "safe_error",
]
