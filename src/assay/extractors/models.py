"""Extractor contracts and ``ExtractedValue`` canonical bytes (LLD-05 §4, §8)."""

from __future__ import annotations

from typing import Protocol

from pydantic import Field, TypeAdapter, ValidationError

from assay.contract.assertions import canonical_json_bytes
from assay.contract.primitives import ContractModel, ExtractedValue
from assay.resolvers.models import EvidenceContentError

_EXTRACTED: TypeAdapter[ExtractedValue] = TypeAdapter(ExtractedValue)


class ExtractRequest(ContractModel):
    media_type: str
    content: bytes
    max_output_bytes: int = Field(ge=1)


class ExtractResult(ContractModel):
    value: ExtractedValue | None
    output_bytes: int = Field(ge=0)
    truncated: bool = False
    error: EvidenceContentError | None = None


class Extractor(Protocol):
    @property
    def media_types(self) -> tuple[str, ...]: ...

    def extract(self, request: ExtractRequest) -> ExtractResult: ...


def media_type_key(media_type: str) -> str:
    """Strip parameters and lower-case a MIME type for extractor selection."""
    return media_type.split(";", 1)[0].strip().lower()


def freeze_extracted(value: object) -> ExtractedValue:
    """Validate a parsed tree as ``ExtractedValue``; raises ``ValueError`` outside it."""
    try:
        return _EXTRACTED.validate_python(value, strict=True)
    except ValidationError:
        raise ValueError("value is outside the ExtractedValue domain") from None


def extracted_jcs(value: ExtractedValue) -> bytes:
    """RFC 8785 bytes of a value, with decimals as their tagged node."""
    return canonical_json_bytes(_EXTRACTED.dump_python(value, mode="json"))


def content_failure(code: str, size: int) -> ExtractResult:
    return ExtractResult(
        value=None,
        output_bytes=0,
        error=EvidenceContentError.model_validate({"code": code, "size": size}),
    )


def bounded_result(value: ExtractedValue, request: ExtractRequest) -> ExtractResult:
    output = len(extracted_jcs(value))
    if output > request.max_output_bytes:
        return content_failure("evidence_too_large", len(request.content))
    return ExtractResult(value=value, output_bytes=output)


__all__ = [
    "ExtractRequest",
    "ExtractResult",
    "Extractor",
    "bounded_result",
    "content_failure",
    "extracted_jcs",
    "freeze_extracted",
    "media_type_key",
]
