"""Plain-text extractor (LLD-05 §8)."""

from __future__ import annotations

from assay.extractors.models import (
    ExtractRequest,
    ExtractResult,
    bounded_result,
    content_failure,
    freeze_extracted,
)


class TextExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("text/plain",)

    def extract(self, request: ExtractRequest) -> ExtractResult:
        try:
            text = request.content.decode("utf-8")
        except UnicodeDecodeError:
            return content_failure("invalid_utf8", len(request.content))
        value = freeze_extracted({"text": text, "line_count": len(text.splitlines())})
        return bounded_result(value, request)


__all__ = ["TextExtractor"]
