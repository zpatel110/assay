"""CSV extractor (LLD-05 §8)."""

from __future__ import annotations

import csv
import io
import threading

from assay.contract.primitives import ExtractedValue
from assay.extractors.models import (
    ExtractRequest,
    ExtractResult,
    content_failure,
    extracted_jcs,
    freeze_extracted,
)

_CSV_LIMIT = threading.Lock()


def _rows(text: str) -> tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]:
    with _CSV_LIMIT:
        previous = csv.field_size_limit()
        csv.field_size_limit(max(len(text), 1))
        try:
            reader = csv.reader(io.StringIO(text, newline=""))
            table = list(reader)
        except csv.Error:
            raise ValueError("csv") from None
        finally:
            csv.field_size_limit(previous)
    if not table:
        raise ValueError("header")
    headers = tuple(table[0])
    if not headers or any(header == "" for header in headers):
        raise ValueError("header")
    if len(set(headers)) != len(headers):
        raise ValueError("header")
    rows: list[tuple[str, ...]] = []
    for row in table[1:]:
        if len(row) != len(headers):
            raise ValueError("row")
        rows.append(tuple(row))
    return headers, tuple(rows)


def _pack(
    headers: tuple[str, ...],
    rows: tuple[tuple[str, ...], ...],
    kept: int,
    truncated: bool,
) -> ExtractedValue:
    return freeze_extracted(
        {
            "headers": headers,
            "rows": rows[:kept],
            "row_count": len(rows),
            "truncated": truncated,
        }
    )


class CsvExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("text/csv",)

    def extract(self, request: ExtractRequest) -> ExtractResult:
        size = len(request.content)
        try:
            text = request.content.decode("utf-8")
        except UnicodeDecodeError:
            return content_failure("invalid_utf8", size)
        try:
            headers, rows = _rows(text)
            kept = 0
            truncated = False
            for index in range(len(rows) + 1):
                candidate = _pack(headers, rows, index, index < len(rows))
                if len(extracted_jcs(candidate)) > request.max_output_bytes:
                    if index == 0:
                        return content_failure("evidence_too_large", size)
                    truncated = True
                    break
                kept = index
            value = _pack(headers, rows, kept, truncated)
        except ValueError:
            return content_failure("malformed_csv", size)
        output = len(extracted_jcs(value))
        if output > request.max_output_bytes:
            return content_failure("evidence_too_large", size)
        return ExtractResult(value=value, output_bytes=output, truncated=truncated)


__all__ = ["CsvExtractor"]
