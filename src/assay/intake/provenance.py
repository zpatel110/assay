"""Retained OTLP span provenance for outcome intake (R1-52)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from assay.contract.entities import OutcomeProvenance
from assay.errors import ValidationFailed
from assay.extractors.json_yaml import parse_json
from assay.intake.redaction import redact
from assay.resolvers.models import safe_error
from assay.signing.canonical import canonicalize

_EVIDENCE_NAME = "provenance"


def _too_large(max_bytes: int) -> ValidationFailed:
    return ValidationFailed(
        "snapshot_too_large",
        context={"evidence_name": _EVIDENCE_NAME, "limit_bytes": max_bytes},
    )


def _array(value: object) -> Sequence[object] | None:
    if isinstance(value, tuple | list):
        return value
    return None


def _children(
    parent: object, key: str, *, required: bool = False
) -> Sequence[object] | None:
    if not isinstance(parent, Mapping):
        return None
    if key not in parent:
        return None if required else ()
    return _array(parent[key])


def _span_count(tree: object, trace_id: str | None) -> int | None:
    """Count spans in a valid OTLP JSON tree; ``None`` on any structural failure."""
    resource_spans = _children(tree, "resourceSpans", required=True)
    if resource_spans is None:
        return None
    count = 0
    for resource in resource_spans:
        scope_spans = _children(resource, "scopeSpans")
        if scope_spans is None:
            return None
        for scope in scope_spans:
            spans = _children(scope, "spans")
            if spans is None:
                return None
            for span in spans:
                if not isinstance(span, Mapping):
                    return None
                if trace_id is not None and span.get("traceId") != trace_id:
                    return None
                count += 1
    return count


def retain_spans(
    content: bytes,
    *,
    trace_id: str | None,
    patterns: Sequence[str],
    max_bytes: int,
) -> OutcomeProvenance:
    """Parse, redact, validate and hash retained OTLP JSON spans."""
    if len(content) > max_bytes:
        raise _too_large(max_bytes)
    try:
        parsed = parse_json(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return OutcomeProvenance(trace_id=trace_id, error=safe_error("malformed_otlp"))

    redacted = redact(parsed, patterns)  # type: ignore[arg-type]
    span_count = _span_count(redacted, trace_id)
    spans = OutcomeProvenance.model_construct(spans=redacted).model_dump(mode="json")[
        "spans"
    ]
    canonical = canonicalize(spans)
    if len(canonical) > max_bytes:
        raise _too_large(max_bytes)
    digest = hashlib.sha256(canonical).hexdigest()
    return OutcomeProvenance(
        trace_id=trace_id,
        sha256=digest,
        stored_sha256=digest,
        size=len(canonical),
        span_count=span_count,
        spans=spans,
        error=None if span_count is not None else safe_error("malformed_otlp"),
    )


def trace_id_without_valid_spans(provenance: OutcomeProvenance) -> bool:
    """True when a trace id was supplied but no valid span was retained."""
    if provenance.trace_id is None:
        return False
    return (
        provenance.spans is None
        or not provenance.span_count
        or provenance.error is not None
    )


__all__ = ["retain_spans", "trace_id_without_valid_spans"]
