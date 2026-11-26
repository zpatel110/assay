import hashlib

import pytest

from assay.errors import ValidationFailed
from assay.intake.provenance import retain_spans, trace_id_without_valid_spans
from assay.signing.canonical import canonicalize

DOCUMENT = (
    b'{"resourceSpans":[{"scopeSpans":[{"spans":'
    b'[{"traceId":"ab","name":"secret-token-value"}]}]}]}'
)
PATTERNS = ("secret-token-value",)
MAX_BYTES = 1_000_000


def _stored_sha256(spans: object) -> tuple[str, bytes]:
    canonical = canonicalize(spans)
    if isinstance(canonical, str):
        canonical = canonical.encode()
    return hashlib.sha256(canonical).hexdigest(), canonical


def test_matching_trace_redacts_secret_and_records_canonical_provenance() -> None:
    provenance = retain_spans(
        DOCUMENT,
        trace_id="ab",
        patterns=PATTERNS,
        max_bytes=MAX_BYTES,
    )
    spans = provenance.model_dump(mode="json")["spans"]
    stored_sha256, canonical = _stored_sha256(spans)
    spans_text = canonical.decode()

    assert provenance.error is None
    assert provenance.span_count == 1
    assert provenance.sha256 == stored_sha256
    assert provenance.size == len(canonical)
    assert "secret-token-value" not in spans_text
    assert "[REDACTED]" in spans_text
    assert provenance.trace_id == "ab"
    assert trace_id_without_valid_spans(provenance) is False


def test_mismatched_trace_id_is_malformed_otlp_with_stored_spans() -> None:
    provenance = retain_spans(
        DOCUMENT,
        trace_id="cd",
        patterns=PATTERNS,
        max_bytes=MAX_BYTES,
    )

    assert provenance.error.code == "malformed_otlp"
    assert provenance.span_count is None
    assert provenance.spans is not None
    assert provenance.sha256 is not None


def test_non_json_content_is_malformed_otlp_without_stored_spans() -> None:
    provenance = retain_spans(
        b"not-json",
        trace_id="ab",
        patterns=(),
        max_bytes=MAX_BYTES,
    )

    assert provenance.error.code == "malformed_otlp"
    assert provenance.spans is None
    assert provenance.sha256 is None
    assert provenance.size is None
    assert provenance.span_count is None
    assert provenance.trace_id == "ab"


def test_content_longer_than_max_bytes_raises_snapshot_too_large() -> None:
    content = b"0123456789"
    with pytest.raises(ValidationFailed) as caught:
        retain_spans(
            content,
            trace_id="ab",
            patterns=(),
            max_bytes=len(content) - 1,
        )
    error = caught.value
    assert error.code == "snapshot_too_large"


def test_empty_resource_spans_has_trace_id_without_valid_spans() -> None:
    provenance = retain_spans(
        b'{"resourceSpans":[]}',
        trace_id="ab",
        patterns=(),
        max_bytes=MAX_BYTES,
    )

    assert provenance.span_count == 0
    assert provenance.error is None
    assert trace_id_without_valid_spans(provenance) is True


def test_absent_trace_id_is_not_trace_id_without_valid_spans() -> None:
    provenance = retain_spans(
        DOCUMENT,
        trace_id=None,
        patterns=PATTERNS,
        max_bytes=MAX_BYTES,
    )

    assert trace_id_without_valid_spans(provenance) is False


def test_span_after_empty_resource_counts_and_object_resource_spans_are_malformed() -> (
    None
):
    counted = retain_spans(
        b'{"resourceSpans":[{},{"scopeSpans":[{"spans":[{"traceId":"ab"}]}]}]}',
        trace_id="ab",
        patterns=(),
        max_bytes=MAX_BYTES,
    )

    assert counted.error is None
    assert counted.span_count == 1

    malformed = retain_spans(
        b'{"resourceSpans":{}}',
        trace_id="ab",
        patterns=(),
        max_bytes=MAX_BYTES,
    )

    assert malformed.error.code == "malformed_otlp"
    assert malformed.span_count is None
