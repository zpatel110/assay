"""Operation records and optional OpenTelemetry assessment spans."""

from __future__ import annotations

import importlib
import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

__all__ = ["assessment_span", "format_operation_record"]

_SPAN_NAME = "assay.assessment"


def format_operation_record(attributes: Mapping[str, object], *, message: str) -> str:
    """Render the caller's attributes plus ``message`` as one JSON line."""
    record: dict[str, object] = dict(attributes)
    record["message"] = message
    rendered = json.dumps(
        record,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return rendered + "\n"


@contextmanager
def assessment_span(enabled: bool) -> Iterator[Any]:
    """Yield an ``assay.assessment`` span, or ``None`` when disabled or unavailable."""
    if not enabled:
        yield None
        return
    try:
        trace = importlib.import_module("opentelemetry.trace")
    except ImportError:
        yield None
        return
    span = trace.get_tracer(__name__).start_span(
        _SPAN_NAME,
        record_exception=False,
        set_status_on_exception=False,
    )
    try:
        yield span
    finally:
        span.end()
