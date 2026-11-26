"""Unit tests for assay.telemetry operation records and assessment spans."""

from __future__ import annotations

import json
from collections.abc import Mapping

from assay.telemetry import assessment_span, format_operation_record

_SECRET = "ASSAY-SENTINEL-secret"


def _load_record(attributes: Mapping[str, object], message: str) -> dict[str, object]:
    rendered = format_operation_record(attributes, message=message)
    assert isinstance(rendered, str)
    assert rendered.endswith("\n")
    assert "\n" not in rendered[:-1]
    loaded = json.loads(rendered.strip())
    assert isinstance(loaded, dict)
    return loaded


def test_format_operation_record_is_one_json_object_plus_newline() -> None:
    attributes = {"operation": "assess", "status": "ok", "duration_ms": 12}
    loaded = _load_record(attributes, "operation complete")
    assert loaded == {**attributes, "message": "operation complete"}


def test_format_operation_record_round_trips_operation_status_and_duration() -> None:
    attributes: dict[str, object] = {
        "operation": "score_candidate",
        "status": "ok",
        "duration_ms": 48,
    }
    loaded = _load_record(attributes, "operation complete")
    assert loaded == {**attributes, "message": "operation complete"}


def test_secret_sentinel_kept_only_when_caller_supplies_it() -> None:
    plain = {
        "operation": "assess",
        "status": "ok",
        "duration_ms": 3,
    }
    loaded_plain = _load_record(plain, "operation complete")
    assert loaded_plain == {**plain, "message": "operation complete"}
    assert all(value != _SECRET for value in loaded_plain.values())

    supplied = {**plain, "api_key": _SECRET}
    loaded_supplied = _load_record(supplied, "operation complete")
    assert loaded_supplied == {**supplied, "message": "operation complete"}
    assert loaded_supplied["api_key"] == _SECRET


def test_operation_complete_does_not_invent_exception_field() -> None:
    attributes = {
        "operation": "assess",
        "status": "ok",
        "duration_ms": 9,
    }
    loaded = _load_record(attributes, "operation complete")
    assert loaded == {**attributes, "message": "operation complete"}
    assert "exception" not in loaded


def test_assessment_span_disabled_yields_none_without_raising() -> None:
    with assessment_span(enabled=False) as span:
        assert span is None


def test_assessment_span_called_twice_while_disabled_yields_none() -> None:
    with assessment_span(False) as first:
        assert first is None
    with assessment_span(False) as second:
        assert second is None
