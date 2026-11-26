"""JSON and YAML extractors producing LLD-02 ``ExtractedValue`` (LLD-05 §8)."""

from __future__ import annotations

import json
from collections.abc import Callable
from decimal import Decimal, InvalidOperation

from assay.contract.dod import decode_yaml_document
from assay.contract.primitives import DecimalLexeme, validate_decimal_text
from assay.errors import InputError
from assay.extractors.models import (
    ExtractRequest,
    ExtractResult,
    bounded_result,
    content_failure,
    freeze_extracted,
)


class _Malformed(ValueError):
    pass


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _Malformed("duplicate object key")
        result[key] = value
    return result


def _decimal(lexeme: str) -> DecimalLexeme:
    try:
        text = format(Decimal(lexeme), "f")
    except InvalidOperation:
        raise _Malformed("number is not a decimal") from None
    if text.startswith("-") and set(text[1:]) <= {"0", "."}:
        text = text[1:]
    try:
        return DecimalLexeme(text=validate_decimal_text(text))
    except ValueError:
        raise _Malformed("decimal is outside DecimalText") from None


def _constant(name: str) -> object:
    raise _Malformed(f"{name} is not JSON")


def _tuples(value: object) -> object:
    if isinstance(value, list):
        return tuple(_tuples(item) for item in value)
    if isinstance(value, dict):
        return {key: _tuples(item) for key, item in value.items()}
    return value


def _decode_text(content: bytes) -> str | None:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_json(text: str) -> object:
    """Parse JSON numbers from lexical text; raises ``ValueError`` when malformed."""
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object,
            parse_float=_decimal,
            parse_constant=_constant,
        )
    except (ValueError, RecursionError):
        raise _Malformed("not JSON") from None
    return freeze_extracted(_tuples(parsed))


def _parse_yaml(text: str) -> object:
    try:
        parsed = decode_yaml_document(text, parameter="evidence")
    except (InputError, RecursionError):
        raise _Malformed("not YAML") from None
    return freeze_extracted(_tuples(parsed))


def _extract(
    request: ExtractRequest,
    parse: Callable[[str], object],
    code: str,
) -> ExtractResult:
    size = len(request.content)
    text = _decode_text(request.content)
    if text is None:
        return content_failure("invalid_utf8", size)
    try:
        value = parse(text)
    except (ValueError, RecursionError):
        return content_failure(code, size)
    return bounded_result(value, request)  # type: ignore[arg-type]


class JsonExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/json",)

    def extract(self, request: ExtractRequest) -> ExtractResult:
        return _extract(request, parse_json, "malformed_json")


class YamlExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/yaml", "application/x-yaml", "text/yaml")

    def extract(self, request: ExtractRequest) -> ExtractResult:
        return _extract(request, _parse_yaml, "malformed_yaml")


__all__ = ["JsonExtractor", "YamlExtractor", "parse_json"]
