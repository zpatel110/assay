"""JUnit XML extractor (LLD-05 §8)."""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from xml.parsers import expat

from assay.contract.primitives import (
    DecimalLexeme,
    ExtractedValue,
    validate_decimal_text,
)
from assay.extractors.models import (
    ExtractRequest,
    ExtractResult,
    content_failure,
    extracted_jcs,
    freeze_extracted,
)

_MAX = (1 << 53) - 1
_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_STATUS = {"failure", "error", "skipped"}


class _BadXml(ValueError):
    pass


def _lexeme(text: str) -> int | DecimalLexeme:
    if _INTEGER.fullmatch(text):
        value = int(text)
        if abs(value) > _MAX:
            raise _BadXml()
        return value
    if _NUMBER.fullmatch(text) is None:
        raise _BadXml()
    try:
        rendered = format(Decimal(text), "f")
    except InvalidOperation:
        raise _BadXml() from None
    if rendered.startswith("-") and set(rendered[1:]) <= {"0", "."}:
        rendered = rendered[1:]
    try:
        return DecimalLexeme(text=validate_decimal_text(rendered))
    except ValueError:
        raise _BadXml() from None


class _Document:
    def __init__(self) -> None:
        self._stack: list[str] = []
        self._case: dict[str, object] | None = None
        self.cases: list[dict[str, object]] = []
        self.time: int | DecimalLexeme | None = None
        self._root = True

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "testcase":
            self._case = {
                "name": attrs.get("name"),
                "classname": attrs.get("classname"),
                "time": _lexeme(attrs["time"]) if "time" in attrs else None,
                "status": "passed",
            }
        elif (
            name in _STATUS
            and self._case is not None
            and self._case["status"] == "passed"
        ):
            self._case["status"] = name
        elif self._root and name in {"testsuites", "testsuite"} and "time" in attrs:
            self.time = _lexeme(attrs["time"])
        self._root = False
        self._stack.append(name)

    def end(self, name: str) -> None:
        if self._stack:
            self._stack.pop()
        if name == "testcase" and self._case is not None:
            self.cases.append(self._case)
            self._case = None

    def reject(self, *_args: object) -> None:
        raise _BadXml()

    def reject_external(self, *_args: object) -> int:
        raise _BadXml()


def _parse(content: bytes) -> _Document:
    if expat.version_info < (2, 4, 1):
        raise _BadXml()
    document = _Document()
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartElementHandler = document.start
    parser.EndElementHandler = document.end
    parser.StartDoctypeDeclHandler = document.reject
    parser.EntityDeclHandler = document.reject
    parser.ExternalEntityRefHandler = document.reject_external
    try:
        parser.Parse(content, True)
    except (expat.ExpatError, _BadXml, UnicodeError):
        raise _BadXml() from None
    return document


def _pack(document: _Document, cases: list[dict[str, object]]) -> ExtractedValue:
    failures = sum(case["status"] == "failure" for case in document.cases)
    errors = sum(case["status"] == "error" for case in document.cases)
    skipped = sum(case["status"] == "skipped" for case in document.cases)
    return freeze_extracted(
        {
            "tests": len(document.cases),
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
            "time": document.time,
            "cases": tuple(cases),
        }
    )


class JUnitExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/junit+xml",)

    def extract(self, request: ExtractRequest) -> ExtractResult:
        try:
            document = _parse(request.content)
            kept: list[dict[str, object]] = []
            truncated = False
            for case in document.cases:
                candidate = _pack(document, [*kept, case])
                if len(extracted_jcs(candidate)) > request.max_output_bytes:
                    truncated = True
                    break
                kept.append(case)
            value = _pack(document, kept)
        except (ValueError, _BadXml):
            return content_failure("malformed_xml", len(request.content))
        output = len(extracted_jcs(value))
        if output > request.max_output_bytes:
            return content_failure("evidence_too_large", len(request.content))
        return ExtractResult(value=value, output_bytes=output, truncated=truncated)


__all__ = ["JUnitExtractor"]
