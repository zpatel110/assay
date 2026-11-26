"""SARIF extractor (LLD-05 §8). JSON rules, then the documented projection."""

from __future__ import annotations

from collections.abc import Mapping

from assay.contract.primitives import ExtractedValue
from assay.extractors.json_yaml import parse_json
from assay.extractors.models import (
    ExtractRequest,
    ExtractResult,
    content_failure,
    extracted_jcs,
    freeze_extracted,
)


class _Bad(ValueError):
    pass


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _locations(value: object) -> tuple[str | None, ...]:
    if not isinstance(value, tuple):
        raise _Bad()
    found: list[str | None] = []
    for location in value:
        uri = None
        if isinstance(location, Mapping):
            physical = location.get("physicalLocation")
            if isinstance(physical, Mapping):
                artifact = physical.get("artifactLocation")
                if isinstance(artifact, Mapping):
                    uri = _text(artifact.get("uri"))
        found.append(uri)
    return tuple(found)


def _result(value: object) -> dict[str, object]:
    if not isinstance(value, Mapping):
        raise _Bad()
    message = value.get("message")
    text = message.get("text") if isinstance(message, Mapping) else None
    return {
        "rule_id": _text(value.get("ruleId")),
        "level": _text(value.get("level")),
        "message": _text(text),
        "locations": _locations(value.get("locations", ())),
    }


def _runs(value: object) -> list[dict[str, object]]:
    if not isinstance(value, Mapping) or not isinstance(value.get("runs"), tuple):
        raise _Bad()
    runs: list[dict[str, object]] = []
    for run in value["runs"]:
        if not isinstance(run, Mapping):
            raise _Bad()
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, Mapping) else None
        name = driver.get("name") if isinstance(driver, Mapping) else None
        results = run.get("results", ())
        if not isinstance(results, tuple):
            raise _Bad()
        runs.append(
            {
                "tool": _text(name),
                "results": [_result(item) for item in results],
            }
        )
    return runs


def _pack(runs: list[dict[str, object]], counts: list[int]) -> ExtractedValue:
    projected = []
    for run, count in zip(runs, counts, strict=True):
        projected.append(
            {"tool": run["tool"], "results": tuple(run["results"][:count])}  # type: ignore[index]
        )
    return freeze_extracted({"runs": tuple(projected)})


class SarifExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/sarif+json",)

    def extract(self, request: ExtractRequest) -> ExtractResult:
        size = len(request.content)
        try:
            text = request.content.decode("utf-8")
        except UnicodeDecodeError:
            return content_failure("invalid_utf8", size)
        try:
            runs = _runs(parse_json(text))
            counts = [0 for _ in runs]
            truncated = False
            for index, run in enumerate(runs):
                results = run["results"]
                assert isinstance(results, list)
                for _item in results:
                    counts[index] += 1
                    candidate = _pack(runs, counts)
                    if len(extracted_jcs(candidate)) > request.max_output_bytes:
                        counts[index] -= 1
                        truncated = True
                        break
                if truncated:
                    break
            value = _pack(runs, counts)
        except (ValueError, RecursionError):
            return content_failure("malformed_sarif", size)
        output = len(extracted_jcs(value))
        if output > request.max_output_bytes:
            return content_failure("evidence_too_large", size)
        return ExtractResult(value=value, output_bytes=output, truncated=truncated)


__all__ = ["SarifExtractor"]
