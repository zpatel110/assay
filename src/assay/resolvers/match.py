"""Declared-source pattern matching, evaluated before any fetch (LLD-05 §5)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import cache
from pathlib import Path

from assay.resolvers.models import EvidenceRef
from assay.resolvers.normalize import (
    ReferenceNormalizationError,
    file_relative_path,
    normalize_pattern,
    parse_git,
    parse_github,
    parse_https,
)


@cache
def _wildcard(pattern: str) -> re.Pattern[str]:
    return re.compile(
        "".join(
            ".*" if part == "*" else re.escape(part)
            for part in re.split(r"(\*)", pattern)
        ),
        re.DOTALL,
    )


def _within(text: str, pattern: str) -> bool:
    return _wildcard(pattern).fullmatch(text) is not None


def segments_match(segments: Sequence[str], pattern: Sequence[str]) -> bool:
    """``*`` matches inside one segment; a ``**`` segment matches whole segments."""
    memo: dict[tuple[int, int], bool] = {}

    def match(i: int, j: int) -> bool:
        key = (i, j)
        if key not in memo:
            if j == len(pattern):
                result = i == len(segments)
            elif pattern[j] == "**":
                result = match(i, j + 1) or (i < len(segments) and match(i + 1, j))
            else:
                result = (
                    i < len(segments)
                    and _within(segments[i], pattern[j])
                    and match(i + 1, j + 1)
                )
            memo[key] = result
        return memo[key]

    return match(0, 0)


def source_matches(
    ref: EvidenceRef,
    pattern: str,
    workspace_root: Path | None = None,
) -> bool:
    """Full-string match of a normalized reference against one source pattern."""
    try:
        normalized = normalize_pattern(pattern, workspace_root)
    except ReferenceNormalizationError:
        return False
    if normalized.scheme != ref.scheme:
        return False
    if ref.scheme == "gh-artifact":
        try:
            artifact = parse_github(ref.normalized)
            expected_artifact = parse_github(normalized.normalized)
        except ReferenceNormalizationError:
            return False
        return artifact[:3] == expected_artifact[:3] and segments_match(
            artifact[3].split("/"), expected_artifact[3].split("/")
        )
    if ref.scheme == "git":
        try:
            object_id, path = parse_git(ref.normalized)
            expected_id, expected_path = parse_git(normalized.normalized)
        except ReferenceNormalizationError:
            return False
        return object_id == expected_id and segments_match(
            path.split("/"), expected_path.split("/")
        )
    if ref.scheme == "file":
        return segments_match(
            file_relative_path(ref).split("/"),
            file_relative_path(normalized).split("/"),
        )
    if ref.scheme != "https":
        return False
    actual = parse_https(ref.normalized)
    expected = parse_https(normalized.normalized)
    if actual.host_key != expected.host_key:
        return False
    if not segments_match(actual.path.split("/")[1:], expected.path.split("/")[1:]):
        return False
    if expected.query is None:
        if actual.query is not None:
            return False
    elif actual.query is None or len(actual.query) != len(expected.query):
        return False
    else:
        for (key, value), (key_pattern, value_pattern) in zip(
            actual.query, expected.query, strict=True
        ):
            if not _within(key, key_pattern):
                return False
            if (value is None) != (value_pattern is None):
                return False
            if value is not None and not _within(value, value_pattern or ""):
                return False
    return expected.fragment is None or actual.fragment == expected.fragment


__all__ = ["segments_match", "source_matches"]
