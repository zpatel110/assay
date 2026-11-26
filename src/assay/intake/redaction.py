"""Redaction of parsed evidence values before storage (LLD-05 §9)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from functools import cache
from typing import Final

from assay.contract.primitives import DecimalLexeme, ExtractedValue
from assay.extractors.models import freeze_extracted

REDACTION_TEXT: Final = "[REDACTED]"


@cache
def _compiled(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern) for pattern in patterns)


def _rewrite(value: object, patterns: tuple[re.Pattern[str], ...]) -> object:
    if isinstance(value, str):
        for pattern in patterns:
            value = pattern.sub(REDACTION_TEXT, value)
        return value
    if (
        isinstance(value, DecimalLexeme)
        or value is None
        or isinstance(value, bool | int)
    ):
        return value
    if isinstance(value, Mapping):
        return {key: _rewrite(item, patterns) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_rewrite(item, patterns) for item in value)
    raise TypeError("value is outside the ExtractedValue domain")


def redact(value: ExtractedValue, patterns: Sequence[str]) -> ExtractedValue:
    """Replace every pattern match in every ``str`` leaf, in list order.

    Object keys, decimals, integers, booleans and nulls are unchanged.
    """
    return freeze_extracted(_rewrite(value, _compiled(tuple(patterns))))


__all__ = ["REDACTION_TEXT", "redact"]
