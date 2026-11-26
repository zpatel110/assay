from __future__ import annotations

from assay.audit.imports import derive_effective_attempt


def test_derive_effective_attempt_keeps_the_signed_attempt() -> None:
    assert derive_effective_attempt(4, 9) == 4


def test_derive_effective_attempt_is_one_more_than_the_held_count() -> None:
    assert derive_effective_attempt(None, 2) == 3
