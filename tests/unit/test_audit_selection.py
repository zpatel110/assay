"""Failing tests for deterministic audit selection.

Release R1, task R1-49. The implementation module is not present yet.
"""

import hashlib

from assay.pipeline.audit_selection import (
    audit_seed,
    audit_u64,
    select_audit,
    selection_reason,
    selection_threshold,
)

_VERDICT_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
_STANDARD_HASH = "ab" * 32


def _expected_audit_seed(verdict_id: str, standard_hash: str) -> str:
    payload = verdict_id.encode("utf-8") + standard_hash.encode("utf-8") + b"audit-v1"
    return hashlib.sha256(payload).hexdigest()


def test_audit_seed_is_stable_lowercase_hex_of_verdict_hash_and_domain():
    expected = _expected_audit_seed(_VERDICT_ID, _STANDARD_HASH)
    first = audit_seed(_VERDICT_ID, _STANDARD_HASH)
    second = audit_seed(_VERDICT_ID, _STANDARD_HASH)

    assert first == second
    assert first == expected
    assert len(first) == 64
    assert first == first.lower()
    assert all(character in "0123456789abcdef" for character in first)


def test_audit_u64_returns_int_of_the_first_sixteen_hex_digits():
    seed = "0123456789abcdef" + ("f" * 48)

    assert audit_u64(seed) == int(seed[:16], 16)
    assert audit_u64(seed) == 0x0123456789ABCDEF


def test_selection_threshold_spans_the_full_u64_range_at_the_rate_endpoints():
    assert selection_threshold(10000) == 2**64
    assert selection_threshold(0) == 0


def test_select_audit_includes_the_maximum_u64_when_the_rate_is_complete():
    assert select_audit(u64=2**64 - 1, effective_rate=10000, floor_unmet=False) is True


def test_select_audit_excludes_a_positive_u64_when_the_rate_is_zero():
    assert select_audit(u64=1, effective_rate=0, floor_unmet=False) is False


def test_select_audit_includes_a_zero_rate_draw_when_the_floor_is_unmet():
    assert select_audit(u64=1, effective_rate=0, floor_unmet=True) is True


def test_selection_reason_reports_new_agent_first_n_before_other_reasons():
    assert (
        selection_reason(
            accepted_count_before=0,
            first_n=3,
            flagged=True,
            floor_unmet=True,
        )
        == "new_agent_first_n"
    )


def test_selection_reason_reports_flagged_after_the_first_n_window():
    assert (
        selection_reason(
            accepted_count_before=3,
            first_n=3,
            flagged=True,
            floor_unmet=False,
        )
        == "flagged"
    )


def test_selection_reason_reports_window_floor_when_the_floor_is_unmet():
    assert (
        selection_reason(
            accepted_count_before=3,
            first_n=3,
            flagged=False,
            floor_unmet=True,
        )
        == "window_floor"
    )


def test_selection_reason_reports_base_rate_otherwise():
    assert (
        selection_reason(
            accepted_count_before=3,
            first_n=3,
            flagged=False,
            floor_unmet=False,
        )
        == "base_rate"
    )
