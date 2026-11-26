"""Scorecard report readings, layer counts, and checker grouping (R1-50)."""

from __future__ import annotations

import inspect
from types import SimpleNamespace

from assay.contract.entities import RateReading
from assay.contract.schema import CheckerReport
from assay.scorecard.reports import (
    acceptance_precision,
    audit_disagreement,
    clause_agreement,
    group_checker,
    layer_counts,
    post_acceptance_failure,
)

_STANDARD_HASH = "ab" * 32
_ROW_FIELDS = (
    "task_type",
    "standard_hash",
    "standard_ref",
    "standard_version",
    "accepted",
    "negative",
    "reviewed",
    "disagree",
    "leak_criterion",
    "gap",
    "evaluation_error",
    "injection",
    "reassessment",
    "reassessment_match",
    "agreement_match",
)


def _assert_empty(reading: RateReading) -> None:
    assert reading.n == 0
    assert reading.value is None
    assert reading.confidence_half_width is None
    assert reading.statistical_half_width is None
    assert reading.disagreement_penalty is None


def _row(**overrides: object) -> SimpleNamespace:
    fields: dict[str, object] = {
        "task_type": "task-a",
        "standard_hash": _STANDARD_HASH,
        "standard_ref": "std",
        "standard_version": "1",
        "accepted": False,
        "negative": False,
        "reviewed": False,
        "disagree": False,
        "leak_criterion": None,
        "gap": False,
        "evaluation_error": False,
        "injection": False,
        "reassessment": False,
        "reassessment_match": None,
        "agreement_match": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _row_values(row: SimpleNamespace) -> tuple[object, ...]:
    return tuple(getattr(row, name) for name in _ROW_FIELDS)


def test_acceptance_precision_half_sample() -> None:
    reading = acceptance_precision(2, 1)

    assert isinstance(reading, RateReading)
    assert reading.value == 5000
    assert reading.n == 2
    assert reading.disagreement_penalty == 0
    assert reading.statistical_half_width is not None
    assert reading.confidence_half_width == reading.statistical_half_width


def test_acceptance_precision_empty_sample_has_null_components() -> None:
    reading = acceptance_precision(0, 0)

    assert isinstance(reading, RateReading)
    _assert_empty(reading)


def test_post_acceptance_failure_uses_failed_count() -> None:
    parameters = tuple(inspect.signature(post_acceptance_failure).parameters)
    reading = post_acceptance_failure(2, 1)

    assert parameters == ("accepted", "failed")
    assert isinstance(reading, RateReading)
    assert reading.value == 5000
    assert reading.n == 2


def test_audit_disagreement_quarter_sample() -> None:
    reading = audit_disagreement(4, 1)

    assert isinstance(reading, RateReading)
    assert reading.value == 2500
    assert reading.n == 4


def test_layer_counts_checks_and_non_gating() -> None:
    criteria = [
        SimpleNamespace(check="deterministic", gating=True),
        SimpleNamespace(check="deterministic", gating=True),
        SimpleNamespace(check="rubric", gating=True),
        SimpleNamespace(check="human", gating=False),
    ]

    counts = layer_counts(criteria)

    assert counts.deterministic == 2
    assert counts.rubric == 1
    assert counts.human == 1
    assert counts.non_gating == 1
    assert counts.total == 4


def test_clause_agreement_exact_match_basis_points() -> None:
    result = clause_agreement({"a": 1, "b": 2}, {"a": 1, "b": 0})

    assert result.agreement == 5000
    assert dict(result.per_clause) == {"a": 10000, "b": 0}


def test_group_checker_splits_task_types_without_mutating_input() -> None:
    task_a = _row(task_type="task-a", accepted=True, negative=True)
    task_b = _row(task_type="task-b")
    rows = [task_a, task_b]
    before = (_row_values(task_a), _row_values(task_b))

    report = group_checker(rows)

    assert isinstance(report, CheckerReport)
    assert [id(row) for row in rows] == [id(task_a), id(task_b)]
    assert (_row_values(task_a), _row_values(task_b)) == before
    assert len(report.groups) == 2
    groups = {group.task_type: group for group in report.groups}
    assert set(groups) == {"task-a", "task-b"}
    for group in groups.values():
        assert group.standard.hash == _STANDARD_HASH
        assert group.standard.ref == "std"
        assert group.standard.version == "1"

    accepted_negative = groups["task-a"]
    assert accepted_negative.acceptance_precision.value == 0
    assert accepted_negative.acceptance_precision.n == 1
    assert accepted_negative.readback_leaks == 0
    _assert_empty(accepted_negative.rubric_human_agreement)
