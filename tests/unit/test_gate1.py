from __future__ import annotations

from types import SimpleNamespace

import pytest
from assay.pipeline.gate1 import assemble_criterion_context, deterministic_result

from assay.contract.assertions import CheckResult
from assay.errors import IntegrityFailure


def _criterion(criterion_id: str) -> SimpleNamespace:
    return SimpleNamespace(id=criterion_id, check="deterministic", gating=True)


def _use(name: str) -> SimpleNamespace:
    return SimpleNamespace(name=name, failures=(), source_drift="not_checked")


def _stage_preparation(
    criterion_id: str,
    stage: str,
    *,
    values: dict[str, object],
    uses: dict[str, object],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        extracted=SimpleNamespace(values=values, uses=uses),
        criterion_failures=(),
        assessment_fault=None,
    )


def _stage_context(
    criterion_id: str,
    stage: str,
    values: dict[str, object],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        context=SimpleNamespace(values=values, unavailable={}),
        criterion_failures=(),
        assessment_fault=None,
    )


@pytest.mark.parametrize(
    ("status", "expected_status", "expected_reason", "observed", "expected"),
    [
        ("pass", "pass", "passed", None, None),
        ("fail", "fail", "assertion_failed", "0", "true"),
        ("evaluation_error", "fail", "evaluation_error", None, "0"),
    ],
)
def test_deterministic_result_maps_runner_status_and_preserves_values(
    status: str,
    expected_status: str,
    expected_reason: str,
    observed: object,
    expected: object,
) -> None:
    criterion = _criterion("c1")
    run = CheckResult(
        status=status,  # type: ignore[arg-type]
        reason="runner_reason",
        observed=observed,
        expected=expected,
    )
    uses = (_use("left_item"), _use("right_item"))

    result = deterministic_result(criterion, run, uses)

    assert result.criterion_id == "c1"
    assert result.check == "deterministic"
    assert result.gating is True
    assert result.status == expected_status
    assert result.reason == expected_reason
    assert result.observed == observed
    assert result.expected == expected
    assert result.evidence == uses


def test_assemble_criterion_context_unions_stage_a_and_stage_b_values() -> None:
    compiled = SimpleNamespace(criterion=_criterion("c_union"))
    stage_a = _stage_preparation(
        "c_union",
        "A",
        values={"left_item": 1},
        uses={"left_item": _use("left_item")},
    )
    stage_b = _stage_preparation(
        "c_union",
        "B",
        values={"right_item": 2},
        uses={"right_item": _use("right_item")},
    )
    stage_a_context = _stage_context(
        "c_union",
        "A",
        {"stage_a_value": SimpleNamespace(value="a")},
    )
    stage_b_context = _stage_context(
        "c_union",
        "B",
        {"stage_b_value": SimpleNamespace(value="b")},
    )

    assembled = assemble_criterion_context(
        compiled,
        stage_a,
        stage_a_context,
        stage_b,
        stage_b_context,
    )

    assert assembled.criterion_id == "c_union"
    assert assembled.evidence.values == {"left_item": 1, "right_item": 2}
    assert tuple(assembled.evidence.uses) == ("left_item", "right_item")
    assert assembled.context.values == {
        "stage_a_value": SimpleNamespace(value="a"),
        "stage_b_value": SimpleNamespace(value="b"),
    }


def test_assemble_criterion_context_rejects_duplicate_evidence_names() -> None:
    compiled = SimpleNamespace(criterion=_criterion("c_duplicate"))
    stage_a = _stage_preparation(
        "c_duplicate",
        "A",
        values={"shared_item": 1},
        uses={"shared_item": _use("shared_item")},
    )
    stage_b = _stage_preparation(
        "c_duplicate",
        "B",
        values={"shared_item": 2},
        uses={"shared_item": _use("shared_item")},
    )
    stage_a_context = _stage_context("c_duplicate", "A", {})
    stage_b_context = _stage_context("c_duplicate", "B", {})

    with pytest.raises(IntegrityFailure) as raised:
        assemble_criterion_context(
            compiled,
            stage_a,
            stage_a_context,
            stage_b,
            stage_b_context,
        )

    assert raised.value.code == "compiled_contract_invalid"
