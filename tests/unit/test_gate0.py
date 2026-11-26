from __future__ import annotations

from types import SimpleNamespace

import pytest

import assay.pipeline.gate0 as gate0_module
from assay.errors import IntegrityFailure
from assay.pipeline.gate0 import evaluate_guard, gate0_results, merge_extracted_evidence


def _criterion(criterion_id: str) -> SimpleNamespace:
    return SimpleNamespace(id=criterion_id, check="integrity", gating=True)


def _assessment_input(criterion_ids: tuple[str, ...]) -> SimpleNamespace:
    criteria = tuple(_criterion(criterion_id) for criterion_id in criterion_ids)
    return SimpleNamespace(dod=SimpleNamespace(criteria=criteria))


def _extracted(
    *,
    values: dict[str, object] | None = None,
    uses: dict[str, object] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(values=values or {}, uses=uses or {})


def _stage_prep(
    criterion_id: str,
    stage: str,
    *,
    extracted: SimpleNamespace | None = None,
    criterion_failures: tuple[object, ...] = (),
    assessment_fault: object | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        extracted=extracted or _extracted(),
        criterion_failures=criterion_failures,
        assessment_fault=assessment_fault,
    )


def _stage_context(
    criterion_id: str,
    stage: str,
    *,
    values: dict[str, object] | None = None,
    criterion_failures: tuple[object, ...] = (),
    assessment_fault: object | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        context=SimpleNamespace(values=values or {}, unavailable={}),
        criterion_failures=criterion_failures,
        assessment_fault=assessment_fault,
    )


def _criterion_failure(code: str, detail: str = "synthetic failure") -> SimpleNamespace:
    return SimpleNamespace(code=code, detail=detail)


def _assessment_fault(code: str) -> SimpleNamespace:
    return SimpleNamespace(
        code=code,
        gate=0,
        criterion_id="c1",
        dependency="dependency",
        retryable=code.startswith("dependency_"),
        safe_message=code,
    )


def _criterion_result(
    criterion_id: str,
    *,
    status: str,
    reason: str,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        check="integrity",
        gating=True,
        status=status,
        reason=reason,
        evidence=(),
        observed=None,
        expected=None,
        rubric=None,
        escalation_id=None,
    )


def _guard_result(
    criterion_id: str,
    status: str,
    *,
    result: SimpleNamespace | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        status=status,
        result=result,
        assessment_fault=None,
    )


def test_merge_extracted_evidence_rejects_duplicate_name() -> None:
    stage_a = _extracted(values={"shared": "a"}, uses={"shared": object()})
    stage_b = _extracted(values={"shared": "b"}, uses={"shared": object()})

    with pytest.raises(IntegrityFailure) as exc_info:
        merge_extracted_evidence(stage_a, stage_b)
    assert exc_info.value.code == "compiled_contract_invalid"


def test_gate0_results_one_result_per_criterion_in_dod_order() -> None:
    assessment = _assessment_input(("c1", "c2", "c3"))
    condition_false = _criterion_result(
        "c2",
        status="skipped",
        reason="condition_false",
    )
    stages = (
        _stage_prep("c1", "A"),
        _stage_context("c1", "A"),
        _guard_result("c1", "true"),
        _stage_prep("c1", "B"),
        _stage_context("c1", "B"),
        _stage_prep("c2", "A"),
        _stage_context("c2", "A"),
        _guard_result("c2", "false", result=condition_false),
        _stage_prep(
            "c3",
            "A",
            criterion_failures=(_criterion_failure("missing_evidence"),),
        ),
    )

    result = gate0_results(assessment, stages)

    assert [item.criterion_id for item in result.results] == ["c1", "c2", "c3"]
    assert len(result.results) == 3
    skipped = next(item for item in result.results if item.criterion_id == "c2")
    assert skipped.status == "skipped"
    assert skipped.reason == "condition_false"


def test_gate0_results_maps_first_fetch_content_fault_to_criterion_failure() -> None:
    assessment = _assessment_input(("c1",))
    stages = (
        _stage_prep(
            "c1",
            "A",
            criterion_failures=(_criterion_failure("malformed_evidence"),),
        ),
    )

    result = gate0_results(assessment, stages)

    only = result.results[0]
    assert only.criterion_id == "c1"
    assert only.status == "fail"
    assert only.reason == "malformed_evidence"


def test_gate0_results_treats_dependency_outage_as_assessment_fault() -> None:
    assessment = _assessment_input(("c1",))
    dependency_timeout = (
        _stage_prep(
            "c1",
            "A",
            assessment_fault=_assessment_fault("dependency_timeout"),
        ),
    )

    timeout_result = gate0_results(assessment, dependency_timeout)
    timeout_fault = getattr(timeout_result, "assessment_fault", None)

    assert timeout_fault is not None
    assert timeout_fault.code == "dependency_timeout"
    assert timeout_fault.retryable is True
    assert all(
        criterion.reason != "dependency_timeout" for criterion in timeout_result.results
    )

    dependency_auth = (
        _stage_prep(
            "c1",
            "A",
            assessment_fault=_assessment_fault("dependency_auth"),
        ),
    )
    auth_result = gate0_results(assessment, dependency_auth)
    auth_fault = getattr(auth_result, "assessment_fault", None)

    assert auth_fault is not None
    assert auth_fault.code == "dependency_auth"
    assert auth_fault.retryable is False
    assert all(
        criterion.reason != "dependency_auth" for criterion in auth_result.results
    )


def test_gate0_results_projects_guard_evaluation_error_result() -> None:
    assessment = _assessment_input(("c1",))
    evaluation_error_result = _criterion_result(
        "c1",
        status="fail",
        reason="evaluation_error",
    )
    stages = (
        SimpleNamespace(
            criterion_id="c1",
            status="evaluation_error",
            result=evaluation_error_result,
            assessment_fault=None,
        ),
    )

    result = gate0_results(assessment, stages)

    only = result.results[0]
    assert only.criterion_id == "c1"
    assert only.status == "fail"
    assert only.reason == "evaluation_error"


def test_blocked_guard_carries_content_reason() -> None:
    assessment = _assessment_input(("c1",))
    prepared = _stage_prep(
        "c1",
        "A",
        criterion_failures=(_criterion_failure("malformed_evidence"),),
    )
    context = _stage_context("c1", "A")
    compiled = SimpleNamespace(
        criterion=_criterion("c1"),
        guard=object(),
    )

    guard = evaluate_guard(assessment, compiled, prepared, context)

    assert guard.status == "blocked"
    assert guard.result is not None
    assert guard.result.status == "fail"
    assert guard.result.reason == "malformed_evidence"

    projected = gate0_results(assessment, (guard,))

    only = projected.results[0]
    assert only.status == "fail"
    assert only.reason == "malformed_evidence"


def test_evaluate_guard_reports_unsupported_compiled_artifact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbidden_cel_call(*_: object, **__: object) -> object:
        raise AssertionError("CEL must not run for unsupported artifacts")

    monkeypatch.setattr(gate0_module._RUNNER, "execute", _forbidden_cel_call)
    prepared = _stage_prep("c1", "A")
    context = _stage_context("c1", "A")
    compiled = SimpleNamespace(
        criterion=_criterion("c1"),
        guard=object(),
    )

    result = evaluate_guard(_assessment_input(("c1",)), compiled, prepared, context)

    assert result.status == "assessment_failure"
    assert result.assessment_fault is not None
    assert result.assessment_fault.code == "compiled_artifact_unsupported"
