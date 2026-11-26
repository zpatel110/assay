from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from types import SimpleNamespace
from typing import Any

import pytest

import assay.pipeline.gate1 as gate1_module
from assay._internal.cel import (
    CelExprCheckRunner,
    build_activation,
    build_type_environment,
)
from assay.contract.entities import (
    Actuals,
    AssertionEnv,
    Budget,
    EvidenceAlias,
    OutcomeView,
    TaskView,
    WorkerIdentity,
)
from assay.errors import IntegrityFailure, InternalError, RuntimeConfigurationFailure
from assay.pipeline.gate1 import assemble_criterion_context, gate1_deterministic


def _criterion(criterion_id: str) -> SimpleNamespace:
    return SimpleNamespace(id=criterion_id, check="deterministic", gating=True)


def _compiled_criterion(
    criterion_id: str,
    artifact: object,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion=_criterion(criterion_id),
        assertion=artifact,
        guard=None,
    )


def _task() -> SimpleNamespace:
    return SimpleNamespace(
        task_id="acme#42",
        task_type="billing",
        work_type="delivery",
        budget=Budget(),
        registered_at="2026-11-15T08:00:00Z",
    )


def _outcome() -> SimpleNamespace:
    return SimpleNamespace(
        actuals=Actuals(),
        submitted_at="2026-11-15T09:00:00Z",
        attempt=1,
        worker=WorkerIdentity(agent_id="agent-1"),
    )


def _assessment_input(
    criteria: tuple[SimpleNamespace, ...],
    compiled_criteria: tuple[SimpleNamespace, ...],
    aliases: tuple[EvidenceAlias, ...],
) -> SimpleNamespace:
    return SimpleNamespace(
        dod=SimpleNamespace(criteria=criteria, version=1),
        compilation=SimpleNamespace(
            criteria=compiled_criteria,
            evidence_aliases=aliases,
        ),
        task=_task(),
        outcome=_outcome(),
    )


def _criterion_context(
    criterion_id: str,
    evidence_values: dict[str, Any],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        evidence=SimpleNamespace(
            values=evidence_values,
            uses={
                name: SimpleNamespace(
                    name=name,
                    failures=(),
                    source_drift="not_checked",
                )
                for name in evidence_values
            },
        ),
        context=SimpleNamespace(values={}, unavailable={}),
    )


def _stage_preparation(
    criterion_id: str,
    stage: str,
    *,
    values: dict[str, Any],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        extracted=SimpleNamespace(
            values=values,
            uses={
                name: SimpleNamespace(
                    name=name, failures=(), source_drift="not_checked"
                )
                for name in values
            },
        ),
        criterion_failures=(),
        assessment_fault=None,
    )


def _stage_context(
    criterion_id: str,
    stage: str,
    values: dict[str, Any],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        context=SimpleNamespace(values=values, unavailable={}),
        criterion_failures=(),
        assessment_fault=None,
    )


def _gate0_result(
    criterion: SimpleNamespace,
    *,
    status: str,
    reason: str,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion.id,
        check=criterion.check,
        gating=criterion.gating,
        status=status,
        reason=reason,
        evidence=(),
        observed=None,
        expected=None,
        rubric=None,
        escalation_id=None,
    )


def _compile_assertion(
    expression: str,
    aliases: tuple[EvidenceAlias, ...],
) -> object:
    type_environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=tuple(alias.alias for alias in aliases),
        context_identifiers=(),
    )
    return CelExprCheckRunner().compile(expression, type_environment)


def _assertion_env(evidence: dict[str, Any]) -> AssertionEnv:
    return AssertionEnv(
        task=TaskView(
            task_id="acme#42",
            task_type="billing",
            work_type="delivery",
            budget=Budget(),
            registered_at="2026-11-15T08:00:00Z",
        ),
        outcome=OutcomeView(
            actuals=Actuals(),
            submitted_at="2026-11-15T09:00:00Z",
            attempt=1,
            worker=WorkerIdentity(agent_id="agent-1"),
        ),
        evidence=evidence,
        context={},
    )


def _jsonable(value: Any) -> Any:
    if is_dataclass(value):
        return _jsonable(asdict(value))
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return _jsonable(model_dump(mode="json", by_alias=True))
    if isinstance(value, SimpleNamespace):
        return {key: _jsonable(item) for key, item in vars(value).items()}
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def test_gate1_deterministic_copies_gate0_failures_and_skips_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criteria = (_criterion("c_fail"), _criterion("c_skip"), _criterion("c_pass"))
    compiled_criteria = tuple(
        _compiled_criterion(criterion.id, artifact) for criterion in criteria
    )
    assessment = _assessment_input(criteria, compiled_criteria, aliases)
    contexts = (
        _criterion_context("c_fail", {"left_item": 1, "right_item": 2}),
        _criterion_context("c_skip", {"left_item": 1, "right_item": 2}),
        _criterion_context("c_pass", {"left_item": 1, "right_item": 2}),
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(
            _gate0_result(criteria[0], status="fail", reason="missing_evidence"),
            _gate0_result(criteria[1], status="skipped", reason="condition_false"),
            _gate0_result(criteria[2], status="pass", reason="passed"),
        ),
    )
    real_execute = CelExprCheckRunner.execute
    execute_count = 0

    def _counted_execute(self: CelExprCheckRunner, *args: Any, **kwargs: Any) -> Any:
        nonlocal execute_count
        execute_count += 1
        return real_execute(self, *args, **kwargs)

    monkeypatch.setattr(CelExprCheckRunner, "execute", _counted_execute)

    gate1 = gate1_deterministic(assessment, contexts, gate0)

    assert tuple(result.criterion_id for result in gate1.results) == (
        "c_fail",
        "c_skip",
        "c_pass",
    )
    assert gate1.results[0].status == "fail"
    assert gate1.results[0].reason == "missing_evidence"
    assert gate1.results[1].status == "skipped"
    assert gate1.results[1].reason == "condition_false"
    assert gate1.results[2].status == "pass"
    assert gate1.results[2].reason == "passed"
    assert execute_count == 1


def test_gate1_deterministic_assertion_failed_matches_direct_runner_output() -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_assertion_failed")
    compiled_criteria = (_compiled_criterion(criterion.id, artifact),)
    assessment = _assessment_input((criterion,), compiled_criteria, aliases)
    context = _criterion_context(
        "c_assertion_failed",
        {"left_item": 1, "right_item": 3},
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )
    direct_activation = build_activation(
        artifact,
        _assertion_env({"left_item": 1, "right_item": 3}),
        aliases,
    )
    direct_run = CelExprCheckRunner().execute(
        artifact,
        direct_activation,
        task_id="acme#42",
        dod_version=1,
    )

    gate1 = gate1_deterministic(assessment, (context,), gate0)
    result = gate1.results[0]

    assert direct_run.status == "fail"
    assert result.status == "fail"
    assert result.reason == "assertion_failed"
    assert result.observed == direct_run.observed
    assert result.expected == direct_run.expected


def test_gate1_deterministic_maps_missing_field_to_evaluation_error() -> None:
    aliases = (EvidenceAlias(original="left_item", alias="left"),)
    artifact = _compile_assertion("left.missing == 1", aliases)
    criterion = _criterion("c_eval_error")
    compiled_criteria = (_compiled_criterion(criterion.id, artifact),)
    assessment = _assessment_input((criterion,), compiled_criteria, aliases)
    context = _criterion_context("c_eval_error", {"left_item": 1})
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    gate1 = gate1_deterministic(assessment, (context,), gate0)
    result = gate1.results[0]

    assert result.status == "fail"
    assert result.reason == "evaluation_error"


def test_gate1_deterministic_is_stable_and_does_not_merge_stage_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_stable")
    compiled_criteria = (_compiled_criterion(criterion.id, artifact),)
    assessment = _assessment_input((criterion,), compiled_criteria, aliases)
    context = _criterion_context("c_stable", {"left_item": 1, "right_item": 2})
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    def _forbidden_merge(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            "gate1_deterministic must not call merge_extracted_evidence"
        )

    monkeypatch.setattr(gate1_module, "merge_extracted_evidence", _forbidden_merge)

    first = gate1_deterministic(assessment, (context,), gate0)
    second = gate1_deterministic(assessment, (context,), gate0)

    assert json.dumps(_jsonable(first), sort_keys=True) == json.dumps(
        _jsonable(second),
        sort_keys=True,
    )


def test_gate1_deterministic_accepts_assembled_stage_context_and_matches_direct_runner_output() -> (
    None
):
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_joined")
    compiled = _compiled_criterion(criterion.id, artifact)
    assessment = _assessment_input((criterion,), (compiled,), aliases)
    stage_a = _stage_preparation("c_joined", "A", values={"left_item": 1})
    stage_b = _stage_preparation("c_joined", "B", values={"right_item": 2})
    assembled = assemble_criterion_context(
        compiled,
        stage_a,
        _stage_context("c_joined", "A", {}),
        stage_b,
        _stage_context("c_joined", "B", {}),
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    direct_activation = build_activation(
        artifact, _assertion_env(assembled.evidence.values), aliases
    )
    direct_run = CelExprCheckRunner().execute(
        artifact,
        direct_activation,
        task_id="acme#42",
        dod_version=1,
    )
    gate1 = gate1_deterministic(assessment, (assembled,), gate0)
    result = gate1.results[0]

    assert direct_run.status == "pass"
    assert result.status == "pass"
    assert result.observed == direct_run.observed
    assert result.expected == direct_run.expected


def test_gate1_deterministic_unsupported_object_artifact_returns_non_retryable_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    criterion = _criterion("c_unsupported_object")
    assessment = _assessment_input(
        (criterion,),
        (_compiled_criterion(criterion.id, object()),),
        aliases,
    )
    context = _criterion_context(
        "c_unsupported_object", {"left_item": 1, "right_item": 2}
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    def _must_not_execute(self: CelExprCheckRunner, *args: Any, **kwargs: Any) -> Any:
        pytest.fail(
            "CelExprCheckRunner.execute must not be called for unsupported artifacts"
        )

    monkeypatch.setattr(CelExprCheckRunner, "execute", _must_not_execute)

    gate1 = gate1_deterministic(assessment, (context,), gate0)

    assert gate1.assessment_fault is not None
    assert gate1.assessment_fault.code == "compiled_artifact_unsupported"
    assert gate1.assessment_fault.retryable is False
    assert gate1.results == ()


def test_gate1_deterministic_integrity_failure_maps_to_integrity_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_integrity")
    assessment = _assessment_input(
        (criterion,), (_compiled_criterion(criterion.id, artifact),), aliases
    )
    context = _criterion_context("c_integrity", {"left_item": 1, "right_item": 2})
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    def _raise_integrity(self: CelExprCheckRunner, *args: Any, **kwargs: Any) -> Any:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "activation_sequence", "seq": 1},
        )

    monkeypatch.setattr(CelExprCheckRunner, "execute", _raise_integrity)

    gate1 = gate1_deterministic(assessment, (context,), gate0)

    assert gate1.results != ()
    assert gate1.results[0].status == "fail"
    assert gate1.results[0].reason == "integrity"


def test_gate1_deterministic_runtime_configuration_failure_sets_assessment_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_runner_fault")
    assessment = _assessment_input(
        (criterion,), (_compiled_criterion(criterion.id, artifact),), aliases
    )
    context = _criterion_context("c_runner_fault", {"left_item": 1, "right_item": 2})
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    def _raise_runtime_configuration(
        self: CelExprCheckRunner,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        raise RuntimeConfigurationFailure(
            "compiled_artifact_unsupported",
            context={
                "task_id": "acme#42",
                "dod_version": 1,
                "artifact_digest": artifact.artifact_digest,
                "runner": "cel_expr_check_runner",
            },
        )

    monkeypatch.setattr(CelExprCheckRunner, "execute", _raise_runtime_configuration)

    gate1 = gate1_deterministic(assessment, (context,), gate0)

    assert gate1.assessment_fault is not None
    assert gate1.assessment_fault.code == "compiled_artifact_unsupported"
    assert gate1.assessment_fault.retryable is False
    assert gate1.results == ()


def test_gate1_deterministic_activation_contract_failure_sets_assessment_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aliases = (
        EvidenceAlias(original="left_item", alias="left"),
        EvidenceAlias(original="right_item", alias="right"),
    )
    artifact = _compile_assertion("left == 1 && right == 2", aliases)
    criterion = _criterion("c_activation_fault")
    assessment = _assessment_input(
        (criterion,), (_compiled_criterion(criterion.id, artifact),), aliases
    )
    context = _criterion_context(
        "c_activation_fault", {"left_item": 1, "right_item": 2}
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(_gate0_result(criterion, status="pass", reason="passed"),),
    )

    def _raise_activation_contract(*args: Any, **kwargs: Any) -> Any:
        raise InternalError(
            "activation_contract_invalid",
            context={"task_id": "acme#42", "dod_version": 1},
        )

    monkeypatch.setattr(gate1_module, "build_activation", _raise_activation_contract)

    gate1 = gate1_deterministic(assessment, (context,), gate0)

    assert gate1.assessment_fault is not None
    assert gate1.assessment_fault.code == "activation_contract_invalid"
    assert gate1.results == ()
