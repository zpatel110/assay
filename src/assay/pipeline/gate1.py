"""Criterion context assembly and the Gate-1 deterministic gate (LLD-06 §4)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import ValidationError

from assay._internal.cel import CelExprCheckRunner, build_activation
from assay.contract.assertions import CheckResult, PortableCelArtifact
from assay.contract.entities import AssertionEnv, OutcomeView, TaskView
from assay.errors import (
    ERROR_REGISTRY,
    IntegrityFailure,
    InternalError,
    RuntimeConfigurationFailure,
)
from assay.pipeline.gate0 import (
    AssessmentFault,
    ContextResolution,
    CriterionResult,
    GateResult,
    merge_extracted_evidence,
)

_RUNNER_OUTCOMES: Mapping[str, tuple[Literal["pass", "fail"], str]] = {
    "pass": ("pass", "passed"),
    "fail": ("fail", "assertion_failed"),
    "evaluation_error": ("fail", "evaluation_error"),
}
_GATE0_TERMINAL = frozenset({"fail", "skipped"})
_RETRYABLE_FAULT_CODES = frozenset({"sandbox_infrastructure"})
_INTEGRITY_RESULT_CODE = "integrity_failure"


@dataclass(frozen=True, slots=True)
class CriterionExecutionContext:
    criterion_id: str
    evidence: Any
    context: Any


def assemble_criterion_context(
    compiled: Any,
    stage_a: Any,
    stage_a_context: Any,
    stage_b: Any,
    stage_b_context: Any,
) -> CriterionExecutionContext:
    """Join disjoint Stage-A and Stage-B evidence and context for one criterion."""

    evidence = merge_extracted_evidence(stage_a.extracted, stage_b.extracted)
    context_a = stage_a_context.context
    context_b = stage_b_context.context
    if set(context_a.values) & set(context_b.values):
        raise IntegrityFailure("compiled_contract_invalid")
    return CriterionExecutionContext(
        criterion_id=compiled.criterion.id,
        evidence=evidence,
        context=ContextResolution(
            values={**context_a.values, **context_b.values},
            unavailable={
                **getattr(context_a, "unavailable", {}),
                **getattr(context_b, "unavailable", {}),
            },
        ),
    )


def deterministic_result(
    criterion: Any,
    run: CheckResult,
    uses: tuple[Any, ...],
) -> CriterionResult:
    """Map one runner result to a criterion result with no other source."""

    status, reason = _RUNNER_OUTCOMES[run.status]
    return CriterionResult(
        criterion_id=criterion.id,
        check=criterion.check,
        gating=criterion.gating,
        status=status,
        reason=reason,
        evidence=uses,
        observed=run.observed,
        expected=run.expected,
    )


def gate1_deterministic(
    input: Any,
    contexts: tuple[Any, ...],
    gate0: Any,
) -> GateResult:
    """Run each deterministic criterion that Gate 0 passed, in DoD order."""

    gate0_by_id = _by_criterion_id(gate0.results)
    contexts_by_id = _by_criterion_id(contexts)
    compiled_by_id = {
        compiled.criterion.id: compiled for compiled in input.compilation.criteria
    }
    results: list[Any] = []
    for criterion in input.dod.criteria:
        prior = gate0_by_id.get(criterion.id)
        if prior is None:
            raise InternalError("internal_error")
        if prior.status in _GATE0_TERMINAL or criterion.check != "deterministic":
            results.append(prior)
            continue
        compiled = compiled_by_id.get(criterion.id)
        if compiled is None or compiled.assertion is None:
            raise IntegrityFailure("compiled_contract_invalid")
        context = contexts_by_id.get(criterion.id)
        if context is None:
            raise InternalError("internal_error")
        if not isinstance(compiled.assertion, PortableCelArtifact):
            unsupported = RuntimeConfigurationFailure("compiled_artifact_unsupported")
            return _faulted(unsupported.code, criterion.id, unsupported.detail.message)
        uses = _ordered_values(context.evidence.uses)
        try:
            run = _run_assertion(input, compiled.assertion, context)
        except (IntegrityFailure, RuntimeConfigurationFailure, InternalError) as error:
            if error.code == _INTEGRITY_RESULT_CODE:
                results.append(_integrity_result(criterion, uses))
                continue
            return _faulted(error.code, criterion.id, error.detail.message)
        results.append(deterministic_result(criterion, run, uses))
    return GateResult(gate=1, results=tuple(results))


def _integrity_result(criterion: Any, uses: tuple[Any, ...]) -> CriterionResult:
    return CriterionResult(
        criterion_id=criterion.id,
        check=criterion.check,
        gating=criterion.gating,
        status="fail",
        reason="integrity",
        evidence=uses,
    )


def _faulted(code: str, criterion_id: str, safe_message: str) -> GateResult:
    return GateResult(
        gate=1,
        results=(),
        assessment_fault=AssessmentFault(
            code=code,
            gate=1,
            criterion_id=criterion_id,
            dependency=None,
            retryable=code in _RETRYABLE_FAULT_CODES,
            safe_message=safe_message,
        ),
    )


def _activation_contract_invalid(task_id: Any, dod_version: Any) -> InternalError:
    safe_context = ERROR_REGISTRY["activation_contract_invalid"].safe_context
    context = {
        name: value
        for name, value in (("task_id", task_id), ("dod_version", dod_version))
        if safe_context[name].accepts(value)
    }
    return InternalError("activation_contract_invalid", context=context)


def _run_assertion(
    input: Any, artifact: PortableCelArtifact, context: Any
) -> CheckResult:
    task = input.task
    outcome = input.outcome
    try:
        environment = AssertionEnv(
            task=TaskView(
                task_id=task.task_id,
                task_type=task.task_type,
                work_type=task.work_type,
                budget=task.budget,
                registered_at=task.registered_at,
            ),
            outcome=OutcomeView(
                actuals=outcome.actuals,
                submitted_at=outcome.submitted_at,
                attempt=outcome.attempt,
                worker=outcome.worker,
            ),
            evidence=dict(context.evidence.values),
            context={
                name: record.value for name, record in context.context.values.items()
            },
        )
    except ValidationError:
        raise _activation_contract_invalid(task.task_id, input.dod.version) from None
    activation = build_activation(
        artifact, environment, tuple(input.compilation.evidence_aliases)
    )
    return CelExprCheckRunner().execute(
        artifact,
        activation,
        task_id=task.task_id,
        dod_version=input.dod.version,
    )


def _by_criterion_id(items: Iterable[Any]) -> dict[str, Any]:
    indexed: dict[str, Any] = {}
    for item in items:
        if item.criterion_id in indexed:
            raise InternalError("internal_error")
        indexed[item.criterion_id] = item
    return indexed


def _utf8_sorted(names: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(names, key=lambda name: name.encode("utf-8")))


def _ordered_values(mapping: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(mapping[name] for name in _utf8_sorted(mapping))


__all__ = [
    "CriterionExecutionContext",
    "assemble_criterion_context",
    "deterministic_result",
    "gate1_deterministic",
    "merge_extracted_evidence",
]
