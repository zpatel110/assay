"""Two-stage guard orchestration and the Gate-0 projection (LLD-06 §4–§6)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, is_dataclass, replace
from typing import Any, Literal, Protocol

from pydantic import ValidationError

from assay._internal.cel import CelExprCheckRunner, build_activation
from assay.contract.assertions import CheckResult, PortableCelArtifact
from assay.contract.entities import AssertionEnv, OutcomeView, TaskView
from assay.contract.primitives import EvidenceStateOrderError, compare_evidence_state
from assay.errors import (
    IntegrityFailure,
    InternalError,
    RuntimeConfigurationFailure,
)

Stage = Literal["A", "B"]
GuardStatus = Literal[
    "unguarded", "true", "false", "blocked", "evaluation_error", "assessment_failure"
]

_RETRYABLE_FAULT_CODES: frozenset[str] = frozenset(
    {
        "dependency_timeout",
        "dependency_dns",
        "dependency_tls",
        "dependency_service",
        "judge_unreachable",
        "sandbox_infrastructure",
    }
)
_REASON_PRECEDENCE: tuple[str, ...] = (
    "missing_evidence",
    "source_mismatch",
    "evidence_too_large",
    "malformed_evidence",
    "integrity",
    "evidence_time",
    "evidence_state",
    "provenance_missing",
    "provenance_invalid",
)
_PROCEEDS_TO_STAGE_B = frozenset({"true", "unguarded"})
_GUARD_RESULT_STATUSES = frozenset({"false", "blocked", "evaluation_error"})
_FIXED_TRANSPORT_FAULTS: Mapping[str, str] = {
    "source_timeout": "dependency_timeout",
    "source_auth": "dependency_auth",
    "source_redirect": "dependency_redirect",
}
_CAUSE_TRANSPORT_FAULTS: Mapping[str, str] = {
    "dns": "dependency_dns",
    "tls": "dependency_tls",
}
_CONTENT_REASONS: Mapping[str, str] = {
    "source_missing": "missing_evidence",
    "source_mismatch": "source_mismatch",
    "evidence_too_large": "evidence_too_large",
    **dict.fromkeys(
        (
            "malformed_json",
            "malformed_yaml",
            "malformed_xml",
            "malformed_sarif",
            "malformed_csv",
            "malformed_otlp",
            "malformed_archive",
            "invalid_utf8",
            "unsupported_media_type",
        ),
        "malformed_evidence",
    ),
}
_COMMITTED_BEFORE_ACCEPTANCE = "committed_before_acceptance"
_DEPENDENCY_FAULT_MESSAGE = "An evidence dependency could not be used."
_RUNNER = CelExprCheckRunner()


@dataclass(frozen=True, slots=True)
class ExtractedEvidence:
    values: Mapping[str, Any]
    uses: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ContextResolution:
    values: Mapping[str, Any]
    unavailable: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AssessmentFault:
    code: str
    gate: int | None
    criterion_id: str | None
    dependency: str | None
    retryable: bool
    safe_message: str


@dataclass(frozen=True, slots=True)
class CriterionFailure:
    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class StageEvidenceRequest:
    criterion_id: str
    stage: Stage
    evidence_names: tuple[str, ...]
    assessment: Any
    shared_fetch: Any


@dataclass(frozen=True, slots=True)
class StagePreparationResult:
    criterion_id: str
    stage: Stage
    extracted: Any
    criterion_failures: tuple[Any, ...] = ()
    assessment_fault: Any = None
    invoked: bool = True


@dataclass(frozen=True, slots=True)
class StageContextRequest:
    criterion_id: str
    stage: Stage
    context_order: tuple[str, ...]
    evidence: Any
    assessment: Any
    shared_fetch: Any
    prior_context: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class StageContextResult:
    criterion_id: str
    stage: Stage
    context: Any
    criterion_failures: tuple[Any, ...] = ()
    assessment_fault: Any = None


@dataclass(frozen=True, slots=True)
class CriterionResult:
    criterion_id: str
    check: str
    gating: bool
    status: Literal["pass", "fail", "skipped", "informational", "open"]
    reason: str
    evidence: tuple[Any, ...] = ()
    observed: Any = None
    expected: Any = None
    rubric: Any = None
    escalation_id: str | None = None


@dataclass(frozen=True, slots=True)
class GuardEvaluationResult:
    criterion_id: str
    status: GuardStatus
    result: Any = None
    assessment_fault: Any = None


@dataclass(frozen=True, slots=True)
class GateResult:
    gate: Literal[0, 1, 2, 3]
    results: tuple[Any, ...]
    warnings: tuple[Any, ...] = ()
    assessment_fault: Any = None


class StageEvidencePort(Protocol):
    def prepare(self, request: StageEvidenceRequest) -> Any: ...


class StageContextPort(Protocol):
    def resolve(self, request: StageContextRequest) -> Any: ...


def prepare_stage_a(
    input: Any,
    compiled: Any,
    shared_fetch: Any,
    port: StageEvidencePort,
) -> Any:
    """Prepare the persisted Stage-A evidence names with one port call."""

    request = StageEvidenceRequest(
        criterion_id=compiled.criterion.id,
        stage="A",
        evidence_names=tuple(compiled.guard_dependencies.stage_a_evidence),
        assessment=input,
        shared_fetch=shared_fetch,
    )
    return _classify_preparation(
        input, request.criterion_id, request.evidence_names, port.prepare(request)
    )


def resolve_stage_a_context(
    input: Any,
    compiled: Any,
    prepared: Any,
    shared_fetch: Any,
    port: StageContextPort,
) -> Any:
    """Resolve Stage-A context unless the order is empty or Stage A failed."""

    criterion_id = compiled.criterion.id
    order = tuple(compiled.guard_dependencies.stage_a_context_order)
    if (
        not order
        or prepared.assessment_fault is not None
        or prepared.criterion_failures
    ):
        return StageContextResult(
            criterion_id=criterion_id,
            stage="A",
            context=ContextResolution(values={}, unavailable={}),
            criterion_failures=tuple(prepared.criterion_failures),
            assessment_fault=prepared.assessment_fault,
        )
    request = StageContextRequest(
        criterion_id=criterion_id,
        stage="A",
        context_order=order,
        evidence=prepared.extracted,
        assessment=input,
        shared_fetch=shared_fetch,
    )
    return port.resolve(request)


def evaluate_guard(
    input: Any,
    compiled: Any,
    prepared: Any,
    context: Any,
) -> GuardEvaluationResult:
    """Decide guard applicability from the persisted plan and Stage-A bindings."""

    criterion = compiled.criterion
    fault = (
        prepared.assessment_fault
        if prepared.assessment_fault is not None
        else context.assessment_fault
    )
    if fault is not None:
        return GuardEvaluationResult(
            criterion_id=criterion.id,
            status="assessment_failure",
            assessment_fault=fault,
        )
    guard = compiled.guard
    if guard is None:
        return GuardEvaluationResult(criterion_id=criterion.id, status="unguarded")
    failures = (
        *tuple(prepared.criterion_failures),
        *tuple(context.criterion_failures),
    )
    if failures:
        return GuardEvaluationResult(
            criterion_id=criterion.id,
            status="blocked",
            result=_synthesized(
                criterion,
                status="fail",
                reason=_first_by_precedence(failures).code,
                evidence=_failed_stage_uses((prepared, context)),
            ),
        )
    if not isinstance(guard, PortableCelArtifact):
        unsupported = RuntimeConfigurationFailure("compiled_artifact_unsupported")
        return GuardEvaluationResult(
            criterion_id=criterion.id,
            status="assessment_failure",
            assessment_fault=_fault(
                unsupported.code, criterion.id, unsupported.detail.message
            ),
        )
    uses = _ordered_values(prepared.extracted.uses)
    try:
        outcome = _run_guard(input, guard, prepared, context)
    except (IntegrityFailure, RuntimeConfigurationFailure, InternalError) as error:
        return GuardEvaluationResult(
            criterion_id=criterion.id,
            status="assessment_failure",
            assessment_fault=_fault(error.code, criterion.id, error.detail.message),
        )
    if outcome.status == "pass":
        return GuardEvaluationResult(criterion_id=criterion.id, status="true")
    if outcome.status == "fail":
        return GuardEvaluationResult(
            criterion_id=criterion.id,
            status="false",
            result=_synthesized(
                criterion,
                status="skipped",
                reason="condition_false",
                evidence=uses,
            ),
        )
    return _guard_evaluation_error(criterion, uses)


def prepare_stage_b(
    input: Any,
    compiled: Any,
    stage_a: Any,
    guard: Any,
    shared_fetch: Any,
    port: StageEvidencePort,
) -> Any:
    """Prepare the persisted Stage-B names only for a true or unguarded guard."""

    criterion_id = compiled.criterion.id
    if guard.status not in _PROCEEDS_TO_STAGE_B:
        return StagePreparationResult(
            criterion_id=criterion_id,
            stage="B",
            extracted=ExtractedEvidence(values={}, uses={}),
            invoked=False,
        )
    request = StageEvidenceRequest(
        criterion_id=criterion_id,
        stage="B",
        evidence_names=tuple(compiled.guard_dependencies.stage_b_evidence),
        assessment=input,
        shared_fetch=shared_fetch,
    )
    return _classify_preparation(
        input, criterion_id, request.evidence_names, port.prepare(request)
    )


def merge_extracted_evidence(stage_a: Any, stage_b: Any) -> ExtractedEvidence:
    """Union disjoint Stage-A and Stage-B extraction in UTF-8 key order."""

    for side in (stage_a, stage_b):
        if set(side.values) != set(side.uses):
            raise _contract_invalid()
    if set(stage_a.values) & set(stage_b.values):
        raise _contract_invalid()
    values = {**stage_a.values, **stage_b.values}
    uses = {**stage_a.uses, **stage_b.uses}
    names = _utf8_sorted(values)
    return ExtractedEvidence(
        values={name: values[name] for name in names},
        uses={name: uses[name] for name in names},
    )


def resolve_stage_b_context(
    input: Any,
    compiled: Any,
    stage_a: Any,
    stage_a_context: Any,
    stage_b: Any,
    shared_fetch: Any,
    port: StageContextPort,
) -> Any:
    """Resolve Stage-B context against the merged Stage-A and Stage-B evidence."""

    criterion_id = compiled.criterion.id
    if not getattr(stage_b, "invoked", True):
        return StageContextResult(
            criterion_id=criterion_id,
            stage="B",
            context=ContextResolution(values={}, unavailable={}),
        )
    if stage_b.criterion_failures or stage_b.assessment_fault is not None:
        return StageContextResult(
            criterion_id=criterion_id,
            stage="B",
            context=ContextResolution(values={}, unavailable={}),
            criterion_failures=tuple(stage_b.criterion_failures),
            assessment_fault=stage_b.assessment_fault,
        )
    evidence = merge_extracted_evidence(stage_a.extracted, stage_b.extracted)
    request = StageContextRequest(
        criterion_id=criterion_id,
        stage="B",
        context_order=tuple(compiled.guard_dependencies.stage_b_context_order),
        evidence=evidence,
        assessment=input,
        shared_fetch=shared_fetch,
        prior_context=stage_a_context.context.values,
    )
    resolved = port.resolve(request)
    if set(stage_a_context.context.values) & set(resolved.context.values):
        raise _contract_invalid()
    return resolved


def gate0_results(input: Any, stages: tuple[Any, ...]) -> GateResult:
    """Project every stage defect to exactly one result per criterion in DoD order."""

    for stage in stages:
        fault = getattr(stage, "assessment_fault", None)
        if fault is not None:
            return GateResult(gate=0, results=(), assessment_fault=_normalized(fault))
    by_criterion: dict[str, list[Any]] = {}
    for stage in stages:
        by_criterion.setdefault(stage.criterion_id, []).append(stage)
    return GateResult(
        gate=0,
        results=tuple(
            _gate0_result(criterion, by_criterion.get(criterion.id, ()))
            for criterion in input.dod.criteria
        ),
    )


def _gate0_result(criterion: Any, stages: Iterable[Any]) -> Any:
    stages = tuple(stages)
    failures = tuple(
        failure
        for stage in stages
        for failure in getattr(stage, "criterion_failures", ())
    )
    if failures:
        return _synthesized(
            criterion,
            status="fail",
            reason=_first_by_precedence(failures).code,
            evidence=_failed_stage_uses(stages),
        )
    for stage in stages:
        if (
            _is_guard(stage)
            and stage.status in _GUARD_RESULT_STATUSES
            and stage.result is not None
        ):
            return stage.result
    return _synthesized(criterion, status="pass", reason="passed")


def _failed_stage_uses(stages: tuple[Any, ...]) -> tuple[Any, ...]:
    uses: dict[str, Any] = {}
    for stage in stages:
        extracted = getattr(stage, "extracted", None)
        if extracted is not None and getattr(stage, "criterion_failures", None):
            uses.update(extracted.uses)
    return _ordered_values(uses)


def _normalized(fault: Any) -> AssessmentFault:
    code = fault.code
    return AssessmentFault(
        code=code,
        gate=getattr(fault, "gate", 0),
        criterion_id=getattr(fault, "criterion_id", None),
        dependency=getattr(fault, "dependency", None),
        retryable=code in _RETRYABLE_FAULT_CODES,
        safe_message=getattr(fault, "safe_message", ""),
    )


def _is_guard(stage: Any) -> bool:
    return hasattr(stage, "status") and not hasattr(stage, "stage")


def _first_by_precedence(failures: tuple[Any, ...]) -> Any:
    unranked = len(_REASON_PRECEDENCE)

    def rank(indexed: tuple[int, Any]) -> tuple[int, int]:
        index, failure = indexed
        code = failure.code
        position = (
            _REASON_PRECEDENCE.index(code) if code in _REASON_PRECEDENCE else unranked
        )
        return position, index

    return min(enumerate(failures), key=rank)[1]


def _synthesized(
    criterion: Any,
    *,
    status: Literal["pass", "fail", "skipped"],
    reason: str,
    evidence: tuple[Any, ...] = (),
) -> CriterionResult:
    return CriterionResult(
        criterion_id=criterion.id,
        check=criterion.check,
        gating=criterion.gating,
        status=status,
        reason=reason,
        evidence=evidence,
    )


def _guard_evaluation_error(
    criterion: Any, uses: tuple[Any, ...]
) -> GuardEvaluationResult:
    return GuardEvaluationResult(
        criterion_id=criterion.id,
        status="evaluation_error",
        result=_synthesized(
            criterion,
            status="fail",
            reason="evaluation_error",
            evidence=uses,
        ),
    )


def _run_guard(
    input: Any,
    guard: PortableCelArtifact,
    prepared: Any,
    context: Any,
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
            evidence=dict(prepared.extracted.values),
            context={
                name: record.value for name, record in context.context.values.items()
            },
        )
    except ValidationError:
        raise InternalError("activation_contract_invalid") from None
    activation = build_activation(
        guard, environment, tuple(input.compilation.evidence_aliases)
    )
    return _RUNNER.execute(
        guard,
        activation,
        task_id=task.task_id,
        dod_version=input.dod.version,
    )


def _classify_preparation(
    input: Any,
    criterion_id: str,
    names: tuple[str, ...],
    prepared: Any,
) -> Any:
    supplied = getattr(input, "evidence", None) or {}
    present = tuple(name for name in names if name in supplied)
    if not present:
        return prepared
    extracted = prepared.extracted
    uses = dict(extracted.uses)
    fault: AssessmentFault | None = None
    added: dict[str, tuple[CriterionFailure, ...]] = {}
    for name in present:
        wrapper = supplied[name]
        item = getattr(wrapper, "item", None)
        if name in uses and _drift_fetch_faulted(item):
            uses[name] = _updated(uses[name], source_drift="unknown")
        code = _transport_fault_code(
            item, bool(getattr(wrapper, "previously_resolved", False))
        )
        if code is None:
            added[name] = _item_failures(item)
        elif fault is None:
            fault = _fault(
                code, criterion_id, _DEPENDENCY_FAULT_MESSAGE, dependency=name
            )
    changes: dict[str, Any] = {}
    if getattr(prepared, "assessment_fault", None) is None:
        if fault is not None:
            changes = {"assessment_fault": fault, "criterion_failures": ()}
        else:
            existing = tuple(getattr(prepared, "criterion_failures", ()))
            failures = list(existing)
            for name in present:
                use = uses.get(name)
                stored = tuple(getattr(use, "failures", ())) if use is not None else ()
                new = added.get(name, ())
                for failure in (*stored, *new):
                    if not any(failure is kept for kept in failures):
                        failures.append(failure)
                if use is not None and new:
                    uses[name] = _updated(use, failures=(*stored, *new))
            if len(failures) != len(existing):
                changes["criterion_failures"] = tuple(failures)
    if any(uses[name] is not extracted.uses[name] for name in uses):
        changes["extracted"] = _updated(extracted, uses=uses)
    return _updated(prepared, **changes) if changes else prepared


def _drift_fetch_faulted(item: Any) -> bool:
    return bool(getattr(item, "mutable", False)) and bool(
        getattr(item, "drift_fetch_fault", False)
    )


def _transport_fault_code(item: Any, previously_resolved: bool) -> str | None:
    fetch_error = getattr(item, "fetch_error", None)
    if fetch_error is None:
        return None
    code: Any = getattr(fetch_error, "code", None)
    if code in _FIXED_TRANSPORT_FAULTS:
        return _FIXED_TRANSPORT_FAULTS[code]
    cause: Any = getattr(fetch_error, "cause", None)
    if cause in _CAUSE_TRANSPORT_FAULTS:
        return _CAUSE_TRANSPORT_FAULTS[cause]
    if code == "source_unavailable":
        return "dependency_service"
    if code == "source_missing" and previously_resolved:
        return "evidence_unavailable"
    return None


def _item_failures(item: Any) -> tuple[CriterionFailure, ...]:
    failures: list[CriterionFailure] = []

    def add(code: str, detail: str) -> None:
        if all(failure.code != code for failure in failures):
            failures.append(CriterionFailure(code=code, detail=detail))

    for error in (
        getattr(item, "fetch_error", None),
        getattr(item, "extract_error", None),
    ):
        source: Any = getattr(error, "code", None)
        if source in _CONTENT_REASONS:
            add(_CONTENT_REASONS[source], source)
    source_match = getattr(item, "source_match", None)
    if getattr(item, "fetch_state", None) == "not_fetched" and (
        source_match == "undeclared"
    ):
        add("source_mismatch", "not_fetched_undeclared")
    elif source_match == "mismatch":
        add("source_mismatch", "source_mismatch")
    sha256 = getattr(item, "sha256", None)
    rehash_sha256 = getattr(item, "rehash_sha256", None)
    if sha256 is not None and rehash_sha256 is not None and sha256 != rehash_sha256:
        add("integrity", "rehash_sha256")
    if getattr(item, "time_fault", False):
        add("evidence_time", "time_fault")
    state_detail = _state_failure_detail(item)
    if state_detail is not None:
        add("evidence_state", state_detail)
    return tuple(failures)


def _state_failure_detail(item: Any) -> str | None:
    state = getattr(item, "state", None)
    required = getattr(item, "required_state", None)
    if state == "committed" or required == "committed":
        return _COMMITTED_BEFORE_ACCEPTANCE
    if state is None or required is None:
        return None
    try:
        order = compare_evidence_state(state, required)
    except EvidenceStateOrderError:
        return _COMMITTED_BEFORE_ACCEPTANCE
    return "state_below_required" if order < 0 else None


def _updated(target: Any, **changes: Any) -> Any:
    if is_dataclass(target) and not isinstance(target, type):
        return replace(target, **changes)
    model_copy = getattr(target, "model_copy", None)
    if callable(model_copy):
        return model_copy(update=changes)
    for name, value in changes.items():
        setattr(target, name, value)
    return target


def _fault(
    code: str,
    criterion_id: str,
    safe_message: str,
    *,
    dependency: str | None = None,
) -> AssessmentFault:
    return AssessmentFault(
        code=code,
        gate=0,
        criterion_id=criterion_id,
        dependency=dependency,
        retryable=code in _RETRYABLE_FAULT_CODES,
        safe_message=safe_message,
    )


def _contract_invalid() -> IntegrityFailure:
    return IntegrityFailure("compiled_contract_invalid")


def _utf8_sorted(names: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(names, key=lambda name: name.encode("utf-8")))


def _ordered_values(mapping: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(mapping[name] for name in _utf8_sorted(mapping))


__all__ = [
    "evaluate_guard",
    "gate0_results",
    "merge_extracted_evidence",
    "prepare_stage_a",
    "prepare_stage_b",
    "resolve_stage_a_context",
    "resolve_stage_b_context",
]
