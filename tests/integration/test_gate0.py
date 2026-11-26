from __future__ import annotations

from types import SimpleNamespace

import pytest

import assay.pipeline.gate0 as gate0_module
from assay._internal.cel import CelExprCheckRunner, build_type_environment
from assay.contract.entities import Actuals, Budget, WorkerIdentity
from assay.errors import IntegrityFailure
from assay.pipeline.gate0 import (
    evaluate_guard,
    gate0_results,
    prepare_stage_a,
    prepare_stage_b,
    resolve_stage_a_context,
    resolve_stage_b_context,
)


class RecordingEvidencePort:
    def __init__(self, responses: dict[tuple[str, str], object]) -> None:
        self._responses = responses
        self.calls: list[object] = []

    def prepare(self, request: object) -> object:
        self.calls.append(request)
        key = (request.criterion_id, request.stage)
        if key not in self._responses:
            raise AssertionError(f"unexpected stage evidence call: {key}")
        return self._responses[key]


class RecordingContextPort:
    def __init__(self, responses: dict[tuple[str, str], object]) -> None:
        self._responses = responses
        self.calls: list[object] = []

    def resolve(self, request: object) -> object:
        self.calls.append(request)
        key = (request.criterion_id, request.stage)
        if key not in self._responses:
            raise AssertionError(f"unexpected stage context call: {key}")
        return self._responses[key]


def _criterion(criterion_id: str) -> SimpleNamespace:
    return SimpleNamespace(id=criterion_id, check="integrity", gating=True)


def _compiled(
    criterion_id: str,
    *,
    has_guard: bool,
    stage_a_evidence: tuple[str, ...],
    stage_a_context_order: tuple[str, ...],
    stage_b_evidence: tuple[str, ...],
    stage_b_context_order: tuple[str, ...],
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion=_criterion(criterion_id),
        guard=object() if has_guard else None,
        guard_dependencies=SimpleNamespace(
            criterion_id=criterion_id,
            guard_evidence_roots=stage_a_evidence,
            guard_context_roots=stage_a_context_order,
            stage_a_evidence=stage_a_evidence,
            stage_a_context_order=stage_a_context_order,
            stage_b_evidence=stage_b_evidence,
            stage_b_context_order=stage_b_context_order,
        ),
    )


def _assessment_input(
    criterion_id: str,
    *,
    evidence: dict[str, object] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        dod=SimpleNamespace(criteria=(_criterion(criterion_id),)),
        evidence=evidence or {},
    )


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
    invoked: bool = True,
) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        stage=stage,
        extracted=extracted or _extracted(),
        criterion_failures=criterion_failures,
        assessment_fault=assessment_fault,
        invoked=invoked,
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


def _assessment_fault(code: str, retryable: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        code=code,
        gate=0,
        criterion_id="c1",
        dependency="dependency",
        retryable=retryable,
        safe_message=code,
    )


def _guard_result(criterion_id: str, status: str) -> SimpleNamespace:
    if status == "false":
        result = SimpleNamespace(
            criterion_id=criterion_id,
            check="integrity",
            gating=True,
            status="skipped",
            reason="condition_false",
            evidence=(),
            observed=None,
            expected=None,
            rubric=None,
            escalation_id=None,
        )
    else:
        result = None
    return SimpleNamespace(
        criterion_id=criterion_id,
        status=status,
        result=result,
        assessment_fault=None,
    )


def _prepare_stage_a_projection(
    *,
    criterion_id: str,
    evidence_name: str,
    item: object,
    use: object,
    previously_resolved: bool = False,
) -> tuple[SimpleNamespace, SimpleNamespace, SimpleNamespace]:
    assessment = _assessment_input(
        criterion_id,
        evidence={
            evidence_name: SimpleNamespace(
                item=item,
                previously_resolved=previously_resolved,
            )
        },
    )
    compiled = _compiled(
        criterion_id,
        has_guard=False,
        stage_a_evidence=(evidence_name,),
        stage_a_context_order=(),
        stage_b_evidence=(),
        stage_b_context_order=(),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(
            values={evidence_name: {"source": "test"}},
            uses={evidence_name: use},
        ),
    )
    evidence_port = RecordingEvidencePort({(criterion_id, "A"): stage_a})
    prepared = prepare_stage_a(assessment, compiled, object(), evidence_port)
    gate0 = gate0_results(assessment, (prepared,))
    projected = (
        gate0.results[0]
        if gate0.results
        else SimpleNamespace(status=None, reason=None, evidence=())
    )
    return prepared, gate0, projected


def test_false_guard_skips_stage_b_and_returns_condition_false() -> None:
    criterion_id = "c_false_guard"
    assessment = _assessment_input(criterion_id)
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=("evidence_a",),
        stage_a_context_order=("context_a",),
        stage_b_evidence=("evidence_b",),
        stage_b_context_order=("context_b",),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(values={"evidence_a": "value-a"}),
    )
    stage_a_context = _stage_context(criterion_id, "A", values={"context_a": "ca"})
    evidence_port = RecordingEvidencePort({(criterion_id, "A"): stage_a})
    context_port = RecordingContextPort({(criterion_id, "A"): stage_a_context})
    shared_fetch = object()

    prepared_a = prepare_stage_a(assessment, compiled, shared_fetch, evidence_port)
    resolved_a = resolve_stage_a_context(
        assessment, compiled, prepared_a, shared_fetch, context_port
    )
    guard = _guard_result(criterion_id, "false")
    prepared_b = prepare_stage_b(
        assessment,
        compiled,
        prepared_a,
        guard,
        shared_fetch,
        evidence_port,
    )
    resolved_b = resolve_stage_b_context(
        assessment,
        compiled,
        prepared_a,
        resolved_a,
        prepared_b,
        shared_fetch,
        context_port,
    )
    gate0 = gate0_results(
        assessment, (prepared_a, resolved_a, guard, prepared_b, resolved_b)
    )

    assert tuple(call.stage for call in evidence_port.calls) == ("A",)
    assert tuple(call.stage for call in context_port.calls) == ("A",)
    result = gate0.results[0]
    assert result.criterion_id == criterion_id
    assert result.status == "skipped"
    assert result.reason == "condition_false"


def test_true_guard_passes_stage_a_extraction_to_stage_b_context_request() -> None:
    criterion_id = "c_true_guard"
    assessment = _assessment_input(criterion_id)
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=("from_stage_a",),
        stage_a_context_order=("context_a",),
        stage_b_evidence=("from_stage_b",),
        stage_b_context_order=("context_b",),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(
            values={"from_stage_a": "A-value"},
            uses={"from_stage_a": SimpleNamespace(name="from_stage_a")},
        ),
    )
    stage_a_context = _stage_context(criterion_id, "A", values={"context_a": "ca"})
    stage_b = _stage_prep(
        criterion_id,
        "B",
        extracted=_extracted(
            values={"from_stage_b": "B-value"},
            uses={"from_stage_b": SimpleNamespace(name="from_stage_b")},
        ),
    )
    stage_b_context = _stage_context(criterion_id, "B", values={"context_b": "cb"})
    evidence_port = RecordingEvidencePort(
        {(criterion_id, "A"): stage_a, (criterion_id, "B"): stage_b}
    )
    context_port = RecordingContextPort(
        {(criterion_id, "A"): stage_a_context, (criterion_id, "B"): stage_b_context}
    )
    shared_fetch = object()

    prepared_a = prepare_stage_a(assessment, compiled, shared_fetch, evidence_port)
    resolved_a = resolve_stage_a_context(
        assessment, compiled, prepared_a, shared_fetch, context_port
    )
    guard = _guard_result(criterion_id, "true")
    prepared_b = prepare_stage_b(
        assessment,
        compiled,
        prepared_a,
        guard,
        shared_fetch,
        evidence_port,
    )
    resolve_stage_b_context(
        assessment,
        compiled,
        prepared_a,
        resolved_a,
        prepared_b,
        shared_fetch,
        context_port,
    )

    assert tuple(call.stage for call in evidence_port.calls) == ("A", "B")
    assert tuple(call.stage for call in context_port.calls) == ("A", "B")
    stage_b_call = next(call for call in context_port.calls if call.stage == "B")
    assert stage_b_call.prior_context == {"context_a": "ca"}
    assert tuple(stage_b_call.evidence.values) == ("from_stage_a", "from_stage_b")
    assert stage_b_call.evidence.values["from_stage_a"] == "A-value"


def test_compiled_guard_runs_even_with_empty_stage_a_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    criterion_id = "c_empty_stage_a"
    type_environment_builder = build_type_environment
    type_environment = type_environment_builder(
        expression_kind="assert",
        evidence_identifiers=(),
        context_identifiers=(),
    )
    compiled_guard = CelExprCheckRunner().compile("true", type_environment)
    assessment = SimpleNamespace(
        dod=SimpleNamespace(criteria=(_criterion(criterion_id),), version=1),
        evidence={},
        task=SimpleNamespace(
            task_id="acme#42",
            task_type="billing",
            work_type="delivery",
            budget=Budget(),
            registered_at="2026-11-15T08:00:00Z",
        ),
        outcome=SimpleNamespace(
            actuals=Actuals(),
            submitted_at="2026-11-15T09:00:00Z",
            attempt=1,
            worker=WorkerIdentity(agent_id="agent-1"),
        ),
        compilation=SimpleNamespace(evidence_aliases=()),
    )
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=(),
        stage_a_context_order=(),
        stage_b_evidence=("b",),
        stage_b_context_order=(),
    )
    compiled.guard = compiled_guard
    stage_a = _stage_prep(criterion_id, "A")
    evidence_port = RecordingEvidencePort({(criterion_id, "A"): stage_a})
    context_port = RecordingContextPort({})
    shared_fetch = object()
    real_execute = gate0_module._RUNNER.execute
    execute_count = 0

    def _counted_execute(*args: object, **kwargs: object) -> object:
        nonlocal execute_count
        execute_count += 1
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(gate0_module._RUNNER, "execute", _counted_execute)

    prepared_a = prepare_stage_a(assessment, compiled, shared_fetch, evidence_port)
    resolved_a = resolve_stage_a_context(
        assessment, compiled, prepared_a, shared_fetch, context_port
    )
    guard = evaluate_guard(assessment, compiled, prepared_a, resolved_a)

    assert evidence_port.calls[0].evidence_names == ()
    assert not context_port.calls
    assert execute_count == 1
    assert guard.status == "true"


def test_shared_fetch_identity_is_reused_across_stage_calls() -> None:
    criterion_id = "c_shared_fetch_identity"
    assessment = _assessment_input(criterion_id)
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=("a",),
        stage_a_context_order=("ca",),
        stage_b_evidence=("b",),
        stage_b_context_order=("cb",),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(values={"a": 1}, uses={"a": SimpleNamespace(name="a")}),
    )
    stage_a_context = _stage_context(criterion_id, "A", values={"ca": 1})
    stage_b = _stage_prep(
        criterion_id,
        "B",
        extracted=_extracted(values={"b": 2}, uses={"b": SimpleNamespace(name="b")}),
    )
    stage_b_context = _stage_context(criterion_id, "B", values={"cb": 2})
    evidence_port = RecordingEvidencePort(
        {(criterion_id, "A"): stage_a, (criterion_id, "B"): stage_b}
    )
    context_port = RecordingContextPort(
        {(criterion_id, "A"): stage_a_context, (criterion_id, "B"): stage_b_context}
    )
    shared_fetch = object()

    prepared_a = prepare_stage_a(assessment, compiled, shared_fetch, evidence_port)
    resolved_a = resolve_stage_a_context(
        assessment, compiled, prepared_a, shared_fetch, context_port
    )
    guard = _guard_result(criterion_id, "true")
    prepared_b = prepare_stage_b(
        assessment,
        compiled,
        prepared_a,
        guard,
        shared_fetch,
        evidence_port,
    )
    resolve_stage_b_context(
        assessment,
        compiled,
        prepared_a,
        resolved_a,
        prepared_b,
        shared_fetch,
        context_port,
    )

    forwarded = [call.shared_fetch for call in evidence_port.calls]
    forwarded.extend(call.shared_fetch for call in context_port.calls)
    assert forwarded
    assert all(item is shared_fetch for item in forwarded)


def test_prepare_stage_a_classifies_malformed_json_as_malformed_evidence() -> None:
    criterion_id = "c_malformed_json"
    evidence_name = "evidence_json"
    item = SimpleNamespace(
        extract_error=SimpleNamespace(code="malformed_json"),
        fetch_error=None,
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
        previously_resolved=False,
    )

    assert tuple(failure.code for failure in prepared.criterion_failures) == (
        "malformed_evidence",
    )
    assert prepared.assessment_fault is None
    assert projected.status == "fail"
    assert projected.reason == "malformed_evidence"
    assert projected.evidence == (prepared.extracted.uses[evidence_name],)


def test_prepare_stage_a_classifies_source_missing_as_missing_evidence() -> None:
    criterion_id = "c_source_missing"
    evidence_name = "evidence_missing"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=SimpleNamespace(code="source_missing"),
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
        previously_resolved=False,
    )

    assert tuple(failure.code for failure in prepared.criterion_failures) == (
        "missing_evidence",
    )
    assert prepared.assessment_fault is None
    assert projected.status == "fail"
    assert projected.reason == "missing_evidence"


def test_prepare_stage_a_classifies_resolved_missing_as_assessment_fault() -> None:
    criterion_id = "c_resolved_missing"
    evidence_name = "evidence_missing"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=SimpleNamespace(code="source_missing"),
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, gate0, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
        previously_resolved=True,
    )
    projected_fault = getattr(gate0, "assessment_fault", None)

    assert prepared.assessment_fault is not None
    assert prepared.assessment_fault.code == "evidence_unavailable"
    assert prepared.criterion_failures == ()
    assert projected_fault is not None
    assert projected_fault.code == "evidence_unavailable"
    assert projected.reason != "missing_evidence"


def test_prepare_stage_a_classifies_source_timeout_as_retryable_fault() -> None:
    criterion_id = "c_source_timeout"
    evidence_name = "evidence_timeout"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=SimpleNamespace(code="source_timeout"),
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, gate0, _ = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
        previously_resolved=False,
    )
    projected_fault = getattr(gate0, "assessment_fault", None)

    assert prepared.assessment_fault is not None
    assert prepared.assessment_fault.code == "dependency_timeout"
    assert prepared.assessment_fault.retryable is True
    assert projected_fault is not None
    assert projected_fault.code == "dependency_timeout"
    assert all(result.reason != "dependency_timeout" for result in gate0.results)


def test_prepare_stage_a_classifies_rehash_mismatch_as_integrity() -> None:
    criterion_id = "c_rehash"
    evidence_name = "evidence_integrity"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=None,
        sha256="a",
        rehash_sha256="b",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
    )

    assert tuple(failure.code for failure in prepared.criterion_failures) == (
        "integrity",
    )
    assert projected.status == "fail"
    assert projected.reason == "integrity"


def test_prepare_stage_a_classifies_time_fault_without_time_window() -> None:
    criterion_id = "c_time_fault"
    evidence_name = "evidence_time"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=None,
        sha256="a",
        rehash_sha256="a",
        time_fault=True,
        state="observed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
    )

    assert tuple(failure.code for failure in prepared.criterion_failures) == (
        "evidence_time",
    )
    assert projected.status == "fail"
    assert projected.reason == "evidence_time"


def test_prepare_stage_a_classifies_committed_state_with_detail() -> None:
    criterion_id = "c_committed_state"
    evidence_name = "evidence_state"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=None,
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="committed",
    )
    use = SimpleNamespace(name=evidence_name, failures=(), source_drift="not_checked")

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
    )

    assert tuple(
        (failure.code, failure.detail) for failure in prepared.criterion_failures
    ) == (("evidence_state", "committed_before_acceptance"),)
    assert projected.status == "fail"
    assert projected.reason == "evidence_state"


def test_prepare_stage_a_projects_provenance_missing_over_invalid() -> None:
    criterion_id = "c_provenance_precedence"
    evidence_name = "evidence_provenance"
    item = SimpleNamespace(
        extract_error=None,
        fetch_error=None,
        sha256="a",
        rehash_sha256="a",
        time_fault=False,
        state="observed",
    )
    use = SimpleNamespace(
        name=evidence_name,
        source_drift="not_checked",
        failures=(
            _criterion_failure("provenance_invalid"),
            _criterion_failure("provenance_missing"),
        ),
    )

    prepared, _, projected = _prepare_stage_a_projection(
        criterion_id=criterion_id,
        evidence_name=evidence_name,
        item=item,
        use=use,
    )

    assert tuple(failure.code for failure in prepared.criterion_failures) == (
        "provenance_invalid",
        "provenance_missing",
    )
    assert projected.status == "fail"
    assert projected.reason == "provenance_missing"


@pytest.mark.parametrize(
    ("criterion_failures", "assessment_fault"),
    [
        ((_criterion_failure("missing_evidence"),), None),
        ((), _assessment_fault("dependency_timeout", retryable=True)),
    ],
)
def test_resolve_stage_b_context_skips_port_when_stage_b_has_defects(
    criterion_failures: tuple[object, ...],
    assessment_fault: object | None,
) -> None:
    criterion_id = "c_stage_b_defect"
    assessment = _assessment_input(criterion_id)
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=("a",),
        stage_a_context_order=("context_a",),
        stage_b_evidence=("b",),
        stage_b_context_order=("context_b",),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(values={"a": 1}, uses={"a": SimpleNamespace(name="a")}),
    )
    stage_a_context = _stage_context(criterion_id, "A", values={"context_a": "ca"})
    stage_b = _stage_prep(
        criterion_id,
        "B",
        extracted=_extracted(values={"b": 2}, uses={"b": SimpleNamespace(name="b")}),
        criterion_failures=criterion_failures,
        assessment_fault=assessment_fault,
    )
    context_port = RecordingContextPort(
        {
            (criterion_id, "B"): _stage_context(
                criterion_id, "B", values={"context_b": "cb"}
            )
        }
    )

    resolved_b = resolve_stage_b_context(
        assessment,
        compiled,
        stage_a,
        stage_a_context,
        stage_b,
        object(),
        context_port,
    )

    assert tuple(call.stage for call in context_port.calls) == ()
    assert resolved_b.criterion_failures == criterion_failures
    assert resolved_b.assessment_fault is assessment_fault


def test_resolve_stage_b_context_rejects_duplicate_context_keys() -> None:
    criterion_id = "c_stage_b_duplicate_context"
    assessment = _assessment_input(criterion_id)
    compiled = _compiled(
        criterion_id,
        has_guard=True,
        stage_a_evidence=("a",),
        stage_a_context_order=("shared",),
        stage_b_evidence=("b",),
        stage_b_context_order=("shared",),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(values={"a": 1}, uses={"a": SimpleNamespace(name="a")}),
    )
    stage_b = _stage_prep(
        criterion_id,
        "B",
        extracted=_extracted(values={"b": 2}, uses={"b": SimpleNamespace(name="b")}),
    )
    stage_a_context = _stage_context(
        criterion_id,
        "A",
        values={"shared": SimpleNamespace(value="same")},
    )
    context_port = RecordingContextPort(
        {
            (criterion_id, "B"): _stage_context(
                criterion_id,
                "B",
                values={"shared": SimpleNamespace(value="same")},
            )
        }
    )

    with pytest.raises(IntegrityFailure) as exc_info:
        resolve_stage_b_context(
            assessment,
            compiled,
            stage_a,
            stage_a_context,
            stage_b,
            object(),
            context_port,
        )

    assert exc_info.value.code == "compiled_contract_invalid"


def test_drift_fault_keeps_unknown_and_preserves_intake_snapshot() -> None:
    criterion_id = "c_drift_fault"
    intake_snapshot = {"bytes": "intake"}
    mutable_item = SimpleNamespace(
        mutable=True,
        snapshot=intake_snapshot,
        drift_fetch_fault=True,
    )
    assessment = _assessment_input(
        criterion_id,
        evidence={"mutable_evidence": SimpleNamespace(item=mutable_item)},
    )
    compiled = _compiled(
        criterion_id,
        has_guard=False,
        stage_a_evidence=("mutable_evidence",),
        stage_a_context_order=(),
        stage_b_evidence=(),
        stage_b_context_order=(),
    )
    stage_a = _stage_prep(
        criterion_id,
        "A",
        extracted=_extracted(
            values={"mutable_evidence": {"version": "intake"}},
            uses={
                "mutable_evidence": SimpleNamespace(
                    name="mutable_evidence",
                    source_drift="not_checked",
                )
            },
        ),
    )
    evidence_port = RecordingEvidencePort({(criterion_id, "A"): stage_a})
    shared_fetch = object()

    prepared_a = prepare_stage_a(assessment, compiled, shared_fetch, evidence_port)

    assert prepared_a.extracted.uses["mutable_evidence"].source_drift == "unknown"
    assert assessment.evidence["mutable_evidence"].item.snapshot is intake_snapshot
    assert assessment.evidence["mutable_evidence"].item.snapshot == {"bytes": "intake"}
