from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any

import assay.pipeline.assess as assess_module
from assay.pipeline.assess import assess, derive_candidate


def _criterion(
    criterion_id: str, *, check: str = "deterministic", gating: bool = True
) -> Any:
    return SimpleNamespace(id=criterion_id, check=check, gating=gating)


def _result(
    criterion_id: str,
    *,
    status: str,
    reason: str,
    gating: bool = True,
    check: str = "deterministic",
) -> Any:
    return SimpleNamespace(
        criterion_id=criterion_id,
        check=check,
        gating=gating,
        status=status,
        reason=reason,
        evidence=(),
    )


def _call_derive(
    input_value: Any, guards: tuple[Any, ...], gates: tuple[Any, ...]
) -> Any:
    signature = inspect.signature(derive_candidate)
    kwargs: dict[str, Any] = {}
    for name in signature.parameters:
        if name in {"input", "assessment", "assessment_input"}:
            kwargs[name] = input_value
        elif name == "guards":
            kwargs[name] = guards
        elif name == "gates":
            kwargs[name] = gates
        else:
            raise AssertionError(f"unsupported derive_candidate parameter {name!r}")
    return derive_candidate(**kwargs)


def _assert_candidate_has_no_next(candidate: Any) -> None:
    if hasattr(candidate, "model_dump"):
        payload = candidate.model_dump(mode="json", exclude_unset=True)
    else:
        payload = dict(getattr(candidate, "__dict__", {}))
    assert "next" not in payload


def test_derive_candidate_rejected_lists_every_failed_criterion_in_dod_order() -> None:
    criteria = (_criterion("c1"), _criterion("c2"), _criterion("c3"))
    assessment_input = SimpleNamespace(dod=SimpleNamespace(criteria=criteria))
    guards = tuple(
        SimpleNamespace(criterion_id=item.id, status="true") for item in criteria
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(
            _result("c1", status="fail", reason="missing_evidence"),
            _result("c2", status="pass", reason="passed"),
            _result("c3", status="fail", reason="integrity"),
        ),
    )
    gate1 = SimpleNamespace(gate=1, results=gate0.results)

    candidate = _call_derive(assessment_input, guards, (gate0, gate1))

    assert candidate.decision == "rejected"
    assert [result.criterion_id for result in candidate.results] == ["c1", "c2", "c3"]
    assert [
        result.criterion_id
        for result in candidate.results
        if result.gating and result.status == "fail"
    ] == ["c1", "c3"]
    _assert_candidate_has_no_next(candidate)


def test_derive_candidate_accepts_when_no_gating_criterion_fails() -> None:
    criteria = (_criterion("c1"), _criterion("c2"))
    assessment_input = SimpleNamespace(dod=SimpleNamespace(criteria=criteria))
    guards = (
        SimpleNamespace(criterion_id="c1", status="true"),
        SimpleNamespace(criterion_id="c2", status="unguarded"),
    )
    gate0 = SimpleNamespace(
        gate=0,
        results=(
            _result("c1", status="pass", reason="passed"),
            _result("c2", status="pass", reason="passed"),
        ),
    )
    gate1 = SimpleNamespace(
        gate=1,
        results=(
            _result("c1", status="pass", reason="passed"),
            _result("c2", status="pass", reason="passed"),
        ),
    )

    candidate = _call_derive(assessment_input, guards, (gate0, gate1))

    assert candidate.decision == "accepted"
    assert [result.criterion_id for result in candidate.results] == ["c1", "c2"]
    _assert_candidate_has_no_next(candidate)


def test_assess_symbol_is_exposed_for_integration_entrypoint() -> None:
    assert callable(assess)


def test_run_assessment_records_resolved_context_and_executed_digests(
    monkeypatch: Any,
) -> None:
    guard_digest = "a" * 64
    completed_assertion_digest = "b" * 64
    checked_assertion_digest = "e" * 64
    repo_record = SimpleNamespace(
        name="repo",
        value=1,
        resolver="static",
        source="declared",
        response_sha256="c" * 64,
        mode="live",
    )
    lane_record = SimpleNamespace(
        name="lane",
        value=2,
        resolver="static",
        source="declared",
        response_sha256="d" * 64,
        mode="reused",
    )
    completed = _criterion("completed")
    checked = _criterion("checked")
    criteria = (completed, checked)
    compilation = SimpleNamespace(
        criteria=(
            SimpleNamespace(
                criterion=completed,
                guard=SimpleNamespace(artifact_digest=guard_digest),
                assertion=SimpleNamespace(artifact_digest=completed_assertion_digest),
            ),
            SimpleNamespace(
                criterion=checked,
                guard=None,
                assertion=SimpleNamespace(artifact_digest=checked_assertion_digest),
            ),
        )
    )
    assessment_input = SimpleNamespace(
        dod=SimpleNamespace(criteria=criteria),
        compilation=compilation,
    )
    guard_status = {"completed": "true"}

    def prepare_stage_a_stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        return SimpleNamespace(
            criterion_id="",
            criterion_failures=(),
            assessment_fault=None,
            extracted=SimpleNamespace(values={}, uses={}),
        )

    def resolve_stage_a_context_stub(
        _input: Any,
        compiled: Any,
        _stage_a: Any,
        _shared_fetch: Any,
        _context_port: Any,
    ) -> Any:
        values = {"repo": repo_record} if compiled.criterion.id == "completed" else {}
        return SimpleNamespace(
            criterion_id=compiled.criterion.id,
            context=SimpleNamespace(values=values),
            criterion_failures=(),
            assessment_fault=None,
        )

    def evaluate_guard_stub(
        _input: Any,
        compiled: Any,
        _prepared: Any,
        _context: Any,
    ) -> Any:
        if compiled.criterion.id == "completed":
            return SimpleNamespace(
                criterion_id="completed",
                status=guard_status["completed"],
                result=None,
                assessment_fault=None,
            )
        return SimpleNamespace(
            criterion_id="checked",
            status="unguarded",
            result=None,
            assessment_fault=None,
        )

    def prepare_stage_b_stub(
        _input: Any,
        compiled: Any,
        _stage_a: Any,
        _guard: Any,
        _shared_fetch: Any,
        _evidence_port: Any,
    ) -> Any:
        return SimpleNamespace(
            criterion_id=compiled.criterion.id,
            criterion_failures=(),
            assessment_fault=None,
            extracted=SimpleNamespace(values={}, uses={}),
        )

    def resolve_stage_b_context_stub(
        _input: Any,
        compiled: Any,
        _stage_a: Any,
        _stage_a_context: Any,
        _stage_b: Any,
        _shared_fetch: Any,
        _context_port: Any,
    ) -> Any:
        values = {"lane": lane_record} if compiled.criterion.id == "completed" else {}
        return SimpleNamespace(
            criterion_id=compiled.criterion.id,
            context=SimpleNamespace(values=values),
            criterion_failures=(),
            assessment_fault=None,
        )

    def assemble_criterion_context_stub(
        compiled: Any,
        _stage_a: Any,
        stage_a_context: Any,
        _stage_b: Any,
        stage_b_context: Any,
    ) -> Any:
        merged = dict(stage_a_context.context.values)
        merged.update(stage_b_context.context.values)
        return SimpleNamespace(
            criterion_id=compiled.criterion.id,
            context=SimpleNamespace(values=merged),
        )

    pass_results = (
        _result("completed", status="pass", reason="passed"),
        _result("checked", status="pass", reason="passed"),
    )

    def gate0_results_stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        return SimpleNamespace(gate=0, results=pass_results, assessment_fault=None)

    def gate1_deterministic_stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        return SimpleNamespace(gate=1, results=pass_results, assessment_fault=None)

    monkeypatch.setattr(assess_module, "prepare_stage_a", prepare_stage_a_stub)
    monkeypatch.setattr(
        assess_module, "resolve_stage_a_context", resolve_stage_a_context_stub
    )
    monkeypatch.setattr(assess_module, "evaluate_guard", evaluate_guard_stub)
    monkeypatch.setattr(assess_module, "prepare_stage_b", prepare_stage_b_stub)
    monkeypatch.setattr(
        assess_module, "resolve_stage_b_context", resolve_stage_b_context_stub
    )
    monkeypatch.setattr(
        assess_module, "assemble_criterion_context", assemble_criterion_context_stub
    )
    monkeypatch.setattr(assess_module, "gate0_results", gate0_results_stub)
    monkeypatch.setattr(assess_module, "gate1_deterministic", gate1_deterministic_stub)

    candidate_true = assess_module.run_assessment(
        assessment_input,
        shared_fetch=SimpleNamespace(),
        evidence_port=SimpleNamespace(),
        context_port=SimpleNamespace(),
    )
    guard_status["completed"] = "false"
    candidate_false = assess_module.run_assessment(
        assessment_input,
        shared_fetch=SimpleNamespace(),
        evidence_port=SimpleNamespace(),
        context_port=SimpleNamespace(),
    )

    true_context_values = tuple(candidate_true.context_values.values())
    false_context_values = tuple(candidate_false.context_values.values())
    assert [item.name for item in true_context_values] == ["repo", "lane"]
    assert [item.name for item in false_context_values] == ["repo", "lane"]

    assert tuple(candidate_true.executed_artifact_digests) == (
        guard_digest,
        completed_assertion_digest,
        checked_assertion_digest,
    )
    assert tuple(candidate_false.executed_artifact_digests) == (
        guard_digest,
        checked_assertion_digest,
    )
