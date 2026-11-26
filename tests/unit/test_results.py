import json
import logging
import uuid
from pathlib import Path
from typing import Any

import pytest
from probe import (
    PROBE_PARTIAL_SPEC,
    PROBE_SPEC,
    ProbeFacade,
    ProbeIntake,
    ProbeRequest,
    ProbeResult,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from assay import (
    CLI_SPEC,
    ERROR_REGISTRY,
    OPERATIONS,
    PARSE_TIME_CODES,
    Actor,
    AssessmentFailure,
    CliUsageError,
    DecisionError,
    NotFound,
    OperationContext,
    OperationId,
    OperationResult,
    OperationSpec,
    StoreFailure,
    error_result,
    no_decision,
    to_result,
)
from assay._internal.oplog import record_ids
from assay.cli._runtime import envelope_line
from assay.errors import TestOperationName

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
SPECS: dict[str | None, OperationSpec[Any] | None] = {
    None: None,
    "probe": PROBE_SPEC,
    "probe_partial": PROBE_PARTIAL_SPEC,
}
OPERATION_LOGGER = "assay"


def _raising(exc: BaseException) -> Any:
    def call() -> Any:
        raise exc

    return call


def _records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if hasattr(r, "assay_operation")]


@pytest.mark.parametrize(
    "case",
    json.loads((FIXTURES / "envelope_invariant_cases.json").read_text("utf-8")),
    ids=lambda case: case["name"],
)
def test_envelope_invariants(case: dict[str, Any]) -> None:
    spec = SPECS[case["spec"]]
    context = None if spec is None else {"spec": spec}
    if case["valid"]:
        result = OperationResult.model_validate(case["envelope"], context=context)
        if result.data is not None:
            assert isinstance(result.data, ProbeResult)
    else:
        with pytest.raises(ValidationError):
            OperationResult.model_validate(case["envelope"], context=context)


def test_cli_and_shipped_operation_specs_are_registered() -> None:
    assert set(OPERATIONS) == set(OperationId)
    assert OPERATIONS["cli"] is CLI_SPEC  # type: ignore[index]
    init_spec = OPERATIONS[OperationId.INIT]
    assert init_spec.id is OperationId.INIT
    assert init_spec.result_type is not None
    assert init_spec.decision(object()) is None
    with pytest.raises(TypeError):
        OPERATIONS[OperationId.ASSESS] = CLI_SPEC  # type: ignore[index]
    assert CLI_SPEC.result_type is None
    assert CLI_SPEC.partial_on_assessment_failure is False
    assert CLI_SPEC.decision(object()) is None
    assert PARSE_TIME_CODES == {
        "cli_usage",
        "interrupted",
        "internal_error",
        "output_failure",
    }
    for code in PARSE_TIME_CODES:
        detail = ERROR_REGISTRY[code]
        assert detail.category in {"usage", "runtime"}
    result = error_result(CLI_SPEC, NotFound("not_found"))
    assert result.operation == "cli"
    assert result.error is not None
    assert result.error.code == "internal_error"
    assert result.error.context == {"exception_type": "<parse_time_code_invalid>"}


def test_operation_spec_post_init_rules() -> None:
    with pytest.raises(TypeError):
        OperationSpec(id=OperationId.CLI, result_type=ProbeResult, decision=no_decision)
    with pytest.raises(TypeError):
        OperationSpec(id="test.x", result_type=None, decision=no_decision)
    with pytest.raises(TypeError):
        OperationSpec(id=OperationId.ASSESS, result_type=None, decision=no_decision)
    with pytest.raises(TypeError):
        OperationSpec(
            id=OperationId.CLI,
            result_type=None,
            decision=no_decision,
            partial_on_assessment_failure=True,
        )
    with pytest.raises(TypeError):
        OperationSpec(
            id="not.an.operation", result_type=ProbeResult, decision=no_decision
        )
    spec = OperationSpec(id="assess", result_type=ProbeResult, decision=no_decision)
    assert spec.id is OperationId.ASSESS
    assert no_decision(object()) is None


def test_exit_code_mapping() -> None:
    facade = ProbeFacade(actor="orchestrator:host")
    expected = {"ok": 0, "accepted": 0, "rejected": 10, "escalated": 20}
    for outcome, code in expected.items():
        result = to_result(
            PROBE_SPEC, lambda o=outcome: facade.probe(ProbeRequest(outcome=o))
        )
        assert result.exit_code == code, outcome
    for code, spec in ERROR_REGISTRY.items():
        if spec.category == "decision":
            continue
        result = to_result(
            PROBE_SPEC, lambda c=code: facade.probe(ProbeRequest(outcome=c))
        )
        assert result.exit_code == {"usage": 2, "runtime": 1}[spec.category], code


def test_to_result_ok_and_decision_paths() -> None:
    facade = ProbeFacade(actor="orchestrator:host")
    ok = to_result(PROBE_SPEC, lambda: facade.probe(ProbeRequest(outcome="ok")))
    assert (ok.status, ok.decision, ok.error) == ("ok", None, None)
    assert ok.data == ProbeResult(
        outcome="ok", actor=Actor.parse("orchestrator:host"), note=""
    )
    for decision in ("accepted", "rejected", "escalated"):
        result = to_result(
            PROBE_SPEC, lambda d=decision: facade.probe(ProbeRequest(outcome=d))
        )
        assert (result.status, result.decision) == ("decision", decision)
        assert isinstance(result.data, ProbeResult)


def test_to_result_normalizes_assay_error() -> None:
    error = NotFound(
        "not_found", field="/task_id", context={"entity": "task", "id": "t-1"}
    )
    result = to_result(PROBE_SPEC, _raising(error))
    assert result.status == "error"
    assert result.error == error.detail
    assert result.data is None
    assert result.exit_code == 2


def _partial_error(partial: BaseModel) -> AssessmentFailure:
    return AssessmentFailure(
        "assessment_failed",
        context={"cause": "judge_timeout"},
        retryable=True,
        partial=partial,
    )


def test_to_result_partial_rules_enforced_by_spec() -> None:
    partial = ProbeResult(outcome="assessment_failed", actor=None, note="")
    accepted = to_result(PROBE_PARTIAL_SPEC, _raising(_partial_error(partial)))
    assert accepted.status == "error"
    assert accepted.data == partial
    assert accepted.exit_code == 1

    class Other(BaseModel):
        n: int = 0

    smuggled = StoreFailure("store_busy")
    smuggled._partial = partial  # bypasses E4 to reach the to_result step-3 code check
    for spec, exc in [
        (PROBE_SPEC, _partial_error(partial)),
        (PROBE_PARTIAL_SPEC, _partial_error(Other())),
        (PROBE_PARTIAL_SPEC, smuggled),
    ]:
        result = to_result(spec, _raising(exc))
        assert result.error is not None
        assert result.error.code == "internal_error"
        assert result.error.context == {"exception_type": "<partial_not_allowed>"}
        assert result.data is None


def test_to_result_result_type_mismatch_is_defect() -> None:
    class Other(BaseModel):
        n: int = 0

    result = to_result(PROBE_SPEC, lambda: Other())
    assert result.error is not None
    assert result.error.context == {"exception_type": "<result_type_mismatch>"}
    cli = to_result(CLI_SPEC, lambda: Other())
    assert cli.error is not None
    assert cli.error.context == {"exception_type": "<result_type_mismatch>"}


def test_to_result_warning_paths() -> None:
    class Warning_(BaseModel):
        code: str

    class Warned(BaseModel):
        model_config = ConfigDict(frozen=True)
        warnings: tuple[Warning_, ...] = ()

    spec = OperationSpec(id="test.warned", result_type=Warned, decision=no_decision)
    good = to_result(spec, lambda: Warned(warnings=(Warning_(code="sweep_conflict"),)))
    assert good.status == "ok"
    assert [w.code for w in good.warnings] == ["sweep_conflict"]
    assert good.warnings[0].message == "A sweep lost a race with another writer."
    assert good.warnings[0].context == {}
    bad = to_result(spec, lambda: Warned(warnings=(Warning_(code="not_found"),)))
    assert bad.error is not None
    assert bad.error.context == {"exception_type": "<warning_code_invalid>"}


def test_to_result_escaped_decision_error_is_internal_error() -> None:
    facade = ProbeFacade(actor="orchestrator:host")
    result = to_result(
        PROBE_SPEC, lambda: facade.probe(ProbeRequest(outcome="defect_decision_error"))
    )
    assert result.error is not None
    assert result.error.code == "internal_error"
    assert result.error.context == {"exception_type": "DecisionError"}
    assert result.exit_code == 1


def test_to_result_catch_all_is_sanitized(caplog: pytest.LogCaptureFixture) -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    facade = ProbeFacade(actor="orchestrator:host")
    caplog.set_level(logging.DEBUG, logger=OPERATION_LOGGER)
    result = to_result(
        PROBE_SPEC,
        lambda: facade.probe(ProbeRequest(outcome="crash", note=sentinel)),
        context=OperationContext(),
    )
    assert result.error is not None
    assert result.error.code == "internal_error"
    assert result.error.context == {"exception_type": "RuntimeError"}
    assert sentinel not in result.model_dump_json()
    (record,) = _records(caplog)
    assert sentinel not in repr(record.__dict__)
    frames = record.assay_operation["exception_frames"]
    assert frames
    assert all(set(frame) <= {"module", "function", "lineno"} for frame in frames)
    assert all(
        frame["module"] == "<external>" or frame["module"].startswith("assay")
        for frame in frames
    )
    assert record.exc_info is None


def test_to_result_keyboard_interrupt() -> None:
    result = to_result(PROBE_SPEC, _raising(KeyboardInterrupt()))
    assert result.error is not None
    assert (result.error.code, result.error.retryable) == ("interrupted", True)
    assert result.exit_code == 1


def test_to_result_lets_other_base_exceptions_propagate() -> None:
    with pytest.raises(SystemExit):
        to_result(PROBE_SPEC, _raising(SystemExit(3)))


def test_error_result_matches_to_result_for_each_exception_kind() -> None:
    partial = ProbeResult(outcome="assessment_failed", actor=None, note="")
    kinds: list[tuple[OperationSpec[Any], BaseException]] = [
        (PROBE_SPEC, NotFound("not_found", context={"entity": "task"})),
        (PROBE_SPEC, StoreFailure("store_busy")),
        (PROBE_SPEC, DecisionError("decision_escalated")),
        (PROBE_SPEC, KeyboardInterrupt()),
        (PROBE_SPEC, ValueError("boom")),
        (PROBE_PARTIAL_SPEC, _partial_error(partial)),
        (PROBE_SPEC, _partial_error(partial)),
        (CLI_SPEC, CliUsageError("cli_usage", context={"reason": "no_such_option"})),
        (CLI_SPEC, NotFound("not_found")),
    ]
    for spec, exc in kinds:
        assert error_result(spec, exc) == to_result(spec, _raising(exc)), repr(exc)


def test_operation_complete_record_emitted_once_with_context(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=OPERATION_LOGGER)
    facade = ProbeFacade(actor="orchestrator:host")

    def call() -> ProbeResult:
        record_ids(task_id="t-1", outcome_id="o-1")
        return facade.probe(ProbeRequest(outcome="rejected"))

    to_result(PROBE_SPEC, call, context=OperationContext(request_id="req-1"))
    (record,) = _records(caplog)
    attrs = record.assay_operation
    assert attrs["operation"] == "test.probe"
    assert attrs["status"] == "decision"
    assert attrs["decision"] == "rejected"
    assert attrs["request_id"] == "req-1"
    assert (attrs["actor.kind"], attrs["actor.id"]) == ("orchestrator", "host")
    assert (attrs["task_id"], attrs["outcome_id"]) == ("t-1", "o-1")
    assert isinstance(attrs["duration_ms"], int)
    assert "verdict_id" not in attrs
    assert "event_count" not in attrs
    assert "workspace.mode" not in attrs
    assert "error.code" not in attrs

    caplog.clear()
    actorless = ProbeFacade()
    to_result(
        PROBE_SPEC, lambda: actorless.probe(ProbeRequest(outcome="ok", write=False))
    )
    (record,) = _records(caplog)
    assert "actor.kind" not in record.assay_operation
    assert "actor.id" not in record.assay_operation
    assert "request_id" not in record.assay_operation

    caplog.clear()
    to_result(PROBE_SPEC, lambda: actorless.probe(ProbeRequest(outcome="ok")))
    (record,) = _records(caplog)
    assert record.assay_operation["error.code"] == "actor_required"
    assert record.assay_operation["error.retryable"] is False
    assert "actor.kind" not in record.assay_operation

    caplog.clear()
    error_result(
        CLI_SPEC, CliUsageError("cli_usage", context={"reason": "no_such_option"})
    )
    (record,) = _records(caplog)
    assert record.assay_operation["operation"] == "cli"
    assert record.assay_operation["duration_ms"] == 0

    caplog.clear()
    facade.probe(ProbeRequest(outcome="ok"))
    ProbeIntake(facade).probe(ProbeRequest(outcome="ok"))
    assert _records(caplog) == []


def test_context_reuse_is_defect(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=OPERATION_LOGGER)
    context = OperationContext(request_id="req-1")
    facade = ProbeFacade(actor="orchestrator:host")
    calls: list[str] = []

    def call() -> ProbeResult:
        calls.append("x")
        return facade.probe(ProbeRequest(outcome="ok"))

    first = to_result(PROBE_SPEC, call, context=context)
    assert first.status == "ok"
    second = to_result(PROBE_SPEC, call, context=context)
    assert calls == ["x"]
    assert second.error is not None
    assert second.error.context == {"exception_type": "<context_reused>"}
    third = error_result(PROBE_SPEC, NotFound("not_found"), context=context)
    assert third.error is not None
    assert third.error.context == {"exception_type": "<context_reused>"}
    records = _records(caplog)
    assert len(records) == 3
    assert "request_id" not in records[1].assay_operation


def test_operation_context_request_id_rules() -> None:
    assert OperationContext().request_id is None
    assert OperationContext(request_id="rpc:12.a-b_c").request_id == "rpc:12.a-b_c"
    for bad in ["", "has space", "x" * 129, "semi;colon"]:
        with pytest.raises(ValueError):
            OperationContext(request_id=bad)


def test_operation_result_exposes_schema_field() -> None:
    result = to_result(
        PROBE_SPEC,
        lambda: ProbeFacade(actor="orchestrator:host").probe(
            ProbeRequest(outcome="ok")
        ),
    )
    assert result.schema == "assay/v0.1"
    assert result.model_dump(mode="json")["schema"] == "assay/v0.1"
    assert "schema_" not in result.model_dump(mode="json")


def test_json_rendering_preserves_nested_nulls_and_aliases() -> None:
    class Inner(BaseModel):
        value: int | None = None

    class Aliased(BaseModel):
        model_config = ConfigDict(frozen=True, populate_by_name=True)
        kind_: str = Field(alias="kind")
        inner: Inner
        maybe: Inner | None = None
        items: list[int] = []

    spec = OperationSpec(id="test.aliased", result_type=Aliased, decision=no_decision)
    result = to_result(spec, lambda: Aliased(kind="k", inner=Inner(), items=[3, 1, 2]))
    line = envelope_line(result)
    assert line.endswith("}\n") and "\n" not in line[:-1]
    assert json.loads(line) == {
        "schema": "assay/v0.1",
        "operation": "test.aliased",
        "status": "ok",
        "data": {
            "kind": "k",
            "inner": {"value": None},
            "maybe": None,
            "items": [3, 1, 2],
        },
        "warnings": [],
    }
    assert line.startswith(
        '{"schema":"assay/v0.1","operation":"test.aliased","status":"ok","data"'
    )
    unicode_line = envelope_line(
        to_result(spec, lambda: Aliased(kind="数据", inner=Inner()))
    )
    assert "数据" in unicode_line


def test_operation_ids_are_stable() -> None:
    expected = (FIXTURES / "operation_ids.txt").read_text("utf-8").split()
    assert [member.value for member in OperationId] == expected
    assert len(expected) == 26


def test_test_operation_names_reserved() -> None:
    from pydantic import TypeAdapter

    adapter = TypeAdapter(TestOperationName)
    assert adapter.validate_python("test.probe") == "test.probe"
    for bad in ["test.", "test.Probe", "probe", "test.a.b", "test." + "a" * 33]:
        with pytest.raises(ValidationError):
            adapter.validate_python(bad)
    assert not any(member.value.startswith("test.") for member in OperationId)
    assert not any(str(key).startswith("test.") for key in OPERATIONS)
    envelope = {
        "operation": "test.probe",
        "status": "error",
        "error": NotFound("not_found").detail.model_dump(),
    }
    with pytest.raises(ValidationError):
        OperationResult.model_validate(envelope)
    assert (
        OperationResult.model_validate(envelope, context={"spec": PROBE_SPEC}).exit_code
        == 2
    )
