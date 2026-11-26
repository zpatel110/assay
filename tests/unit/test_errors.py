import json
import uuid
from pathlib import Path
from typing import Any, get_args

import pytest
from probe import PROBE_SPEC, ProbeFacade, ProbeRequest
from pydantic import BaseModel, ValidationError

from assay import (
    ERROR_REGISTRY,
    WARNING_REGISTRY,
    AssayError,
    AssessmentFailure,
    ContextFieldSpec,
    DecisionError,
    DependencyFailure,
    ErrorCode,
    ErrorDetail,
    NotFound,
    RuntimeFailure,
    StoreFailure,
    UsageError,
    WarningCode,
    to_result,
)
from assay.cli._runtime import envelope_line
from assay.errors import validate_field_ref

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
VECTORS = json.loads((FIXTURES / "error_registry_vectors.json").read_text("utf-8"))
ROWS = {row["code"]: row for row in VECTORS["vectors"]}


def _concrete_classes() -> list[type[AssayError]]:
    seen: list[type[AssayError]] = []
    stack: list[type[AssayError]] = [AssayError]
    while stack:
        cls = stack.pop()
        for sub in cls.__subclasses__():
            stack.append(sub)
            if sub.codes:
                seen.append(sub)
    return seen


def _raise_args(code: str) -> dict[str, Any]:
    row = ROWS[code]
    kwargs: dict[str, Any] = {"context": row.get("context", {})}
    if row["retryable"] == "cause":
        kwargs["retryable"] = row["detail_retryable"]
    return kwargs


def _frozen_container_expectation(value: object) -> object:
    if isinstance(value, list):
        return tuple(_frozen_container_expectation(item) for item in value)
    if isinstance(value, dict):
        return {key: _frozen_container_expectation(item) for key, item in value.items()}
    return value


def test_registry_keys_equal_error_code_literal() -> None:
    assert set(ERROR_REGISTRY) == set(get_args(ErrorCode)) == set(ROWS)
    assert len(ERROR_REGISTRY) == 66
    assert set(WARNING_REGISTRY) == set(get_args(WarningCode))
    assert set(WARNING_REGISTRY) == {
        "separation_writable_path",
        "separation_unverified",
        "judge_model_unknown",
        "sweep_conflict",
    }
    for code, spec in ERROR_REGISTRY.items():
        assert spec.code == code
    for code, wspec in WARNING_REGISTRY.items():
        assert wspec.code == code


def test_every_code_has_exactly_one_concrete_class() -> None:
    classes = _concrete_classes()
    owners: dict[str, list[type[AssayError]]] = {}
    for cls in classes:
        for code in cls.codes:
            owners.setdefault(code, []).append(cls)
    assert set(owners) == set(ERROR_REGISTRY)
    for code, spec in ERROR_REGISTRY.items():
        assert owners[code] == [spec.error_class], code
        assert spec.error_class.__name__ == ROWS[code]["class"]
        assert spec.category == spec.error_class.category == ROWS[code]["category"]
        assert spec.exit_code == ROWS[code]["exit"]
        assert spec.retryable == ROWS[code]["retryable"]


@pytest.mark.parametrize("base", [AssayError, UsageError, RuntimeFailure])
def test_abstract_bases_cannot_be_instantiated(base: type[AssayError]) -> None:
    assert base.codes == frozenset()
    with pytest.raises(TypeError):
        base("not_found")  # type: ignore[arg-type]


def test_code_not_owned_by_class_raises_type_error() -> None:
    with pytest.raises(TypeError):
        NotFound("store_busy")
    with pytest.raises(TypeError):
        NotFound("no_such_code")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        StoreFailure("not_found")


def test_context_outside_safe_fields_raises_type_error() -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    with pytest.raises(TypeError) as caught:
        NotFound("not_found", context={"entity": "task", "path": sentinel})
    assert sentinel not in str(caught.value)
    assert sentinel not in repr(caught.value)
    assert caught.value.__cause__ is None


def test_dependency_failure_accepts_gh_artifact_scheme() -> None:
    scheme = ERROR_REGISTRY["dependency_failure"].safe_context["scheme"]
    assert scheme.accepts("gh-artifact")
    error = DependencyFailure(
        "dependency_failure",
        context={"cause": "fetch_failed", "scheme": "gh-artifact"},
        retryable=True,
    )
    assert error.detail.context["scheme"] == "gh-artifact"


@pytest.mark.parametrize("scheme", ["", "Gh-Artifact", "gh artifact"])
def test_dependency_failure_rejects_invalid_schemes(scheme: str) -> None:
    with pytest.raises(TypeError):
        DependencyFailure(
            "dependency_failure",
            context={"cause": "fetch_failed", "scheme": scheme},
            retryable=True,
        )


def test_reason_still_rejects_hyphens() -> None:
    with pytest.raises(TypeError):
        StoreFailure("store_failure", context={"reason": "write-failed"})


VALUE_SCHEMA_CASES = [
    ("int_ok", "store_busy", {"busy_timeout_ms": 0}, True),
    ("int_negative", "store_busy", {"busy_timeout_ms": -1}, False),
    ("int_bool", "store_busy", {"busy_timeout_ms": True}, False),
    ("int_given_str", "store_busy", {"busy_timeout_ms": "5"}, False),
    ("str_pattern_ok", "not_found", {"entity": "task", "id": "Any Id #1"}, True),
    ("str_pattern_mismatch", "not_found", {"entity": "Task"}, False),
    ("str_empty", "not_found", {"id": ""}, False),
    ("str_control_character", "not_found", {"id": "a\u0007"}, False),
    ("str_too_long", "not_found", {"id": "x" * 257}, False),
    ("str_256_ok", "not_found", {"id": "x" * 256}, True),
    ("str_given_int", "not_found", {"id": 5}, False),
    ("enum_ok", "output_failure", {"stream": "stderr"}, True),
    ("enum_outside_set", "output_failure", {"stream": "stdin"}, False),
    (
        "group_enum_ok",
        "plugin_not_found",
        {"group": "assay.context_resolvers", "name": "x"},
        True,
    ),
    ("group_enum_outside", "plugin_not_found", {"group": "assay.other"}, False),
    ("name_pattern_mismatch", "plugin_not_found", {"name": "Bad Name"}, False),
    ("operation_value_ok", "actor_required", {"operation": "task.register"}, True),
    ("operation_test_name_ok", "actor_required", {"operation": "test.probe"}, True),
    ("operation_unknown", "actor_required", {"operation": "task.delete"}, False),
    ("source_enum_ok", "invalid_actor", {"source": "mcp", "reason": "type"}, True),
    ("source_enum_outside", "invalid_actor", {"source": "header"}, False),
    ("actor_kind_enum_ok", "operation_forbidden", {"actor_kind": "assay"}, True),
    ("actor_kind_enum_outside", "operation_forbidden", {"actor_kind": "robot"}, False),
    ("parameter_option_ok", "input_unreadable", {"parameter": "--trusted-keys"}, True),
    ("parameter_positional_ok", "input_unreadable", {"parameter": "TASK_FILE"}, True),
    ("parameter_named_ok", "input_unreadable", {"parameter": "request"}, True),
    (
        "parameter_path_rejected",
        "input_unreadable",
        {"parameter": "/tmp/x.yaml"},
        False,
    ),
    (
        "parameter_env_rejected",
        "input_unreadable",
        {"parameter": "env:ASSAY_ACTOR"},
        False,
    ),
    ("digest_ok", "compiled_artifact_corrupt", {"artifact_digest": "0" * 64}, True),
    ("digest_upper", "compiled_artifact_corrupt", {"artifact_digest": "A" * 64}, False),
    (
        "exception_type_synthetic",
        "internal_error",
        {"exception_type": "<context_reused>"},
        True,
    ),
    ("exception_type_qualname", "internal_error", {"exception_type": "a.B_c"}, True),
    (
        "exception_type_locals",
        "internal_error",
        {"exception_type": "f.<locals>.E"},
        False,
    ),
    ("method_ok", "plugin_failure", {"method": "_resolve"}, True),
    ("method_bad", "plugin_failure", {"method": "Resolve"}, False),
    ("null_value", "not_found", {"id": None}, False),
    (
        "str_list_ok",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": ["o-1"]},
        True,
    ),
    (
        "str_list_empty",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": []},
        False,
    ),
    (
        "str_list_32_ok",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": ["o"] * 32},
        True,
    ),
    (
        "str_list_over_max",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": ["o"] * 33},
        False,
    ),
    (
        "str_list_item_not_str",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": [1]},
        False,
    ),
    (
        "str_list_not_list",
        "assessment_failed",
        {"cause": "x", "failed_outcomes": "o-1"},
        False,
    ),
    (
        "object_list_ok",
        "validation_failed",
        {
            "errors": [
                {"pointer": "", "type": "missing"},
                {"pointer": "/a/0", "type": "x"},
            ]
        },
        True,
    ),
    ("object_list_empty", "validation_failed", {"errors": []}, False),
    (
        "object_list_extra_key",
        "validation_failed",
        {"errors": [{"pointer": "", "type": "m", "msg": "x"}]},
        False,
    ),
    (
        "object_list_missing_key",
        "validation_failed",
        {"errors": [{"pointer": ""}]},
        False,
    ),
    (
        "object_list_bad_pointer",
        "validation_failed",
        {"errors": [{"pointer": "a/b", "type": "m"}]},
        False,
    ),
    (
        "object_list_bad_type",
        "validation_failed",
        {"errors": [{"pointer": "", "type": "Bad"}]},
        False,
    ),
    (
        "object_list_20_ok",
        "validation_failed",
        {"errors": [{"pointer": "", "type": "m"}] * 20},
        True,
    ),
    (
        "object_list_over_max",
        "validation_failed",
        {"errors": [{"pointer": "", "type": "m"}] * 21},
        False,
    ),
    ("object_list_item_not_object", "validation_failed", {"errors": ["x"]}, False),
]


@pytest.mark.parametrize(
    ("code", "context", "valid"),
    [case[1:] for case in VALUE_SCHEMA_CASES],
    ids=[case[0] for case in VALUE_SCHEMA_CASES],
)
def test_context_value_schemas(code: str, context: dict[str, Any], valid: bool) -> None:
    spec = ERROR_REGISTRY[code]
    kwargs: dict[str, Any] = {"context": context}
    if spec.retryable == "cause":
        kwargs["retryable"] = False
    if valid:
        error = spec.error_class(code, **kwargs)
        expected = _frozen_container_expectation(context)
        assert error.detail.context == expected
        if expected != context:
            assert error.detail.context != context
    else:
        with pytest.raises(TypeError):
            spec.error_class(code, **kwargs)


def test_every_safe_field_has_a_value_schema() -> None:
    schemas: dict[str, ContextFieldSpec] = {}
    for code, spec in ERROR_REGISTRY.items():
        assert list(spec.safe_context) == ROWS[code]["safe_context"], code
        for name, field_spec in {**spec.safe_context}.items():
            assert isinstance(field_spec, ContextFieldSpec)
            assert field_spec.kind in {"int", "str", "str_list", "object_list"}
            if field_spec.kind in {"str_list", "object_list"}:
                assert field_spec.max_items >= 1
            if field_spec.kind == "object_list":
                assert field_spec.item_fields is not None
            base = schemas.setdefault(name, field_spec)
            assert (base.kind, base.pattern, base.max_items) == (
                field_spec.kind,
                field_spec.pattern,
                field_spec.max_items,
            ), name
    for wspec in WARNING_REGISTRY.values():
        for field_spec in wspec.safe_context.values():
            assert field_spec.kind == "str"


@pytest.mark.parametrize(
    "case",
    json.loads((FIXTURES / "field_ref_cases.json").read_text("utf-8")),
    ids=lambda case: repr(case["value"])[:40],
)
def test_field_ref_grammar(case: dict[str, Any]) -> None:
    if case["valid"]:
        assert validate_field_ref(case["value"]) == case["value"]
        NotFound("not_found", field=case["value"])
    else:
        with pytest.raises(ValueError):
            validate_field_ref(case["value"])
        with pytest.raises(TypeError):
            NotFound("not_found", field=case["value"])


def test_retryable_required_exactly_for_cause_rows() -> None:
    cause_rows = {
        code for code, spec in ERROR_REGISTRY.items() if spec.retryable == "cause"
    }
    assert cause_rows == {"assessment_failed", "dependency_failure"}
    with pytest.raises(TypeError):
        AssessmentFailure("assessment_failed", context={"cause": "judge_timeout"})
    with pytest.raises(TypeError):
        AssessmentFailure("assessment_failed", retryable=True)
    with pytest.raises(TypeError):
        NotFound("not_found", retryable=False)
    retryable = AssessmentFailure(
        "assessment_failed", context={"cause": "judge_timeout"}, retryable=True
    )
    assert retryable.detail.retryable is True
    assert StoreFailure("store_busy").detail.retryable is True
    assert NotFound("not_found").detail.retryable is False


def test_detail_message_is_registry_summary() -> None:
    for code, spec in ERROR_REGISTRY.items():
        assert spec.summary == ROWS[code]["summary"]
        assert 1 <= len(spec.summary) <= 512
        if spec.category == "decision":
            error: AssayError = DecisionError(code)
        else:
            error = spec.error_class(code, **_raise_args(code))
        assert error.detail.message == spec.summary
        assert str(error) == spec.summary
        assert error.exit_code == spec.exit_code
        assert error.code == code
    with pytest.raises(ValidationError):
        ErrorDetail(code="not_found", message="Task t-1 is missing.")


def test_partial_only_accepted_by_assessment_failure() -> None:
    class Partial(BaseModel):
        n: int = 1

    with pytest.raises(TypeError):
        StoreFailure("store_busy", partial=Partial())
    with pytest.raises(TypeError):
        AssessmentFailure(
            "assessment_failed",
            context={"cause": "x"},
            retryable=False,
            partial={"n": 1},  # type: ignore[arg-type]
        )
    error = AssessmentFailure(
        "assessment_failed", context={"cause": "x"}, retryable=False, partial=Partial()
    )
    assert error.partial == Partial()
    assert NotFound("not_found").partial is None


def test_cause_is_kept_for_debugging_only() -> None:
    original = ValueError("secret detail")
    error = NotFound("not_found", cause=original)
    assert error.__cause__ is original
    assert "secret detail" not in error.detail.model_dump_json()


@pytest.mark.parametrize("code", list(ROWS))
def test_error_registry_vectors(code: str) -> None:
    row = ROWS[code]
    facade = ProbeFacade(actor=VECTORS["probe_actor"])
    request = ProbeRequest(outcome=row["probe_outcome"])
    result = to_result(PROBE_SPEC, lambda: facade.probe(request))
    assert envelope_line(result) == row["envelope"] + "\n"
    assert result.exit_code == row["exit"]
    if row["category"] == "decision":
        assert result.status == "decision"
        assert result.error is None
    else:
        assert result.error is not None
        assert result.error.code == code
