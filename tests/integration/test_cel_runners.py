import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from google.protobuf.descriptor_pb2 import FileDescriptorSet

from assay import AssertionTypeEnv, CelActivation, PortableCelArtifact
from assay._internal.cel import (
    CHECKED_EXPR_DESCRIPTOR_SHA256,
    PROFILE_OVERLOAD_IDS,
    PROFILE_SHA256,
    CelExprCheckRunner,
    build_activation,
    build_type_environment,
    canonical_artifact_bytes,
)
from assay.actors import Actor
from assay.config.models import ConfigLayers
from assay.contract.assertions import CelTypeRef, CelVariableDecl
from assay.contract.entities import (
    Actuals,
    AssertionEnv,
    Budget,
    OutcomeView,
    TaskView,
    WorkerIdentity,
)
from assay.contract.normalize import MappingTemplateRegistry, normalize_task_file
from assay.contract.primitives import DecimalLexeme, assert_no_float
from assay.errors import IntegrityFailure

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "cel"
    / "runner_portable_artifact_conformance.json"
)
FIXTURE_DATA = json.loads(FIXTURE.read_text("utf-8"))
CASES = FIXTURE_DATA["cases"]
ACTIVATION_FIXTURE_NAMES = (
    "timestamp_duration_activation.json",
    "double_activation.json",
    "budget_actuals_numeric.json",
    "mixed_numeric_comparison.json",
)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _environment(names: list[str]) -> AssertionTypeEnv:
    variables = tuple(
        CelVariableDecl(name=name, type=CelTypeRef(kind="dyn"))
        for name in sorted(names)
    )
    payload = {
        "profile": "assay/cel-profile-v1",
        "schema": "assay/cel-type-env-v1",
        "variables": [
            {
                "name": variable.name,
                "type": variable.type.model_dump(mode="json"),
            }
            for variable in variables
        ],
    }
    digest = hashlib.sha256(
        b"ASSAY-CEL-TYPE-ENV-V1\x00" + _canonical_json(payload)
    ).hexdigest()
    return AssertionTypeEnv(variables=variables, environment_digest=digest)


def _decode(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_decode(item) for item in value)
    if not isinstance(value, dict):
        return value
    if set(value) == {"$timestamp"}:
        return datetime.fromisoformat(value["$timestamp"])
    if set(value) == {"$duration"}:
        text = value["$duration"]
        assert text.endswith("s")
        return timedelta(seconds=int(text[:-1]))
    return {key: _decode(item) for key, item in value.items()}


def test_profile_and_checked_expression_descriptor_match_committed_bytes() -> None:
    profile = FIXTURE_DATA["profile"]
    descriptor = FIXTURE_DATA["checked_expr_descriptor"]
    descriptor_bytes = _decode_base64url(descriptor["file_descriptor_set_b64url"])
    descriptor_set = FileDescriptorSet.FromString(descriptor_bytes)

    assert tuple(profile["overload_ids"]) == PROFILE_OVERLOAD_IDS
    assert tuple(profile["overload_ids"]) == tuple(
        sorted(set(profile["overload_ids"]), key=lambda item: item.encode("utf-8"))
    )
    assert (
        PROFILE_SHA256
        == hashlib.sha256(_canonical_json(profile["overload_ids"])).hexdigest()
    )
    assert profile["sha256"] == PROFILE_SHA256
    assert (
        hashlib.sha256(descriptor_bytes).hexdigest()
        == descriptor["sha256"]
        == CHECKED_EXPR_DESCRIPTOR_SHA256
    )
    checked_file = next(
        file for file in descriptor_set.file if file.name == "cel/expr/checked.proto"
    )
    assert any(message.name == "CheckedExpr" for message in checked_file.message_type)


def _decode_base64url(value: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_builtin_runner_matches_portable_artifact_and_execution_goldens(
    case: dict[str, Any],
) -> None:
    runner = CelExprCheckRunner()
    environment = _environment(case["variables"])

    artifact = runner.compile(case["source"], environment)

    assert runner.compile(case["source"], environment) == artifact
    assert (
        artifact.type_environment.environment_digest
        == case["golden"]["environment_digest"]
    )
    assert artifact.checked_expr_b64url == case["golden"]["checked_expr_b64url"]
    assert artifact.checked_expr_sha256 == case["golden"]["checked_expr_sha256"]
    assert artifact.artifact_digest == case["golden"]["artifact_digest"]
    assert (
        list(artifact.direct_evidence_roots) == case["golden"]["direct_evidence_roots"]
    )
    assert list(artifact.direct_context_roots) == case["golden"]["direct_context_roots"]
    assert canonical_artifact_bytes(artifact) == _decode_base64url(
        case["golden"]["canonical_artifact_b64url"]
    )
    assert (
        hashlib.sha256(canonical_artifact_bytes(artifact)).hexdigest()
        == case["golden"]["canonical_artifact_sha256"]
    )

    activation = CelActivation(
        artifact_digest=artifact.artifact_digest,
        values=_decode(case["activation"]),
    )
    assert (
        runner.execute(
            artifact,
            activation,
            task_id=f"golden:{case['name']}",
            dod_version=1,
        ).status
        == case["status"]
    )


class RecompilingTestRunner(CelExprCheckRunner):
    _name = "recompiling-test-runner"

    def __init__(self) -> None:
        self.execution_started = False

    def execute(
        self,
        artifact: Any,
        activation: CelActivation,
        *,
        task_id: str,
        dod_version: int,
    ) -> Any:
        candidate = self.compile(artifact.rewritten, artifact.type_environment)
        candidate_payload = candidate.model_dump(
            mode="json",
            by_alias=True,
            exclude={"artifact_digest"},
        )
        candidate_payload["source"] = artifact.source
        candidate_payload["artifact_digest"] = hashlib.sha256(
            b"ASSAY-CEL-ARTIFACT-V1\x00" + _canonical_json(candidate_payload)
        ).hexdigest()
        candidate = PortableCelArtifact.model_validate(candidate_payload)
        if canonical_artifact_bytes(candidate) != canonical_artifact_bytes(artifact):
            raise IntegrityFailure(
                "compiled_recompile_mismatch",
                context={
                    "task_id": task_id,
                    "dod_version": dod_version,
                    "artifact_digest": artifact.artifact_digest,
                    "runner": self.name,
                },
            )
        self.execution_started = True
        return super().execute(
            artifact,
            activation,
            task_id=task_id,
            dod_version=dod_version,
        )


def test_recompiling_runner_compares_before_execution() -> None:
    built_in = CelExprCheckRunner()
    runner = RecompilingTestRunner()
    environment = _environment(["record"])
    artifact = built_in.compile("record.value == 1", environment)
    divergent = artifact.model_copy(update={"rewritten": "record.value == 2"})
    payload = divergent.model_dump(
        mode="json", by_alias=True, exclude={"artifact_digest"}
    )
    divergent = divergent.model_copy(
        update={
            "artifact_digest": hashlib.sha256(
                b"ASSAY-CEL-ARTIFACT-V1\x00" + _canonical_json(payload)
            ).hexdigest()
        }
    )
    activation = CelActivation(
        artifact_digest=divergent.artifact_digest,
        values={"record": {"value": 1}},
    )

    with pytest.raises(IntegrityFailure) as raised:
        runner.execute(
            divergent,
            activation,
            task_id="acme#42",
            dod_version=2,
        )

    assert raised.value.code == "compiled_recompile_mismatch"
    assert runner.execution_started is False


def test_recompiling_runner_executes_a_rewritten_persisted_artifact() -> None:
    normalized = normalize_task_file(
        "task: recompile-rewritten\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: recompile rewritten\n"
        "  evidence:\n"
        "    report-item:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: values\n"
        "      check: deterministic\n"
        "      evidence: [report-item]\n"
        "      assert: value == 1\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )
    artifact = normalized.dod.compilation.criteria[0].assertion
    assert artifact is not None
    activation = build_activation(
        artifact,
        AssertionEnv(
            task=TaskView(
                task_id="recompile-rewritten",
                task_type="test",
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
            evidence={"report-item": {"value": 1}},
            context={},
        ),
        normalized.dod.compilation.evidence_aliases,
    )
    runner = RecompilingTestRunner()

    result = runner.execute(
        artifact,
        activation,
        task_id=normalized.dod.task_id,
        dod_version=normalized.dod.version,
    )

    assert result.status == "pass"
    assert runner.execution_started is True


def test_normalized_ast_rewrite_artifact_loads_and_executes_without_source_state() -> (
    None
):
    runner = CelExprCheckRunner()
    normalized = normalize_task_file(
        "task: ast-rewrite\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: ast rewrite\n"
        "  evidence:\n"
        "    report-item:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: values\n"
        "      check: deterministic\n"
        "      evidence: [report-item]\n"
        "      assert: items.all(x, x > 1)\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=runner,
    )
    compiled = normalized.dod.compilation.criteria[0]
    assert compiled.assertion is not None
    persisted = compiled.assertion.model_validate_json(
        canonical_artifact_bytes(compiled.assertion)
    )
    activation = build_activation(
        persisted,
        AssertionEnv(
            task=TaskView(
                task_id="ast-rewrite",
                task_type="test",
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
            evidence={"report-item": {"items": (2, 3)}},
            context={},
        ),
        normalized.dod.compilation.evidence_aliases,
    )

    assert persisted.source == "items.all(x, x > 1)"
    assert persisted.rewritten == "report_item.items.all(x, x > 1)"
    assert (
        runner.execute(
            persisted,
            activation,
            task_id=normalized.dod.task_id,
            dod_version=normalized.dod.version,
        ).status
        == "pass"
    )


@pytest.mark.parametrize(
    ("source", "value", "status"),
    [
        ("record.value == 500.0", 500, "pass"),
        ("double(record.value) == 500.0", 500, "pass"),
        ("record.value + 1 > 0", 9_223_372_036_854_775_807, "evaluation_error"),
        ("record.value / 0 == 1", 1, "evaluation_error"),
    ],
)
def test_numeric_profile_and_integer_faults_are_fail_closed(
    source: str,
    value: int,
    status: str,
) -> None:
    runner = CelExprCheckRunner()
    environment = _environment(["record"])
    artifact = runner.compile(source, environment)
    activation = CelActivation(
        artifact_digest=artifact.artifact_digest,
        values={"record": {"value": value}},
    )

    result = runner.execute(
        artifact,
        activation,
        task_id="numeric-profile",
        dod_version=1,
    )

    assert result.status == status
    assert_no_float(artifact.model_dump(mode="json", by_alias=True))


def test_typed_and_rewritten_artifact_goldens_are_pinned() -> None:
    goldens = FIXTURE_DATA["typed_goldens"]
    environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=(),
        context_identifiers=(),
    )

    assert environment.environment_digest == goldens["environment_digest"]
    typed = CelExprCheckRunner().compile(
        goldens["typed_artifact"]["source"],
        environment,
    )
    _assert_artifact_golden(typed, goldens["typed_artifact"])

    normalized = normalize_task_file(
        "task: rewritten-golden\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: rewritten golden\n"
        "  evidence:\n"
        "    report-item:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: value\n"
        "      check: deterministic\n"
        "      evidence: [report-item]\n"
        f"      assert: {goldens['rewritten_artifact']['source']}\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )
    rewritten = normalized.dod.compilation.criteria[0].assertion
    assert rewritten is not None
    _assert_artifact_golden(rewritten, goldens["rewritten_artifact"])


@pytest.mark.parametrize("fixture_name", ACTIVATION_FIXTURE_NAMES)
def test_activation_fixture_executes_on_builtin_runner(fixture_name: str) -> None:
    fixture = json.loads((FIXTURE.parent / fixture_name).read_text("utf-8"))
    runner = CelExprCheckRunner()
    if fixture["kind"] == "typed_assertion":
        environment = build_type_environment(
            expression_kind="assert",
            evidence_identifiers=tuple(fixture["evidence_identifiers"]),
            context_identifiers=tuple(fixture["context_identifiers"]),
        )
        artifact = runner.compile(fixture["source"], environment)
        activation = build_activation(
            artifact,
            _assertion_environment(fixture["environment"]),
            (),
        )
    else:
        environment = _environment(fixture["variables"])
        artifact = runner.compile(fixture["source"], environment)
        activation = CelActivation(
            artifact_digest=artifact.artifact_digest,
            values=_decode(fixture["activation"]),
        )

    assert _encode_runtime(activation.values) == fixture["activation_golden"]
    assert (
        runner.execute(
            artifact,
            activation,
            task_id=f"fixture:{fixture_name}",
            dod_version=1,
        ).status
        == fixture["status"]
    )


def test_typed_activation_matches_conformance_golden() -> None:
    golden = FIXTURE_DATA["typed_goldens"]["activation"]
    environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=(),
        context_identifiers=(),
    )
    artifact = CelExprCheckRunner().compile(golden["source"], environment)
    activation = build_activation(
        artifact,
        _assertion_environment(golden["environment"]),
        (),
    )

    assert _encode_runtime(activation.values) == golden["values"]


def _assert_artifact_golden(
    artifact: PortableCelArtifact,
    golden: dict[str, Any],
) -> None:
    assert artifact.source == golden["source"]
    assert artifact.rewritten == golden["rewritten"]
    assert artifact.type_environment.environment_digest == golden["environment_digest"]
    assert artifact.checked_expr_b64url == golden["checked_expr_b64url"]
    assert artifact.checked_expr_sha256 == golden["checked_expr_sha256"]
    assert artifact.artifact_digest == golden["artifact_digest"]
    assert (
        hashlib.sha256(canonical_artifact_bytes(artifact)).hexdigest()
        == golden["canonical_artifact_sha256"]
    )
    assert list(artifact.direct_evidence_roots) == golden["direct_evidence_roots"]
    assert list(artifact.direct_context_roots) == golden["direct_context_roots"]


def _assertion_environment(value: dict[str, Any]) -> AssertionEnv:
    evidence = {
        name: _decode_assertion_value(item)
        for name, item in value.get("evidence", {}).items()
    }
    context = {
        name: _decode_assertion_value(item)
        for name, item in value.get("context", {}).items()
    }
    return AssertionEnv(
        task=TaskView.model_validate(value["task"]),
        outcome=OutcomeView.model_validate(value["outcome"]),
        evidence=evidence,
        context=context,
    )


def _decode_assertion_value(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_decode_assertion_value(item) for item in value)
    if not isinstance(value, dict):
        return value
    if set(value) == {"$decimal"}:
        return DecimalLexeme(text=value["$decimal"])
    return {key: _decode_assertion_value(item) for key, item in value.items()}


def _encode_runtime(value: Any) -> Any:
    if isinstance(value, datetime):
        return {"$timestamp": value.isoformat().replace("+00:00", "Z")}
    if isinstance(value, timedelta):
        seconds = int(value.total_seconds())
        return {"$duration": f"{seconds}s"}
    if isinstance(value, Mapping):
        return {key: _encode_runtime(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_encode_runtime(item) for item in value]
    return value
