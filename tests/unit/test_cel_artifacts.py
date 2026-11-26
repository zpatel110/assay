import base64
import hashlib
import inspect
import json
import struct
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from assay import (
    AssertionTypeEnv,
    CelActivation,
    CelCompatibility,
    CheckRunner,
    PortableCelArtifact,
    PortableCelArtifactEnvelope,
)
from assay._internal.cel import (
    CHECKED_EXPR_DESCRIPTOR_SHA256,
    PROFILE_OVERLOAD_IDS,
    PROFILE_SHA256,
    CelExprCheckRunner,
    build_activation,
    build_type_environment,
    canonical_artifact_bytes,
    check_active_artifacts,
    checked_expression_bytes,
    preflight_active_artifacts,
    rewrite_expression,
    select_startup_dods,
)
from assay.actors import Actor
from assay.config.models import ConfigLayers
from assay.contract.assertions import CelTypeRef, CelVariableDecl, domain_digest
from assay.contract.entities import (
    Actuals,
    AssertionEnv,
    Budget,
    EvidenceAlias,
    OutcomeView,
    ReadbackEnv,
    TaskView,
    WorkerIdentity,
)
from assay.contract.normalize import MappingTemplateRegistry, normalize_task_file
from assay.contract.primitives import DecimalLexeme
from assay.errors import (
    IntegrityFailure,
    InternalError,
    RuntimeConfigurationFailure,
    ValidationFailed,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cel"


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _environment() -> AssertionTypeEnv:
    variables = (
        CelVariableDecl(name="context", type=CelTypeRef(kind="dyn")),
        CelVariableDecl(name="record", type=CelTypeRef(kind="dyn")),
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


def _artifact() -> PortableCelArtifact:
    return CelExprCheckRunner().compile("record.value == 1", _environment())


def _with_artifact_updates(
    artifact: PortableCelArtifact, updates: dict[str, object]
) -> PortableCelArtifactEnvelope:
    payload = artifact.model_dump(mode="json", by_alias=True)
    payload.update(updates)
    payload["artifact_digest"] = hashlib.sha256(
        b"ASSAY-CEL-ARTIFACT-V1\x00"
        + _canonical_json(
            {key: value for key, value in payload.items() if key != "artifact_digest"}
        )
    ).hexdigest()
    return PortableCelArtifactEnvelope.model_validate(payload)


def test_check_runner_compatibility_identity_is_keyword_only() -> None:
    parameters = inspect.signature(CheckRunner.check_compatibility).parameters

    assert tuple(parameters) == ("self", "artifact", "task_id", "dod_version")
    assert parameters["task_id"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["dod_version"].kind is inspect.Parameter.KEYWORD_ONLY
    return_type = CheckRunner.artifact_versions.fget.__annotations__["return"]
    item_type, repetition = get_args(return_type)
    assert repetition is Ellipsis
    assert get_args(item_type) == ("assay/cel-artifact-v1",)


def test_check_runner_execute_identity_is_keyword_only() -> None:
    parameters = inspect.signature(CheckRunner.execute).parameters

    assert tuple(parameters) == (
        "self",
        "artifact",
        "activation",
        "task_id",
        "dod_version",
    )
    assert parameters["task_id"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["dod_version"].kind is inspect.Parameter.KEYWORD_ONLY


def test_artifact_bytes_and_digests_are_canonical() -> None:
    artifact = _artifact()
    expected = _canonical_json(artifact.model_dump(mode="json", by_alias=True))

    assert canonical_artifact_bytes(artifact) == expected
    checked = checked_expression_bytes(artifact)
    assert checked_expression_bytes(artifact) == checked
    assert artifact.checked_expr_sha256 == hashlib.sha256(checked).hexdigest()
    assert artifact.profile_sha256 == PROFILE_SHA256
    assert artifact.checked_expr_descriptor_sha256 == CHECKED_EXPR_DESCRIPTOR_SHA256
    assert (
        artifact.artifact_digest
        == hashlib.sha256(
            b"ASSAY-CEL-ARTIFACT-V1\x00"
            + _canonical_json(
                artifact.model_dump(
                    mode="json", by_alias=True, exclude={"artifact_digest"}
                )
            )
        ).hexdigest()
    )


def test_portable_artifact_json_schema_matches_golden() -> None:
    golden = json.loads(
        (FIXTURES / "portable_artifact_schema_golden.json").read_text("utf-8")
    )
    schema = PortableCelArtifact.model_json_schema(by_alias=True)
    canonical = _canonical_json(schema)

    assert hashlib.sha256(canonical).hexdigest() == golden["canonical_sha256"]
    assert sorted(schema["properties"]) == golden["properties"]
    assert "schema_" not in schema["properties"]


@pytest.mark.parametrize("control", ["\t", "\n", "\r"])
def test_artifact_source_and_rewritten_allow_cel_whitespace_controls(
    control: str,
) -> None:
    artifact = _artifact()
    text = f"record.value =={control}1"
    loaded = _with_artifact_updates(
        artifact,
        {
            "source": text,
            "rewritten": text,
        },
    )

    strict = PortableCelArtifact.model_validate(
        loaded.model_dump(mode="json", by_alias=True)
    )

    assert strict.source == text
    assert strict.rewritten == text


@pytest.mark.parametrize("control", ["\x00", "\x08", "\x0b", "\x0c", "\x1f", "\x7f"])
def test_artifact_source_and_rewritten_reject_other_controls(control: str) -> None:
    artifact = _artifact()
    text = f"record.value =={control}1"

    with pytest.raises(ValidationError, match="control characters"):
        _with_artifact_updates(
            artifact,
            {
                "source": text,
                "rewritten": text,
            },
        )


def test_compatibility_reports_caller_supplied_identity() -> None:
    runner = CelExprCheckRunner()
    artifact = _artifact()

    compatibility = runner.check_compatibility(
        artifact, task_id="acme#42", dod_version=2
    )

    assert isinstance(compatibility, CelCompatibility)
    assert compatibility.task_id == "acme#42"
    assert compatibility.dod_version == 2
    assert compatibility.artifact_digest == artifact.artifact_digest
    assert compatibility.compatible is True
    assert compatibility.error_code is None
    assert compatibility.error_context == {}


@pytest.mark.parametrize(
    ("field", "value", "error_code"),
    [
        (
            "schema",
            "assay/cel-artifact-v2",
            "compiled_artifact_version_unsupported",
        ),
        ("profile", "assay/cel-profile-v2", "compiled_profile_unsupported"),
        (
            "artifact_digest",
            "0" * 64,
            "compiled_artifact_digest_mismatch",
        ),
    ],
)
def test_compatibility_fails_closed(field: str, value: str, error_code: str) -> None:
    artifact = _artifact()
    updates: dict[str, object] = {field: value}
    if field == "profile":
        artifact_input = _unknown_profile_artifact(artifact)
    elif field == "artifact_digest":
        artifact_input = artifact.model_copy(update=updates)
    else:
        artifact_input = _with_artifact_updates(artifact, updates)

    result = CelExprCheckRunner().check_compatibility(
        artifact_input, task_id="acme#42", dod_version=2
    )

    assert result.compatible is False
    assert result.error_code == error_code
    assert result.task_id == "acme#42"
    assert result.dod_version == 2


@pytest.mark.parametrize(
    ("artifact_factory", "error_code", "expected_context"),
    [
        (
            lambda artifact: _with_artifact_updates(
                artifact, {"schema": "assay/cel-artifact-v2"}
            ),
            "compiled_artifact_version_unsupported",
            {
                "task_id": "acme#42",
                "dod_version": 2,
                "runner": "cel-expr-python",
            },
        ),
        (
            lambda artifact: _unknown_profile_artifact(artifact),
            "compiled_profile_unsupported",
            {
                "task_id": "acme#42",
                "dod_version": 2,
                "runner": "cel-expr-python",
            },
        ),
        (
            lambda artifact: _unknown_overload_artifact(artifact),
            "compiled_artifact_unsupported",
            None,
        ),
    ],
)
def test_validated_envelopes_reach_unsupported_execute_failures(
    artifact_factory: Callable[[PortableCelArtifact], PortableCelArtifactEnvelope],
    error_code: str,
    expected_context: dict[str, object] | None,
) -> None:
    artifact = artifact_factory(_artifact())
    runner = CelExprCheckRunner()
    activation = CelActivation(
        artifact_digest=artifact.artifact_digest,
        values={"record": {"value": 1}},
    )

    compatibility = runner.check_compatibility(
        artifact, task_id="acme#42", dod_version=2
    )

    assert compatibility.error_code == error_code
    with pytest.raises(RuntimeConfigurationFailure) as raised:
        runner.execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=2,
        )
    assert raised.value.code == error_code
    if expected_context is None:
        expected_context = {
            "task_id": "acme#42",
            "dod_version": 2,
            "artifact_digest": artifact.artifact_digest,
            "runner": "cel-expr-python",
        }
    assert raised.value.detail.context == expected_context


def _unknown_profile_artifact(
    artifact: PortableCelArtifact,
) -> PortableCelArtifactEnvelope:
    environment = artifact.type_environment.model_dump(mode="json", by_alias=True)
    environment["profile"] = "assay/cel-profile-v2"
    environment["environment_digest"] = hashlib.sha256(
        b"ASSAY-CEL-TYPE-ENV-V1\x00"
        + _canonical_json(
            {
                key: value
                for key, value in environment.items()
                if key != "environment_digest"
            }
        )
    ).hexdigest()
    return _with_artifact_updates(
        artifact,
        {
            "profile": "assay/cel-profile-v2",
            "type_environment": environment,
        },
    )


def _unknown_overload_artifact(
    artifact: PortableCelArtifact,
) -> PortableCelArtifactEnvelope:
    checked = checked_expression_bytes(artifact)
    assert checked.count(b"equals") == 1
    checked = checked.replace(b"equals", b"bogus!")
    return _with_artifact_updates(
        artifact,
        {
            "checked_expr_b64url": base64.urlsafe_b64encode(checked)
            .rstrip(b"=")
            .decode("ascii"),
            "checked_expr_sha256": hashlib.sha256(checked).hexdigest(),
        },
    )


@pytest.mark.parametrize(
    ("artifact_factory", "error_code"),
    [
        (
            lambda artifact: _with_artifact_updates(
                artifact,
                {
                    "checked_expr_b64url": "AA",
                    "checked_expr_sha256": hashlib.sha256(b"\x00").hexdigest(),
                },
            ),
            "compiled_artifact_corrupt",
        ),
        (
            lambda artifact: _type_environment_mismatch_artifact(artifact),
            "compiled_type_environment_mismatch",
        ),
    ],
)
def test_execute_rejects_corrupt_and_type_environment_mismatch(
    artifact_factory: Callable[[PortableCelArtifact], PortableCelArtifactEnvelope],
    error_code: str,
) -> None:
    artifact = artifact_factory(_artifact())
    activation = CelActivation(
        artifact_digest=artifact.artifact_digest,
        values={"record": {}},
    )

    with pytest.raises(IntegrityFailure) as raised:
        CelExprCheckRunner().execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=2,
        )

    assert raised.value.code == error_code
    assert raised.value.detail.context == {
        "task_id": "acme#42",
        "dod_version": 2,
        "artifact_digest": artifact.artifact_digest,
    }


def _type_environment_mismatch_artifact(
    artifact: PortableCelArtifact,
) -> PortableCelArtifactEnvelope:
    environment = artifact.type_environment.model_dump(mode="json", by_alias=True)
    environment["environment_digest"] = "0" * 64
    return _with_artifact_updates(
        artifact,
        {
            "type_environment": environment,
        },
    )


def test_execute_rejects_activation_for_another_artifact() -> None:
    artifact = _artifact()
    activation = CelActivation(artifact_digest="0" * 64, values={"record": {}})

    with pytest.raises(InternalError) as raised:
        CelExprCheckRunner().execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=2,
        )

    assert raised.value.code == "activation_contract_invalid"
    assert raised.value.detail.context == {
        "task_id": "acme#42",
        "dod_version": 2,
    }


def test_execute_rejects_missing_typed_task_activation_members() -> None:
    runner = CelExprCheckRunner()
    environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=(),
        context_identifiers=(),
    )
    artifact = runner.compile("task.task_id == 'acme#42'", environment)
    activation = CelActivation(
        artifact_digest=artifact.artifact_digest,
        values={
            "task": {
                "task_id": "acme#42",
            }
        },
    )

    with pytest.raises(InternalError) as raised:
        runner.execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=1,
        )

    assert raised.value.code == "activation_contract_invalid"
    assert raised.value.detail.context == {
        "task_id": "acme#42",
        "dod_version": 1,
    }


def test_expression_rewrite_uses_ast_offsets_and_preserves_source_bytes() -> None:
    aliases = (EvidenceAlias(original="proof-item", alias="proof_item"),)
    source = (
        'label == "é" && items.all(x, x > 1) && '
        "items.exists(item, item == label) // unchanged\r\n"
    )

    rewritten = rewrite_expression(source, evidence=aliases)

    assert rewritten == (
        'proof_item.label == "é" && proof_item.items.all(x, x > 1) && '
        "proof_item.items.exists(item, item == proof_item.label) // unchanged\r\n"
    )


@pytest.mark.parametrize(
    "source",
    [
        "size == 1",
        "matches == 1",
        "all == 1",
        "true == false",
        "context == context",
    ],
)
def test_expression_rewrite_does_not_qualify_reserved_cel_names(source: str) -> None:
    aliases = (EvidenceAlias(original="proof-item", alias="proof_item"),)

    assert rewrite_expression(source, evidence=aliases) == source


def test_type_environments_are_typed_sorted_and_expression_specific() -> None:
    assertion = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=("z_record", "a_record"),
        context_identifiers=("limit",),
    )
    readback = build_type_environment(
        expression_kind="readback",
        evidence_identifiers=("receipt",),
        context_identifiers=(),
    )

    assert tuple(variable.name for variable in assertion.variables) == (
        "a_record",
        "context",
        "outcome",
        "task",
        "z_record",
    )
    task = next(
        variable.type for variable in assertion.variables if variable.name == "task"
    )
    outcome = next(
        variable.type for variable in assertion.variables if variable.name == "outcome"
    )
    assert task.kind == outcome.kind == "object"
    assert tuple(field.name for field in task.fields) == (
        "budget",
        "registered_at",
        "task_id",
        "task_type",
        "work_type",
    )
    assert tuple(variable.name for variable in readback.variables) == (
        "committed",
        "proposal",
    )
    assert all(variable.type.kind == "object" for variable in readback.variables)


def test_activation_flattens_direct_roots_and_converts_typed_decimals() -> None:
    runner = CelExprCheckRunner()
    environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=("record",),
        context_identifiers=("limit", "unused"),
    )
    artifact = runner.compile(
        "record.cost < task.budget.cost && outcome.actuals.cost < context.limit",
        environment,
    )
    activation = build_activation(
        artifact,
        AssertionEnv(
            task=TaskView(
                task_id="acme#42",
                task_type="billing",
                work_type="delivery",
                budget=Budget(cost="10.5"),
                registered_at="2026-11-15T08:00:00Z",
            ),
            outcome=OutcomeView(
                actuals=Actuals(cost="9.25"),
                submitted_at="2026-11-15T09:00:00Z",
                attempt=1,
                worker=WorkerIdentity(agent_id="agent-1"),
            ),
            evidence={
                "proof-item": {"cost": DecimalLexeme(text="8.5")},
            },
            context={
                "limit": DecimalLexeme(text="10"),
                "unused": "not activated",
            },
        ),
        (EvidenceAlias(original="proof-item", alias="record"),),
    )

    assert tuple(activation.values) == ("context", "outcome", "record", "task")
    assert activation.values["record"] == {"cost": 8.5}
    assert activation.values["context"] == {"limit": 10.0}
    assert activation.values["task"]["budget"]["cost"] == 10.5
    assert activation.values["outcome"]["actuals"]["cost"] == 9.25
    assert (
        runner.execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=1,
        ).status
        == "pass"
    )


def test_readback_activation_uses_alias_members_under_reserved_roots() -> None:
    runner = CelExprCheckRunner()
    environment = build_type_environment(
        expression_kind="readback",
        evidence_identifiers=("refund_record",),
        context_identifiers=(),
    )
    artifact = runner.compile(
        "proposal.refund_record.amount == committed.refund_record.amount",
        environment,
    )

    activation = build_activation(
        artifact,
        ReadbackEnv(
            proposal={"refund-record": {"amount": 7}},
            committed={"refund-record": {"amount": 7}},
        ),
        (EvidenceAlias(original="refund-record", alias="refund_record"),),
    )

    assert activation.values == {
        "committed": {"refund_record": {"amount": 7}},
        "proposal": {"refund_record": {"amount": 7}},
    }
    assert (
        runner.execute(
            artifact,
            activation,
            task_id="acme#42",
            dod_version=1,
        ).status
        == "pass"
    )


def test_active_artifact_check_retains_repeats_and_rejects_aggregate_mutation() -> None:
    normalized = normalize_task_file(
        "task: compatibility\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: compatibility\n"
        "  evidence:\n"
        "    report:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: values\n"
        "      check: deterministic\n"
        "      evidence: [report]\n"
        "      when: enabled\n"
        "      assert: value == 1\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )
    dod = normalized.dod
    expected_artifacts = sum(
        int(item.assertion is not None) + int(item.guard is not None)
        for item in dod.compilation.criteria
    ) + int(dod.compilation.readback is not None)
    runner = CelExprCheckRunner()

    compatible = check_active_artifacts((dod, dod), runner)

    assert len(compatible) == expected_artifacts * 2
    assert all(result.compatible for result in compatible)
    mutated_compilation = dod.compilation.model_copy(
        update={"compilation_digest": "0" * 64}
    )
    mutated = dod.model_copy(update={"compilation": mutated_compilation})
    incompatible = check_active_artifacts((mutated,), runner)
    assert len(incompatible) == expected_artifacts
    assert all(
        result.error_code == "compiled_contract_invalid" for result in incompatible
    )
    assert all(
        result.error_context
        == {
            "task_id": dod.task_id,
            "dod_version": dod.version,
        }
        for result in incompatible
    )


@pytest.mark.parametrize(
    "updates",
    [
        {"schema": "assay/cel-artifact-v2"},
        {"profile_sha256": "0" * 64},
    ],
)
def test_active_check_validates_aggregate_before_support_and_known_profile(
    updates: dict[str, object],
) -> None:
    normalized = normalize_task_file(
        "task: load-order\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: load order\n"
        "  evidence:\n"
        "    report:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: value\n"
        "      check: deterministic\n"
        "      evidence: [report]\n"
        "      assert: value == 1\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )
    dod = normalized.dod
    compiled = dod.compilation.criteria[0]
    assert compiled.assertion is not None
    mutated_artifact = _with_artifact_updates(compiled.assertion, updates)
    mutated_criterion = compiled.model_copy(update={"assertion": mutated_artifact})
    mutated_compilation = dod.compilation.model_copy(
        update={"criteria": (mutated_criterion,)}
    )
    mutated_dod = dod.model_copy(update={"compilation": mutated_compilation})

    result = check_active_artifacts((mutated_dod,), CelExprCheckRunner())

    assert len(result) == 1
    assert result[0].error_code == "compiled_contract_invalid"
    assert result[0].error_context == {
        "task_id": "load-order",
        "dod_version": 1,
    }


def test_compatibility_rejects_checked_paths_outside_persisted_typed_parts() -> None:
    lax_variables = (CelVariableDecl(name="task", type=CelTypeRef(kind="dyn")),)
    lax_payload = {
        "schema": "assay/cel-type-env-v1",
        "profile": "assay/cel-profile-v1",
        "variables": [
            item.model_dump(mode="json", by_alias=True) for item in lax_variables
        ],
    }
    lax_environment = AssertionTypeEnv(
        variables=lax_variables,
        environment_digest=domain_digest(
            b"ASSAY-CEL-TYPE-ENV-V1\x00",
            lax_payload,
        ),
    )
    artifact = CelExprCheckRunner().compile(
        "task.assigned_to == 'agent-1'",
        lax_environment,
    )
    typed_environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=(),
        context_identifiers=(),
    )
    mutated = _with_artifact_updates(
        artifact,
        {
            "type_environment": typed_environment.model_dump(
                mode="json",
                by_alias=True,
            )
        },
    )

    result = CelExprCheckRunner().check_compatibility(
        mutated,
        task_id="acme#42",
        dod_version=1,
    )

    assert result.error_code == "compiled_contract_invalid"
    assert result.error_context == {
        "task_id": "acme#42",
        "dod_version": 1,
    }


@pytest.mark.parametrize(
    ("open_task", "submitted_outcome", "readback_state", "selected"),
    [
        (True, False, None, True),
        (False, True, None, True),
        # LLD-08 is Draft. Realign these named state literals when it is reviewed.
        (False, False, "pending", True),
        (False, False, "committed", True),
        (False, False, "not_executed", True),
        (False, False, "leaked", True),
        (False, False, "cancelled", False),
    ],
)
def test_startup_dod_selection_matrix(
    open_task: bool,
    submitted_outcome: bool,
    readback_state: str | None,
    selected: bool,
) -> None:
    dod = _normalized_dod("startup-selection")

    result = select_startup_dods(
        open_task_dods=(dod,) if open_task else (),
        submitted_outcome_dods=(dod,) if submitted_outcome else (),
        readback_expectations=()
        if readback_state is None
        else ((readback_state, dod),),
    )

    assert result == ((dod,) if selected else ())


class CompatibilityFailureRunner(CelExprCheckRunner):
    def __init__(self, error_code: str) -> None:
        self.error_code = error_code

    def check_compatibility(
        self,
        artifact: PortableCelArtifactEnvelope,
        *,
        task_id: str,
        dod_version: int,
    ) -> CelCompatibility:
        context: dict[str, object] = {
            "task_id": task_id,
            "dod_version": dod_version,
        }
        if self.error_code not in {
            "compiled_contract_invalid",
            "compiled_artifact_version_unsupported",
            "compiled_profile_unsupported",
        }:
            context["artifact_digest"] = artifact.artifact_digest
        if self.error_code in {
            "compiled_recompile_mismatch",
            "compiled_artifact_unsupported",
            "compiled_artifact_version_unsupported",
            "compiled_profile_unsupported",
        }:
            context["runner"] = self.name
        return CelCompatibility(
            task_id=task_id,
            dod_version=dod_version,
            artifact_digest=artifact.artifact_digest,
            compatible=False,
            runner=self.name,
            runner_version=self.version,
            artifact_schema=artifact.schema_,
            error_code=self.error_code,  # type: ignore[arg-type]
            error_context=context,
        )


@pytest.mark.parametrize(
    ("error_code", "error_class"),
    [
        ("compiled_artifact_corrupt", IntegrityFailure),
        ("compiled_artifact_digest_mismatch", IntegrityFailure),
        ("compiled_type_environment_mismatch", IntegrityFailure),
        ("compiled_contract_invalid", IntegrityFailure),
        ("compiled_recompile_mismatch", IntegrityFailure),
        ("compiled_artifact_unsupported", RuntimeConfigurationFailure),
        ("compiled_artifact_version_unsupported", RuntimeConfigurationFailure),
        ("compiled_profile_unsupported", RuntimeConfigurationFailure),
    ],
)
def test_preflight_raises_the_compatibility_failure_before_work(
    error_code: str,
    error_class: type[IntegrityFailure | RuntimeConfigurationFailure],
) -> None:
    work_started = False

    with pytest.raises(error_class) as raised:
        preflight_active_artifacts(
            (_normalized_dod("preflight"),),
            CompatibilityFailureRunner(error_code),
        )
        work_started = True

    assert work_started is False
    assert raised.value.code == error_code


@pytest.mark.parametrize(
    ("source", "unsupported_overload"),
    [
        ("timestamp('2026-01-01T00:00:00Z').getHours() == 0", "timestamp_to_hours"),
        ("dyn(1) == 1", "to_dyn"),
        ("uint(1) == 1u", "int64_to_uint64"),
        ("bytes('x') == b'x'", "string_to_bytes"),
    ],
)
def test_registration_rejects_overloads_outside_the_pinned_profile(
    source: str,
    unsupported_overload: str,
) -> None:
    with pytest.raises(ValidationFailed) as raised:
        _normalize_assertion(source)

    assert unsupported_overload not in PROFILE_OVERLOAD_IDS
    assert raised.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_type",
    }


@pytest.mark.parametrize(
    "source",
    [
        "task.registered_at == 'x'",
        "task.task_id > 5",
        "outcome.attempt == 'a'",
    ],
)
def test_declared_leaf_type_errors_fail_registration(source: str) -> None:
    with pytest.raises(ValidationFailed) as raised:
        _normalize_assertion(source)

    assert raised.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_type",
    }


def test_declared_nullable_costs_allow_numeric_comparison() -> None:
    normalized = _normalize_assertion(
        "outcome.actuals.cost <= task.budget.cost",
    )

    assert normalized.dod.compilation.criteria[0].assertion is not None


def test_non_finite_double_literal_fails_registration() -> None:
    with pytest.raises(ValidationFailed) as raised:
        _normalize_assertion("r.v < 1e999")

    assert raised.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_type",
    }


def test_stored_non_finite_double_is_a_compiled_contract_failure() -> None:
    artifact = CelExprCheckRunner().compile("record.value < 1.0", _environment())
    checked = checked_expression_bytes(artifact)
    finite = b"\x29" + struct.pack("<d", 1.0)
    non_finite = b"\x29" + struct.pack("<d", float("inf"))
    assert checked.count(finite) == 1
    stored = _with_artifact_updates(
        artifact,
        {
            "checked_expr_b64url": base64.urlsafe_b64encode(
                checked.replace(finite, non_finite)
            )
            .rstrip(b"=")
            .decode("ascii"),
            "checked_expr_sha256": hashlib.sha256(
                checked.replace(finite, non_finite)
            ).hexdigest(),
        },
    )

    compatibility = CelExprCheckRunner().check_compatibility(
        stored,
        task_id="acme#42",
        dod_version=2,
    )

    assert compatibility.error_code == "compiled_contract_invalid"


def _normalize_assertion(source: str) -> Any:
    return normalize_task_file(
        "task: cel-registration\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: CEL registration\n"
        "  evidence:\n"
        "    r:\n"
        "      source: file:record.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: expression\n"
        "      check: deterministic\n"
        "      evidence: [r]\n"
        "      assert: >-\n"
        f"        {source}\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )


def _normalized_dod(task_id: str) -> Any:
    return normalize_task_file(
        f"task: {task_id}\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: startup compatibility\n"
        "  evidence:\n"
        "    report:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: value\n"
        "      check: deterministic\n"
        "      evidence: [report]\n"
        "      assert: value == 1\n",
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=MappingTemplateRegistry({}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    ).dod
