import hashlib
import importlib
import importlib.metadata
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import Field, ValidationError, model_validator

import assay.contract.primitives as primitive_module
from assay._internal.composition import compose_assessor
from assay.config.models import (
    AssayConfig,
    ConfigLayers,
    NormalizedTaskPolicyOverrides,
    config_default_values,
    resolve_config,
)
from assay.contract.dod import TemplateReference
from assay.contract.normalize import PackageTemplateRegistry, load_task_file
from assay.contract.primitives import (
    ContractModel,
    DecimalText,
    JsonValue,
    SchemaId,
    Ulid,
    UtcTimestamp,
)
from assay.errors import ConfigurationError, StateConflict, ValidationFailed

CONFIG_FIXTURES = (
    Path(__file__).resolve().parents[1] / "fixtures" / "contract" / "config"
)
DOD_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contract" / "dod"


class SignedFields(ContractModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    record_id: Ulid
    recorded_at: UtcTimestamp
    amount: DecimalText
    observed: JsonValue

    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return primitive_module.assert_no_float(value)


def test_signed_fields_validate_serialize_and_round_trip_without_float_coercion() -> (
    None
):
    signed = SignedFields(
        record_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        recorded_at="2026-11-15T08:10:20.120000Z",
        amount="12.3400",
        observed={"samples": [1, "0.2500"]},
    )

    serialized = signed.model_dump_json()
    assert json.loads(serialized) == {
        "schema": "assay/v0.1",
        "record_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "recorded_at": "2026-11-15T08:10:20.12Z",
        "amount": "12.3400",
        "observed": {"samples": [1, "0.2500"]},
    }
    restored = SignedFields.model_validate_json(serialized)
    assert restored.amount == "12.3400"
    assert restored.observed == {"samples": (1, "0.2500")}

    valid = signed.model_dump(mode="json")
    for field, value in (
        ("observed", {"samples": [1.25]}),
        ("amount", 12.34),
        ("recorded_at", "2026-11-15T08:10:20+00:00"),
        ("record_id", "81ARZ3NDEKTSV4RRFFQ69G5FAV"),
    ):
        invalid = {**valid, field: value}
        with pytest.raises(ValidationError) as caught:
            SignedFields.model_validate(invalid)
        if field == "observed":
            assert caught.value.errors(include_url=False)[0]["type"] == "float"


def test_configuration_defaults_and_schema_match_goldens() -> None:
    expected_defaults = json.loads(
        (CONFIG_FIXTURES / "config_defaults.json").read_text(encoding="utf-8"),
        parse_float=Decimal,
    )
    expected_schema = json.loads(
        (CONFIG_FIXTURES / "config_schema_golden.json").read_text(encoding="utf-8")
    )

    assert config_default_values() == expected_defaults
    actual_schema = AssayConfig.model_json_schema(by_alias=True)
    schema_bytes = json.dumps(
        actual_schema,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    assert actual_schema == expected_schema["schema"]
    assert (
        hashlib.sha256(schema_bytes).hexdigest()
        == expected_schema["canonical_json_sha256"]
    )

    loaded = resolve_config(ConfigLayers())
    assert AssayConfig() == loaded.config
    assert loaded.config.judge.min_confidence == 6000
    assert loaded.config.audit.sample_rate == 500
    assert loaded.config.audit.flagged_rate == 5000
    assert loaded.config.sandbox.timeout == "1m"
    assert loaded.config.escalation.deadline == "3d"
    assert loaded.config.readback.expected_within == "1d"
    assert loaded.source_by_leaf["audit.sample_rate"] == "builtin"


def test_configuration_leaf_precedence_vectors() -> None:
    vectors = json.loads(
        (CONFIG_FIXTURES / "precedence_cases.json").read_text(encoding="utf-8")
    )

    for vector in vectors["cases"]:
        loaded = resolve_config(
            ConfigLayers(
                file=vector["file"],
                environment=vector["environment"],
                cli=vector["cli"],
            ),
            task_overrides=NormalizedTaskPolicyOverrides.model_validate(vector["task"]),
        )
        assert loaded.config.audit.sample_rate == vector["expected_sample_rate"]
        assert loaded.source_by_leaf["audit.sample_rate"] == vector["expected_source"]


def test_supplied_runtime_config_composes_an_assessor(tmp_path: Path) -> None:
    with compose_assessor(
        tmp_path,
        file_bytes=b"""
actor: human:file-owner
store:
  path: file.db
""",
        environment={
            "ASSAY_ACTOR": "worker:environment",
            "ASSAY_STORE_PATH": "environment.db",
        },
        config_overrides={"store.path": "override.db"},
    ) as assessor:
        assert str(assessor.default_actor) == "worker:environment"
        assert assessor._loaded_config.config.store.path == "override.db"

    assert assessor._closed is True


def test_dod_hash_golden_is_stable_across_processes() -> None:
    vector = json.loads(
        (DOD_FIXTURES / "dod_body_hash_vectors.json").read_text(encoding="utf-8")
    )["vectors"][0]
    script = """
import sys
from datetime import UTC, datetime
from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.config.models import ConfigLayers
from assay.contract.normalize import MappingTemplateRegistry, normalize_task_file

result = normalize_task_file(
    sys.stdin.read(),
    task_id_override=None,
    actor=Actor(kind="human", id="owner"),
    next_version=1,
    recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
    template_registry=MappingTemplateRegistry({}),
    config_layers=ConfigLayers(),
    runner=CelExprCheckRunner(),
)
print(result.dod.body_hash)
"""
    first = subprocess.check_output(
        [sys.executable, "-c", script],
        input=vector["document"],
        text=True,
    ).strip()
    second = subprocess.check_output(
        [sys.executable, "-c", script],
        input=vector["document"],
        text=True,
    ).strip()

    assert first == second == vector["expected_body_hash"]


def test_builtin_and_entry_point_templates_resolve_and_versions_are_immutable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    template = (DOD_FIXTURES / "template_without_task.yaml").read_text("utf-8")
    builtin_root = tmp_path / "builtins"
    builtin_path = builtin_root / "business-ops" / "billing-dispute" / "1.yaml"
    builtin_path.parent.mkdir(parents=True)
    builtin_path.write_text(template, encoding="utf-8")

    package_root = tmp_path / "third_pack"
    package_template = package_root / "sample" / "1.yaml"
    package_template.parent.mkdir(parents=True)
    (package_root / "__init__.py").write_text("", encoding="utf-8")
    package_template.write_text(template, encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()

    entry_point = importlib.metadata.EntryPoint(
        name="third-pack",
        value="third_pack",
        group="assay.packs",
    )
    registry = PackageTemplateRegistry(
        builtin_root=builtin_root,
        entry_points=(entry_point,),
    )

    builtin = registry.resolve(
        TemplateReference.from_string("packs/business-ops/billing-dispute@1")
    )
    third_party = registry.resolve(TemplateReference.from_string("third-pack/sample@1"))
    assert builtin.source == "builtin"
    assert third_party.source == "entry-point"
    assert builtin.document.task is None
    assert third_party.document.task is None

    builtin_path.write_text(
        template.replace(
            "built-in billing dispute standard",
            "mutated billing dispute standard",
        ),
        encoding="utf-8",
    )
    with pytest.raises(StateConflict):
        registry.resolve(
            TemplateReference.from_string("packs/business-ops/billing-dispute@1")
        )


def test_missing_or_unreadable_pack_templates_are_configuration_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_module = importlib.metadata.EntryPoint(
        name="missing-pack",
        value="module_that_does_not_exist",
        group="assay.packs",
    )
    registry = PackageTemplateRegistry(
        builtin_root=tmp_path,
        entry_points=(missing_module,),
    )
    with pytest.raises(ConfigurationError) as missing:
        registry.resolve(TemplateReference.from_string("missing-pack/sample@1"))
    assert missing.value.code == "pack_not_found"

    def raise_oserror(
        path: Path,
        encoding: str | None = None,
        errors: str | None = None,
    ) -> str:
        del path, encoding, errors
        raise OSError("template path is unreadable")

    monkeypatch.setattr(Path, "read_text", raise_oserror)
    with pytest.raises(ConfigurationError) as unreadable:
        registry.resolve(
            TemplateReference.from_string("packs/business-ops/billing-dispute@1")
        )
    assert unreadable.value.code == "pack_not_found"


@pytest.mark.parametrize(
    "value",
    [
        "packs/foo@1",
        "x/..@1",
        "x/foo/bar@1",
        "x/foo@0",
        "x/foo@latest",
    ],
)
def test_template_reference_validates_direct_construction(value: str) -> None:
    ref, version = value.rsplit("@", 1)
    with pytest.raises(ValidationError) as caught:
        TemplateReference(ref=ref, version=version)
    if value == "packs/foo@1":
        assert caught.value.errors(include_url=False)[0]["type"] == "reserved_name"
    with pytest.raises(ValueError):
        TemplateReference.from_string(value)


@pytest.mark.parametrize(
    "vector",
    json.loads(
        (DOD_FIXTURES / "yaml_resolver_vectors.json").read_text(encoding="utf-8")
    )["vectors"],
    ids=lambda vector: vector["id"],
)
def test_task_loader_applies_yaml_resolver_vectors(
    vector: dict[str, str],
) -> None:
    document = vector.get("document")
    if document is None:
        document = (
            "task: yaml-resolver\n"
            "task_type: test\n"
            "dod:\n"
            f"  reason: {vector['scalar']}\n"
            "  criteria:\n"
            "    - id: review\n"
            "      check: human\n"
        )
    if "expected_value" in vector:
        loaded = load_task_file(document)
        assert (
            loaded.model_dump(mode="python", by_alias=True)["dod"]["reason"]
            == (vector["expected_value"])
        )
        return

    with pytest.raises(ValidationFailed) as caught:
        load_task_file(document)

    error = caught.value.detail.context["errors"][0]
    assert error == {
        "pointer": vector.get("expected_pointer", "/document/dod/reason"),
        "type": vector["expected_type"],
    }


@pytest.mark.parametrize(
    ("fixture", "expected_type"),
    [
        ("float.yaml", "float"),
        ("inf_nan.yaml", "float"),
        ("yaml_alias.yaml", "yaml_alias"),
        ("merge_key.yaml", "yaml_merge_key"),
        ("tag.yaml", "yaml_tag"),
        ("duplicate_key.yaml", "duplicate_key"),
    ],
)
def test_task_loader_rejects_hardened_yaml_faults(
    fixture: str,
    expected_type: str,
) -> None:
    document = (DOD_FIXTURES / "invalid" / fixture).read_text(encoding="utf-8")
    with pytest.raises(ValidationFailed) as caught:
        load_task_file(document)

    assert caught.value.detail.context["errors"][0]["type"] == expected_type


def test_task_loader_reports_non_string_key_as_value_error() -> None:
    document = (
        "task: yaml-key\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: non-string key\n"
        "  context:\n"
        "    1: invalid\n"
        "  criteria:\n"
        "    - id: review\n"
        "      check: human\n"
    )
    with pytest.raises(ValidationFailed) as caught:
        load_task_file(document)

    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/context/*",
        "type": "value_error",
    }
