import copy
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import Field, ValidationError, model_validator

import assay.contract.primitives as primitive_module
from assay.contract.primitives import (
    AgentId,
    Base64UrlNoPad,
    BasisPoints,
    BoundedText,
    CallerRecordId,
    CelRuntimeValue,
    ContractModel,
    ContractRootModel,
    CriterionId,
    DecimalInput,
    DecimalLexeme,
    DecimalText,
    DurationText,
    EvidenceName,
    EvidenceStateOrderError,
    ExtractedValue,
    FileReference,
    GitObjectId,
    JsonValue,
    KeyId,
    OutcomeId,
    PositiveCount,
    SchemaAliasModel,
    SchemaId,
    Sha256Hex,
    TaskId,
    Ulid,
    UtcTimestamp,
    compare_evidence_state,
)
from assay.signing.ed25519 import decode_base64url_nopad

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contract"
DECIMAL_VECTORS = json.loads(
    (FIXTURES / "decimal_vectors.json").read_text(encoding="utf-8")
)
TIMESTAMP_VECTORS = json.loads(
    (FIXTURES / "timestamp_vectors.json").read_text(encoding="utf-8")
)
DURATION_VECTORS = json.loads(
    (FIXTURES / "duration_vectors.json").read_text(encoding="utf-8")
)
ULID_VECTORS = json.loads((FIXTURES / "ulid_vectors.json").read_text(encoding="utf-8"))
NO_FLOAT_VECTORS = json.loads(
    (FIXTURES / "no_float_vectors.json").read_text(encoding="utf-8")
)
CONTAINER_VECTORS = json.loads(
    (FIXTURES / "container_normalization_vectors.json").read_text(encoding="utf-8")
)
BASE64URL_VECTORS = json.loads(
    (FIXTURES.parent / "crypto" / "base64url_canonical_vectors.json").read_text(
        encoding="utf-8"
    )
)
DECIMAL_INPUT_ROWS = {
    vector["id"]: vector
    for vector in (
        DECIMAL_VECTORS["input_vectors"] + DECIMAL_VECTORS["invalid_input_vectors"]
    )
}

VALID_ULID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"


class PrimitiveRecord(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    record_id: Ulid
    recorded_at: UtcTimestamp
    amount: DecimalText
    score: BasisPoints
    payload: JsonValue


class IdentifierRecord(ContractModel):
    bounded: BoundedText
    caller: CallerRecordId
    task_id: TaskId
    outcome_id: OutcomeId
    criterion_id: CriterionId
    evidence_name: EvidenceName
    agent_id: AgentId
    sha256: Sha256Hex
    key_id: KeyId
    git_object_id: GitObjectId
    encoded: Base64UrlNoPad
    file_ref: FileReference
    count: PositiveCount


class DecimalInputRecord(ContractModel):
    amount: DecimalInput


class DurationRecord(ContractModel):
    duration: DurationText


class ExtractedRecord(ContractModel):
    value: ExtractedValue


class SignedJsonRecord(ContractModel):
    value: JsonValue

    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return primitive_module.assert_no_float(value)


class CelActivationRecord(ContractModel):
    value: CelRuntimeValue


class JsonRoot(ContractRootModel[JsonValue]):
    pass


def _primitive_record(**overrides: object) -> PrimitiveRecord:
    values: dict[str, object] = {
        "record_id": VALID_ULID,
        "recorded_at": "2026-11-15T08:10:20Z",
        "amount": "1",
        "score": 5000,
        "payload": None,
    }
    values.update(overrides)
    return PrimitiveRecord.model_validate(values)


def _decimal_input(vector: dict[str, Any]) -> object:
    source = vector["source"]
    value = vector["value"]
    if source == "decimal":
        return Decimal(value)
    if source == "decimal_lexeme":
        return DecimalLexeme(text=value)
    return value


def _timestamp_input(vector: dict[str, Any]) -> object:
    if vector["source"] == "datetime":
        return datetime.fromisoformat(vector["value"])
    return vector["value"]


def _json_rejection_input(vector: dict[str, Any]) -> object:
    if vector["source"] == "bytes":
        return vector["value"].encode("utf-8")
    if vector["source"] == "datetime":
        return datetime.fromisoformat(vector["value"])
    return vector["value"]


def _identifier_values() -> dict[str, object]:
    return {
        "bounded": "criterion",
        "caller": "owner/repo#42",
        "task_id": "task/external#1",
        "outcome_id": "attempt-1",
        "criterion_id": "tests",
        "evidence_name": "pytest",
        "agent_id": "worker-1",
        "sha256": "a" * 64,
        "key_id": "b" * 16,
        "git_object_id": "c" * 40,
        "encoded": "AQ",
        "file_ref": "reports/result.json",
        "count": 1,
    }


def test_contract_model_is_strict_frozen_and_uses_schema_alias() -> None:
    record = PrimitiveRecord(
        schema="assay/v0.1",
        record_id=VALID_ULID,
        recorded_at="2026-11-15T08:10:20Z",
        amount="12.3400",
        score=8750,
        payload={"items": [1, "two"]},
    )

    assert record.schema == "assay/v0.1"
    assert record.amount == "12.3400"
    assert record.payload == {"items": (1, "two")}
    assert record.model_dump(mode="json") == {
        "schema": "assay/v0.1",
        "record_id": VALID_ULID,
        "recorded_at": "2026-11-15T08:10:20Z",
        "amount": "12.3400",
        "score": 8750,
        "payload": {"items": [1, "two"]},
    }

    with pytest.raises(ValidationError, match="frozen"):
        record.score = 9000
    with pytest.raises(ValidationError, match="extra"):
        PrimitiveRecord(
            record_id=VALID_ULID,
            recorded_at="2026-11-15T08:10:20Z",
            amount="1",
            score=1,
            payload=None,
            unexpected=True,
        )
    with pytest.raises(ValidationError):
        PrimitiveRecord(
            record_id=VALID_ULID,
            recorded_at="2026-11-15T08:10:20Z",
            amount="1",
            score=True,
            payload=None,
        )


@pytest.mark.parametrize(
    ("value", "valid"),
    [(10_000, True), (10_001, False), (-1, False), (8750.0, False)],
)
def test_basis_points_enforce_strict_inclusive_bounds(
    value: object, valid: bool
) -> None:
    if valid:
        assert _primitive_record(score=value).score == value
    else:
        with pytest.raises(ValidationError):
            _primitive_record(score=value)


def test_schema_id_rejects_unknown_versions() -> None:
    with pytest.raises(ValidationError):
        _primitive_record(schema="assay/v0.2")


def test_canonical_integer_boundary_applies_to_json_and_integer_validators() -> None:
    maximum = DECIMAL_INPUT_ROWS["maximum_canonical_integer"]["value"]
    oversized = DECIMAL_INPUT_ROWS["integer_above_canonical_limit"]["value"]

    assert _primitive_record(payload=maximum).payload == maximum
    with pytest.raises(ValidationError):
        _primitive_record(payload=oversized)

    values = _identifier_values()
    values["count"] = maximum
    assert IdentifierRecord.model_validate(values).count == maximum
    values["count"] = oversized
    with pytest.raises(ValidationError):
        IdentifierRecord.model_validate(values)


def test_json_values_are_deep_frozen_copied_and_json_serializable() -> None:
    vector = CONTAINER_VECTORS["vectors"][0]
    source = copy.deepcopy(vector["value"])
    record = PrimitiveRecord(
        record_id=VALID_ULID,
        recorded_at="2026-11-15T08:10:20.120000Z",
        amount="0.00",
        score=0,
        payload=source,
    )
    source["items"] = []

    payload = cast(Mapping[str, object], record.payload)
    items = cast(tuple[object, ...], payload["items"])
    nested = cast(Mapping[str, object], items[1])
    nested_values = cast(tuple[object, ...], nested["nested"])
    assert items[0] == 1
    assert nested_values == ("value",)
    assert nested_values != ["value"]
    with pytest.raises(TypeError):
        payload["new"] = "value"  # type: ignore[index]
    with pytest.raises(TypeError):
        nested["nested"] = "changed"  # type: ignore[index]
    assert record.model_dump(mode="json")["payload"] == vector["serialized"]


@pytest.mark.parametrize(
    "vector",
    NO_FLOAT_VECTORS["json_rejection_vectors"],
    ids=lambda vector: vector["id"],
)
def test_json_value_rejects_non_json_float_and_oversized_integer_values(
    vector: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError):
        _primitive_record(payload=_json_rejection_input(vector))


@pytest.mark.parametrize(
    "vector",
    NO_FLOAT_VECTORS["recursive_float_vectors"],
    ids=lambda vector: vector["id"],
)
def test_assert_no_float_rejects_binary_float_anywhere_in_signed_tree(
    vector: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError) as caught:
        SignedJsonRecord(value=vector["value"])

    assert caught.value.errors(include_url=False)[0]["type"] == "float"


def test_contract_model_does_not_apply_float_rejection_to_cel_activation() -> None:
    activation = CelActivationRecord(value={"score": [1.25]})

    assert activation.value == {"score": (1.25,)}


def test_root_model_applies_the_same_recursive_container_normalization() -> None:
    vector = CONTAINER_VECTORS["vectors"][1]
    root = JsonRoot.model_validate(vector["value"])

    assert root.root == ({"answer": 42},)
    assert root.root != vector["value"]
    item = cast(Mapping[str, object], root.root[0])  # type: ignore[index]
    with pytest.raises(TypeError):
        item["answer"] = 43  # type: ignore[index]
    assert root.model_dump(mode="json") == vector["serialized"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("bounded", ""),
        ("bounded", "bad\ntext"),
        ("bounded", "x" * 257),
        ("caller", " task-1"),
        ("caller", "task-1 "),
        ("sha256", "A" * 64),
        ("sha256", "a" * 63),
        ("key_id", "a" * 17),
        ("git_object_id", "g" * 40),
        ("encoded", ""),
        ("encoded", "AQ=="),
        ("encoded", "AB"),
        ("encoded", "A"),
        ("encoded", "a+b"),
        ("file_ref", ""),
        ("count", 0),
        ("count", True),
    ],
)
def test_identifier_and_canonical_text_validators_reject_invalid_values(
    field: str, value: object
) -> None:
    values = _identifier_values()
    values[field] = value

    with pytest.raises(ValidationError):
        IdentifierRecord.model_validate(values)


@pytest.mark.parametrize(
    "vector",
    BASE64URL_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_base64url_no_pad_codec_is_strict_and_canonical(
    vector: dict[str, Any],
) -> None:
    if vector["valid"]:
        raw = decode_base64url_nopad(vector["text"])
        assert raw.hex() == vector["raw_hex"]
    else:
        with pytest.raises(ValueError):
            decode_base64url_nopad(vector["text"])


def test_base64url_no_pad_codec_enforces_decoded_length() -> None:
    assert decode_base64url_nopad("AQID", expected_length=3) == b"\x01\x02\x03"
    with pytest.raises(ValueError, match="length"):
        decode_base64url_nopad("AQID", expected_length=32)


def test_caller_ids_are_trimmed_opaque_values_not_ulids() -> None:
    record = IdentifierRecord.model_validate(_identifier_values())

    assert record.caller == "owner/repo#42"
    assert record.task_id == "task/external#1"
    assert record.outcome_id == "attempt-1"


@pytest.mark.parametrize(
    "vector",
    ULID_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_ulid_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert _primitive_record(record_id=vector["value"]).record_id == vector["value"]
    else:
        with pytest.raises(ValidationError):
            _primitive_record(record_id=vector["value"])


@pytest.mark.parametrize(
    "vector",
    TIMESTAMP_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_utc_timestamp_vectors(vector: dict[str, Any]) -> None:
    value = _timestamp_input(vector)
    if vector["valid"]:
        record = _primitive_record(recorded_at=value)
        assert record.recorded_at.utcoffset() == timedelta(0)
        assert record.model_dump(mode="json")["recorded_at"] == vector["serialized"]
    else:
        with pytest.raises(ValidationError):
            _primitive_record(recorded_at=value)


@pytest.mark.parametrize(
    "vector",
    [vector for vector in DECIMAL_VECTORS["text_vectors"] if vector["valid"]],
    ids=lambda vector: vector["id"],
)
def test_decimal_text_preserves_valid_canonical_spelling(
    vector: dict[str, Any],
) -> None:
    record = _primitive_record(amount=vector["value"])

    assert record.amount == vector["value"]
    assert record.model_dump(mode="json")["amount"] == vector["value"]


@pytest.mark.parametrize(
    "vector",
    [vector for vector in DECIMAL_VECTORS["text_vectors"] if not vector["valid"]],
    ids=lambda vector: vector["id"],
)
def test_decimal_text_rejects_noncanonical_spelling(
    vector: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError):
        _primitive_record(amount=vector["value"])


@pytest.mark.parametrize(
    "vector",
    DECIMAL_VECTORS["input_vectors"],
    ids=lambda vector: vector["id"],
)
def test_decimal_input_accepts_only_typed_exact_values(
    vector: dict[str, Any],
) -> None:
    assert (
        DecimalInputRecord(amount=_decimal_input(vector)).amount == vector["expected"]
    )


@pytest.mark.parametrize(
    "vector",
    DECIMAL_VECTORS["invalid_input_vectors"],
    ids=lambda vector: vector["id"],
)
def test_decimal_input_rejects_invalid_values_as_validation_errors(
    vector: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError) as caught:
        DecimalInputRecord(amount=_decimal_input(vector))

    assert caught.value.errors(include_url=False)[0]["type"] == vector["error_type"]


def test_extracted_value_keeps_tagged_decimal_lexemes_and_freezes_containers() -> None:
    record = ExtractedRecord(
        value=[{"kind": "decimal", "text": "1.2300"}, {"answer": 42}]
    )

    values = cast(tuple[object, ...], record.value)
    assert values[0] == DecimalLexeme(text="1.2300")
    assert values[1] == {"answer": 42}
    assert record.model_dump(mode="json") == {
        "value": [
            {"kind": "decimal", "text": "1.2300"},
            {"answer": 42},
        ]
    }


@pytest.mark.parametrize(
    "vector",
    DURATION_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_duration_text_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert DurationRecord(duration=vector["value"]).duration == vector["expected"]
    else:
        with pytest.raises(ValidationError):
            DurationRecord(duration=vector["value"])


@pytest.mark.parametrize(
    ("value", "milliseconds"),
    [
        ("1ms", 1),
        ("5s", 5_000),
        ("2m", 120_000),
        ("3h", 10_800_000),
        ("1d", 86_400_000),
    ],
)
def test_duration_milliseconds_converts_canonical_text(
    value: str, milliseconds: int
) -> None:
    assert primitive_module.duration_milliseconds(value) == milliseconds


@pytest.mark.parametrize("value", ["", "0s", "5", "1.5s", "5S", "-1s"])
def test_duration_milliseconds_rejects_invalid_text(value: str) -> None:
    with pytest.raises(ValueError):
        primitive_module.duration_milliseconds(value)


def test_new_ulid_is_a_valid_time_prefixed_ulid() -> None:
    class UlidRecord(ContractModel):
        value: Ulid

    at = datetime(2026, 11, 15, 8, 0, 0, tzinfo=UTC)
    first = primitive_module.new_ulid(at)
    second = primitive_module.new_ulid(at)
    assert UlidRecord(value=first).value == first
    assert first != second
    timestamp = 0
    for char in first[:10]:
        timestamp = timestamp * 32 + "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(char)
    assert timestamp == int(at.timestamp() * 1000)
    assert second[:10] == first[:10]
    later = primitive_module.new_ulid(at + timedelta(milliseconds=1))
    assert later[:10] > first[:10]


def test_evidence_state_order_has_only_the_pre_acceptance_rank() -> None:
    assert compare_evidence_state("modeled", "observed") == -1
    assert compare_evidence_state("computed", "computed") == 0
    assert compare_evidence_state("observed", "predicted") == 1

    with pytest.raises(EvidenceStateOrderError, match="committed"):
        compare_evidence_state("committed", "observed")  # type: ignore[arg-type]
    with pytest.raises(EvidenceStateOrderError, match="committed"):
        compare_evidence_state("observed", "committed")  # type: ignore[arg-type]
