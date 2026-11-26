"""Built-in CEL adapters and the R1-04 portable-artifact spike."""

from __future__ import annotations

import base64
import hashlib
import math
import re
import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from importlib import metadata
from typing import Any, Literal, TypeAlias, cast

from cel_expr_python import cel  # type: ignore[import-untyped]
from google.protobuf.duration_pb2 import Duration  # type: ignore[import-untyped]
from google.protobuf.timestamp_pb2 import Timestamp  # type: ignore[import-untyped]

from assay.checks import CheckRunner
from assay.contract.assertions import (
    AssertionTypeEnv,
    AssertionTypeEnvEnvelope,
    CelActivation,
    CelCompatibility,
    CelCompatibilityCode,
    CelFieldDecl,
    CelTypeRef,
    CelVariableDecl,
    CheckResult,
    PortableCelArtifact,
    PortableCelArtifactEnvelope,
    TaskId,
    canonical_json_bytes,
    domain_digest,
)
from assay.contract.entities import (
    AssertionEnv,
    DefinitionOfDone,
    EvidenceAlias,
    ReadbackEnv,
)
from assay.contract.primitives import DecimalLexeme, JsonValue
from assay.contract.standards import compilation_digest
from assay.errors import IntegrityFailure, InternalError, RuntimeConfigurationFailure

_ARTIFACT_PREFIX = b"ASSAY-CEL-ARTIFACT-V1\x00"
_ANY_TYPE_URL = b"type.googleapis.com/cel.expr.CheckedExpr"
_RESERVED_ROOTS = frozenset({"task", "outcome", "context", "proposal", "committed"})
_CEL_RESERVED_NAMES = frozenset(
    {
        "all",
        "as",
        "bool",
        "bytes",
        "contains",
        "double",
        "duration",
        "dyn",
        "else",
        "endsWith",
        "exists",
        "exists_one",
        "false",
        "filter",
        "has",
        "if",
        "in",
        "int",
        "list",
        "map",
        "matches",
        "null",
        "size",
        "startsWith",
        "string",
        "timestamp",
        "true",
        "uint",
    }
)
PROFILE_OVERLOAD_IDS = (
    "add_bytes",
    "add_double",
    "add_duration_duration",
    "add_duration_timestamp",
    "add_int64",
    "add_list",
    "add_string",
    "add_timestamp_duration",
    "add_uint64",
    "bool_to_bool",
    "bool_to_string",
    "bytes_size",
    "bytes_to_string",
    "conditional",
    "contains_string",
    "divide_double",
    "divide_int64",
    "divide_uint64",
    "double_to_double",
    "double_to_int64",
    "double_to_string",
    "duration_to_duration",
    "duration_to_int64",
    "duration_to_string",
    "ends_with_string",
    "equals",
    "greater_bool",
    "greater_bytes",
    "greater_double",
    "greater_double_int64",
    "greater_double_uint64",
    "greater_duration",
    "greater_equals_bool",
    "greater_equals_bytes",
    "greater_equals_double",
    "greater_equals_double_int64",
    "greater_equals_double_uint64",
    "greater_equals_duration",
    "greater_equals_int64",
    "greater_equals_int64_double",
    "greater_equals_int64_uint64",
    "greater_equals_string",
    "greater_equals_timestamp",
    "greater_equals_uint64",
    "greater_equals_uint64_double",
    "greater_equals_uint64_int64",
    "greater_int64",
    "greater_int64_double",
    "greater_int64_uint64",
    "greater_string",
    "greater_timestamp",
    "greater_uint64",
    "greater_uint64_double",
    "greater_uint64_int64",
    "in_list",
    "in_map",
    "index_list",
    "index_map",
    "int64_to_double",
    "int64_to_duration",
    "int64_to_int64",
    "int64_to_string",
    "int64_to_timestamp",
    "less_bool",
    "less_bytes",
    "less_double",
    "less_double_int64",
    "less_double_uint64",
    "less_duration",
    "less_equals_bool",
    "less_equals_bytes",
    "less_equals_double",
    "less_equals_double_int64",
    "less_equals_double_uint64",
    "less_equals_duration",
    "less_equals_int64",
    "less_equals_int64_double",
    "less_equals_int64_uint64",
    "less_equals_string",
    "less_equals_timestamp",
    "less_equals_uint64",
    "less_equals_uint64_double",
    "less_equals_uint64_int64",
    "less_int64",
    "less_int64_double",
    "less_int64_uint64",
    "less_string",
    "less_timestamp",
    "less_uint64",
    "less_uint64_double",
    "less_uint64_int64",
    "list_size",
    "logical_and",
    "logical_not",
    "logical_or",
    "map_size",
    "matches",
    "matches_string",
    "modulo_int64",
    "modulo_uint64",
    "multiply_double",
    "multiply_int64",
    "multiply_uint64",
    "negate_double",
    "negate_int64",
    "not_equals",
    "not_strictly_false",
    "size_bytes",
    "size_list",
    "size_map",
    "size_string",
    "starts_with_string",
    "string_size",
    "string_to_bool",
    "string_to_double",
    "string_to_duration",
    "string_to_int64",
    "string_to_string",
    "string_to_timestamp",
    "subtract_double",
    "subtract_duration_duration",
    "subtract_int64",
    "subtract_timestamp_duration",
    "subtract_timestamp_timestamp",
    "subtract_uint64",
    "timestamp_to_int64",
    "timestamp_to_string",
    "timestamp_to_timestamp",
    "uint64_to_double",
    "uint64_to_int64",
    "uint64_to_string",
)
_PROFILE_OVERLOAD_ID_SET = frozenset(PROFILE_OVERLOAD_IDS)
PROFILE_SHA256 = hashlib.sha256(
    canonical_json_bytes(list(PROFILE_OVERLOAD_IDS))
).hexdigest()
CHECKED_EXPR_DESCRIPTOR_SHA256 = (
    "2be345d2564fda3fe48098b7ea493be010e14b982c5e16d349b774adbcc9498f"
)

WireValue: TypeAlias = int | bytes
WireField: TypeAlias = tuple[int, int, WireValue]
ReadbackStartupState: TypeAlias = Literal[
    "pending",
    "committed",
    "not_executed",
    "cancelled",
    "leaked",
]


def canonical_artifact_bytes(artifact: PortableCelArtifactEnvelope) -> bytes:
    """Return canonical JSON bytes of the complete portable artifact."""
    return canonical_json_bytes(artifact.model_dump(mode="json", by_alias=True))


def checked_expression_bytes(artifact: PortableCelArtifactEnvelope) -> bytes:
    """Decode the artifact's unique unpadded base64url checked expression."""
    padding = "=" * (-len(artifact.checked_expr_b64url) % 4)
    return base64.urlsafe_b64decode(artifact.checked_expr_b64url + padding)


def _encode_varint(value: int) -> bytes:
    encoded = bytearray()
    while value > 0x7F:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(10):
        if offset >= len(data):
            raise ValueError("truncated protobuf varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("protobuf varint exceeds 64 bits")


def _parse_fields(data: bytes) -> list[WireField]:
    fields: list[WireField] = []
    offset = 0
    while offset < len(data):
        tag, offset = _decode_varint(data, offset)
        number = tag >> 3
        wire = tag & 7
        value: WireValue
        if number == 0:
            raise ValueError("protobuf field number zero")
        if wire == 0:
            value, offset = _decode_varint(data, offset)
        elif wire == 1:
            end = offset + 8
            if end > len(data):
                raise ValueError("truncated fixed64")
            value = data[offset:end]
            offset = end
        elif wire == 2:
            size, offset = _decode_varint(data, offset)
            end = offset + size
            if end > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[offset:end]
            offset = end
        elif wire == 5:
            end = offset + 4
            if end > len(data):
                raise ValueError("truncated fixed32")
            value = data[offset:end]
            offset = end
        else:
            raise ValueError("unsupported protobuf wire type")
        fields.append((number, wire, value))
    return fields


def _encode_field(number: int, wire: int, value: WireValue) -> bytes:
    encoded = bytearray(_encode_varint((number << 3) | wire))
    if wire == 0:
        encoded.extend(_encode_varint(cast(int, value)))
    elif wire == 2:
        payload = cast(bytes, value)
        encoded.extend(_encode_varint(len(payload)))
        encoded.extend(payload)
    else:
        encoded.extend(cast(bytes, value))
    return bytes(encoded)


def _encode_fields(fields: list[WireField]) -> bytes:
    return b"".join(_encode_field(*field) for field in fields)


def _values(
    fields: list[WireField], number: int, wire: int | None = None
) -> list[WireValue]:
    return [
        value
        for field_number, field_wire, value in fields
        if field_number == number and (wire is None or field_wire == wire)
    ]


def _single(
    fields: list[WireField], number: int, wire: int, *, required: bool = True
) -> WireValue | None:
    values = _values(fields, number, wire)
    if len(values) > 1 or (required and not values):
        raise ValueError(f"protobuf field {number} has invalid cardinality")
    return values[0] if values else None


def _canonical_scalar_message(data: bytes, fields_allowed: frozenset[int]) -> bytes:
    parsed = _parse_fields(data)
    if any(number not in fields_allowed for number, _, _ in parsed):
        raise ValueError("unknown scalar-message field")
    return _encode_fields(sorted(parsed, key=lambda field: field[0]))


def _canonical_constant(data: bytes) -> bytes:
    fields = _parse_fields(data)
    choices = [field for field in fields if 1 <= field[0] <= 9]
    if len(choices) != 1 or len(fields) != 1:
        raise ValueError("constant does not contain exactly one known value")
    number, wire, value = choices[0]
    if number in (8, 9):
        if wire != 2:
            raise ValueError("duration or timestamp has the wrong wire type")
        value = _canonical_scalar_message(cast(bytes, value), frozenset({1, 2}))
    return _encode_field(number, wire, value)


def _canonical_type(data: bytes) -> bytes:
    fields = _parse_fields(data)
    choices = [field for field in fields if field[0] in set(range(1, 13)) | {14}]
    if len(choices) != 1 or len(fields) != 1:
        raise ValueError("CEL type does not contain exactly one known kind")
    number, wire, value = choices[0]
    if number in (1, 12):
        if wire != 2 or _parse_fields(cast(bytes, value)):
            raise ValueError("empty CEL type marker is malformed")
        return _encode_field(number, 2, b"")
    if number in (2, 3, 4, 5, 9, 10):
        return _encode_field(number, wire, value)
    if wire != 2:
        raise ValueError("nested CEL type has the wrong wire type")
    nested = _parse_fields(cast(bytes, value))
    output: list[WireField] = []
    if number == 6:
        element = cast(bytes, _single(nested, 1, 2))
        output.append((1, 2, _canonical_type(element)))
    elif number == 7:
        key = cast(bytes, _single(nested, 1, 2))
        item = cast(bytes, _single(nested, 2, 2))
        output.extend(((1, 2, _canonical_type(key)), (2, 2, _canonical_type(item))))
    elif number == 8:
        result = cast(bytes, _single(nested, 1, 2))
        output.append((1, 2, _canonical_type(result)))
        output.extend(
            (2, 2, _canonical_type(cast(bytes, argument)))
            for argument in _values(nested, 2, 2)
        )
    elif number == 11:
        output.append((1, 2, _canonical_type(cast(bytes, _single(nested, 1, 2)))))
    elif number == 14:
        name = _single(nested, 1, 2)
        if name is not None:
            output.append((1, 2, name))
        output.extend(
            (2, 2, _canonical_type(cast(bytes, parameter)))
            for parameter in _values(nested, 2, 2)
        )
    else:
        raise ValueError("unsupported CEL type kind")
    return _encode_field(number, 2, _encode_fields(output))


def _canonical_reference(data: bytes) -> bytes:
    fields = _parse_fields(data)
    output: list[WireField] = []
    name = _single(fields, 1, 2, required=False)
    if name:
        output.append((1, 2, name))
    overloads = sorted({cast(bytes, value) for value in _values(fields, 3, 2)})
    output.extend((3, 2, overload) for overload in overloads)
    constant = _single(fields, 4, 2, required=False)
    if constant is not None:
        output.append((4, 2, _canonical_constant(cast(bytes, constant))))
    if any(number not in {1, 3, 4} for number, _, _ in fields):
        raise ValueError("reference contains an unknown field")
    return _encode_fields(output)


@dataclass
class _IdState:
    next_id: int
    mapping: dict[int, int]

    def replace(self, old_id: int) -> int:
        if old_id <= 0 or old_id in self.mapping:
            raise ValueError("expression ids must be positive and unique")
        new_id = self.next_id
        self.next_id += 1
        self.mapping[old_id] = new_id
        return new_id


def _canonical_entry(data: bytes, state: _IdState) -> bytes:
    fields = _parse_fields(data)
    old_id = cast(int, _single(fields, 1, 0))
    output: list[WireField] = [(1, 0, state.replace(old_id))]
    field_key = _single(fields, 2, 2, required=False)
    map_key = _single(fields, 3, 2, required=False)
    if (field_key is None) == (map_key is None):
        raise ValueError("struct entry must contain exactly one key")
    if field_key is not None:
        output.append((2, 2, field_key))
    else:
        output.append((3, 2, _canonical_expr(cast(bytes, map_key), state)))
    output.append(
        (
            4,
            2,
            _canonical_expr(cast(bytes, _single(fields, 4, 2)), state),
        )
    )
    optional = _single(fields, 5, 0, required=False)
    if optional:
        output.append((5, 0, optional))
    if any(number not in {1, 2, 3, 4, 5} for number, _, _ in fields):
        raise ValueError("struct entry contains an unknown field")
    return _encode_fields(output)


def _canonical_comprehension(data: bytes, state: _IdState) -> bytes:
    fields = _parse_fields(data)
    values: dict[int, WireValue] = {}
    for number in (1, 2, 3, 4, 5, 6, 7, 8):
        value = _single(fields, number, 2, required=number in {1, 2, 3, 4, 5, 6, 7})
        if value is not None:
            values[number] = value
    if any(number not in set(range(1, 9)) for number, _, _ in fields):
        raise ValueError("comprehension contains an unknown field")
    normalized_children = {
        number: _canonical_expr(cast(bytes, values[number]), state)
        for number in (2, 4, 5, 6, 7)
    }
    output: list[WireField] = []
    for number in range(1, 9):
        if number in normalized_children:
            output.append((number, 2, normalized_children[number]))
        elif number in values:
            output.append((number, 2, values[number]))
    return _encode_fields(output)


def _canonical_expr(data: bytes, state: _IdState) -> bytes:
    fields = _parse_fields(data)
    old_id = cast(int, _single(fields, 2, 0))
    new_id = state.replace(old_id)
    kinds = [field for field in fields if 3 <= field[0] <= 9 and field[1] == 2]
    if len(kinds) != 1:
        raise ValueError("expression must contain exactly one known kind")
    number, _, raw_kind = kinds[0]
    kind = cast(bytes, raw_kind)
    if any(field_number not in {2, number} for field_number, _, _ in fields):
        raise ValueError("expression contains an unknown field")
    if number == 3:
        normalized = _canonical_constant(kind)
    elif number == 4:
        nested = _parse_fields(kind)
        name = cast(bytes, _single(nested, 1, 2))
        if len(nested) != 1:
            raise ValueError("identifier contains an unknown field")
        normalized = _encode_field(1, 2, name)
    elif number == 5:
        nested = _parse_fields(kind)
        operand = _canonical_expr(cast(bytes, _single(nested, 1, 2)), state)
        field_name = cast(bytes, _single(nested, 2, 2))
        normalized_fields: list[WireField] = [
            (1, 2, operand),
            (2, 2, field_name),
        ]
        test_only = _single(nested, 3, 0, required=False)
        if test_only:
            normalized_fields.append((3, 0, test_only))
        if any(field_number not in {1, 2, 3} for field_number, _, _ in nested):
            raise ValueError("selection contains an unknown field")
        normalized = _encode_fields(normalized_fields)
    elif number == 6:
        nested = _parse_fields(kind)
        normalized_fields = []
        target = _single(nested, 1, 2, required=False)
        if target is not None:
            normalized_fields.append(
                (1, 2, _canonical_expr(cast(bytes, target), state))
            )
        function = cast(bytes, _single(nested, 2, 2))
        normalized_fields.append((2, 2, function))
        normalized_fields.extend(
            (3, 2, _canonical_expr(cast(bytes, argument), state))
            for argument in _values(nested, 3, 2)
        )
        if any(field_number not in {1, 2, 3} for field_number, _, _ in nested):
            raise ValueError("call contains an unknown field")
        normalized = _encode_fields(normalized_fields)
    elif number == 7:
        nested = _parse_fields(kind)
        normalized_fields = [
            (1, 2, _canonical_expr(cast(bytes, element), state))
            for element in _values(nested, 1, 2)
        ]
        normalized_fields.extend(
            (2, 0, index)
            for index in sorted({cast(int, item) for item in _values(nested, 2, 0)})
        )
        if any(field_number not in {1, 2} for field_number, _, _ in nested):
            raise ValueError("list contains an unknown field")
        normalized = _encode_fields(normalized_fields)
    elif number == 8:
        nested = _parse_fields(kind)
        normalized_fields = []
        message_name = _single(nested, 1, 2, required=False)
        if message_name:
            normalized_fields.append((1, 2, message_name))
        normalized_fields.extend(
            (2, 2, _canonical_entry(cast(bytes, entry), state))
            for entry in _values(nested, 2, 2)
        )
        if any(field_number not in {1, 2} for field_number, _, _ in nested):
            raise ValueError("struct contains an unknown field")
        normalized = _encode_fields(normalized_fields)
    else:
        normalized = _canonical_comprehension(kind, state)
    return _encode_fields([(2, 0, new_id), (number, 2, normalized)])


def _canonical_map_entry(
    data: bytes, id_mapping: dict[int, int], *, value_kind: Literal["type", "reference"]
) -> tuple[int, bytes]:
    fields = _parse_fields(data)
    old_id = cast(int, _single(fields, 1, 0))
    if old_id not in id_mapping:
        raise ValueError("map entry refers to an absent expression id")
    value = cast(bytes, _single(fields, 2, 2))
    if len(fields) != 2:
        raise ValueError("map entry contains an unknown field")
    normalized = (
        _canonical_type(value) if value_kind == "type" else _canonical_reference(value)
    )
    return id_mapping[old_id], normalized


def _canonical_checked_expr(data: bytes) -> bytes:
    fields = _parse_fields(data)
    expression = cast(bytes, _single(fields, 4, 2))
    state = _IdState(next_id=1, mapping={})
    normalized_expression = _canonical_expr(expression, state)
    references = [
        _canonical_map_entry(cast(bytes, entry), state.mapping, value_kind="reference")
        for entry in _values(fields, 2, 2)
    ]
    types = [
        _canonical_map_entry(cast(bytes, entry), state.mapping, value_kind="type")
        for entry in _values(fields, 3, 2)
    ]
    type_by_id = dict(types)
    for expression_id in state.mapping.values():
        type_by_id.setdefault(expression_id, _encode_field(1, 2, b""))
    output: list[WireField] = []
    for expression_id, reference in sorted(references):
        entry = _encode_fields([(1, 0, expression_id), (2, 2, reference)])
        output.append((2, 2, entry))
    for expression_id, type_value in sorted(type_by_id.items()):
        entry = _encode_fields([(1, 0, expression_id), (2, 2, type_value)])
        output.append((3, 2, entry))
    output.append((4, 2, normalized_expression))
    version = _single(fields, 6, 2, required=False)
    if version:
        output.append((6, 2, version))
    return _encode_fields(output)


def _unwrap_checked_expr(serialized: bytes) -> bytes:
    fields = _parse_fields(serialized)
    type_url = cast(bytes, _single(fields, 1, 2))
    checked = cast(bytes, _single(fields, 2, 2))
    if len(fields) != 2 or type_url != _ANY_TYPE_URL:
        raise ValueError("serialized CEL expression is not a CheckedExpr Any")
    return checked


def _wrap_checked_expr(checked: bytes) -> bytes:
    return _encode_fields([(1, 2, _ANY_TYPE_URL), (2, 2, checked)])


def _primary_type(type_ref: CelTypeRef) -> cel.Type:
    simple = {
        "dyn": cel.Type.DYN,
        "null": cel.Type.NULL,
        "bool": cel.Type.BOOL,
        "int": cel.Type.INT,
        "double": cel.Type.DOUBLE,
        "string": cel.Type.STRING,
        "timestamp": cel.Type.TIMESTAMP,
        "duration": cel.Type.DURATION,
    }
    if type_ref.kind in simple:
        return simple[type_ref.kind]
    if type_ref.kind == "list":
        assert type_ref.element is not None
        return cel.Type.List(_primary_type(type_ref.element))
    if type_ref.kind == "map":
        assert type_ref.key is not None and type_ref.value is not None
        return cel.Type.Map(_primary_type(type_ref.key), _primary_type(type_ref.value))
    return cel.Type.DYN


def _primary_environment(environment: AssertionTypeEnv) -> cel.Env:
    return cel.NewEnv(
        variables={
            variable.name: _primary_type(variable.type)
            for variable in environment.variables
        }
    )


def _object_type(name: str, fields: Mapping[str, CelTypeRef]) -> CelTypeRef:
    return CelTypeRef(
        kind="object",
        object_name=name,
        fields=tuple(
            CelFieldDecl(name=field, type=field_type)
            for field, field_type in sorted(
                fields.items(), key=lambda item: item[0].encode("utf-8")
            )
        ),
    )


_DYN = CelTypeRef(kind="dyn")
_STRING = CelTypeRef(kind="string")
_INT = CelTypeRef(kind="int")
_DOUBLE = CelTypeRef(kind="double")
_TIMESTAMP = CelTypeRef(kind="timestamp")
_BUDGET_TYPE = _object_type(
    "BudgetView",
    {
        "cost": _DOUBLE,
        "tokens": _INT,
        "wallclock_minutes": _DOUBLE,
    },
)
_ACTUALS_TYPE = _object_type(
    "ActualsView",
    {
        "cost": _DOUBLE,
        "tokens": _INT,
        "wallclock_minutes": _DOUBLE,
    },
)
_WORKER_TYPE = _object_type(
    "WorkerIdentityView",
    {
        "agent_id": _STRING,
        "model": _STRING,
        "provider": _STRING,
        "version": _STRING,
    },
)
_TASK_TYPE = _object_type(
    "TaskView",
    {
        "budget": _BUDGET_TYPE,
        "registered_at": _TIMESTAMP,
        "task_id": _STRING,
        "task_type": _STRING,
        "work_type": _STRING,
    },
)
_OUTCOME_TYPE = _object_type(
    "OutcomeView",
    {
        "actuals": _ACTUALS_TYPE,
        "attempt": _INT,
        "submitted_at": _TIMESTAMP,
        "worker": _WORKER_TYPE,
    },
)


def build_type_environment(
    *,
    expression_kind: Literal["assert", "when", "readback"],
    evidence_identifiers: tuple[str, ...],
    context_identifiers: tuple[str, ...],
) -> AssertionTypeEnv:
    """Build the canonical, expression-specific persisted CEL environment."""

    evidence = tuple(
        sorted(set(evidence_identifiers), key=lambda item: item.encode("utf-8"))
    )
    contexts = tuple(
        sorted(set(context_identifiers), key=lambda item: item.encode("utf-8"))
    )
    if len(evidence) != len(evidence_identifiers):
        raise ValueError("evidence identifiers must be unique")
    if len(contexts) != len(context_identifiers):
        raise ValueError("context identifiers must be unique")
    if set(evidence) & (_RESERVED_ROOTS | _CEL_RESERVED_NAMES):
        raise ValueError("evidence identifiers collide with reserved CEL names")
    variables: dict[str, CelTypeRef]
    if expression_kind == "readback":
        if contexts:
            raise ValueError("readback environments do not expose context")
        members = {name: _DYN for name in evidence}
        variables = {
            "committed": _object_type("CommittedEvidenceView", members),
            "proposal": _object_type("ProposalEvidenceView", members),
        }
    else:
        variables = {
            **{name: _DYN for name in evidence},
            "context": _object_type(
                "AssertionContextView",
                {name: _DYN for name in contexts},
            ),
            "outcome": _OUTCOME_TYPE,
            "task": _TASK_TYPE,
        }
    declarations = tuple(
        CelVariableDecl(name=name, type=type_ref)
        for name, type_ref in sorted(
            variables.items(), key=lambda item: item[0].encode("utf-8")
        )
    )
    payload: dict[str, object] = {
        "schema": "assay/cel-type-env-v1",
        "profile": "assay/cel-profile-v1",
        "variables": tuple(
            item.model_dump(mode="json", by_alias=True) for item in declarations
        ),
    }
    return AssertionTypeEnv(
        variables=declarations,
        environment_digest=domain_digest(b"ASSAY-CEL-TYPE-ENV-V1\x00", payload),
    )


def _unknown_reference_root(error: RuntimeError) -> str | None:
    marker = "undeclared reference to '"
    _, found, remainder = str(error).partition(marker)
    if not found:
        return None
    name, found, _ = remainder.partition("' (in container")
    if not found:
        return None
    return name.split(".", 1)[0]


def _compile_with_provisional_roots(
    source: str,
    environment: AssertionTypeEnv,
) -> tuple[bytes, frozenset[str]]:
    variables = {
        variable.name: _primary_type(variable.type)
        for variable in environment.variables
    }
    provisional: set[str] = set()
    while True:
        try:
            expression = cel.NewEnv(variables=variables).compile(source)
            return _unwrap_checked_expr(expression.serialize()), frozenset(provisional)
        except RuntimeError as error:
            root = _unknown_reference_root(error)
            if (
                root is None
                or root in variables
                or len(provisional) >= 256
                or not root.isascii()
                or not (root[0].isalpha() or root[0] == "_")
                or not all(
                    character.isalnum() or character == "_" for character in root
                )
            ):
                raise
            provisional.add(root)
            variables[root] = cel.Type.DYN


def _expression_kind(data: bytes) -> tuple[int, bytes]:
    fields = _parse_fields(data)
    kinds = [field for field in fields if 3 <= field[0] <= 9 and field[1] == 2]
    if len(kinds) != 1:
        raise ValueError("expression must contain exactly one known kind")
    return kinds[0][0], cast(bytes, kinds[0][2])


def _free_identifier_nodes(
    expression: bytes,
    bound_names: frozenset[str],
) -> list[tuple[int, str]]:
    fields = _parse_fields(expression)
    expression_id = cast(int, _single(fields, 2, 0))
    number, raw_kind = _expression_kind(expression)
    nested = _parse_fields(raw_kind)
    if number == 4:
        name = cast(bytes, _single(nested, 1, 2)).decode("utf-8")
        return [] if name in bound_names else [(expression_id, name)]
    if number != 9:
        nodes: list[tuple[int, str]] = []
        for child in _child_expressions(expression):
            nodes.extend(_free_identifier_nodes(child, bound_names))
        return nodes
    nodes = []
    for child_number in (2, 4):
        nodes.extend(
            _free_identifier_nodes(
                cast(bytes, _single(nested, child_number, 2)),
                bound_names,
            )
        )
    local_names = {
        cast(bytes, _single(nested, 1, 2)).decode("utf-8"),
        cast(bytes, _single(nested, 3, 2)).decode("utf-8"),
    }
    second_iterator = _single(nested, 8, 2, required=False)
    if second_iterator is not None:
        local_names.add(cast(bytes, second_iterator).decode("utf-8"))
    nested_bound_names = bound_names | local_names
    for child_number in (5, 6, 7):
        nodes.extend(
            _free_identifier_nodes(
                cast(bytes, _single(nested, child_number, 2)),
                nested_bound_names,
            )
        )
    return nodes


def _source_positions(checked: bytes) -> dict[int, int]:
    fields = _parse_fields(checked)
    source_info = cast(bytes, _single(fields, 5, 2))
    positions: dict[int, int] = {}
    for raw_entry in _values(_parse_fields(source_info), 4, 2):
        entry = _parse_fields(cast(bytes, raw_entry))
        expression_id = cast(int, _single(entry, 1, 0))
        offset = cast(int, _single(entry, 2, 0))
        if expression_id in positions:
            raise ValueError("source position expression ids must be unique")
        positions[expression_id] = offset
    return positions


def _rewrite_expression(
    source: str,
    *,
    evidence: Sequence[EvidenceAlias],
    environment: AssertionTypeEnv,
) -> str:
    if len(evidence) != 1:
        return source
    checked, provisional = _compile_with_provisional_roots(source, environment)
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    positions = _source_positions(checked)
    insertions: set[int] = set()
    for expression_id, name in _free_identifier_nodes(expression, frozenset()):
        if name not in provisional or name in _CEL_RESERVED_NAMES:
            continue
        try:
            insertions.add(positions[expression_id])
        except KeyError:
            raise ValueError("free identifier has no parsed source position") from None
    if not insertions:
        return source
    encoded = source.encode("utf-8")
    prefix = f"{evidence[0].alias}.".encode()
    byte_insertions = {
        len(source[:character_offset].encode("utf-8"))
        for character_offset in insertions
    }
    for offset in sorted(byte_insertions, reverse=True):
        encoded = encoded[:offset] + prefix + encoded[offset:]
    return encoded.decode("utf-8")


def rewrite_expression(
    source: str,
    *,
    evidence: tuple[EvidenceAlias, ...],
) -> str:
    """Rewrite single-evidence field roots using CEL AST source positions."""

    variables = tuple(item.alias for item in evidence)
    environment = build_type_environment(
        expression_kind="assert",
        evidence_identifiers=variables,
        context_identifiers=(),
    )
    return _rewrite_expression(source, evidence=evidence, environment=environment)


def _selection_path(data: bytes) -> tuple[str, ...] | None:
    try:
        number, raw_kind = _expression_kind(data)
    except ValueError:
        return None
    nested = _parse_fields(raw_kind)
    if number == 4:
        name = cast(bytes, _single(nested, 1, 2)).decode("utf-8")
        return (name,)
    if number == 5:
        operand = cast(bytes, _single(nested, 1, 2))
        field = cast(bytes, _single(nested, 2, 2)).decode("utf-8")
        parent = _selection_path(operand)
        return None if parent is None else (*parent, field)
    if number == 6:
        function = cast(bytes, _single(nested, 2, 2)).decode("utf-8")
        arguments = [cast(bytes, value) for value in _values(nested, 3, 2)]
        if function != "_[_]" or len(arguments) != 2:
            return None
        parent = _selection_path(arguments[0])
        literal, value = _constant_value(arguments[1])
        if parent is None or not literal:
            return None
        return (*parent, value) if isinstance(value, str) else parent
    return None


def _constant_value(expression: bytes) -> tuple[bool, object]:
    try:
        number, raw_kind = _expression_kind(expression)
    except ValueError:
        return False, None
    if number != 3:
        return False, None
    fields = _parse_fields(raw_kind)
    if len(fields) != 1:
        return False, None
    field, wire, value = fields[0]
    if field == 1 and wire == 0:
        return True, None
    if field == 2 and wire == 0:
        return True, bool(value)
    if field in {3, 4} and wire == 0:
        return True, cast(int, value)
    if field == 6 and wire == 2:
        return True, cast(bytes, value).decode("utf-8")
    return False, None


def _child_expressions(data: bytes) -> list[bytes]:
    fields = _parse_fields(data)
    kinds = [field for field in fields if 3 <= field[0] <= 9 and field[1] == 2]
    if len(kinds) != 1:
        return []
    number, _, raw_kind = kinds[0]
    nested = _parse_fields(cast(bytes, raw_kind))
    if number == 5:
        return [cast(bytes, _single(nested, 1, 2))]
    if number == 6:
        target = _single(nested, 1, 2, required=False)
        return ([] if target is None else [cast(bytes, target)]) + [
            cast(bytes, value) for value in _values(nested, 3, 2)
        ]
    if number == 7:
        return [cast(bytes, value) for value in _values(nested, 1, 2)]
    if number == 8:
        children: list[bytes] = []
        for raw_entry in _values(nested, 2, 2):
            entry = _parse_fields(cast(bytes, raw_entry))
            map_key = _single(entry, 3, 2, required=False)
            if map_key is not None:
                children.append(cast(bytes, map_key))
            children.append(cast(bytes, _single(entry, 4, 2)))
        return children
    if number == 9:
        return [cast(bytes, _single(nested, child, 2)) for child in (2, 4, 5, 6, 7)]
    return []


def _free_paths(expression: bytes, bound_names: frozenset[str]) -> set[tuple[str, ...]]:
    path = _selection_path(expression)
    if path is not None:
        return set() if path[0] in bound_names else {path}
    fields = _parse_fields(expression)
    kinds = [field for field in fields if 3 <= field[0] <= 9 and field[1] == 2]
    if len(kinds) != 1:
        return set()
    number, _, raw_kind = kinds[0]
    paths: set[tuple[str, ...]] = set()
    if number != 9:
        for child in _child_expressions(expression):
            paths.update(_free_paths(child, bound_names))
        return paths
    comprehension = _parse_fields(cast(bytes, raw_kind))
    for child_number in (2, 4):
        child = cast(bytes, _single(comprehension, child_number, 2))
        paths.update(_free_paths(child, bound_names))
    local_names = {
        cast(bytes, _single(comprehension, 1, 2)).decode("utf-8"),
        cast(bytes, _single(comprehension, 3, 2)).decode("utf-8"),
    }
    second_iterator = _single(comprehension, 8, 2, required=False)
    if second_iterator is not None:
        local_names.add(cast(bytes, second_iterator).decode("utf-8"))
    nested_bound_names = bound_names | local_names
    for child_number in (5, 6, 7):
        child = cast(bytes, _single(comprehension, child_number, 2))
        paths.update(_free_paths(child, nested_bound_names))
    return paths


def _paths(checked: bytes) -> set[tuple[str, ...]]:
    fields = _parse_fields(checked)
    expression = cast(bytes, _single(fields, 4, 2))
    return _free_paths(expression, frozenset())


def _walk_expressions(expression: bytes) -> Iterable[bytes]:
    yield expression
    for child in _child_expressions(expression):
        yield from _walk_expressions(child)


def _has_dynamic_dependency(
    checked: bytes,
    roots: Iterable[str],
) -> bool:
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    declared_roots = frozenset(roots)
    for node in _walk_expressions(expression):
        try:
            number, raw_kind = _expression_kind(node)
        except ValueError:
            continue
        if number != 6:
            continue
        fields = _parse_fields(raw_kind)
        function = cast(bytes, _single(fields, 2, 2)).decode("utf-8")
        arguments = [cast(bytes, value) for value in _values(fields, 3, 2)]
        if function != "_[_]" or len(arguments) != 2:
            continue
        path = _selection_path(arguments[0])
        if path is None or path[0] not in declared_roots:
            continue
        constant, value = _constant_value(arguments[1])
        if not constant or (path[0] == "context" and not isinstance(value, str)):
            return True
    return False


def has_dynamic_dependency(
    artifact: PortableCelArtifactEnvelope,
    roots: Iterable[str],
) -> bool:
    """Return whether a declared root uses computed rather than constant indexing."""

    return _has_dynamic_dependency(checked_expression_bytes(artifact), roots)


def _matches_patterns(checked: bytes) -> tuple[str, ...]:
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    patterns: list[str] = []
    for node in _walk_expressions(expression):
        try:
            number, raw_kind = _expression_kind(node)
        except ValueError:
            continue
        if number != 6:
            continue
        fields = _parse_fields(raw_kind)
        function = cast(bytes, _single(fields, 2, 2)).decode("utf-8")
        if function != "matches":
            continue
        arguments = [cast(bytes, value) for value in _values(fields, 3, 2)]
        if len(arguments) != 1:
            raise ValueError("matches requires one literal pattern")
        constant, pattern = _constant_value(arguments[0])
        if not constant or not isinstance(pattern, str):
            raise ValueError("matches requires one literal pattern")
        patterns.append(pattern)
    return tuple(patterns)


def _validate_matches_pattern(pattern: str) -> None:
    index = 0
    in_class = False
    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            index += 1
            if index >= len(pattern):
                raise ValueError("regex escape is incomplete")
            escaped = pattern[index]
            if escaped.isdigit() or escaped in "dDsSwWbB":
                raise ValueError("regex shorthand and backreferences are forbidden")
            if escaped not in r".^$*+?{}[]\|()\\-":
                raise ValueError("only regex metacharacters may be escaped")
        elif in_class:
            if character == "]":
                in_class = False
        elif character == "[":
            in_class = True
        elif character == "]":
            raise ValueError("character class close has no open")
        elif character == "$":
            raise ValueError("the dollar anchor is forbidden")
        elif pattern.startswith("(?", index) and not pattern.startswith("(?:", index):
            raise ValueError("this regex group form is forbidden")
        elif character == "{":
            closing = pattern.find("}", index + 1)
            if (
                closing < 0
                or re.fullmatch(
                    r"[0-9]+(?:,[0-9]*)?",
                    pattern[index + 1 : closing],
                )
                is None
            ):
                raise ValueError("bounded quantifier is malformed")
            if closing + 1 < len(pattern) and pattern[closing + 1] == "?":
                raise ValueError("lazy quantifiers are forbidden")
            index = closing
        elif character == "}":
            raise ValueError("bounded quantifier close has no open")
        elif (
            character in "?*+"
            and index + 1 < len(pattern)
            and pattern[index + 1] == "?"
        ):
            raise ValueError("lazy quantifiers are forbidden")
        index += 1
    if in_class:
        raise ValueError("character class is incomplete")
    re.compile(pattern)


def validate_matches_contract(artifact: PortableCelArtifactEnvelope) -> None:
    """Validate every matches call against the pinned RE2/Python intersection."""

    for pattern in _matches_patterns(checked_expression_bytes(artifact)):
        _validate_matches_pattern(pattern)


def references_root(source: str, root: str) -> bool:
    """Parse an expression and report a free reference to one root."""

    variables = tuple(
        CelVariableDecl(name=name, type=_DYN)
        for name in sorted(
            _RESERVED_ROOTS | {root},
            key=lambda item: item.encode("utf-8"),
        )
    )
    payload: dict[str, object] = {
        "schema": "assay/cel-type-env-v1",
        "profile": "assay/cel-profile-v1",
        "variables": tuple(
            item.model_dump(mode="json", by_alias=True) for item in variables
        ),
    }
    environment = AssertionTypeEnv(
        variables=variables,
        environment_digest=domain_digest(b"ASSAY-CEL-TYPE-ENV-V1\x00", payload),
    )
    checked, _ = _compile_with_provisional_roots(source, environment)
    return any(
        path and path[0] == root for path in _paths(_canonical_checked_expr(checked))
    )


def _overload_ids(checked: bytes) -> frozenset[str]:
    fields = _parse_fields(checked)
    overloads: set[str] = set()
    for raw_entry in _values(fields, 2, 2):
        entry = _parse_fields(cast(bytes, raw_entry))
        reference = _parse_fields(cast(bytes, _single(entry, 2, 2)))
        overloads.update(
            cast(bytes, raw_overload).decode("utf-8")
            for raw_overload in _values(reference, 3, 2)
        )
    return frozenset(overloads)


def _declared_path_type(
    path: tuple[str, ...],
    variables: Mapping[str, CelTypeRef],
) -> CelTypeRef | None:
    if not path or path[0] not in variables:
        return None
    type_ref = variables[path[0]]
    for member in path[1:]:
        if type_ref.kind == "dyn":
            return type_ref
        if type_ref.kind == "object":
            fields = {field.name: field.type for field in type_ref.fields}
            try:
                type_ref = fields[member]
            except KeyError:
                raise ValueError(
                    "CEL selection is not in the typed environment"
                ) from None
            continue
        if type_ref.kind == "map":
            assert type_ref.value is not None
            type_ref = type_ref.value
            continue
        raise ValueError("CEL selection is invalid for its declared type")
    return type_ref


def _validate_typed_paths(
    checked: bytes,
    environment: AssertionTypeEnvEnvelope,
) -> None:
    variables = {variable.name: variable.type for variable in environment.variables}
    for path in _paths(checked):
        _declared_path_type(path, variables)


def _constant_type(expression: bytes) -> str | None:
    try:
        number, raw_kind = _expression_kind(expression)
    except ValueError:
        return None
    if number != 3:
        return None
    fields = _parse_fields(raw_kind)
    if len(fields) != 1:
        return None
    return {
        1: "null",
        2: "bool",
        3: "int",
        4: "uint",
        5: "double",
        6: "string",
        7: "bytes",
        8: "duration",
        9: "timestamp",
    }.get(fields[0][0])


def _declared_expression_type(
    expression: bytes,
    variables: Mapping[str, CelTypeRef],
) -> str | None:
    path = _selection_path(expression)
    if path is not None:
        declared = _declared_path_type(path, variables)
        return None if declared is None or declared.kind == "dyn" else declared.kind
    constant_type = _constant_type(expression)
    if constant_type is not None:
        return constant_type
    try:
        number, raw_kind = _expression_kind(expression)
    except ValueError:
        return None
    if number != 6:
        return None
    call = _parse_fields(raw_kind)
    function = cast(bytes, _single(call, 2, 2)).decode("utf-8")
    return {
        "bool": "bool",
        "double": "double",
        "duration": "duration",
        "int": "int",
        "string": "string",
        "timestamp": "timestamp",
    }.get(function)


def _comparison_types_compatible(left: str, right: str, *, equality: bool) -> bool:
    if equality and "null" in {left, right}:
        return True
    if {left, right} <= {"double", "int", "uint"}:
        return True
    if left != right:
        return False
    return equality or left in {
        "bool",
        "bytes",
        "double",
        "duration",
        "int",
        "string",
        "timestamp",
        "uint",
    }


def _validate_declared_leaf_types(
    checked: bytes,
    environment: AssertionTypeEnvEnvelope,
) -> None:
    variables = {variable.name: variable.type for variable in environment.variables}
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    comparisons = {
        "_==_": True,
        "_!=_": True,
        "_<_": False,
        "_<=_": False,
        "_>_": False,
        "_>=_": False,
    }
    for node in _walk_expressions(expression):
        number, raw_kind = _expression_kind(node)
        if number != 6:
            continue
        call = _parse_fields(raw_kind)
        function = cast(bytes, _single(call, 2, 2)).decode("utf-8")
        equality = comparisons.get(function)
        if equality is None:
            continue
        arguments = [cast(bytes, value) for value in _values(call, 3, 2)]
        if len(arguments) != 2:
            raise ValueError("CEL comparison requires two arguments")
        left = _declared_expression_type(arguments[0], variables)
        right = _declared_expression_type(arguments[1], variables)
        if (
            left is not None
            and right is not None
            and not _comparison_types_compatible(left, right, equality=equality)
        ):
            raise ValueError("CEL comparison conflicts with declared leaf types")


def _validate_finite_double_constants(checked: bytes) -> None:
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    for node in _walk_expressions(expression):
        number, raw_kind = _expression_kind(node)
        if number != 3:
            continue
        fields = _parse_fields(raw_kind)
        if len(fields) != 1 or fields[0][0] != 5:
            continue
        _, wire, value = fields[0]
        if wire != 1 or not isinstance(value, bytes) or len(value) != 8:
            raise ValueError("CEL double constant is malformed")
        if not math.isfinite(struct.unpack("<d", value)[0]):
            raise ValueError("CEL double constants must be finite")


def _checked_result_is_bool(checked: bytes) -> bool:
    fields = _parse_fields(checked)
    expression = cast(bytes, _single(fields, 4, 2))
    expression_id = cast(int, _single(_parse_fields(expression), 2, 0))
    for raw_entry in _values(fields, 3, 2):
        entry = _parse_fields(cast(bytes, raw_entry))
        if cast(int, _single(entry, 1, 0)) != expression_id:
            continue
        type_value = _parse_fields(cast(bytes, _single(entry, 2, 2)))
        return len(type_value) == 1 and type_value[0] == (3, 0, 1)
    return False


def _validate_boolean_result(
    checked: bytes,
    environment: AssertionTypeEnvEnvelope,
) -> None:
    if _checked_result_is_bool(checked):
        return
    expression = cast(bytes, _single(_parse_fields(checked), 4, 2))
    path = _selection_path(expression)
    if path is not None:
        variables = {variable.name: variable.type for variable in environment.variables}
        declared = _declared_path_type(path, variables)
        if declared is not None and declared.kind == "dyn":
            return
    raise ValueError("CEL assertion result must be bool")


def _compile_artifact(
    source: str,
    rewritten: str,
    environment: AssertionTypeEnv,
) -> PortableCelArtifact:
    expression = _primary_environment(environment).compile(rewritten)
    checked = _canonical_checked_expr(_unwrap_checked_expr(expression.serialize()))
    if not _overload_ids(checked) <= _PROFILE_OVERLOAD_ID_SET:
        raise ValueError("CEL expression uses an overload outside the pinned profile")
    declared = {variable.name for variable in environment.variables}
    if _has_dynamic_dependency(checked, declared | _RESERVED_ROOTS):
        raise ValueError("CEL expression has a dynamic dependency")
    _validate_typed_paths(checked, environment)
    # cel-expr-python keeps object declarations as dyn. Assay applies declared leaf
    # types after checking so the portable checked-expression bytes stay pinned.
    _validate_declared_leaf_types(checked, environment)
    _validate_finite_double_constants(checked)
    _validate_boolean_result(checked, environment)
    paths = _paths(checked)
    evidence_roots = tuple(
        sorted(
            {
                path[0]
                for path in paths
                if path[0] in declared and path[0] not in _RESERVED_ROOTS
            },
            key=lambda item: item.encode("utf-8"),
        )
    )
    context_roots = tuple(
        sorted(
            {path[1] for path in paths if len(path) > 1 and path[0] == "context"},
            key=lambda item: item.encode("utf-8"),
        )
    )
    encoded = base64.urlsafe_b64encode(checked).rstrip(b"=").decode("ascii")
    payload: dict[str, object] = {
        "schema": "assay/cel-artifact-v1",
        "profile": "assay/cel-profile-v1",
        "profile_sha256": PROFILE_SHA256,
        "checked_expr_descriptor_sha256": CHECKED_EXPR_DESCRIPTOR_SHA256,
        "source": source,
        "rewritten": rewritten,
        "type_environment": environment.model_dump(mode="json", by_alias=True),
        "checked_expr_b64url": encoded,
        "checked_expr_sha256": hashlib.sha256(checked).hexdigest(),
        "direct_evidence_roots": evidence_roots,
        "direct_context_roots": context_roots,
    }
    payload["artifact_digest"] = domain_digest(_ARTIFACT_PREFIX, payload)
    return PortableCelArtifact.model_validate(payload)


def _environment_digest_matches(environment: AssertionTypeEnvEnvelope) -> bool:
    payload = environment.model_dump(
        mode="json", by_alias=True, exclude={"environment_digest"}
    )
    return environment.environment_digest == domain_digest(
        b"ASSAY-CEL-TYPE-ENV-V1\x00", payload
    )


def _artifact_integrity_error(
    artifact: PortableCelArtifactEnvelope,
) -> CelCompatibilityCode | None:
    try:
        checked = checked_expression_bytes(artifact)
    except Exception:  # noqa: BLE001
        return "compiled_artifact_corrupt"
    if hashlib.sha256(checked).hexdigest() != artifact.checked_expr_sha256:
        return "compiled_artifact_corrupt"
    if artifact.checked_expr_descriptor_sha256 != CHECKED_EXPR_DESCRIPTOR_SHA256:
        return "compiled_artifact_corrupt"
    if artifact.type_environment.profile != artifact.profile:
        return "compiled_artifact_corrupt"
    try:
        if _canonical_checked_expr(checked) != checked:
            return "compiled_artifact_corrupt"
        paths = _paths(checked)
        _overload_ids(checked)
    except (UnicodeError, ValueError):
        return "compiled_artifact_corrupt"
    if not _environment_digest_matches(artifact.type_environment):
        return "compiled_type_environment_mismatch"
    payload = artifact.model_dump(
        mode="json", by_alias=True, exclude={"artifact_digest"}
    )
    if artifact.artifact_digest != domain_digest(_ARTIFACT_PREFIX, payload):
        return "compiled_artifact_digest_mismatch"
    declared = {variable.name for variable in artifact.type_environment.variables}
    direct_evidence_roots = tuple(
        sorted(
            {
                path[0]
                for path in paths
                if path[0] in declared and path[0] not in _RESERVED_ROOTS
            },
            key=lambda item: item.encode("utf-8"),
        )
    )
    direct_context_roots = tuple(
        sorted(
            {path[1] for path in paths if len(path) > 1 and path[0] == "context"},
            key=lambda item: item.encode("utf-8"),
        )
    )
    if (
        artifact.direct_evidence_roots != direct_evidence_roots
        or artifact.direct_context_roots != direct_context_roots
    ):
        return "compiled_contract_invalid"
    try:
        if has_dynamic_dependency(artifact, declared | _RESERVED_ROOTS):
            return "compiled_contract_invalid"
        _validate_typed_paths(checked, artifact.type_environment)
        _validate_declared_leaf_types(checked, artifact.type_environment)
        _validate_finite_double_constants(checked)
        _validate_boolean_result(checked, artifact.type_environment)
        validate_matches_contract(artifact)
    except (re.error, ValueError):
        return "compiled_contract_invalid"
    return None


def _artifact_error(
    artifact: PortableCelArtifactEnvelope,
) -> CelCompatibilityCode | None:
    integrity_error = _artifact_integrity_error(artifact)
    if integrity_error is not None:
        return integrity_error
    checked = checked_expression_bytes(artifact)
    overload_ids = _overload_ids(checked)
    if (
        artifact.profile == "assay/cel-profile-v1"
        and artifact.profile_sha256 != PROFILE_SHA256
    ):
        return "compiled_artifact_corrupt"
    if artifact.schema_ != "assay/cel-artifact-v1":
        return "compiled_artifact_version_unsupported"
    if artifact.profile != "assay/cel-profile-v1":
        return "compiled_profile_unsupported"
    if not overload_ids <= _PROFILE_OVERLOAD_ID_SET:
        return "compiled_artifact_unsupported"
    return None


def _error_context(
    code: CelCompatibilityCode,
    *,
    task_id: str,
    dod_version: int,
    artifact: PortableCelArtifactEnvelope,
    runner: str,
) -> dict[str, JsonValue]:
    context: dict[str, JsonValue] = {
        "task_id": task_id,
        "dod_version": dod_version,
    }
    if code not in {
        "compiled_contract_invalid",
        "compiled_artifact_version_unsupported",
        "compiled_profile_unsupported",
    }:
        context["artifact_digest"] = artifact.artifact_digest
    if code in {
        "compiled_recompile_mismatch",
        "compiled_artifact_unsupported",
        "compiled_artifact_version_unsupported",
        "compiled_profile_unsupported",
    }:
        context["runner"] = runner
    return context


class _CheckRunnerBase:
    _distribution: str
    _name: str

    @property
    def name(self) -> str:
        return self._name

    @property
    def version(self) -> str:
        return metadata.version(self._distribution)

    @property
    def artifact_versions(
        self,
    ) -> tuple[Literal["assay/cel-artifact-v1"], ...]:
        return ("assay/cel-artifact-v1",)

    def compile(
        self, source: str, environment: AssertionTypeEnv
    ) -> PortableCelArtifact:
        return _compile_artifact(source, source, environment)

    def check_compatibility(
        self,
        artifact: PortableCelArtifactEnvelope,
        *,
        task_id: TaskId,
        dod_version: int,
    ) -> CelCompatibility:
        error = _artifact_error(artifact)
        context = (
            {}
            if error is None
            else _error_context(
                error,
                task_id=task_id,
                dod_version=dod_version,
                artifact=artifact,
                runner=self.name,
            )
        )
        return CelCompatibility(
            task_id=task_id,
            dod_version=dod_version,
            artifact_digest=artifact.artifact_digest,
            compatible=error is None,
            runner=self.name,
            runner_version=self.version,
            artifact_schema=artifact.schema_,
            error_code=error,
            error_context=context,
        )

    def _validate_execution(
        self,
        artifact: PortableCelArtifactEnvelope,
        activation: CelActivation,
        *,
        task_id: TaskId,
        dod_version: int,
    ) -> tuple[PortableCelArtifact, bytes]:
        error = _artifact_error(artifact)
        if error is not None:
            _raise_artifact_error(
                error,
                task_id=task_id,
                dod_version=dod_version,
                artifact=artifact,
                runner=self.name,
            )
        strict_artifact = (
            artifact
            if isinstance(artifact, PortableCelArtifact)
            else PortableCelArtifact.model_validate(
                artifact.model_dump(mode="json", by_alias=True)
            )
        )
        if activation.artifact_digest != artifact.artifact_digest:
            raise InternalError(
                "activation_contract_invalid",
                context={"task_id": task_id, "dod_version": dod_version},
            )
        checked = checked_expression_bytes(strict_artifact)
        paths = _paths(checked)
        expected_roots = set(strict_artifact.direct_evidence_roots) | {
            path[0] for path in paths if path[0] in _RESERVED_ROOTS
        }
        if set(activation.values) != expected_roots:
            raise InternalError(
                "activation_contract_invalid",
                context={"task_id": task_id, "dod_version": dod_version},
            )
        typed_members: dict[str, tuple[str, ...]] = {
            "task": (
                "budget",
                "registered_at",
                "task_id",
                "task_type",
                "work_type",
            ),
            "outcome": (
                "actuals",
                "attempt",
                "submitted_at",
                "worker",
            ),
        }
        nested_members: dict[tuple[str, str], tuple[str, ...]] = {
            ("task", "budget"): ("cost", "tokens", "wallclock_minutes"),
            ("outcome", "actuals"): ("cost", "tokens", "wallclock_minutes"),
            ("outcome", "worker"): ("agent_id", "model", "provider", "version"),
        }
        for root, members in typed_members.items():
            if root not in expected_roots:
                continue
            root_value = activation.values[root]
            if not isinstance(root_value, Mapping) or set(root_value) != set(members):
                raise InternalError(
                    "activation_contract_invalid",
                    context={"task_id": task_id, "dod_version": dod_version},
                )
            for (nested_root, member), nested in nested_members.items():
                if nested_root != root:
                    continue
                nested_value = root_value[member]
                if not isinstance(nested_value, Mapping) or set(nested_value) != set(
                    nested
                ):
                    raise InternalError(
                        "activation_contract_invalid",
                        context={"task_id": task_id, "dod_version": dod_version},
                    )
        for root in ("context", "proposal", "committed"):
            if root not in expected_roots:
                continue
            value = activation.values[root]
            if not isinstance(value, Mapping):
                raise InternalError(
                    "activation_contract_invalid",
                    context={"task_id": task_id, "dod_version": dod_version},
                )
            expected_members = (
                set(strict_artifact.direct_context_roots)
                if root == "context"
                else set(_readback_members(paths, root))
            )
            if set(value) != expected_members:
                raise InternalError(
                    "activation_contract_invalid",
                    context={"task_id": task_id, "dod_version": dod_version},
                )
        return strict_artifact, checked


class CelExprCheckRunner(_CheckRunnerBase):
    """Primary adapter backed by the CEL C++ Python bindings."""

    _distribution = "cel-expr-python"
    _name = "cel-expr-python"

    def execute(
        self,
        artifact: PortableCelArtifactEnvelope,
        activation: CelActivation,
        *,
        task_id: TaskId,
        dod_version: int,
    ) -> CheckResult:
        strict_artifact, checked = self._validate_execution(
            artifact,
            activation,
            task_id=task_id,
            dod_version=dod_version,
        )
        environment = _primary_environment(strict_artifact.type_environment)
        expression = environment.deserialize(_wrap_checked_expr(checked))
        result = expression.eval(data=_primary_values(activation.values))
        if result.type() == cel.Type.ERROR:
            return CheckResult(status="evaluation_error", reason="evaluation_error")
        if result.type() != cel.Type.BOOL:
            return CheckResult(status="evaluation_error", reason="non_boolean_result")
        passed = bool(result.value())
        return CheckResult(
            status="pass" if passed else "fail",
            reason="assertion_true" if passed else "assertion_false",
            observed=passed,
            expected=True,
        )


def _raise_artifact_error(
    code: CelCompatibilityCode,
    *,
    task_id: TaskId,
    dod_version: int,
    artifact: PortableCelArtifactEnvelope,
    runner: str,
) -> None:
    context = _error_context(
        code,
        task_id=task_id,
        dod_version=dod_version,
        artifact=artifact,
        runner=runner,
    )
    if code in {
        "compiled_artifact_unsupported",
        "compiled_artifact_version_unsupported",
        "compiled_profile_unsupported",
    }:
        raise RuntimeConfigurationFailure(code, context=context)
    raise IntegrityFailure(code, context=context)


def _primary_value(value: Any) -> Any:
    if isinstance(value, datetime):
        timestamp = Timestamp()
        timestamp.FromDatetime(value)
        return timestamp
    if isinstance(value, timedelta):
        duration = Duration()
        duration.FromTimedelta(value)
        return duration
    if isinstance(value, tuple):
        return [_primary_value(item) for item in value]
    if isinstance(value, Mapping):
        return {key: _primary_value(item) for key, item in value.items()}
    return value


def _primary_values(values: Mapping[str, Any]) -> dict[str, Any]:
    return {key: _primary_value(value) for key, value in values.items()}


def _decimal_runtime(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        converted = float(Decimal(value))
    except (InvalidOperation, OverflowError, ValueError):
        raise InternalError("activation_contract_invalid") from None
    if not math.isfinite(converted):
        raise InternalError("activation_contract_invalid")
    return converted


def _extracted_runtime(value: Any) -> Any:
    if isinstance(value, DecimalLexeme):
        return _decimal_runtime(value.text)
    if isinstance(value, tuple):
        return tuple(_extracted_runtime(item) for item in value)
    if isinstance(value, Mapping):
        return {key: _extracted_runtime(item) for key, item in value.items()}
    return value


def _task_runtime(environment: AssertionEnv) -> dict[str, Any]:
    task = environment.task
    return {
        "budget": {
            "cost": _decimal_runtime(task.budget.cost),
            "tokens": task.budget.tokens,
            "wallclock_minutes": _decimal_runtime(task.budget.wallclock_minutes),
        },
        "registered_at": task.registered_at,
        "task_id": task.task_id,
        "task_type": task.task_type,
        "work_type": task.work_type,
    }


def _outcome_runtime(environment: AssertionEnv) -> dict[str, Any]:
    outcome = environment.outcome
    return {
        "actuals": {
            "cost": _decimal_runtime(outcome.actuals.cost),
            "tokens": outcome.actuals.tokens,
            "wallclock_minutes": _decimal_runtime(outcome.actuals.wallclock_minutes),
        },
        "attempt": outcome.attempt,
        "submitted_at": outcome.submitted_at,
        "worker": outcome.worker.model_dump(mode="python"),
    }


def _alias_maps(
    evidence_aliases: Sequence[EvidenceAlias],
) -> tuple[dict[str, str], dict[str, str]]:
    original_to_alias = {item.original: item.alias for item in evidence_aliases}
    alias_to_original = {item.alias: item.original for item in evidence_aliases}
    if len(original_to_alias) != len(evidence_aliases) or len(alias_to_original) != len(
        evidence_aliases
    ):
        raise InternalError("activation_contract_invalid")
    return original_to_alias, alias_to_original


def _readback_members(
    paths: Iterable[tuple[str, ...]],
    root: str,
) -> tuple[str, ...]:
    members: set[str] = set()
    for path in paths:
        if not path or path[0] != root:
            continue
        if len(path) < 2:
            raise InternalError("activation_contract_invalid")
        members.add(path[1])
    return tuple(sorted(members, key=lambda item: item.encode("utf-8")))


def build_activation(
    artifact: PortableCelArtifact,
    environment: AssertionEnv | ReadbackEnv,
    evidence_aliases: tuple[EvidenceAlias, ...],
) -> CelActivation:
    """Flatten a typed execution environment to the artifact's direct roots."""

    try:
        _, alias_to_original = _alias_maps(evidence_aliases)
        paths = _paths(checked_expression_bytes(artifact))
        roots = {path[0] for path in paths if path}
        values: dict[str, Any] = {}
        if isinstance(environment, AssertionEnv):
            if roots & {"proposal", "committed"}:
                raise InternalError("activation_contract_invalid")
            for alias in artifact.direct_evidence_roots:
                original = alias_to_original[alias]
                values[alias] = _extracted_runtime(environment.evidence[original])
            if "context" in roots:
                values["context"] = {
                    name: _extracted_runtime(environment.context[name])
                    for name in artifact.direct_context_roots
                }
            if "outcome" in roots:
                values["outcome"] = _outcome_runtime(environment)
            if "task" in roots:
                values["task"] = _task_runtime(environment)
        else:
            if artifact.direct_evidence_roots or roots - {"proposal", "committed"}:
                raise InternalError("activation_contract_invalid")
            for root, source in (
                ("committed", environment.committed),
                ("proposal", environment.proposal),
            ):
                if root not in roots:
                    continue
                members = _readback_members(paths, root)
                values[root] = {
                    alias: _extracted_runtime(source[alias_to_original[alias]])
                    for alias in members
                }
        return CelActivation(
            artifact_digest=artifact.artifact_digest,
            values={
                name: values[name]
                for name in sorted(values, key=lambda item: item.encode("utf-8"))
            },
        )
    except InternalError:
        raise
    except (KeyError, TypeError, ValueError):
        raise InternalError("activation_contract_invalid") from None


def _compiled_artifacts(
    dod: DefinitionOfDone,
) -> tuple[PortableCelArtifactEnvelope, ...]:
    artifacts: list[PortableCelArtifactEnvelope] = []
    for compiled in dod.compilation.criteria:
        if compiled.assertion is not None:
            artifacts.append(compiled.assertion)
        if compiled.guard is not None:
            artifacts.append(compiled.guard)
    if dod.compilation.readback is not None:
        artifacts.append(dod.compilation.readback)
    return tuple(artifacts)


def check_active_artifacts(
    dods: Iterable[DefinitionOfDone],
    runner: CheckRunner,
) -> tuple[CelCompatibility, ...]:
    """Check persisted startup/reassessment artifacts without I/O or fallback."""

    results: list[CelCompatibility] = []
    for dod in dods:
        artifacts = _compiled_artifacts(dod)
        expected_digest = compilation_digest(
            evidence_aliases=dod.compilation.evidence_aliases,
            criteria=dod.compilation.criteria,
            readback=dod.compilation.readback,
        )
        aggregate_valid = expected_digest == dod.compilation.compilation_digest
        for artifact in artifacts:
            integrity_error = _artifact_integrity_error(artifact)
            if integrity_error is not None:
                result = runner.check_compatibility(
                    artifact,
                    task_id=dod.task_id,
                    dod_version=dod.version,
                )
            elif not aggregate_valid:
                result = CelCompatibility(
                    task_id=dod.task_id,
                    dod_version=dod.version,
                    artifact_digest=artifact.artifact_digest,
                    compatible=False,
                    runner=runner.name,
                    runner_version=runner.version,
                    artifact_schema=artifact.schema_,
                    error_code="compiled_contract_invalid",
                    error_context={
                        "task_id": dod.task_id,
                        "dod_version": dod.version,
                    },
                )
            else:
                result = runner.check_compatibility(
                    artifact,
                    task_id=dod.task_id,
                    dod_version=dod.version,
                )
            results.append(result)
    return tuple(results)


def select_startup_dods(
    *,
    open_task_dods: Iterable[DefinitionOfDone],
    submitted_outcome_dods: Iterable[DefinitionOfDone],
    readback_expectations: Iterable[tuple[ReadbackStartupState, DefinitionOfDone]],
) -> tuple[DefinitionOfDone, ...]:
    """Select startup DoDs from projection-owned state without doing I/O."""

    selected = [*open_task_dods, *submitted_outcome_dods]
    selected.extend(dod for state, dod in readback_expectations if state != "cancelled")
    return tuple(selected)


def preflight_active_artifacts(
    dods: Iterable[DefinitionOfDone],
    runner: CheckRunner,
) -> tuple[CelCompatibility, ...]:
    """Raise the first persisted compatibility fault before caller work begins."""

    results = check_active_artifacts(dods, runner)
    for result in results:
        code = result.error_code
        if code is None:
            continue
        if code in {
            "compiled_artifact_unsupported",
            "compiled_artifact_version_unsupported",
            "compiled_profile_unsupported",
        }:
            raise RuntimeConfigurationFailure(code, context=result.error_context)
        raise IntegrityFailure(code, context=result.error_context)
    return results


__all__ = [
    "CHECKED_EXPR_DESCRIPTOR_SHA256",
    "PROFILE_OVERLOAD_IDS",
    "PROFILE_SHA256",
    "CelExprCheckRunner",
    "build_activation",
    "build_type_environment",
    "canonical_artifact_bytes",
    "check_active_artifacts",
    "checked_expression_bytes",
    "has_dynamic_dependency",
    "preflight_active_artifacts",
    "references_root",
    "rewrite_expression",
    "select_startup_dods",
    "validate_matches_contract",
]
