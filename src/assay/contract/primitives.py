"""Strict, immutable primitives shared by every Assay contract model."""

from __future__ import annotations

import base64
import re
import secrets
import unicodedata
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    Final,
    Generic,
    Literal,
    TypeAlias,
    TypeVar,
    cast,
)

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    RootModel,
    StringConstraints,
    model_validator,
)
from pydantic_core import PydanticCustomError
from typing_extensions import TypeAliasType

_K = TypeVar("_K")
_V = TypeVar("_V")
_RootT = TypeVar("_RootT")
_UTC_TIMESTAMP_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?Z$"
)
_DECIMAL_PATTERN = re.compile(r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?$")
_DURATION_PATTERN = re.compile(r"^([1-9][0-9]*)(ms|s|m|h|d)$")
_DURATION_MILLISECONDS: Final[dict[str, int]] = {
    "ms": 1,
    "s": 1_000,
    "m": 60_000,
    "h": 3_600_000,
    "d": 86_400_000,
}
_ULID_ALPHABET: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_UNIX_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_SIGNED_64 = (1 << 63) - 1
_MAX_CANONICAL_INTEGER = (1 << 53) - 1

CONTRACT_CONFIG = ConfigDict(
    extra="forbid",
    frozen=True,
    strict=True,
    validate_default=True,
    validate_by_name=True,
    validate_by_alias=True,
    serialize_by_alias=True,
)


def reject_cc(value: str) -> str:
    """Reject Unicode control characters from bounded contract text."""
    if any(unicodedata.category(character) == "Cc" for character in value):
        raise ValueError("control characters are not permitted")
    return value


def validate_caller_record_id(value: str) -> str:
    """Keep caller identifiers opaque while requiring canonical whitespace."""
    if value != value.strip():
        raise ValueError("caller record id must be trimmed")
    return value


def validate_base64url_no_pad(value: str) -> str:
    """Validate the unique unpadded RFC 4648 URL-safe spelling."""
    if not value or "=" in value or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        raise ValueError("invalid base64url alphabet or padding")
    if len(value) % 4 == 1:
        raise ValueError("invalid base64url length")
    padded = value + ("=" * ((4 - len(value) % 4) % 4))
    raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if canonical != value:
        raise ValueError("non-canonical base64url encoding")
    return value


def validate_nonempty_path_text(value: str) -> str:
    """Validate a non-empty path/reference string without imposing path policy."""
    if not value:
        raise ValueError("file reference must not be empty")
    return reject_cc(value)


def parse_strict_utc_timestamp(value: object) -> datetime:
    """Parse only the packet's UTC RFC 3339 profile."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("timestamp datetime must have a zero UTC offset")
        return value.astimezone(UTC)
    if not isinstance(value, str) or _UTC_TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise ValueError("timestamp must be strict UTC RFC 3339 text")
    try:
        parsed = datetime.fromisoformat(f"{value[:-1]}+00:00")
    except ValueError as error:
        raise ValueError("timestamp must be a valid UTC date and time") from error
    return parsed.astimezone(UTC)


def serialize_utc_timestamp(value: datetime) -> str:
    """Serialize a UTC timestamp with a minimal fractional component."""
    normalized = value.astimezone(UTC)
    base = normalized.strftime("%Y-%m-%dT%H:%M:%S")
    if normalized.microsecond == 0:
        return f"{base}Z"
    fraction = f"{normalized.microsecond:06d}".rstrip("0")
    return f"{base}.{fraction}Z"


def duration_milliseconds(value: str) -> int:
    """Return the exact millisecond count of duration text."""
    matched = _DURATION_PATTERN.fullmatch(value)
    if matched is None:
        raise ValueError("duration has invalid syntax")
    quantity = int(matched.group(1))
    milliseconds = quantity * _DURATION_MILLISECONDS[matched.group(2)]
    if milliseconds > _MAX_SIGNED_64:
        raise ValueError("duration exceeds signed 64-bit milliseconds")
    return milliseconds


def new_ulid(at: datetime | None = None) -> str:
    """Return a ULID whose 48-bit prefix is ``at`` (default now) in milliseconds."""
    moment = datetime.now(UTC) if at is None else at
    milliseconds = (moment - _UNIX_EPOCH) // timedelta(milliseconds=1)
    value = (milliseconds << 80) | secrets.randbits(80)
    return "".join(
        _ULID_ALPHABET[(value >> shift) & 0x1F] for shift in range(125, -1, -5)
    )


def validate_and_canonicalize_duration(value: str) -> str:
    """Store a duration in its largest exact unit after checked conversion."""
    milliseconds = duration_milliseconds(value)
    for unit in ("d", "h", "m", "s", "ms"):
        factor = _DURATION_MILLISECONDS[unit]
        if milliseconds % factor == 0:
            return f"{milliseconds // factor}{unit}"
    raise AssertionError("milliseconds are always exactly representable")


def validate_decimal_text(value: str) -> str:
    """Validate an exact decimal lexeme without changing its spelling."""
    if _DECIMAL_PATTERN.fullmatch(value) is None:
        raise ValueError("decimal text is not canonical")
    if value.startswith("-") and set(value[1:].replace(".", "")) == {"0"}:
        raise ValueError("negative zero is not canonical")
    return value


def validate_canonical_integer(value: int) -> int:
    """Limit JSON integers to the exact interoperable RFC 8785 range."""
    if abs(value) > _MAX_CANONICAL_INTEGER:
        raise PydanticCustomError(
            "integer",
            "integer exceeds the RFC 8785 exact range",
        )
    return value


def assert_no_float(value: object) -> object:
    """Reject a Python float anywhere in a signed or event-bound input tree."""
    if isinstance(value, float):
        raise PydanticCustomError("float", "binary float is not permitted")
    if isinstance(value, BaseModel):
        for item in value.__dict__.values():
            assert_no_float(item)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            assert_no_float(key)
            assert_no_float(item)
    elif isinstance(value, list | tuple):
        for item in value:
            assert_no_float(item)
    return value


def _freeze_mapping(value: Mapping[_K, _V]) -> Mapping[_K, _V]:
    return MappingProxyType(dict(value))


def _freeze_json_tuple(value: tuple[_V, ...]) -> tuple[_V, ...]:
    return value


def _to_serializable(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _to_serializable(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_to_serializable(item) for item in value)
    return value


def _serialize_frozen_mapping(value: Mapping[Any, Any]) -> dict[Any, Any]:
    return {key: _to_serializable(item) for key, item in value.items()}


if TYPE_CHECKING:
    FrozenMapping: TypeAlias = Mapping[_K, _V]
else:
    FrozenMapping = TypeAliasType(
        "FrozenMapping",
        Annotated[
            Mapping[_K, _V],
            AfterValidator(_freeze_mapping),
            PlainSerializer(
                _serialize_frozen_mapping,
                return_type=dict[Any, Any],
            ),
        ],
        type_params=(_K, _V),
    )


def tuples_from_lists_recursively(value: object) -> object:
    """Copy and freeze container input before strict field validation."""
    if isinstance(value, BaseModel):
        return value
    if isinstance(value, list | tuple):
        return tuple(tuples_from_lists_recursively(item) for item in value)
    if isinstance(value, Mapping):
        return {key: tuples_from_lists_recursively(item) for key, item in value.items()}
    return value


class ContractModel(BaseModel):
    """Strict, frozen base for persisted and signed contract models."""

    model_config = CONTRACT_CONFIG

    @model_validator(mode="before")
    @classmethod
    def normalize_input_containers(cls, value: object) -> object:
        return tuples_from_lists_recursively(value)


class ContractRootModel(RootModel[_RootT], Generic[_RootT]):
    """Root-model equivalent of :class:`ContractModel`."""

    # RootModel has no extra fields and Pydantic rejects an ``extra`` setting.
    model_config = ConfigDict(
        frozen=True,
        strict=True,
        validate_default=True,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
    )

    @model_validator(mode="before")
    @classmethod
    def normalize_input_containers(cls, value: object) -> object:
        return tuples_from_lists_recursively(value)


class SchemaAliasModel(ContractModel):
    """Base for models whose serialized schema field uses an alias."""

    @property
    def schema(self) -> str:  # type: ignore[override]
        return cast(str, self.__dict__["schema_"])


SchemaId = Literal["assay/v0.1"]
BoundedText = Annotated[
    str,
    StringConstraints(min_length=1, max_length=256),
    AfterValidator(reject_cc),
]
CallerRecordId = Annotated[BoundedText, AfterValidator(validate_caller_record_id)]
TaskId = CallerRecordId
OutcomeId = CallerRecordId
CriterionId = BoundedText
EvidenceName = BoundedText
AgentId = BoundedText
Ulid = Annotated[
    str,
    StringConstraints(pattern=r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$"),
]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
KeyId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16}$")]
GitObjectId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Base64UrlNoPad = Annotated[str, AfterValidator(validate_base64url_no_pad)]
FileReference = Annotated[str, AfterValidator(validate_nonempty_path_text)]
UtcTimestamp = Annotated[
    datetime,
    BeforeValidator(parse_strict_utc_timestamp),
    PlainSerializer(serialize_utc_timestamp, return_type=str),
    Field(json_schema_extra={"pattern": _UTC_TIMESTAMP_PATTERN.pattern}),
]
DurationText = Annotated[
    str,
    StringConstraints(pattern=r"^[1-9][0-9]*(?:ms|s|m|h|d)$"),
    AfterValidator(validate_and_canonicalize_duration),
]
DecimalText = Annotated[
    str,
    StringConstraints(max_length=256),
    AfterValidator(validate_decimal_text),
]
BasisPoints = Annotated[
    int,
    Field(ge=0, le=10_000),
    AfterValidator(validate_canonical_integer),
]
PositiveCount = Annotated[
    int,
    Field(ge=1),
    AfterValidator(validate_canonical_integer),
]
_JsonInteger = Annotated[int, AfterValidator(validate_canonical_integer)]
JsonScalar: TypeAlias = None | bool | _JsonInteger | str

if TYPE_CHECKING:
    JsonValue: TypeAlias = (
        JsonScalar | tuple["JsonValue", ...] | FrozenMapping[str, "JsonValue"]
    )
else:
    JsonValue = TypeAliasType(
        "JsonValue",
        JsonScalar
        | Annotated[
            tuple["JsonValue", ...],
            AfterValidator(_freeze_json_tuple),
        ]
        | FrozenMapping[str, "JsonValue"],
    )


class DecimalLexeme(ContractModel):
    """Tagged exact decimal parsed from YAML or other lexical input."""

    kind: Literal["decimal"] = "decimal"
    text: DecimalText


def canonicalize_decimal_input(value: object) -> str:
    """Convert exact boundary inputs to their canonical decimal text."""
    if isinstance(value, bool | float):
        raise PydanticCustomError("float", "binary float is not a decimal input")
    if isinstance(value, DecimalLexeme):
        return value.text
    if isinstance(value, int):
        return str(validate_canonical_integer(value))
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise PydanticCustomError("float", "non-finite decimal input")
        return format(value, "f")
    if isinstance(value, str):
        return value
    raise PydanticCustomError(
        "decimal_input",
        "decimal input must be integer or typed decimal text",
    )


DecimalInput = Annotated[
    DecimalText,
    BeforeValidator(canonicalize_decimal_input),
]

if TYPE_CHECKING:
    ExtractedValue: TypeAlias = (
        None
        | bool
        | int
        | str
        | DecimalLexeme
        | tuple["ExtractedValue", ...]
        | FrozenMapping[str, "ExtractedValue"]
    )
    CelRuntimeValue: TypeAlias = (
        None
        | bool
        | int
        | float
        | str
        | datetime
        | timedelta
        | tuple["CelRuntimeValue", ...]
        | FrozenMapping[str, "CelRuntimeValue"]
    )
else:
    ExtractedValue = TypeAliasType(
        "ExtractedValue",
        Annotated[
            None
            | bool
            | _JsonInteger
            | str
            | DecimalLexeme
            | tuple["ExtractedValue", ...]
            | FrozenMapping[str, "ExtractedValue"],
            Field(union_mode="left_to_right"),
        ],
    )
    CelRuntimeValue = TypeAliasType(
        "CelRuntimeValue",
        None
        | bool
        | int
        | float
        | str
        | datetime
        | timedelta
        | tuple["CelRuntimeValue", ...]
        | FrozenMapping[str, "CelRuntimeValue"],
    )

EvidenceState = Literal[
    "modeled",
    "predicted",
    "recommended",
    "computed",
    "observed",
]
ReadbackState = Literal["committed"]
EVIDENCE_STATE_RANK: Final[dict[EvidenceState, int]] = {
    "modeled": 0,
    "predicted": 1,
    "recommended": 2,
    "computed": 3,
    "observed": 4,
}


class EvidenceStateOrderError(TypeError):
    """Raised when readback-only state is compared as pre-acceptance state."""


def compare_evidence_state(
    actual: EvidenceState,
    required: EvidenceState,
) -> int:
    """Compare two pre-acceptance evidence states."""
    if cast(str, actual) == "committed" or cast(str, required) == "committed":
        raise EvidenceStateOrderError("committed has no pre-acceptance rank")
    return (EVIDENCE_STATE_RANK[actual] > EVIDENCE_STATE_RANK[required]) - (
        EVIDENCE_STATE_RANK[actual] < EVIDENCE_STATE_RANK[required]
    )


__all__ = [
    "CONTRACT_CONFIG",
    "EVIDENCE_STATE_RANK",
    "AgentId",
    "Base64UrlNoPad",
    "BasisPoints",
    "BoundedText",
    "CallerRecordId",
    "CelRuntimeValue",
    "ContractModel",
    "ContractRootModel",
    "CriterionId",
    "DecimalInput",
    "DecimalLexeme",
    "DecimalText",
    "DurationText",
    "EvidenceName",
    "EvidenceState",
    "EvidenceStateOrderError",
    "ExtractedValue",
    "FileReference",
    "FrozenMapping",
    "GitObjectId",
    "JsonScalar",
    "JsonValue",
    "KeyId",
    "OutcomeId",
    "PositiveCount",
    "ReadbackState",
    "SchemaAliasModel",
    "SchemaId",
    "Sha256Hex",
    "TaskId",
    "Ulid",
    "UtcTimestamp",
    "assert_no_float",
    "canonicalize_decimal_input",
    "compare_evidence_state",
    "duration_milliseconds",
    "new_ulid",
    "parse_strict_utc_timestamp",
    "reject_cc",
    "serialize_utc_timestamp",
    "tuples_from_lists_recursively",
    "validate_and_canonicalize_duration",
    "validate_base64url_no_pad",
    "validate_caller_record_id",
    "validate_canonical_integer",
    "validate_decimal_text",
    "validate_nonempty_path_text",
]
