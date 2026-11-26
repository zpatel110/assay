"""Portable CEL artifact and execution-boundary models (LLD-02 §7)."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, Literal, Self

from pydantic import (
    Field,
    model_validator,
)

from assay.contract.primitives import (
    CelRuntimeValue,
    ContractModel,
    FrozenMapping,
    JsonValue,
    SchemaAliasModel,
    Sha256Hex,
    TaskId,
    validate_canonical_integer,
)

CelCompatibilityCode = Literal[
    "compiled_artifact_corrupt",
    "compiled_artifact_digest_mismatch",
    "compiled_type_environment_mismatch",
    "compiled_contract_invalid",
    "compiled_recompile_mismatch",
    "compiled_artifact_unsupported",
    "compiled_artifact_version_unsupported",
    "compiled_profile_unsupported",
]

_CEL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RUNNER_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_PRINTABLE_ASCII = re.compile(r"^[\x20-\x7e]{1,64}$")
_ENV_PREFIX = b"ASSAY-CEL-TYPE-ENV-V1\x00"
_ARTIFACT_PREFIX = b"ASSAY-CEL-ARTIFACT-V1\x00"


def _reject_control_characters(value: str) -> str:
    if any(unicodedata.category(character) == "Cc" for character in value):
        raise ValueError("control characters are not permitted")
    return value


def _reject_source_control_characters(value: str) -> str:
    if any(
        unicodedata.category(character) == "Cc" and character not in {"\t", "\n", "\r"}
        for character in value
    ):
        raise ValueError(
            "control characters other than tab and line endings are not permitted"
        )
    return value


def canonical_json_bytes(value: object) -> bytes:
    """Encode the no-float contract subset using RFC 8785 member ordering."""

    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        validate_canonical_integer(value)
        return str(value).encode("ascii")
    if isinstance(value, str):
        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
            raise ValueError("lone Unicode surrogates are not canonical JSON")
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray | str):
        return b"[" + b",".join(canonical_json_bytes(item) for item in value) + b"]"
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("canonical JSON object keys must be strings")
        items = sorted(
            value.items(),
            key=lambda item: item[0].encode("utf-16-be", errors="surrogatepass"),
        )
        return (
            b"{"
            + b",".join(
                canonical_json_bytes(key) + b":" + canonical_json_bytes(item)
                for key, item in items
            )
            + b"}"
        )
    raise TypeError("value is outside the canonical JSON contract subset")


def domain_digest(prefix: bytes, value: object) -> str:
    return hashlib.sha256(prefix + canonical_json_bytes(value)).hexdigest()


class CelFieldDecl(ContractModel):
    name: str
    type: CelTypeRef

    @model_validator(mode="after")
    def validate_name(self) -> Self:
        if _CEL_NAME.fullmatch(self.name) is None:
            raise ValueError("field name is not a CEL identifier")
        return self


class CelTypeRef(ContractModel):
    kind: Literal[
        "dyn",
        "null",
        "bool",
        "int",
        "double",
        "string",
        "timestamp",
        "duration",
        "list",
        "map",
        "object",
    ]
    element: CelTypeRef | None = None
    key: CelTypeRef | None = None
    value: CelTypeRef | None = None
    object_name: str | None = None
    fields: tuple[CelFieldDecl, ...] = ()

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        has_element = self.element is not None
        has_map = self.key is not None or self.value is not None
        has_object = self.object_name is not None or bool(self.fields)
        if (self.kind == "list") != has_element:
            raise ValueError("element is present exactly for list")
        if self.kind == "map":
            if self.key is None or self.value is None:
                raise ValueError("map requires key and value types")
        elif has_map:
            raise ValueError("key and value are present only for map")
        if self.kind == "object":
            if (
                self.object_name is None
                or _CEL_NAME.fullmatch(self.object_name) is None
            ):
                raise ValueError("object requires a CEL object name")
            names = tuple(field.name for field in self.fields)
            if names != tuple(
                sorted(set(names), key=lambda item: item.encode("utf-8"))
            ):
                raise ValueError("object fields must be unique and UTF-8 sorted")
        elif has_object:
            raise ValueError("object metadata is present only for object")
        return self


CelFieldDecl.model_rebuild()
CelTypeRef.model_rebuild()


class CelVariableDecl(ContractModel):
    name: str
    type: CelTypeRef

    @model_validator(mode="after")
    def validate_name(self) -> Self:
        if _CEL_NAME.fullmatch(self.name) is None:
            raise ValueError("variable name is not a CEL identifier")
        return self


class AssertionTypeEnvEnvelope(SchemaAliasModel):
    schema_: str = Field(alias="schema")
    profile: str
    variables: tuple[CelVariableDecl, ...]
    environment_digest: Sha256Hex

    @property
    def schema(self) -> str:  # type: ignore[override]
        return self.schema_

    @model_validator(mode="after")
    def validate_environment_shape(self) -> Self:
        if not self.schema_ or not self.profile:
            raise ValueError("schema and profile must be non-empty")
        _reject_control_characters(self.schema_)
        _reject_control_characters(self.profile)
        names = tuple(variable.name for variable in self.variables)
        expected_names = tuple(
            sorted(set(names), key=lambda item: item.encode("utf-8"))
        )
        if names != expected_names:
            raise ValueError("variables must be unique and UTF-8 sorted")
        return self


class AssertionTypeEnv(AssertionTypeEnvEnvelope):
    schema_: Literal["assay/cel-type-env-v1"] = Field(
        default="assay/cel-type-env-v1", alias="schema"
    )
    profile: Literal["assay/cel-profile-v1"] = "assay/cel-profile-v1"

    @property
    def schema(self) -> Literal["assay/cel-type-env-v1"]:  # type: ignore[override]
        return self.schema_

    @model_validator(mode="after")
    def validate_environment_digest(self) -> Self:
        payload = self.model_dump(
            mode="json", by_alias=True, exclude={"environment_digest"}
        )
        if self.environment_digest != domain_digest(_ENV_PREFIX, payload):
            raise ValueError("environment_digest does not match the environment")
        return self


class PortableCelArtifactEnvelope(SchemaAliasModel):
    schema_: str = Field(alias="schema")
    profile: str
    profile_sha256: Sha256Hex
    checked_expr_descriptor_sha256: Sha256Hex
    source: str
    rewritten: str
    type_environment: AssertionTypeEnvEnvelope
    checked_expr_b64url: str
    checked_expr_sha256: Sha256Hex
    direct_evidence_roots: tuple[str, ...]
    direct_context_roots: tuple[str, ...]
    artifact_digest: Sha256Hex

    @property
    def schema(self) -> str:  # type: ignore[override]
        return self.schema_

    @model_validator(mode="after")
    def validate_artifact_shape(self) -> Self:
        if not self.schema_ or not self.profile:
            raise ValueError("schema and profile must be non-empty")
        _reject_control_characters(self.schema_)
        _reject_control_characters(self.profile)
        _reject_source_control_characters(self.source)
        _reject_source_control_characters(self.rewritten)
        try:
            padding = "=" * (-len(self.checked_expr_b64url) % 4)
            checked = base64.b64decode(
                self.checked_expr_b64url + padding,
                altchars=b"-_",
                validate=True,
            )
        except (ValueError, UnicodeEncodeError) as error:
            raise ValueError(
                "checked_expr_b64url is not canonical base64url"
            ) from error
        encoded = base64.urlsafe_b64encode(checked).rstrip(b"=").decode("ascii")
        if not checked or encoded != self.checked_expr_b64url:
            raise ValueError("checked_expr_b64url is not canonical base64url")
        for roots in (self.direct_evidence_roots, self.direct_context_roots):
            expected = tuple(sorted(set(roots), key=lambda item: item.encode("utf-8")))
            if roots != expected or any(
                _CEL_NAME.fullmatch(root) is None for root in roots
            ):
                raise ValueError("direct roots must be unique CEL identifiers in order")
        return self


class PortableCelArtifact(PortableCelArtifactEnvelope):
    schema_: Literal["assay/cel-artifact-v1"] = Field(
        default="assay/cel-artifact-v1", alias="schema"
    )
    profile: Literal["assay/cel-profile-v1"] = "assay/cel-profile-v1"
    type_environment: AssertionTypeEnv

    @property
    def schema(self) -> Literal["assay/cel-artifact-v1"]:  # type: ignore[override]
        return self.schema_

    @model_validator(mode="after")
    def validate_artifact_integrity(self) -> Self:
        padding = "=" * (-len(self.checked_expr_b64url) % 4)
        checked = base64.b64decode(
            self.checked_expr_b64url + padding,
            altchars=b"-_",
            validate=True,
        )
        if hashlib.sha256(checked).hexdigest() != self.checked_expr_sha256:
            raise ValueError("checked_expr_sha256 does not match checked expression")
        payload = self.model_dump(
            mode="json", by_alias=True, exclude={"artifact_digest"}
        )
        if self.artifact_digest != domain_digest(_ARTIFACT_PREFIX, payload):
            raise ValueError("artifact_digest does not match the artifact")
        return self


class CelCompatibility(ContractModel):
    task_id: TaskId
    dod_version: int = Field(ge=1)
    artifact_digest: Sha256Hex
    compatible: bool
    runner: str
    runner_version: str
    artifact_schema: str
    error_code: CelCompatibilityCode | None
    error_context: FrozenMapping[str, JsonValue]

    @model_validator(mode="after")
    def validate_result(self) -> Self:
        _reject_control_characters(self.task_id)
        if _RUNNER_NAME.fullmatch(self.runner) is None:
            raise ValueError("runner is not a valid plugin name")
        if _PRINTABLE_ASCII.fullmatch(self.runner_version) is None:
            raise ValueError("runner_version is not printable ASCII")
        if self.compatible != (self.error_code is None):
            raise ValueError("compatible is true exactly when error_code is null")
        if self.compatible and self.error_context:
            raise ValueError("compatible results have empty error_context")
        return self


class CelActivation(ContractModel):
    artifact_digest: Sha256Hex
    values: FrozenMapping[str, CelRuntimeValue]

    @model_validator(mode="after")
    def validate_values(self) -> Self:
        if any(_CEL_NAME.fullmatch(name) is None for name in self.values):
            raise ValueError("activation names must be CEL identifiers")
        _validate_finite(self.values)
        return self


class CheckResult(ContractModel):
    status: Literal["pass", "fail", "evaluation_error"]
    reason: str
    observed: JsonValue | None = None
    expected: JsonValue | None = None


def _validate_finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("CEL activation floats must be finite")
    if isinstance(value, tuple):
        for item in value:
            _validate_finite(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            _validate_finite(item)


__all__ = [
    "AssertionTypeEnv",
    "AssertionTypeEnvEnvelope",
    "CelActivation",
    "CelCompatibility",
    "CelCompatibilityCode",
    "CelFieldDecl",
    "CelRuntimeValue",
    "CelTypeRef",
    "CelVariableDecl",
    "CheckResult",
    "PortableCelArtifact",
    "PortableCelArtifactEnvelope",
    "TaskId",
    "canonical_json_bytes",
    "domain_digest",
]
