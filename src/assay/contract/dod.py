"""Input-only task-file and template contracts for DoD normalization."""

from __future__ import annotations

import re
from collections.abc import Hashable, Mapping
from typing import Annotated, Any, Literal, Protocol, Self

import yaml
from pydantic import (
    AfterValidator,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from assay.config.models import (
    BudgetInput,
    NormalizedTaskPolicyOverrides,
)
from assay.contract.entities import (
    ContextBinding,
    DefinitionOfDone,
    ReadbackSourceDecl,
    SourceDecl,
    StandardIdentity,
    Task,
)
from assay.contract.primitives import (
    AgentId,
    ContractModel,
    ContractRootModel,
    CriterionId,
    DecimalInput,
    DecimalLexeme,
    DurationText,
    EvidenceName,
    EvidenceState,
    FrozenMapping,
    JsonValue,
    SchemaAliasModel,
    SchemaId,
    Sha256Hex,
    TaskId,
)
from assay.errors import (
    InputError,
    ValidationFailed,
    validation_pointer,
)
from assay.errors import (
    validation_failed_from_pydantic as _shared_validation_failed,
)

_TEMPLATE_NAME = r"[a-z][a-z0-9-]*"
_BUILTIN_TEMPLATE = re.compile(
    rf"^(packs/{_TEMPLATE_NAME}/{_TEMPLATE_NAME})@([1-9][0-9]*)$"
)
_ENTRY_POINT_TEMPLATE = re.compile(
    rf"^({_TEMPLATE_NAME}/{_TEMPLATE_NAME})@([1-9][0-9]*)$"
)
_YAML_NULL = re.compile(r"^(?:null|~)$")
_YAML_BOOL = re.compile(r"^(?:true|false)$")
_YAML_INTEGER = re.compile(r"^-?(?:0|[1-9][0-9]*(?:_[0-9]+)*)$")
_YAML_DECIMAL = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+$")
_YAML_INVALID_NUMBER = re.compile(
    r"^(?:[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)|"
    r"\+[0-9][0-9_]*\.[0-9_]+|"
    r"[-+]?(?:[0-9][0-9_]*[eE][-+]?[0-9]+|"
    r"[0-9][0-9_]*\.|\.[0-9]+|[0-9][0-9_]*\.[0-9_]*[eE][-+]?[0-9]+))$"
)
_YAML_11_BOOL = re.compile(
    r"^(?:y|Y|yes|Yes|YES|n|N|no|No|NO|"
    r"true|True|TRUE|false|False|FALSE|"
    r"on|On|ON|off|Off|OFF)$"
)
_YAML_11_INTEGER = re.compile(
    r"^(?:[-+]?0b[0-1_]+|"
    r"[-+]?0[0-7_]+|"
    r"[-+]?(?:0|[1-9][0-9_]*)|"
    r"[-+]?0x[0-9a-fA-F_]+|"
    r"[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$"
)
_YAML_11_FLOAT = re.compile(
    r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|"
    r"[-+]?\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|"
    r"[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|"
    r"[-+]?\.(?:inf|Inf|INF)|"
    r"\.(?:nan|NaN|NAN))$"
)
_YAML_11_NULL = re.compile(r"^(?:~|null|Null|NULL|)$")
_YAML_11_TIMESTAMP = re.compile(
    r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|"
    r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}"
    r"(?:[Tt]|[\t ]+)[0-9]{1,2}"
    r":[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?"
    r"(?:[\t ]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$"
)
_YAML_11_VALUE = re.compile(r"^=$")
_YAML_11_MERGE = re.compile(r"^<<$")
_YAML_11_REJECTED_RESOLVERS = (
    ("tag:yaml.org,2002:bool", _YAML_11_BOOL, tuple("yYnNtTfFoO")),
    ("tag:yaml.org,2002:int", _YAML_11_INTEGER, tuple("-+0123456789")),
    ("tag:yaml.org,2002:float", _YAML_11_FLOAT, tuple("-+0123456789.")),
    ("tag:yaml.org,2002:null", _YAML_11_NULL, ("~", "n", "N", "")),
    (
        "tag:yaml.org,2002:timestamp",
        _YAML_11_TIMESTAMP,
        tuple("0123456789"),
    ),
    ("tag:yaml.org,2002:value", _YAML_11_VALUE, ("=",)),
    ("tag:yaml.org,2002:merge", _YAML_11_MERGE, ("<",)),
)
_YAML_11_REJECTED_TAGS = frozenset(tag for tag, _, _ in _YAML_11_REJECTED_RESOLVERS)


class _YamlValidation(Exception):
    def __init__(
        self,
        kind: str,
        line: int | None = None,
        column: int | None = None,
        path: tuple[str | int, ...] = (),
    ) -> None:
        super().__init__()
        self.kind = kind
        self.line = line
        self.column = column
        self.path = path

    def prepend(self, segment: str | int) -> _YamlValidation:
        self.path = (segment, *self.path)
        return self


class _HardenedYamlLoader(yaml.SafeLoader):
    """Single YAML loader for task, config, and structured input documents."""

    _allow_empty_task_policy_values = False
    _document_root: Any = None

    def construct_document(self, node: Any) -> Any:
        self._document_root = node
        return super().construct_document(node)

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if isinstance(event, yaml.AliasEvent):
            mark = event.start_mark
            kind = (
                "yaml_merge_key"
                if isinstance(index, yaml.ScalarNode) and index.value == "<<"
                else "yaml_alias"
            )
            raise _YamlValidation(
                kind,
                None if mark is None else mark.line + 1,
                None if mark is None else mark.column + 1,
            )
        if getattr(event, "tag", None) is not None:
            mark = event.start_mark
            raise _YamlValidation(
                "yaml_tag",
                None if mark is None else mark.line + 1,
                None if mark is None else mark.column + 1,
            )
        return super().compose_node(parent, index)

    def construct_mapping(
        self,
        node: yaml.MappingNode,
        deep: bool = False,
    ) -> dict[Hashable, Any]:
        result: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key == "<<":
                mark = key_node.start_mark
                raise _YamlValidation(
                    "yaml_merge_key",
                    mark.line + 1,
                    mark.column + 1,
                )
            if not isinstance(key, str):
                mark = key_node.start_mark
                key_path = (
                    (key_node.value,) if isinstance(key_node, yaml.ScalarNode) else ()
                )
                raise _YamlValidation(
                    "value_error",
                    mark.line + 1,
                    mark.column + 1,
                    key_path,
                )
            if key in result:
                mark = key_node.start_mark
                raise _YamlValidation(
                    "duplicate_key",
                    mark.line + 1,
                    mark.column + 1,
                )
            if (
                self._allow_empty_task_policy_values
                and node is self._document_root
                and key in {"budget", "provenance", "audit", "followup"}
                and isinstance(value_node, yaml.ScalarNode)
                and value_node.value == ""
                and value_node.tag == "tag:yaml.org,2002:null"
            ):
                result[key] = None
                continue
            try:
                result[key] = self.construct_object(value_node, deep=True)
            except _YamlValidation as error:
                raise error.prepend(key) from None
        return result

    def construct_sequence(
        self,
        node: yaml.SequenceNode,
        deep: bool = False,
    ) -> list[Any]:
        result: list[Any] = []
        for index, child in enumerate(node.value):
            try:
                result.append(self.construct_object(child, deep=True))
            except _YamlValidation as error:
                raise error.prepend(index) from None
        return result


class _TaskFileYamlLoader(_HardenedYamlLoader):
    """Hardened loader with task-root empty policy compatibility."""

    _allow_empty_task_policy_values = True


_HardenedYamlLoader.yaml_implicit_resolvers = {}
_ALLOWED_NULL_TAG = "tag:assay.dev,2026:null"
_ALLOWED_BOOL_TAG = "tag:assay.dev,2026:bool"
_ALLOWED_INTEGER_TAG = "tag:assay.dev,2026:integer"
_HardenedYamlLoader.add_implicit_resolver(_ALLOWED_NULL_TAG, _YAML_NULL, ["n", "~"])
_HardenedYamlLoader.add_implicit_resolver(_ALLOWED_BOOL_TAG, _YAML_BOOL, ["t", "f"])
_HardenedYamlLoader.add_implicit_resolver(
    _ALLOWED_INTEGER_TAG, _YAML_INTEGER, list("-0123456789")
)
_DECIMAL_TAG = "tag:assay.dev,2026:decimal"
_INVALID_NUMBER_TAG = "tag:assay.dev,2026:invalid-number"
_HardenedYamlLoader.add_implicit_resolver(
    _DECIMAL_TAG, _YAML_DECIMAL, list("-0123456789")
)
_HardenedYamlLoader.add_implicit_resolver(
    _INVALID_NUMBER_TAG, _YAML_INVALID_NUMBER, list("-+.0123456789")
)
for _tag, _pattern, _first_characters in _YAML_11_REJECTED_RESOLVERS:
    _HardenedYamlLoader.add_implicit_resolver(
        _tag,
        _pattern,
        list(_first_characters),
    )


def _construct_yaml_decimal(_: Any, node: yaml.ScalarNode) -> DecimalLexeme:
    return DecimalLexeme(text=node.value)


def _reject_yaml_scalar(kind: str, node: yaml.ScalarNode) -> None:
    mark = node.start_mark
    raise _YamlValidation(kind, mark.line + 1, mark.column + 1)


def _construct_yaml_invalid_number(_: Any, node: yaml.ScalarNode) -> None:
    _reject_yaml_scalar("float", node)


def _construct_yaml_integer(_: Any, node: yaml.ScalarNode) -> int:
    return int(node.value.replace("_", ""), 10)


def _construct_yaml_boolean(_: Any, node: yaml.ScalarNode) -> bool:
    return str(node.value) == "true"


def _construct_yaml_null(_: Any, node: yaml.ScalarNode) -> None:
    del node


def _construct_rejected_yaml_11_scalar(_: Any, node: yaml.ScalarNode) -> None:
    if node.tag == "tag:yaml.org,2002:timestamp":
        kind = "implicit_timestamp"
    elif node.tag == "tag:yaml.org,2002:float":
        kind = "sexagesimal" if ":" in node.value else "float"
    elif node.tag == "tag:yaml.org,2002:int":
        kind = "sexagesimal" if ":" in node.value else "non_decimal_integer"
    elif node.tag == "tag:yaml.org,2002:merge":
        kind = "yaml_merge_key"
    else:
        kind = "value_error"
    _reject_yaml_scalar(kind, node)


_HardenedYamlLoader.add_constructor(_ALLOWED_NULL_TAG, _construct_yaml_null)
_HardenedYamlLoader.add_constructor(_ALLOWED_BOOL_TAG, _construct_yaml_boolean)
_HardenedYamlLoader.add_constructor(_ALLOWED_INTEGER_TAG, _construct_yaml_integer)
_HardenedYamlLoader.add_constructor(_DECIMAL_TAG, _construct_yaml_decimal)
_HardenedYamlLoader.add_constructor(_INVALID_NUMBER_TAG, _construct_yaml_invalid_number)
for _rejected_tag in _YAML_11_REJECTED_TAGS:
    _HardenedYamlLoader.add_constructor(
        _rejected_tag,
        _construct_rejected_yaml_11_scalar,
    )


def _pointer(path: tuple[str | int, ...]) -> str:
    return validation_pointer(path, prefix="/document")


def _validation_failed(
    errors: tuple[tuple[str, str], ...],
) -> ValidationFailed:
    details: tuple[JsonValue, ...] = tuple(
        {"pointer": pointer, "type": kind} for pointer, kind in errors
    )
    return ValidationFailed(
        "validation_failed",
        field=errors[0][0],
        context={"error_count": len(errors), "errors": details},
    )


def validation_failed_from_pydantic(error: ValidationError) -> ValidationFailed:
    return _shared_validation_failed(
        error,
        prefix="/document",
        ignored_location_segments=frozenset(
            {"root", "CanonicalTaskFile", "ShorthandTaskFile"}
        ),
    )


def _decode_yaml_document(
    text: str,
    *,
    parameter: str,
    validation_errors: bool,
    loader: type[_HardenedYamlLoader],
) -> object:
    try:
        return yaml.load(text, Loader=loader)
    except _YamlValidation as error:
        if validation_errors:
            raise _validation_failed(((_pointer(error.path), error.kind),)) from None
        context: dict[str, JsonValue] = {
            "parameter": parameter,
            "format": "yaml",
        }
        if error.line is not None and error.column is not None:
            context.update(line=error.line, column=error.column)
        raise InputError(
            "input_malformed",
            field=parameter,
            context=context,
        ) from None
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark or error.context_mark
        marked_context: dict[str, JsonValue] = {
            "parameter": parameter,
            "format": "yaml",
        }
        if mark is not None:
            marked_context.update(line=mark.line + 1, column=mark.column + 1)
        raise InputError(
            "input_malformed",
            field=parameter,
            context=marked_context,
        ) from None
    except (yaml.YAMLError, RecursionError, ValueError):
        raise InputError(
            "input_malformed",
            field=parameter,
            context={"parameter": parameter, "format": "yaml"},
        ) from None


def decode_yaml_document(
    text: str,
    *,
    parameter: str = "document",
    validation_errors: bool = False,
) -> object:
    """Decode YAML with Assay's closed scalar grammar and security restrictions."""
    return _decode_yaml_document(
        text,
        parameter=parameter,
        validation_errors=validation_errors,
        loader=_HardenedYamlLoader,
    )


def _decode_task_file_document(text: str) -> object:
    return _decode_yaml_document(
        text,
        parameter="document",
        validation_errors=True,
        loader=_TaskFileYamlLoader,
    )


def _trimmed(value: str) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError("value must be non-empty after trimming")
    return normalized


TrimmedText = Annotated[str, AfterValidator(_trimmed)]
TemplateVersion = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]*$")]


class AuditPolicyInput(ContractModel):
    """Presence-aware task audit input; no policy default is applied here."""

    sample_rate: DecimalInput | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_null(cls, value: object) -> object:
        if isinstance(value, Mapping) and value.get("sample_rate", ...) is None:
            raise PydanticCustomError(
                "explicit_policy_null",
                "sample_rate must be omitted rather than null",
            )
        return value


class FollowupPolicyInput(ContractModel):
    """Presence-aware task follow-up input; no policy default is applied here."""

    allowed: bool | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_null(cls, value: object) -> object:
        if isinstance(value, Mapping) and value.get("allowed", ...) is None:
            raise PydanticCustomError(
                "explicit_policy_null",
                "allowed must be omitted rather than null",
            )
        return value


class CriterionInput(ContractModel):
    """Task-file criterion before decimal and expression normalization."""

    id: Annotated[CriterionId, AfterValidator(_trimmed)]
    check: Literal["deterministic", "rubric", "human"]
    assert_: TrimmedText | None = Field(default=None, alias="assert")
    rubric: TrimmedText | None = None
    threshold: DecimalInput | None = None
    evidence: tuple[EvidenceName, ...] = ()
    gating: bool = True
    binding: bool = False
    when: TrimmedText | None = None
    min_state: EvidenceState | None = None
    on_timeout: Literal["reject", "hold"] | None = None
    deadline: DurationText | None = None
    runner: TrimmedText | None = None
    runner_sha256: Sha256Hex | None = None

    @field_validator("evidence", mode="before")
    @classmethod
    def normalize_scalar_evidence(cls, value: object) -> object:
        if isinstance(value, str):
            return (value,)
        return value

    @model_validator(mode="after")
    def validate_evidence_names(self) -> Self:
        if len(self.evidence) != len(set(self.evidence)):
            raise ValueError("criterion evidence identifiers must be unique")
        return self


class ReadbackInput(ContractModel):
    evidence: FrozenMapping[EvidenceName, ReadbackSourceDecl]
    assert_: TrimmedText = Field(alias="assert")
    expected_within: DurationText | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_null(cls, value: object) -> object:
        if isinstance(value, Mapping) and value.get("expected_within", ...) is None:
            raise PydanticCustomError(
                "explicit_policy_null",
                "expected_within must be omitted rather than null",
            )
        return value


def _normalize_context(value: object) -> object:
    if not isinstance(value, Mapping):
        return value
    normalized: dict[object, object] = {}
    for name, binding in value.items():
        if isinstance(binding, Mapping) and "resolver" in binding:
            normalized[name] = dict(binding)
        else:
            normalized[name] = {"resolver": "static", "value": binding}
    return normalized


class CanonicalDodInput(ContractModel):
    extends: TrimmedText | None = None
    reason: TrimmedText
    evidence: FrozenMapping[EvidenceName, SourceDecl] = Field(default_factory=dict)
    context: FrozenMapping[str, ContextBinding] = Field(default_factory=dict)
    criteria: tuple[CriterionInput, ...] = ()
    readback: ReadbackInput | None = None

    @field_validator("context", mode="before")
    @classmethod
    def normalize_context_bindings(cls, value: object) -> object:
        return _normalize_context(value)

    @model_validator(mode="after")
    def validate_criterion_ids(self) -> Self:
        identifiers = tuple(criterion.id for criterion in self.criteria)
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("criterion identifiers must be unique")
        return self


def _reject_policy_nulls(value: object) -> object:
    if not isinstance(value, Mapping):
        return value
    for field in ("budget", "provenance", "audit", "followup"):
        if value.get(field, ...) is None:
            raise PydanticCustomError(
                "explicit_policy_null",
                f"{field} must be omitted rather than null",
            )
    return value


class CanonicalTaskFile(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task: TaskId | None = None
    task_type: TrimmedText
    work_type: Literal["delivery", "discovery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: bool = False
    budget: BudgetInput | None = None
    provenance: Literal["optional", "required", "retained"] | None = None
    audit: AuditPolicyInput | None = None
    followup: FollowupPolicyInput | None = None
    dod: CanonicalDodInput

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_policy_nulls(cls, value: object) -> object:
        return _reject_policy_nulls(value)


class ShorthandTaskFile(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task: TaskId | None = None
    task_type: TrimmedText
    work_type: Literal["delivery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: Literal[False] = False
    budget: BudgetInput | None = None
    provenance: Literal["optional", "required", "retained"] | None = None
    audit: AuditPolicyInput | None = None
    followup: FollowupPolicyInput | None = None
    definition_of_done: tuple[CriterionInput, ...] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_policy_nulls(cls, value: object) -> object:
        return _reject_policy_nulls(value)

    @model_validator(mode="after")
    def validate_criterion_ids(self) -> Self:
        identifiers = tuple(criterion.id for criterion in self.definition_of_done)
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("criterion identifiers must be unique")
        return self


class TaskFile(ContractRootModel[CanonicalTaskFile | ShorthandTaskFile]):
    """Exact before-validation dispatch for canonical versus shorthand files."""

    @model_validator(mode="before")
    @classmethod
    def select_shape(cls, value: object) -> object:
        if not isinstance(value, Mapping):
            raise TypeError("task document must be one mapping")
        canonical = "dod" in value
        shorthand = "definition_of_done" in value
        if canonical == shorthand:
            raise ValueError("task document requires exactly one DoD shape")
        selected = CanonicalTaskFile if canonical else ShorthandTaskFile
        return selected.model_validate(value)


class TemplateReference(ContractModel):
    ref: str
    version: TemplateVersion

    @field_validator("ref")
    @classmethod
    def validate_ref(cls, value: str) -> str:
        text = _trimmed(value)
        if _BUILTIN_TEMPLATE.fullmatch(f"{text}@1") is not None:
            return text
        entry_match = _ENTRY_POINT_TEMPLATE.fullmatch(f"{text}@1")
        if entry_match is None:
            raise PydanticCustomError(
                "template_reference",
                "template reference is not valid",
            )
        if text.split("/", 1)[0] == "packs":
            raise PydanticCustomError(
                "reserved_name",
                "the packs entry-point name is reserved",
            )
        return text

    @classmethod
    def from_string(cls, value: str) -> TemplateReference:
        """Parse the exact built-in or third-party ``ref@version`` grammar."""
        text = _trimmed(value)
        if text.count("@") != 1:
            raise ValueError("template reference is not valid")
        ref, version = text.rsplit("@", 1)
        return cls(ref=ref, version=version)

    @property
    def text(self) -> str:
        return f"{self.ref}@{self.version}"

    @property
    def is_builtin(self) -> bool:
        return self.ref.startswith("packs/")


class ResolvedTemplate(ContractModel):
    reference: TemplateReference
    document: CanonicalTaskFile
    source: Literal["builtin", "entry-point"]
    body_sha256: Sha256Hex

    @model_validator(mode="after")
    def validate_document(self) -> Self:
        if self.document.task is not None:
            raise ValueError("template document must not carry task identity")
        if self.document.dod.extends is not None:
            raise ValueError("nested template extension is forbidden")
        return self


class TemplateRegistry(Protocol):
    def resolve(self, reference: TemplateReference) -> ResolvedTemplate: ...


class NormalizedRegistration(ContractModel):
    task: Task
    dod: DefinitionOfDone
    normalized_body: JsonValue
    standard_body: JsonValue
    standard: StandardIdentity
    template: ResolvedTemplate | None = None
    task_policy_overrides: NormalizedTaskPolicyOverrides


__all__ = [
    "AuditPolicyInput",
    "CanonicalDodInput",
    "CanonicalTaskFile",
    "CriterionInput",
    "FollowupPolicyInput",
    "NormalizedRegistration",
    "ReadbackInput",
    "ResolvedTemplate",
    "ShorthandTaskFile",
    "TaskFile",
    "TemplateReference",
    "TemplateRegistry",
    "decode_yaml_document",
    "validation_failed_from_pydantic",
]
