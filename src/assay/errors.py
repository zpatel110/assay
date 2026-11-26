"""Error taxonomy, the error and warning registries, and ``ErrorDetail`` (LLD-01 §4.2–§4.5).

The shared vocabulary (actor kinds and sources, operation ids, exit codes) is defined here
because the registry value schemas are built from it; ``assay.actors`` and
``assay.results`` re-export it.
"""

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, ClassVar, Literal, Self, get_args

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from assay.contract.primitives import JsonValue

ExitCode = Literal[0, 1, 2, 10, 20]
ActorKind = Literal["human", "orchestrator", "worker", "assay"]
CallerActorKind = Literal["human", "orchestrator", "worker"]
ActorSource = Literal[
    "call", "intake", "assessor", "cli_flag", "environment", "config", "mcp"
]
ErrorCategory = Literal["usage", "runtime", "decision"]


class OperationId(StrEnum):
    """Stable public operation names; values are never renamed within ``assay/v0.x``."""

    CLI = "cli"
    INIT = "init"
    TASK_REGISTER = "task.register"
    TASK_CANCEL = "task.cancel"
    OUTCOME_SUBMIT = "outcome.submit"
    ASSESS = "assess"
    VERDICT_SHOW = "verdict.show"
    VERDICT_IMPORT = "verdict.import"
    KEY_ROTATE = "key.rotate"
    RESOLVE = "resolve"
    ESCALATION_LIST = "escalation.list"
    SIGNAL = "signal"
    AUDIT_LIST = "audit.list"
    AUDIT_REVIEW = "audit.review"
    FOLLOWUP_ACK = "followup.ack"
    SCORECARD_RANK = "scorecard.rank"
    SCORECARD_SHOW = "scorecard.show"
    REPORT_CHECKER = "report.checker"
    REPORT_LAYER_MIX = "report.layer_mix"
    CALIBRATE_ADD = "calibrate.add"
    CALIBRATE_RUN = "calibrate.run"
    EXPORT = "export"
    VERIFY = "verify"
    BACKUP = "backup"
    REBUILD = "rebuild"
    SCHEMA_EXPORT = "schema.export"


TEST_OPERATION_PATTERN = r"^test\.[a-z][a-z0-9_]{0,31}$"
TestOperationName = Annotated[str, StringConstraints(pattern=TEST_OPERATION_PATTERN)]
OperationName = OperationId | TestOperationName

ContextKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]

_SEGMENT = r"(?:[A-Za-z_][A-Za-z0-9_]{0,63}|0|[1-9][0-9]{0,8}|\*)"
POINTER_PATTERN = rf"^(?:/{_SEGMENT})*$"
_IDENTIFIER_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_MAX_REPORTED_ERRORS = 20
_CONFIG_PREFIX = "config:"
_FIELD_REF_FORMS = (
    re.compile(POINTER_PATTERN),
    re.compile(r"^[a-z][a-z0-9_]{0,63}$"),
    re.compile(r"^--[a-z][a-z0-9-]{0,62}$"),
    re.compile(r"^[A-Z][A-Z0-9_]{0,63}$"),
    re.compile(r"^env:[A-Z][A-Z0-9_]{0,127}$"),
)
_CONFIG_FORM = re.compile(r"^config:[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$")


def validate_field_ref(value: str) -> str:
    """Return ``value`` when it is one ``FieldRef`` form; raise ``ValueError`` otherwise."""
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError("value is not a field reference")
    if any(form.fullmatch(value) for form in _FIELD_REF_FORMS):
        return value
    if _CONFIG_FORM.fullmatch(value) and len(value) - len(_CONFIG_PREFIX) <= 128:
        return value
    raise ValueError("value is not a field reference")


FieldRef = Annotated[
    str, StringConstraints(max_length=256), AfterValidator(validate_field_ref)
]


@dataclass(frozen=True, slots=True)
class ContextFieldSpec:
    """The value schema of one safe ``context`` field (D2)."""

    kind: Literal["int", "str", "str_list", "object_list"]
    pattern: str | None = None
    enum: frozenset[str] | None = None
    max_items: int = 0
    item_fields: Mapping[str, "ContextFieldSpec"] | None = None

    def accepts(self, value: object) -> bool:
        """Return whether ``value`` satisfies this schema."""
        if self.kind == "int":
            return _is_count(value)
        if self.kind == "str":
            return self._accepts_str(value)
        if not isinstance(value, tuple) or not 1 <= len(value) <= self.max_items:
            return False
        if self.kind == "str_list":
            return all(self._accepts_str(item) for item in value)
        fields = self.item_fields or {}
        return all(
            isinstance(item, Mapping)
            and set(item) == set(fields)
            and all(fields[key].accepts(item[key]) for key in fields)
            for item in value
        )

    def _accepts_str(self, value: object) -> bool:
        if not isinstance(value, str) or len(value) > 256:
            return False
        if any(unicodedata.category(ch) == "Cc" for ch in value):
            return False
        if self.pattern is None:
            if value == "":
                return False
        elif re.fullmatch(self.pattern, value) is None:
            return False
        return self.enum is None or value in self.enum


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


PLUGIN_GROUPS: frozenset[str] = frozenset(
    {
        "assay.runners",
        "assay.judges",
        "assay.resolvers",
        "assay.context_resolvers",
        "assay.extractors",
        "assay.signers",
        "assay.stores",
        "assay.packs",
    }
)

_SNAKE = r"^[a-z][a-z0-9_]{0,63}$"
_OPERATION_VALUE = (
    "^(?:"
    + "|".join(re.escape(member.value) for member in OperationId)
    + r"|test\.[a-z][a-z0-9_]{0,31})$"
)
_INT = ContextFieldSpec("int")
_TOKEN = ContextFieldSpec("str", pattern=_SNAKE)
_IDENTIFIER = ContextFieldSpec("str")

_FIELD_SCHEMAS: Mapping[str, ContextFieldSpec] = MappingProxyType(
    {
        **dict.fromkeys(
            (
                "attempts",
                "busy_timeout_ms",
                "budget",
                "column",
                "criterion_count",
                "dod_version",
                "error_count",
                "estimate",
                "gate",
                "limit_bytes",
                "line",
                "seq",
                "variants",
            ),
            _INT,
        ),
        "errors": ContextFieldSpec(
            "object_list",
            max_items=20,
            item_fields=MappingProxyType(
                {
                    "pointer": ContextFieldSpec("str", pattern=POINTER_PATTERN),
                    "type": ContextFieldSpec("str", pattern=_SNAKE),
                }
            ),
        ),
        "failed_outcomes": ContextFieldSpec("str_list", max_items=32),
        "parameter": ContextFieldSpec(
            "str",
            pattern=r"^(?:--[a-z][a-z0-9-]{0,62}|[A-Z][A-Z0-9_]{0,63}|[a-z][a-z0-9_]{0,63})$",
        ),
        "operation": ContextFieldSpec("str", pattern=_OPERATION_VALUE),
        "command": ContextFieldSpec("str", pattern=_OPERATION_VALUE),
        "source": ContextFieldSpec("str", enum=frozenset(get_args(ActorSource))),
        "actor_kind": ContextFieldSpec("str", enum=frozenset(get_args(ActorKind))),
        "group": ContextFieldSpec("str", enum=PLUGIN_GROUPS),
        "name": ContextFieldSpec("str", pattern=r"^[a-z][a-z0-9_.-]{0,63}$"),
        "resolver": ContextFieldSpec("str", pattern=r"^[a-z][a-z0-9_.-]{0,63}$"),
        "method": ContextFieldSpec("str", pattern=r"^[a-z_][a-z0-9_]{0,63}$"),
        "exception_type": ContextFieldSpec(
            "str", pattern=r"^(?:<[a-z_]{1,62}>|[A-Za-z_][A-Za-z0-9_.]{0,127})$"
        ),
        "artifact_digest": ContextFieldSpec("str", pattern=r"^[0-9a-f]{64}$"),
        "scheme": ContextFieldSpec("str", pattern=r"^[a-z][a-z0-9-]{0,63}$"),
        **dict.fromkeys(
            (
                "cause",
                "check",
                "conflict",
                "reason",
                "rule",
                "state",
                "entity",
                "backend",
                "path_category",
                "format",
                "stream",
            ),
            _TOKEN,
        ),
        **dict.fromkeys(
            (
                "task_id",
                "outcome_id",
                "verdict_id",
                "key_id",
                "criterion_id",
                "target_id",
                "id",
                "context_name",
                "evidence_name",
                "pack",
                "key",
                "runner",
                "record_type",
            ),
            _IDENTIFIER,
        ),
    }
)


def _safe_context(
    *names: str, **enums: tuple[str, ...]
) -> Mapping[str, ContextFieldSpec]:
    fields = {}
    for name in names:
        base = _FIELD_SCHEMAS[name]
        fields[name] = (
            replace(base, enum=frozenset(enums[name])) if name in enums else base
        )
    return MappingProxyType(fields)


class AssayError(Exception):
    """Base of every typed Assay error; ``detail`` is the only serialized form."""

    category: ClassVar[ErrorCategory]
    codes: ClassVar[frozenset[str]] = frozenset()

    def __init__(
        self,
        code: "ErrorCode",
        /,
        *,
        field: str | None = None,
        context: Mapping[str, JsonValue] | None = None,
        partial: BaseModel | None = None,
        cause: BaseException | None = None,
        retryable: bool | None = None,
    ) -> None:
        cls = type(self)
        if not cls.codes:
            raise TypeError(f"{cls.__name__} is abstract and cannot be instantiated")
        if not isinstance(code, str) or code not in cls.codes:
            raise TypeError(f"{cls.__name__} does not carry this error code")
        spec = ERROR_REGISTRY[code]
        if spec.retryable == "cause":
            if not isinstance(retryable, bool):
                raise TypeError(f"{code} requires an explicit retryable flag")
            resolved = retryable
        else:
            if retryable is not None:
                raise TypeError(f"{code} has a fixed retryable flag")
            resolved = spec.retryable
        if partial is not None and not (
            isinstance(self, AssessmentFailure) and isinstance(partial, BaseModel)
        ):
            raise TypeError(f"{cls.__name__} does not accept a partial result")
        detail = _build_detail(code, spec.summary, field, resolved, context)
        if detail is None:
            raise TypeError(
                f"field or context does not satisfy the {code} registry row"
            )
        super().__init__(spec.summary)
        self._code: ErrorCode = code
        self._detail = detail
        self._partial = partial
        if cause is not None:
            self.__cause__ = cause

    @property
    def code(self) -> "ErrorCode":
        return self._code

    @property
    def detail(self) -> "ErrorDetail":
        return self._detail

    @property
    def exit_code(self) -> ExitCode:
        return ERROR_REGISTRY[self._code].exit_code

    @property
    def partial(self) -> BaseModel | None:
        return self._partial

    def __str__(self) -> str:
        return self._detail.message


def _build_detail(
    code: str,
    message: str,
    field: str | None,
    retryable: bool,
    context: Mapping[str, JsonValue] | None,
) -> "ErrorDetail | None":
    if field is not None and not isinstance(field, str):
        return None
    if context is not None and not isinstance(context, Mapping):
        return None
    try:
        return ErrorDetail(
            code=code,  # type: ignore[arg-type]
            message=message,
            field=field,
            retryable=retryable,
            context=dict(context or {}),
        )
    except ValidationError:
        return None


class UsageError(AssayError):
    """Abstract base of caller-correctable failures (exit 2)."""

    category = "usage"


class RuntimeFailure(AssayError):
    """Abstract base of failures the caller cannot fix by changing the request (exit 1)."""

    category = "runtime"


class DecisionError(AssayError):
    """Registry anchor for the decision exits 10 and 20; never raised by Assay."""

    category = "decision"


class CliUsageError(UsageError): ...


class InputError(UsageError): ...


class ValidationFailed(UsageError): ...


def validation_pointer(
    location: Sequence[int | str],
    *,
    prefix: str = "",
) -> str:
    """Build a safe validation pointer without exposing caller-controlled keys."""
    segments: list[str] = []
    for part in location:
        if isinstance(part, int) and not isinstance(part, bool) and part >= 0:
            segments.append(str(part))
        elif isinstance(part, str) and _IDENTIFIER_SEGMENT.fullmatch(part):
            segments.append(part)
        else:
            segments.append("*")
    return prefix + "".join(f"/{segment}" for segment in segments)


def validation_failed_from_pydantic(
    error: ValidationError,
    *,
    prefix: str = "",
    ignored_location_segments: frozenset[str] = frozenset(),
) -> ValidationFailed:
    """Map a Pydantic error to the bounded, value-free validation envelope."""
    pointers = [
        (
            validation_pointer(
                tuple(
                    segment
                    for segment in item["loc"]
                    if segment not in ignored_location_segments
                ),
                prefix=prefix,
            ),
            item["type"],
        )
        for item in error.errors(
            include_url=False,
            include_context=False,
            include_input=False,
        )
    ]
    details: tuple[JsonValue, ...] = tuple(
        {"pointer": pointer, "type": kind}
        for pointer, kind in pointers[:_MAX_REPORTED_ERRORS]
    )
    return ValidationFailed(
        "validation_failed",
        field=pointers[0][0] if pointers else prefix,
        context={
            "error_count": error.error_count(),
            "errors": details,
        },
    )


class InvalidActor(UsageError): ...


class ActorRequired(UsageError): ...


class OperationForbidden(UsageError): ...


class SignatureError(UsageError): ...


class TrustFailure(UsageError): ...


class NotFound(UsageError): ...


class IdempotencyConflict(UsageError): ...


class StateConflict(UsageError): ...


class ConfigurationError(UsageError): ...


class AssessmentFailure(RuntimeFailure): ...


class DependencyFailure(RuntimeFailure): ...


class StoreFailure(RuntimeFailure): ...


class IntegrityFailure(RuntimeFailure): ...


class RuntimeConfigurationFailure(RuntimeFailure): ...


class PluginFailure(RuntimeFailure): ...


class InternalError(RuntimeFailure): ...


class ProcessFailure(RuntimeFailure): ...


ErrorCode = Literal[
    "cli_usage",
    "input_unreadable",
    "input_malformed",
    "bundle_unreadable",
    "validation_failed",
    "context_value_missing",
    "snapshot_too_large",
    "judge_budget_exceeded",
    "invalid_actor",
    "actor_reserved",
    "actor_required",
    "operation_forbidden",
    "independence_violation",
    "signature_required",
    "signature_missing",
    "signature_malformed",
    "signature_namespace_mismatch",
    "signature_body_mismatch",
    "signature_workspace_mismatch",
    "signature_expired",
    "signature_invalid",
    "signature_nonce_reused",
    "untrusted_verdict",
    "trusted_keys_missing",
    "trusted_keys_invalid",
    "chain_segment_invalid",
    "not_found",
    "idempotency_conflict",
    "task_cancelled",
    "record_verdict_exists",
    "readback_cancelled",
    "readback_already_closed",
    "state_conflict",
    "facade_closed",
    "configuration_error",
    "judge_not_configured",
    "pack_not_found",
    "plugin_not_found",
    "plugin_duplicate",
    "plugin_invalid",
    "template_author_unavailable",
    "assessment_failed",
    "dependency_failure",
    "store_busy",
    "store_failure",
    "integrity_failure",
    "compiled_artifact_corrupt",
    "compiled_artifact_digest_mismatch",
    "compiled_type_environment_mismatch",
    "compiled_contract_invalid",
    "compiled_recompile_mismatch",
    "compiled_artifact_unsupported",
    "compiled_artifact_version_unsupported",
    "compiled_profile_unsupported",
    "key_permissions",
    "signer_unavailable",
    "plugin_failure",
    "canonicalization_failed",
    "activation_contract_invalid",
    "shared_fetch_closed",
    "shared_fetch_scope_mismatch",
    "internal_error",
    "interrupted",
    "output_failure",
    "decision_rejected",
    "decision_escalated",
]

WarningCode = Literal[
    "separation_writable_path",
    "separation_unverified",
    "judge_model_unknown",
    "sweep_conflict",
]


@dataclass(frozen=True, slots=True)
class ErrorSpec:
    """One §4.4 registry row."""

    code: str
    error_class: type[AssayError]
    category: ErrorCategory
    exit_code: ExitCode
    retryable: bool | Literal["cause"]
    safe_context: Mapping[str, ContextFieldSpec]
    summary: str


@dataclass(frozen=True, slots=True)
class WarningSpec:
    """One §4.5 registry row."""

    code: str
    safe_context: Mapping[str, ContextFieldSpec]
    summary: str


def _row(
    code: str,
    error_class: type[AssayError],
    exit_code: ExitCode,
    retryable: bool | Literal["cause"],
    summary: str,
    safe_context: Mapping[str, ContextFieldSpec] = MappingProxyType({}),
) -> ErrorSpec:
    return ErrorSpec(
        code=code,
        error_class=error_class,
        category=error_class.category,
        exit_code=exit_code,
        retryable=retryable,
        safe_context=safe_context,
        summary=summary,
    )


_COMPILED = ("task_id", "dod_version", "artifact_digest")

_ROWS = (
    _row(
        "cli_usage",
        CliUsageError,
        2,
        False,
        "The command line could not be parsed.",
        _safe_context(
            "parameter",
            "reason",
            reason=(
                "no_such_command",
                "no_such_option",
                "missing_argument",
                "bad_parameter",
                "extra_argument",
            ),
        ),
    ),
    _row(
        "input_unreadable",
        InputError,
        2,
        False,
        "A named input could not be read.",
        _safe_context(
            "parameter",
            "reason",
            reason=("missing", "not_file", "permission", "not_utf8"),
        ),
    ),
    _row(
        "input_malformed",
        InputError,
        2,
        False,
        "A named input is not well-formed YAML or JSON.",
        _safe_context("parameter", "format", "line", "column", format=("yaml", "json")),
    ),
    _row(
        "bundle_unreadable",
        InputError,
        2,
        False,
        "The audit bundle could not be read.",
        _safe_context(
            "reason", reason=("not_archive", "manifest_missing", "manifest_malformed")
        ),
    ),
    _row(
        "validation_failed",
        ValidationFailed,
        2,
        False,
        "The request failed validation.",
        _safe_context("error_count", "errors"),
    ),
    _row(
        "context_value_missing",
        ValidationFailed,
        2,
        False,
        "A required caller-supplied context value is missing.",
        _safe_context("context_name"),
    ),
    _row(
        "snapshot_too_large",
        ValidationFailed,
        2,
        False,
        "An evidence snapshot exceeds the configured size limit.",
        _safe_context("evidence_name", "limit_bytes"),
    ),
    _row(
        "judge_budget_exceeded",
        ValidationFailed,
        2,
        False,
        "The estimated judge usage exceeds the configured budget.",
        _safe_context("budget", "estimate", "criterion_count", "variants"),
    ),
    _row(
        "invalid_actor",
        InvalidActor,
        2,
        False,
        "The actor is not a valid KIND:ID value.",
        _safe_context(
            "source",
            "reason",
            reason=(
                "empty",
                "missing_separator",
                "extra_separator",
                "unknown_kind",
                "id_empty",
                "id_whitespace",
                "id_too_long",
                "id_control_character",
                "type",
            ),
        ),
    ),
    _row(
        "actor_reserved",
        InvalidActor,
        2,
        False,
        "The assay actor kind is reserved for Assay itself.",
        _safe_context("source"),
    ),
    _row(
        "actor_required",
        ActorRequired,
        2,
        False,
        "This operation requires an actor.",
        _safe_context("operation"),
    ),
    _row(
        "operation_forbidden",
        OperationForbidden,
        2,
        False,
        "The actor is not allowed to perform this operation.",
        _safe_context(
            "operation", "actor_kind", "rule", rule=("strict_mode", "human_only")
        ),
    ),
    _row(
        "independence_violation",
        OperationForbidden,
        2,
        False,
        "The operation would break the required independence between roles.",
        _safe_context("rule", rule=("author_is_assignee", "worker_is_author")),
    ),
    _row(
        "signature_required",
        SignatureError,
        2,
        False,
        "This command requires a signed request.",
        _safe_context("command"),
    ),
    _row(
        "signature_missing",
        SignatureError,
        2,
        False,
        "A required signature file is missing.",
        _safe_context("command"),
    ),
    _row(
        "signature_malformed",
        SignatureError,
        2,
        False,
        "The signature file is not one signed human request.",
        _safe_context("command"),
    ),
    _row(
        "signature_namespace_mismatch",
        SignatureError,
        2,
        False,
        "The signature namespace is not assay.",
        _safe_context("command"),
    ),
    _row(
        "signature_body_mismatch",
        SignatureError,
        2,
        False,
        "The signature body does not match the live request.",
        _safe_context("command"),
    ),
    _row(
        "signature_workspace_mismatch",
        SignatureError,
        2,
        False,
        "The signature is for a different workspace.",
        _safe_context("command"),
    ),
    _row(
        "signature_expired",
        SignatureError,
        2,
        False,
        "The signature is outside the allowed time window.",
        _safe_context("command"),
    ),
    _row(
        "signature_invalid",
        SignatureError,
        2,
        False,
        "The request signature is not valid.",
        _safe_context(
            "command",
            "reason",
            reason=(
                "malformed",
                "namespace",
                "actor",
                "body",
                "workspace",
                "window",
                "verify_failed",
            ),
        ),
    ),
    _row(
        "signature_nonce_reused",
        SignatureError,
        2,
        False,
        "The request signature nonce was already used.",
        _safe_context("command"),
    ),
    _row(
        "untrusted_verdict",
        TrustFailure,
        2,
        False,
        "The verdict is not signed by a trusted key.",
        _safe_context(
            "verdict_id",
            "key_id",
            "reason",
            reason=("key_unknown", "signature_invalid", "position_invalid"),
        ),
    ),
    _row(
        "trusted_keys_missing",
        TrustFailure,
        2,
        False,
        "No trusted keys are configured.",
    ),
    _row(
        "trusted_keys_invalid",
        TrustFailure,
        2,
        False,
        "The trusted keys file is not valid.",
        _safe_context("parameter", "line"),
    ),
    _row(
        "chain_segment_invalid",
        TrustFailure,
        2,
        False,
        "The chain segment does not verify against the verdict.",
        _safe_context("verdict_id", "check"),
    ),
    _row(
        "not_found",
        NotFound,
        2,
        False,
        "The requested entity does not exist.",
        _safe_context("entity", "id"),
    ),
    _row(
        "idempotency_conflict",
        IdempotencyConflict,
        2,
        False,
        "A different request was already recorded under the same identifiers.",
        _safe_context("task_id", "outcome_id", "verdict_id"),
    ),
    _row(
        "task_cancelled",
        StateConflict,
        2,
        False,
        "The task is cancelled.",
        _safe_context("task_id"),
    ),
    _row(
        "record_verdict_exists",
        StateConflict,
        2,
        False,
        "The outcome already has a record verdict.",
        _safe_context("task_id", "outcome_id"),
    ),
    _row(
        "readback_cancelled",
        StateConflict,
        2,
        False,
        "The readback expectation is cancelled.",
        _safe_context("verdict_id"),
    ),
    _row(
        "readback_already_closed",
        StateConflict,
        2,
        False,
        "The readback expectation is already closed.",
        _safe_context("verdict_id", "state"),
    ),
    _row(
        "state_conflict",
        StateConflict,
        2,
        False,
        "The request conflicts with the current recorded state.",
        _safe_context("conflict"),
    ),
    _row(
        "facade_closed",
        StateConflict,
        2,
        False,
        "The facade is closed.",
        _safe_context("operation"),
    ),
    _row(
        "configuration_error",
        ConfigurationError,
        2,
        False,
        "The configuration is not valid.",
        _safe_context("key", "reason"),
    ),
    _row(
        "judge_not_configured",
        ConfigurationError,
        2,
        False,
        "A rubric criterion needs a judge, but no judge provider is configured.",
        _safe_context("criterion_id"),
    ),
    _row(
        "pack_not_found",
        ConfigurationError,
        2,
        False,
        "The named pack does not exist.",
        _safe_context("pack"),
    ),
    _row(
        "plugin_not_found",
        ConfigurationError,
        2,
        False,
        "The named plugin does not exist.",
        _safe_context("group", "name"),
    ),
    _row(
        "plugin_duplicate",
        ConfigurationError,
        2,
        False,
        "Two plugins claim the same name or capability.",
        _safe_context("group", "name"),
    ),
    _row(
        "plugin_invalid",
        ConfigurationError,
        2,
        False,
        "A plugin is not valid.",
        _safe_context(
            "group",
            "name",
            "reason",
            reason=("name_invalid", "import", "factory", "protocol", "name_mismatch"),
        ),
    ),
    _row(
        "template_author_unavailable",
        ConfigurationError,
        2,
        False,
        "The template author could not be determined.",
        _safe_context("reason"),
    ),
    _row(
        "assessment_failed",
        AssessmentFailure,
        1,
        "cause",
        "The assessment failed and no verdict was issued.",
        _safe_context(
            "task_id",
            "outcome_id",
            "gate",
            "criterion_id",
            "cause",
            "attempts",
            "failed_outcomes",
        ),
    ),
    _row(
        "dependency_failure",
        DependencyFailure,
        1,
        "cause",
        "A dependency failed.",
        _safe_context("cause", "scheme", "resolver"),
    ),
    _row(
        "store_busy",
        StoreFailure,
        1,
        True,
        "The store is busy.",
        _safe_context("busy_timeout_ms"),
    ),
    _row(
        "store_failure",
        StoreFailure,
        1,
        False,
        "The store failed.",
        _safe_context("reason"),
    ),
    _row(
        "integrity_failure",
        IntegrityFailure,
        1,
        False,
        "A local integrity check failed.",
        _safe_context("check", "seq"),
    ),
    _row(
        "compiled_artifact_corrupt",
        IntegrityFailure,
        1,
        False,
        "A compiled assertion artifact is corrupt.",
        _safe_context(*_COMPILED),
    ),
    _row(
        "compiled_artifact_digest_mismatch",
        IntegrityFailure,
        1,
        False,
        "A compiled assertion artifact does not match its digest.",
        _safe_context(*_COMPILED),
    ),
    _row(
        "compiled_type_environment_mismatch",
        IntegrityFailure,
        1,
        False,
        "A compiled assertion artifact does not match its type environment.",
        _safe_context(*_COMPILED),
    ),
    _row(
        "compiled_contract_invalid",
        IntegrityFailure,
        1,
        False,
        "A compiled contract is not valid.",
        _safe_context("task_id", "dod_version"),
    ),
    _row(
        "compiled_recompile_mismatch",
        IntegrityFailure,
        1,
        False,
        "A recompiled assertion does not match the persisted artifact.",
        _safe_context(*_COMPILED, "runner"),
    ),
    _row(
        "compiled_artifact_unsupported",
        RuntimeConfigurationFailure,
        1,
        False,
        "The configured check runner cannot execute a persisted assertion artifact.",
        _safe_context(*_COMPILED, "runner"),
    ),
    _row(
        "compiled_artifact_version_unsupported",
        RuntimeConfigurationFailure,
        1,
        False,
        "The configured check runner does not support the artifact version.",
        _safe_context("task_id", "dod_version", "runner"),
    ),
    _row(
        "compiled_profile_unsupported",
        RuntimeConfigurationFailure,
        1,
        False,
        "The configured check runner does not support the CEL profile.",
        _safe_context("task_id", "dod_version", "runner"),
    ),
    _row(
        "key_permissions",
        RuntimeConfigurationFailure,
        1,
        False,
        "The signing key file permissions are too open.",
        _safe_context("key_id"),
    ),
    _row(
        "signer_unavailable",
        RuntimeConfigurationFailure,
        1,
        False,
        "The signer is unavailable.",
        _safe_context("backend", "reason"),
    ),
    _row(
        "plugin_failure",
        PluginFailure,
        1,
        False,
        "A plugin raised an unexpected error.",
        _safe_context("group", "name", "method", "exception_type"),
    ),
    _row(
        "canonicalization_failed",
        InternalError,
        1,
        False,
        "An internal record could not be canonicalized.",
        _safe_context("record_type"),
    ),
    _row(
        "activation_contract_invalid",
        InternalError,
        1,
        False,
        "An assertion activation does not match its compiled contract.",
        _safe_context("task_id", "dod_version"),
    ),
    _row(
        "shared_fetch_closed",
        InternalError,
        1,
        False,
        "An operation-scoped fetch cache was used after it closed.",
    ),
    _row(
        "shared_fetch_scope_mismatch",
        InternalError,
        1,
        False,
        "An operation-scoped fetch cache was used outside its operation.",
    ),
    _row(
        "internal_error",
        InternalError,
        1,
        False,
        "Assay hit an internal error.",
        _safe_context("exception_type"),
    ),
    _row("interrupted", ProcessFailure, 1, True, "The operation was interrupted."),
    _row(
        "output_failure",
        ProcessFailure,
        1,
        False,
        "The result could not be written.",
        _safe_context("stream", stream=("stdout", "stderr")),
    ),
    _row("decision_rejected", DecisionError, 10, False, "The outcome was rejected."),
    _row(
        "decision_escalated",
        DecisionError,
        20,
        False,
        "The outcome was escalated for human review.",
    ),
)

ERROR_REGISTRY: Mapping[str, ErrorSpec] = MappingProxyType(
    {row.code: row for row in _ROWS}
)

WARNING_REGISTRY: Mapping[str, WarningSpec] = MappingProxyType(
    {
        "separation_writable_path": WarningSpec(
            "separation_writable_path",
            _safe_context("path_category"),
            "A separation-tier path is writable by the worker.",
        ),
        "separation_unverified": WarningSpec(
            "separation_unverified",
            _safe_context("path_category"),
            "Separation could not be verified.",
        ),
        "judge_model_unknown": WarningSpec(
            "judge_model_unknown",
            _safe_context("criterion_id"),
            "The judge model could not be identified.",
        ),
        "sweep_conflict": WarningSpec(
            "sweep_conflict",
            _safe_context("target_id"),
            "A sweep lost a race with another writer.",
        ),
    }
)


def _assign_codes() -> None:
    owned: dict[type[AssayError], set[str]] = {}
    for spec in ERROR_REGISTRY.values():
        owned.setdefault(spec.error_class, set()).add(spec.code)
    for error_class, codes in owned.items():
        error_class.codes = frozenset(codes)


_assign_codes()


class ErrorDetail(BaseModel):
    """The serialized form of an error or warning; every field is registry-checked (D1–D4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    code: ErrorCode | WarningCode
    message: str = Field(min_length=1, max_length=512)
    field: FieldRef | None = None
    retryable: bool = False
    context: dict[ContextKey, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_registry(self) -> Self:
        spec = ERROR_REGISTRY.get(self.code) or WARNING_REGISTRY[self.code]
        if self.message != spec.summary:
            raise ValueError("message must be the registry summary")
        for key, value in self.context.items():
            field_spec = spec.safe_context.get(key)
            if field_spec is None or not field_spec.accepts(value):
                raise ValueError("context does not match the registry row")
        if isinstance(spec, WarningSpec):
            if self.retryable:
                raise ValueError("warnings are never retryable")
        elif spec.retryable == "cause":
            if "cause" not in self.context:
                raise ValueError("this code requires a cause")
        elif self.retryable != spec.retryable:
            raise ValueError("retryable does not match the registry row")
        return self
