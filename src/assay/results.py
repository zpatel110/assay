"""Operation specs, the result envelope and its normalization (LLD-01 §4.1–§4.2, §10)."""

import logging
import re
import threading
import time
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType, TracebackType
from typing import Any, Generic, Literal, Self, TypeVar

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from assay._internal import oplog
from assay.contract.registration import RegisterTaskResult
from assay.contract.workspace import InitializeWorkspaceResult
from assay.errors import (
    ERROR_REGISTRY,
    WARNING_REGISTRY,
    AssayError,
    DecisionError,
    ErrorDetail,
    ExitCode,
    InternalError,
    OperationId,
    OperationName,
    ProcessFailure,
)

Decision = Literal["accepted", "rejected", "escalated"]
Status = Literal["ok", "decision", "error"]

R = TypeVar("R", bound=BaseModel)
T = TypeVar("T")

_OPERATION_NAME: TypeAdapter[OperationName] = TypeAdapter(OperationName)
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_EXCEPTION_TYPE = re.compile(r"^(?:<[a-z_]{1,62}>|[A-Za-z_][A-Za-z0-9_.]{0,127})$")
_DECISION_EXITS: Mapping[str, ExitCode] = MappingProxyType(
    {"accepted": 0, "rejected": 10, "escalated": 20}
)
_LOG = logging.getLogger("assay.operation")


def _operation_name(value: object) -> OperationName:
    try:
        return _OPERATION_NAME.validate_python(value)
    except ValidationError:
        raise TypeError("id is not an OperationName") from None


@dataclass(frozen=True, slots=True)
class OperationSpec(Generic[R]):
    """How one operation's result maps onto the envelope (§8.4)."""

    id: OperationName
    result_type: type[R] | None
    decision: Callable[[R], Decision | None]
    partial_on_assessment_failure: bool = False

    def __post_init__(self) -> None:
        operation = _operation_name(self.id)
        object.__setattr__(self, "id", operation)
        is_cli = operation is OperationId.CLI
        if (self.result_type is None) != is_cli:
            raise TypeError("result_type must be None exactly for the cli operation")
        if is_cli and self.partial_on_assessment_failure:
            raise TypeError("the cli operation never carries a partial result")


def no_decision(_: object, /) -> None:
    """The decision path of operations that never decide."""


PARSE_TIME_CODES: frozenset[str] = frozenset(
    {"cli_usage", "interrupted", "internal_error", "output_failure"}
)
CLI_SPEC: OperationSpec[Any] = OperationSpec(
    id=OperationId.CLI, result_type=None, decision=no_decision
)
INIT_SPEC = OperationSpec(
    id=OperationId.INIT,
    result_type=InitializeWorkspaceResult,
    decision=no_decision,
)


def reassess_aggregate(result: RegisterTaskResult, /) -> Decision | None:
    """The decision path of registration with re-assessment (§8.4)."""
    decisions = {verdict.decision for verdict in result.reassessments}
    if "rejected" in decisions:
        return "rejected"
    if "escalated" in decisions:
        return "escalated"
    return None


TASK_REGISTER_SPEC = OperationSpec(
    id=OperationId.TASK_REGISTER,
    result_type=RegisterTaskResult,
    decision=reassess_aggregate,
    partial_on_assessment_failure=True,
)


class OperationContext:
    """Execution/log context of exactly one to_result or error_result invocation; never serialized."""

    __slots__ = ("_attributes", "_claimed", "_events", "_lock", "_request_id")

    def __init__(self, *, request_id: str | None = None) -> None:
        if request_id is not None and (
            not isinstance(request_id, str) or _REQUEST_ID.fullmatch(request_id) is None
        ):
            raise ValueError("request_id must match ^[A-Za-z0-9._:-]{1,128}$")
        self._request_id = request_id
        self._lock = threading.Lock()
        self._claimed = False
        self._attributes: dict[str, str] = {}
        self._events = 0

    @property
    def request_id(self) -> str | None:
        return self._request_id

    def _claim(self) -> bool:
        with self._lock:
            if self._claimed:
                return False
            self._claimed = True
            return True

    def _record(self, **attributes: str | None) -> None:
        with self._lock:
            for key, value in attributes.items():
                if value is not None:
                    self._attributes[key] = value

    def _add_events(self, count: int) -> None:
        with self._lock:
            self._events += count

    def _snapshot(self) -> dict[str, object]:
        with self._lock:
            snapshot: dict[str, object] = {}
            if self._request_id is not None:
                snapshot["request_id"] = self._request_id
            snapshot.update(self._attributes)
            if self._events > 0:
                snapshot["event_count"] = self._events
            return snapshot


def _resolve_spec(operation: object, context: object) -> OperationSpec[Any]:
    if isinstance(context, Mapping) and "spec" in context:
        spec = context["spec"]
        if not isinstance(spec, OperationSpec) or spec.id != operation:
            raise ValueError("the context spec does not name this operation")
        return spec
    registered: OperationSpec[Any] | None = OPERATIONS.get(operation)  # type: ignore[call-overload]
    if registered is None:
        raise ValueError("the operation is not registered")
    return registered


class OperationResult(BaseModel, Generic[T]):
    """The surface envelope shared by CLI JSON, MCP and adapters (§4.2)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
    )
    schema_: Literal["assay/v0.1"] = Field(default="assay/v0.1", alias="schema")
    operation: OperationName
    status: Status
    data: T | None = None
    decision: Decision | None = None
    error: ErrorDetail | None = None
    warnings: tuple[ErrorDetail, ...] = ()

    @property
    def schema(self) -> Literal["assay/v0.1"]:  # type: ignore[override]
        """Return the public envelope schema while the serialized field uses its alias."""
        return self.schema_

    @field_validator("data", mode="after")
    @classmethod
    def _coerce_data(cls, value: Any, info: ValidationInfo) -> Any:
        if not isinstance(value, Mapping) or "operation" not in info.data:
            return value
        spec = _resolve_spec(info.data["operation"], info.context)
        if spec.result_type is None:
            return value
        return spec.result_type.model_validate(dict(value), context=info.context)

    @model_validator(mode="after")
    def _check_invariants(self, info: ValidationInfo) -> Self:
        spec = _resolve_spec(self.operation, info.context)
        if self.status == "ok":
            if self.data is None or self.decision is not None or self.error is not None:
                raise ValueError("an ok envelope has data and no decision or error")
        elif self.status == "decision":
            if self.data is None or self.decision is None or self.error is not None:
                raise ValueError(
                    "a decision envelope has data and a decision and no error"
                )
        else:
            if self.error is None or self.decision is not None:
                raise ValueError("an error envelope has an error and no decision")
            error_spec = ERROR_REGISTRY.get(self.error.code)
            if error_spec is None or error_spec.category not in ("usage", "runtime"):
                raise ValueError("the error code is not a usage or runtime code")
            if self.data is not None and not (
                self.error.code == "assessment_failed"
                and spec.partial_on_assessment_failure
            ):
                raise ValueError("this error envelope cannot carry data")
        if any(warning.code not in WARNING_REGISTRY for warning in self.warnings):
            raise ValueError("warnings carry only warning codes")
        if self.data is not None:
            if spec.result_type is None or not isinstance(self.data, spec.result_type):
                raise ValueError("data is not the operation's result type")
            if self.status != "error" and self.decision != spec.decision(self.data):
                raise ValueError(
                    "decision does not match the operation's decision path"
                )
        if spec.id is OperationId.CLI and (
            self.status != "error"
            or self.data is not None
            or self.warnings
            or self.error is None
            or self.error.code not in PARSE_TIME_CODES
        ):
            raise ValueError("a cli envelope is a parse-time error")
        return self

    @property
    def exit_code(self) -> ExitCode:
        if self.status == "ok":
            return 0
        if self.status == "decision":
            assert self.decision is not None
            return _DECISION_EXITS[self.decision]
        assert self.error is not None
        return ERROR_REGISTRY[self.error.code].exit_code


# assay.contract.schema imports OperationResult from this module, so this import
# must follow its definition and assay/__init__ must import this module first.
from assay.contract.entities import (
    AuditReview,
    CalibrationExample,
    CalibrationRunReport,
    Followup,
    SignalResult,
)
from assay.contract.schema import (
    AssessResult,
    AuditListResult,
    BackupReport,
    CancelTaskResult,
    CheckerReport,
    EscalationListResult,
    ExportResult,
    GetVerdictResult,
    ImportVerdictResult,
    LayerMixReport,
    RankResult,
    RebuildReport,
    ResolveResult,
    RotateKeyResult,
    SchemaExportResult,
    ScorecardShowResult,
    SubmitOutcomeResult,
    VerifyReport,
)


def outcome_verdict(result: SubmitOutcomeResult, /) -> Decision | None:
    """The decision path of outcome submission: its verdict, when one was issued."""
    return None if result.verdict is None else result.verdict.decision


def result_verdict(
    result: GetVerdictResult | ImportVerdictResult | ResolveResult | AssessResult, /
) -> Decision | None:
    """The decision path of operations whose result carries one verdict."""
    return result.verdict.decision


def verify_validity(result: VerifyReport, /) -> Decision:
    """The decision path of bundle verification."""
    return "accepted" if result.valid else "rejected"


OUTCOME_SUBMIT_SPEC = OperationSpec(
    id=OperationId.OUTCOME_SUBMIT,
    result_type=SubmitOutcomeResult,
    decision=outcome_verdict,
    partial_on_assessment_failure=True,
)
TASK_CANCEL_SPEC = OperationSpec(
    id=OperationId.TASK_CANCEL,
    result_type=CancelTaskResult,
    decision=no_decision,
)
ASSESS_SPEC = OperationSpec(
    id=OperationId.ASSESS,
    result_type=AssessResult,
    decision=result_verdict,
)
VERDICT_SHOW_SPEC = OperationSpec(
    id=OperationId.VERDICT_SHOW,
    result_type=GetVerdictResult,
    decision=result_verdict,
)
VERDICT_IMPORT_SPEC = OperationSpec(
    id=OperationId.VERDICT_IMPORT,
    result_type=ImportVerdictResult,
    decision=result_verdict,
)
RESOLVE_SPEC = OperationSpec(
    id=OperationId.RESOLVE,
    result_type=ResolveResult,
    decision=result_verdict,
)
ESCALATION_LIST_SPEC = OperationSpec(
    id=OperationId.ESCALATION_LIST,
    result_type=EscalationListResult,
    decision=no_decision,
)
FOLLOWUP_ACK_SPEC = OperationSpec(
    id=OperationId.FOLLOWUP_ACK,
    result_type=Followup,
    decision=no_decision,
)
SCORECARD_RANK_SPEC = OperationSpec(
    id=OperationId.SCORECARD_RANK,
    result_type=RankResult,
    decision=no_decision,
)
EXPORT_SPEC = OperationSpec(
    id=OperationId.EXPORT,
    result_type=ExportResult,
    decision=no_decision,
)
VERIFY_SPEC = OperationSpec(
    id=OperationId.VERIFY,
    result_type=VerifyReport,
    decision=verify_validity,
)
REBUILD_SPEC = OperationSpec(
    id=OperationId.REBUILD,
    result_type=RebuildReport,
    decision=no_decision,
)
KEY_ROTATE_SPEC = OperationSpec(
    id=OperationId.KEY_ROTATE,
    result_type=RotateKeyResult,
    decision=no_decision,
)
BACKUP_SPEC = OperationSpec(
    id=OperationId.BACKUP,
    result_type=BackupReport,
    decision=no_decision,
)
SCHEMA_EXPORT_SPEC = OperationSpec(
    id=OperationId.SCHEMA_EXPORT,
    result_type=SchemaExportResult,
    decision=no_decision,
)
SIGNAL_SPEC = OperationSpec(
    id=OperationId.SIGNAL,
    result_type=SignalResult,
    decision=no_decision,
)
AUDIT_LIST_SPEC = OperationSpec(
    id=OperationId.AUDIT_LIST,
    result_type=AuditListResult,
    decision=no_decision,
)
AUDIT_REVIEW_SPEC = OperationSpec(
    id=OperationId.AUDIT_REVIEW,
    result_type=AuditReview,
    decision=no_decision,
)
SCORECARD_SHOW_SPEC = OperationSpec(
    id=OperationId.SCORECARD_SHOW,
    result_type=ScorecardShowResult,
    decision=no_decision,
)
REPORT_CHECKER_SPEC = OperationSpec(
    id=OperationId.REPORT_CHECKER,
    result_type=CheckerReport,
    decision=no_decision,
)
REPORT_LAYER_MIX_SPEC = OperationSpec(
    id=OperationId.REPORT_LAYER_MIX,
    result_type=LayerMixReport,
    decision=no_decision,
)
CALIBRATE_ADD_SPEC = OperationSpec(
    id=OperationId.CALIBRATE_ADD,
    result_type=CalibrationExample,
    decision=no_decision,
)
CALIBRATE_RUN_SPEC = OperationSpec(
    id=OperationId.CALIBRATE_RUN,
    result_type=CalibrationRunReport,
    decision=no_decision,
)
OPERATIONS: Mapping[OperationId, OperationSpec[Any]] = MappingProxyType(
    {
        OperationId.CLI: CLI_SPEC,
        OperationId.INIT: INIT_SPEC,
        OperationId.TASK_REGISTER: TASK_REGISTER_SPEC,
        OperationId.TASK_CANCEL: TASK_CANCEL_SPEC,
        OperationId.OUTCOME_SUBMIT: OUTCOME_SUBMIT_SPEC,
        OperationId.ASSESS: ASSESS_SPEC,
        OperationId.VERDICT_SHOW: VERDICT_SHOW_SPEC,
        OperationId.VERDICT_IMPORT: VERDICT_IMPORT_SPEC,
        OperationId.RESOLVE: RESOLVE_SPEC,
        OperationId.ESCALATION_LIST: ESCALATION_LIST_SPEC,
        OperationId.SIGNAL: SIGNAL_SPEC,
        OperationId.AUDIT_LIST: AUDIT_LIST_SPEC,
        OperationId.AUDIT_REVIEW: AUDIT_REVIEW_SPEC,
        OperationId.FOLLOWUP_ACK: FOLLOWUP_ACK_SPEC,
        OperationId.SCORECARD_RANK: SCORECARD_RANK_SPEC,
        OperationId.SCORECARD_SHOW: SCORECARD_SHOW_SPEC,
        OperationId.REPORT_CHECKER: REPORT_CHECKER_SPEC,
        OperationId.REPORT_LAYER_MIX: REPORT_LAYER_MIX_SPEC,
        OperationId.CALIBRATE_ADD: CALIBRATE_ADD_SPEC,
        OperationId.CALIBRATE_RUN: CALIBRATE_RUN_SPEC,
        OperationId.EXPORT: EXPORT_SPEC,
        OperationId.VERIFY: VERIFY_SPEC,
        OperationId.REBUILD: REBUILD_SPEC,
        OperationId.KEY_ROTATE: KEY_ROTATE_SPEC,
        OperationId.BACKUP: BACKUP_SPEC,
        OperationId.SCHEMA_EXPORT: SCHEMA_EXPORT_SPEC,
    }
)


Frames = list[dict[str, object]]


@dataclass(frozen=True, slots=True)
class _Draft:
    status: Status
    data: BaseModel | None = None
    decision: Decision | None = None
    error: ErrorDetail | None = None
    warnings: tuple[ErrorDetail, ...] = ()
    frames: Frames | None = None


def to_result(
    spec: OperationSpec[R],
    call: Callable[[], R],
    /,
    *,
    context: OperationContext | None = None,
) -> OperationResult[R]:
    """Run ``call`` and normalize its return value or exception into an envelope."""
    context, reused = _claim(context)
    if reused:
        return _complete(spec, context, _defect("<context_reused>"), 0)
    token = oplog.bind(context)
    started = time.monotonic()
    try:
        value = call()
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001
        draft = _normalize_exception(spec, exc)
    else:
        draft = _normalize_value(spec, value)
    finally:
        oplog.unbind(token)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return _complete(spec, context, draft, elapsed_ms)


def error_result(
    spec: OperationSpec[Any],
    exc: BaseException,
    /,
    *,
    context: OperationContext | None = None,
) -> OperationResult[Any]:
    """Normalize an exception raised outside any call (the parse-time boundary)."""
    context, reused = _claim(context)
    if reused:
        return _complete(spec, context, _defect("<context_reused>"), 0)
    if not isinstance(exc, (Exception, KeyboardInterrupt)):
        raise exc
    return _complete(spec, context, _normalize_exception(spec, exc), 0)


def _claim(context: OperationContext | None) -> tuple[OperationContext, bool]:
    if context is not None and context._claim():
        return context, False
    fresh = OperationContext()
    fresh._claim()
    return fresh, context is not None


def _normalize_value(spec: OperationSpec[Any], value: object) -> _Draft:
    if spec.result_type is None or not isinstance(value, spec.result_type):
        return _defect("<result_type_mismatch>")
    codes: list[object] = []
    if "warnings" in type(value).model_fields:
        try:
            codes = [
                getattr(warning, "code", None) for warning in vars(value)["warnings"]
            ]
        except TypeError:
            return _defect("<warning_code_invalid>")
    if not all(isinstance(code, str) and code in WARNING_REGISTRY for code in codes):
        return _defect("<warning_code_invalid>")
    try:
        decision = spec.decision(value)
    except Exception as exc:  # noqa: BLE001
        return _defect(_exception_type(exc), exc)
    warnings = tuple(
        ErrorDetail(code=code, message=WARNING_REGISTRY[code].summary)  # type: ignore[arg-type]
        for code in codes
        if isinstance(code, str)
    )
    return _Draft(
        status="ok" if decision is None else "decision",
        data=value,
        decision=decision,
        warnings=warnings,
    )


def _normalize_exception(spec: OperationSpec[Any], exc: BaseException) -> _Draft:
    if isinstance(exc, KeyboardInterrupt):
        return _from_assay_error(spec, ProcessFailure("interrupted"))
    if isinstance(exc, DecisionError):
        return _defect("DecisionError", exc)
    if isinstance(exc, AssayError):
        return _from_assay_error(spec, exc)
    return _defect(_exception_type(exc), exc)


def _from_assay_error(spec: OperationSpec[Any], error: AssayError) -> _Draft:
    partial = error.partial
    if partial is not None and not (
        error.code == "assessment_failed"
        and spec.partial_on_assessment_failure
        and spec.result_type is not None
        and isinstance(partial, spec.result_type)
    ):
        return _defect("<partial_not_allowed>")
    if spec.id is OperationId.CLI and error.code not in PARSE_TIME_CODES:
        return _defect("<parse_time_code_invalid>")
    frames = None
    if error.code == "plugin_failure" and error.__cause__ is not None:
        frames = _frames(error.__cause__.__traceback__)
    return _Draft(status="error", data=partial, error=error.detail, frames=frames)


def _exception_type(exc: BaseException) -> str:
    for name in (type(exc).__qualname__, type(exc).__name__):
        if _EXCEPTION_TYPE.fullmatch(name):
            return name
    return ""


def _defect(exception_type: str, exc: BaseException | None = None) -> _Draft:
    context = {"exception_type": exception_type} if exception_type else {}
    error = InternalError("internal_error", context=context)
    frames = None if exc is None else _frames(exc.__traceback__)
    return _Draft(status="error", error=error.detail, frames=frames)


def _frames(tb: TracebackType | None) -> Frames:
    frames: Frames = []
    for frame, lineno in traceback.walk_tb(tb):
        module = frame.f_globals.get("__name__")
        if isinstance(module, str) and (
            module == "assay" or module.startswith("assay.")
        ):
            frames.append(
                {"module": module, "function": frame.f_code.co_name, "lineno": lineno}
            )
        elif not frames or frames[-1] != {"module": "<external>"}:
            frames.append({"module": "<external>"})
    return frames


def _complete(
    spec: OperationSpec[Any], context: OperationContext, draft: _Draft, duration_ms: int
) -> OperationResult[Any]:
    try:
        result = _envelope(spec, draft)
    except ValidationError:
        draft = _defect("<envelope_invalid>")
        result = _envelope(spec, draft)
    _emit(result, context, duration_ms, draft.frames)
    return result


def _envelope(spec: OperationSpec[Any], draft: _Draft) -> OperationResult[Any]:
    return OperationResult.model_validate(
        {
            "operation": spec.id,
            "status": draft.status,
            "data": draft.data,
            "decision": draft.decision,
            "error": draft.error,
            "warnings": draft.warnings,
        },
        context={"spec": spec},
    )


def _emit(
    result: OperationResult[Any],
    context: OperationContext,
    duration_ms: int,
    frames: Frames | None,
) -> None:
    attributes: dict[str, object] = {
        "operation": str(result.operation),
        "status": result.status,
        "duration_ms": duration_ms,
    }
    attributes.update(context._snapshot())
    if result.status == "decision":
        attributes["decision"] = result.decision
    if result.error is not None:
        attributes["error.code"] = result.error.code
        attributes["error.retryable"] = result.error.retryable
        if frames is not None and result.error.code in (
            "internal_error",
            "plugin_failure",
        ):
            attributes["exception_frames"] = frames
    _LOG.info("operation complete", extra={"assay_operation": attributes})
