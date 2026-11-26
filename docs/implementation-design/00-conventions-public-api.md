# LLD-01 — Conventions and Public API

> **Status:** Accepted
> **Packet:** LLD-01
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-01 review r1, gpt-5.6-sol-xhigh, 2026-11-14 (findings 1–14 applied); LLD-01 review r2, gpt-5.6-sol-xhigh, 2026-11-14 (findings 1–6 and the conductor's reassessment-exit decision applied)
> **Review date:** 2026-11-14
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§6.5, 6.9, 7.9, 7.14.2, 7.15, 7.16, 8, 9.1–9.3, 10; TD-02, TD-03, TD-13, TD-17, TD-29, TD-31, TD-38, TD-42–TD-44; SA FR-H1, FR-H2, FR-H8, NFR-3, NFR-7, NFR-11. Direct consumers (plan v0.7 and the README task map): R1-01–R1-04, R1-11, R1-12, R1-29, R1-46, R1-56, R2-02, R2-03, R2-05, R2-07, R3-05. Every other task consumes these conventions only through its owning packet (LLD-02–LLD-09); those packets reference, and never redefine, the actor rule, result envelope, error-code registry and protocols defined here.

This packet owns the public import boundary, actor override rule, common result/error envelope, the exhaustive error-code registry (§4.4), CLI adaptation, plugin conventions and lifecycle, facade concurrency, and dependency direction. Entity fields are owned by [LLD-02](01-contract-config-dod.md); event/store semantics by LLD-03/04; pipeline result details and fault attribution by LLD-06.

## 2. Scope and non-goals

In scope: exact public protocols and facades, protocol-support type closure, stable argument conventions, actor parsing and resolution, typed operation results and operation identifiers, exception taxonomy and error-code registry, JSON envelope, exit codes, boundary normalization, CLI-to-library mapping, plugin discovery/concurrency/lifecycle rules, the `assay.testing` export surface, staged API availability, and the R1-02 test-only skeleton.

Non-goals: entity field definitions, persistence, resolver algorithms, judge prompts, adapter-specific transport code, and R2/R3 behavior beyond preserving the public boundary. R1 owns all ephemeral-CI engine behavior; R3 only maps Action inputs and outputs to these APIs.

## 3. Ownership and dependency rules

```text
src/assay/
  __init__.py              public re-exports only (exists since R1-01: __version__)
  api.py                   Assessor and Intake facades
  protocols.py             public plugin Protocols, CommitView, AppendPrecondition, StoreOpenRequest
  results.py               OperationResult, OperationId, OperationSpec, no_decision, OPERATIONS, CLI_SPEC,
                           PARSE_TIME_CODES, OperationContext, to_result, error_result
  errors.py                exceptions, ErrorDetail, FieldRef, ErrorCode/WarningCode, ContextFieldSpec,
                           ERROR_REGISTRY, WARNING_REGISTRY
  actors.py                Actor, Actor.parse, caller_actor, effective_actor, require_actor
  testing/                 assay.testing conformance API (exports §7.4; behavior R1-29)
  cli/__init__.py          AssayApp, create_app, app, run (exists since R1-01: Typer app, --help/--version)
  cli/_runtime.py          command decorator, boundary normalization, rendering
  _internal/               composition, oplog (operation-context recording, §4.2) and private helpers
```

Rules:

1. `assay.__init__` exports only names listed in `__all__`; public code never imports `assay._internal`.
2. Every module under `assay` other than `assay.cli` and its submodules ("non-CLI modules") imports no Typer, Rich, MCP, Hermes, GitHub SDK, LangGraph, CrewAI, or other agent framework or surface package; the exact denylist is `framework_import_denylist.txt`. `assay.cli` is the in-distribution Typer adapter (TD-02) and is the only package that may import Typer or Rich. No non-CLI module imports `assay.cli` (core→CLI imports are forbidden), and `assay/__init__.py` does not import it; the existing R1-01 direction (`assay.cli` imports `assay.__version__`) is the permitted one.
3. Adapters outside the core distribution (`assay_mcp`, `assay_hermes`, the R3 Action) import only `assay` public names and generated schemas, never `assay._internal`. `assay.cli` ships in the core distribution in lockstep and may import `assay._internal.composition` only, to resolve `--as`/`ASSAY_ACTOR`/config into the constructor actor (§5.3); it never imports stores, resolvers, judges, signers or sweeps.
4. Protocol arguments, results and plugin factories use only the public Pydantic models, stdlib dataclasses and standard-library types enumerated in §6.2; every non-stdlib one is in `assay.__all__`. A plugin package must not import a concrete built-in implementation.
5. Synchronous APIs are canonical in R1. Providers may perform network I/O internally, but the facade does not expose an event loop.
6. Every write-capable operation has keyword-only `actor: Actor | str | None = None`; `None` means “use constructor default,” not actorless.
7. Concurrency, plugin instantiation and teardown follow §6.3–§6.4 and §7.3.

## 4. Common types and errors

### 4.1 Common types and operation identifiers

```python
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, ClassVar, Generic, Literal, Protocol, Self, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

JsonScalar = None | bool | int | str                                 # LLD-02 §4 primitive, re-exported
JsonValue = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]  # LLD-02 §4 primitive, re-exported
ActorKind = Literal["human", "orchestrator", "worker", "assay"]      # recorded kinds
CallerActorKind = Literal["human", "orchestrator", "worker"]         # kinds a caller may supply
Decision = Literal["accepted", "rejected", "escalated"]
Status = Literal["ok", "decision", "error"]
ExitCode = Literal[0, 1, 2, 10, 20]

class OperationId(StrEnum):
    CLI = "cli"                        # parse-time failure before any command resolved (§8.2)
    INIT = "init"                      # initialize_workspace
    TASK_REGISTER = "task.register"    # Assessor.register_task
    TASK_CANCEL = "task.cancel"        # Assessor.cancel_task
    OUTCOME_SUBMIT = "outcome.submit"  # Assessor.submit_outcome, Intake.submit_outcome
    ASSESS = "assess"                  # Assessor.assess
    VERDICT_SHOW = "verdict.show"      # Assessor.get_verdict, Intake.get_verdict
    VERDICT_IMPORT = "verdict.import"  # Assessor.import_verdict
    KEY_ROTATE = "key.rotate"          # Assessor.rotate_key
    RESOLVE = "resolve"                # Assessor.resolve
    ESCALATION_LIST = "escalation.list"  # Assessor.list_escalations
    SIGNAL = "signal"                  # Assessor.signal
    AUDIT_LIST = "audit.list"          # Assessor.list_audits
    AUDIT_REVIEW = "audit.review"      # Assessor.review_audit
    FOLLOWUP_ACK = "followup.ack"      # Assessor.acknowledge_followup
    SCORECARD_RANK = "scorecard.rank"  # Assessor.rank
    SCORECARD_SHOW = "scorecard.show"  # Assessor.scorecard
    REPORT_CHECKER = "report.checker"  # Assessor.report_checker
    REPORT_LAYER_MIX = "report.layer_mix"  # Assessor.report_layer_mix
    CALIBRATE_ADD = "calibrate.add"    # Assessor.add_calibration
    CALIBRATE_RUN = "calibrate.run"    # Assessor.run_calibration
    EXPORT = "export"                  # Assessor.export
    VERIFY = "verify"                  # assay.audit.verify
    BACKUP = "backup"                  # Assessor.backup
    REBUILD = "rebuild"                # Assessor.rebuild
    SCHEMA_EXPORT = "schema.export"    # export_schemas

TestOperationName = Annotated[str, StringConstraints(pattern=r"^test\.[a-z][a-z0-9_]{0,31}$")]
OperationName = OperationId | TestOperationName

R = TypeVar("R", bound=BaseModel)

@dataclass(frozen=True, slots=True)
class OperationSpec(Generic[R]):
    id: OperationName
    result_type: type[R] | None                    # None only for CLI_SPEC: a parse-time envelope never has data
    decision: Callable[[R], Decision | None]       # §8.4 decision path; pure, never raises
    partial_on_assessment_failure: bool = False    # §4.2 V3, to_result step 3

    def __post_init__(self) -> None: ...           # TypeError unless (result_type is None) == (id == OperationId.CLI)
                                                   # and CLI_SPEC has partial_on_assessment_failure False

def no_decision(_: object, /) -> None: ...         # the §8.4 `none` decision path

PARSE_TIME_CODES: frozenset[str] = frozenset({"cli_usage", "interrupted", "internal_error", "output_failure"})
CLI_SPEC: OperationSpec[Any] = OperationSpec(id=OperationId.CLI, result_type=None, decision=no_decision)

OPERATIONS: Mapping[OperationId, OperationSpec[Any]]   # CLI -> CLI_SPEC from R1-02; every other member per §8.4
```

`CLI_SPEC` is the explicit parse-time spec. It is registered in `OPERATIONS` from R1-02, so a parse-time envelope validates through the same `OPERATIONS[operation]` lookup as any other envelope (§4.2), and its envelope can only be `status:"error"` with no data and a `PARSE_TIME_CODES` code (V6). `PARSE_TIME_CODES` are the only failures that can occur before a command is resolved: a Typer usage failure, an interrupt, an unexpected exception inside `run`, and a failed write of the parse-time envelope (§8.2–8.3). Every other `OperationId` member gets its `OPERATIONS` entry, with the §8.4 decision path and partial flag, in the task that ships its command (§7.5); until then that operation is unregistered and an envelope naming it fails validation. After R1-56 `OPERATIONS` has exactly one entry per member.

Each `OperationId` value is stable public contract text: it names exactly one AD §9.2 command and the §7 facade method(s) behind it (`cli` names the parse-time boundary instead); `task.register`, `task.cancel`, `resolve` and `audit.review` are the same strings LLD-08 uses for `SignedHumanRequest.command`. Values are lower-case dotted, use `_` inside a segment, and are never renamed in `assay/v0.x`; adding an operation is additive. `test.*` names are reserved for the R1-02 probe and R1-29 conformance fixtures; no shipped command, facade or adapter emits one, and R1-56's inventory check asserts that (§7.6).

### 4.2 Result envelope and invariants

```python
# assay/errors.py
ContextKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]

def validate_field_ref(value: str) -> str: ...      # the FieldRef grammar below; ValueError otherwise
FieldRef = Annotated[str, StringConstraints(max_length=256), AfterValidator(validate_field_ref)]

class ErrorDetail(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    code: "ErrorCode | WarningCode"
    message: str = Field(min_length=1, max_length=512)
    field: FieldRef | None = None                   # "" is the request-root JSON Pointer, not "absent"
    retryable: bool = False
    context: dict[ContextKey, JsonValue] = Field(default_factory=dict)

# assay/results.py
class OperationContext:
    """Execution/log context of exactly one to_result or error_result invocation; never serialized."""
    def __init__(self, *, request_id: str | None = None) -> None: ...   # ValueError unless None or ^[A-Za-z0-9._:-]{1,128}$

T = TypeVar("T")
class OperationResult(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema: Literal["assay/v0.1"] = "assay/v0.1"
    operation: OperationName
    status: Status
    data: T | None = None
    decision: Decision | None = None
    error: ErrorDetail | None = None
    warnings: tuple[ErrorDetail, ...] = ()

    @model_validator(mode="after")
    def _check_invariants(self) -> Self: ...   # V1–V7

    @property
    def exit_code(self) -> ExitCode: ...       # X1

def to_result(
    spec: OperationSpec[R], call: Callable[[], R], /, *, context: OperationContext | None = None
) -> OperationResult[R]: ...
def error_result(
    spec: OperationSpec[Any], exc: BaseException, /, *, context: OperationContext | None = None
) -> OperationResult[Any]: ...
```

`FieldRef` grammar. A `field` value is exactly one of these forms, and never a filesystem path, a raw value or free text:

| Form | Pattern (full match) | Example |
|---|---|---|
| JSON Pointer (RFC 6901 subset) into the request model; `""` is the request root | `(/SEG)*`, where `SEG` is `[A-Za-z_][A-Za-z0-9_]{0,63}`, `0`, `[1-9][0-9]{0,8}` or `\*` | `""`, `/evidence/0/ref`, `/context/*` |
| Named Python parameter of a public call or constructor | `[a-z][a-z0-9_]{0,63}` | `actor` |
| CLI option | `--[a-z][a-z0-9-]{0,62}` | `--as`, `--trusted-keys`, `--actor` (MCP server) |
| CLI positional argument (metavariable) | `[A-Z][A-Z0-9_]{0,63}` | `TASK_FILE` |
| Environment variable | `env:[A-Z][A-Z0-9_]{0,127}` | `env:ASSAY_ACTOR` |
| Configuration key | `config:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*`, at most 128 characters after `config:` | `config:actor`, `config:judge.provider` |

Pointer segments are produced from a Pydantic error `loc` (§8.2): an `int` becomes its decimal text; a `str` matching `SEG`'s identifier form (a field name, an alias, or an identifier-shaped mapping key, which is a name rather than a value) is kept; any other `str` (a non-identifier mapping key or a Pydantic union-member tag) becomes `*`. Because no kept segment contains `/` or `~`, no RFC 6901 escape is ever needed. A model-level validator error has `loc == ()` and therefore the root pointer `""`.

`ErrorDetail` validators (D1–D4), for `spec = ERROR_REGISTRY[code]` or `WARNING_REGISTRY[code]`:

- D1 `message == spec.summary` exactly. Messages are fixed registry text and never interpolate caller, provider, path, exception or evidence content.
- D2 `context` keys are a subset of `spec.safe_context`, and each value matches that key's `ContextFieldSpec` (§4.3, value schemas in §4.4): `int` is a non-negative `int` (never `bool`); `str` is at most 256 code points with no `Cc` code point, non-empty unless its `pattern` matches the empty string (only the `errors[].pointer` root form does), full-matching `pattern` and in `enum` when those are set; `str_list` is a list of 1..`max_items` such strings; `object_list` is a list of 1..`max_items` objects whose keys are exactly `item_fields` and whose values match their item specs. Values are never `null`; an unknown value is omitted. No other shape is accepted.
- D3 `retryable == spec.retryable` when that is a boolean; when `spec.retryable == "cause"`, `retryable` equals the packet-owned cause's retryability and `context["cause"]` is present.
- D4 `field` is `None` or a `FieldRef`. The form follows the boundary that detected the fault: request-model validation uses a pointer, actor sources use the §5.1 field, CLI input reading uses the option or positional form, and configuration loading uses `config:` or `env:`.

`OperationResult` validators (V1–V7) use `spec` taken from the Pydantic validation context key `"spec"` when present (`to_result` and `error_result` always supply it, and its `id` must equal `operation`), otherwise `OPERATIONS[operation]`. An operation with neither (a `test.*` name, or a shipped operation whose task has not registered it yet, §4.1) fails validation, so test envelopes cannot be built from shipped code paths. `operation == "cli"` resolves to `CLI_SPEC` like any registered operation:

- V1 `status == "ok"` ⇒ `data is not None`, `decision is None`, `error is None`.
- V2 `status == "decision"` ⇒ `data is not None`, `decision is not None`, `error is None`.
- V3 `status == "error"` ⇒ `error is not None`, `decision is None`, `ERROR_REGISTRY[error.code].category in {"usage","runtime"}`, and `data is None` unless `error.code == "assessment_failed"` and `spec.partial_on_assessment_failure` is true, in which case `data` is the committed partial result (§4.3 rule E4).
- V4 every `warnings[i].code` is a `WarningCode`, and `error.code` is never a `WarningCode`.
- V5 when `data is not None`, `data` is an instance of `spec.result_type`; when `status` is `ok` or `decision`, `decision == spec.decision(data)`.
- V6 `spec is CLI_SPEC` (equivalently `operation == "cli"`) ⇒ `status == "error"`, `data is None`, `warnings == ()`, and `error.code in PARSE_TIME_CODES`.
- V7 `decision_rejected` and `decision_escalated` never appear as `error.code` (they are the decision envelope, §4.4).

X1 `exit_code`: `ok` → `0`; `decision` → `accepted` `0`, `rejected` `10`, `escalated` `20`; `error` → `ERROR_REGISTRY[error.code].exit_code` (`2` or `1`). No other mapping exists; the CLI exits with exactly this value (§8.1).

**Operation context.** An `OperationContext` carries the §10 log inputs of one invocation. The surface creates it (or `to_result`/`error_result` create an empty one when `context` is `None`) and may supply only `request_id`, a surface correlation id such as an MCP JSON-RPC id; an adapter maps a non-conforming id to `None`. Everything else is recorded by Assay itself while `call()` runs, through the internal `assay._internal.oplog` functions `record_actor(actor)`, `record_workspace(mode=, trust_tier=)`, `record_ids(task_id=, outcome_id=, verdict_id=)` and `add_events(count)`. Each function writes to the context bound to the current `contextvars` context and is a no-op when none is bound, so a direct library call (no surface) records nothing and emits no operation-complete record. The recorders are: the facade after effective-actor resolution (§5.3), when the result is not `None`; composition after configuration load (R1-12 onward); the facade from request ids at ingress and result ids before returning; and the store adapter after each committed append batch (R1-14 onward). The context's internal state is lock-protected. Orchestration that runs work on other threads records from the calling thread after joining them. A context is single-use: passing one that already completed is an internal defect (`<context_reused>`, step 0).

**Normalization algorithm.** `to_result` and `error_result` are the only exception-to-envelope adapters and the only emitters of the operation-complete record, used by the CLI (including parse-time failures), MCP and every other surface. `to_result` runs a call; `error_result` normalizes an exception that was raised outside any call (the §8.2 parse-time boundary) by entering at step 3, 4, 5 or 6 according to the exception's type, exactly as if `call()` had raised it. Neither raises, except for `BaseException` subclasses other than `KeyboardInterrupt`. Steps:

0. *(Both.)* If `context` was supplied and has already completed, replace it with a fresh empty context and go to step 6 with `"<context_reused>"`, without running `call` or normalizing `exc`.
1. *(`to_result` only.)* Bind the context for the current `contextvars` context, start a monotonic timer, and invoke `call()` exactly once. Facade construction belongs inside `call` so composition faults (§6.3) are normalized too. The binding is removed in a `finally` block.
2. On a return value `r`: if `spec.result_type is None` or `r` is not an instance of it, go to step 6 with `exception_type = "<result_type_mismatch>"` and no exception object. If the result model has a `warnings: tuple[SafeError, ...]` field and any code in it is not a `WarningCode`, go to step 6 with `"<warning_code_invalid>"`. Otherwise `d = spec.decision(r)`; build `status="decision", decision=d` when `d` is not `None`, else `status="ok"`; `data = r`; `warnings` copy the result model's warnings in order as `ErrorDetail(code, message=registry summary, context={})`. Go to step 7.
3. On `AssayError e` with category `usage` or `runtime`:
   - if `e.partial is not None` and not (`e.code == "assessment_failed"`, `spec.partial_on_assessment_failure`, and `isinstance(e.partial, spec.result_type)`), go to step 6 with `"<partial_not_allowed>"`;
   - if `spec is CLI_SPEC` and `e.code not in PARSE_TIME_CODES`, go to step 6 with `"<parse_time_code_invalid>"`;
   - otherwise build `status="error"`, `error=e.detail`, `data=e.partial` and go to step 7.
4. On `DecisionError x` (no facade raises one): go to step 6 with `exception_type = "DecisionError"` and exception object `x`.
5. On `KeyboardInterrupt`: let `e = ProcessFailure("interrupted")` and apply step 3.
6. Internal defect, given `exception_type` and an optional exception object `x`. A caught `Exception x` that steps 3–5 do not handle arrives here with `exception_type = type(x).__qualname__`. Examples are a `pydantic.ValidationError` that escaped a service, a plugin exception not already wrapped by §6.3, and a `TypeError` from invalid `AssayError` construction. Let `e = InternalError("internal_error", context={"exception_type": exception_type})` and apply step 3. This cannot loop: `e` has no partial, and `internal_error` is valid for every spec, including `CLI_SPEC`. The message, arguments, traceback text, locals and `__cause__` of `x` are discarded. When `x` exists, its frame coordinates are kept for §10. The `<...>` names are synthetic: they mark defects that have no exception object.
7. Complete (shared by both functions). Validate the envelope with `context={"spec": spec}`, mark the context completed, emit exactly one §10 operation-complete record from the envelope, the context's recorded values, the elapsed time and any kept frame coordinates, then return the envelope.

Every partial-result rule is enforced here, against `spec`, rather than at exception construction (§4.3 E4). The operation-specific partial types are declared by the §8.4 "Partial on `assessment_failed`" column, and each is exercised when its spec is registered: `RegisterTaskResult` (R1-16; partial path R1-42) and `SubmitOutcomeResult` (R1-17; partial path R1-21). R1-02 does not reference those types. It tests the generic rule with probe specs (§7.6).

Public facade methods return their documented model directly on success/decision and raise a typed `AssayError` on error; they never return `OperationResult`. `OperationResult` is the surface envelope used by CLI JSON, MCP and adapter boundaries.

### 4.3 Error classes and construction

```python
class AssayError(Exception):
    category: ClassVar[Literal["usage", "runtime", "decision"]]
    codes: ClassVar[frozenset[str]]        # registry codes this class may carry; empty on abstract bases

    def __init__(
        self,
        code: "ErrorCode",
        /,
        *,
        field: str | None = None,           # must satisfy the FieldRef grammar (E2)
        context: Mapping[str, JsonValue] | None = None,
        partial: BaseModel | None = None,
        cause: "BaseException | None" = None,
        retryable: bool | None = None,      # required exactly when the registry says "cause"
    ) -> None: ...

    @property
    def code(self) -> "ErrorCode": ...
    @property
    def detail(self) -> ErrorDetail: ...    # built once in __init__ from ERROR_REGISTRY[code]
    @property
    def exit_code(self) -> ExitCode: ...    # ERROR_REGISTRY[code].exit_code
    @property
    def partial(self) -> BaseModel | None: ...
    def __str__(self) -> str: ...           # detail.message

class UsageError(AssayError): ...       # abstract; category "usage", exit 2
class RuntimeFailure(AssayError): ...   # abstract; category "runtime", exit 1
class DecisionError(AssayError): ...    # category "decision"; registry rows for exits 10/20 only; never raised by Assay

class CliUsageError(UsageError): ...
class InputError(UsageError): ...
class ValidationFailed(UsageError): ...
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

ErrorCode = Literal[...]     # exactly the §4.4 codes
WarningCode = Literal[...]   # exactly the §4.5 codes

@dataclass(frozen=True, slots=True)
class ContextFieldSpec:
    kind: Literal["int", "str", "str_list", "object_list"]
    pattern: str | None = None                  # str values and str_list items; full match
    enum: frozenset[str] | None = None          # closed value set; str values and str_list items
    max_items: int = 0                          # str_list / object_list only; >= 1 there
    item_fields: Mapping[str, "ContextFieldSpec"] | None = None   # object_list only; each item kind int or str

@dataclass(frozen=True, slots=True)
class ErrorSpec:
    code: str
    error_class: type[AssayError]
    category: Literal["usage", "runtime", "decision"]
    exit_code: ExitCode
    retryable: bool | Literal["cause"]
    safe_context: Mapping[str, ContextFieldSpec]   # keys = the §4.4 "Safe context fields"; values per §4.4 value schemas
    summary: str

@dataclass(frozen=True, slots=True)
class WarningSpec:
    code: str
    safe_context: Mapping[str, ContextFieldSpec]
    summary: str

ERROR_REGISTRY: Mapping[str, ErrorSpec]       # keys == get_args(ErrorCode)
WARNING_REGISTRY: Mapping[str, WarningSpec]   # keys == get_args(WarningCode)
```

Construction rules:

- E1 Each concrete class's `codes` is exactly the set of §4.4 rows naming it; `ERROR_REGISTRY[c].error_class is cls` for every `c in cls.codes`. Abstract bases have empty `codes` and cannot be instantiated. A `code` not in `type(self).codes` raises `TypeError` at construction; therefore `ErrorDetail.code` can never disagree with the exception class.
- E2 `context` is validated by D2 against the row's `ContextFieldSpec`s; a violation raises `TypeError`. `field` must satisfy the `FieldRef` grammar (D4), else `TypeError`. `retryable` is supplied exactly for `"cause"` rows.
- E3 `cause` sets `__cause__` for in-process debugging only; it is never serialized, rendered, or logged beyond its type name.
- E4 `partial` is accepted only by `AssessmentFailure` (every other class raises `TypeError` when it is not `None`) and must be a `BaseModel` instance. Construction does not know the operation, so it checks nothing else. Whether the partial is allowed for the operation, and whether it has the operation's result type, is decided by `to_result` step 3 against `OperationSpec` (V3, V5). By contract, a facade attaches a partial only after the earlier part of the operation committed: registration committed and a requested reassessment then failed, or intake committed and the requested assessment then failed. The partial is the operation's normal result model: for `task.register`, `RegisterTaskResult` with its successful `reassessments` and per-outcome failures; for `outcome.submit`, `SubmitOutcomeResult` with `verdict=None`. These are the only two specs with the partial flag (§8.4).
- E5 `__str__` returns `detail.message`; JSON uses `detail`. Exceptions never carry secrets, raw provider bodies, evidence, context values, request headers, or private paths, which D1/D2 make structural.

Criterion failures are data in a verdict, never exceptions. Source-content faults map to criterion results as defined by LLD-05/06. Packet-owned report and cause codes are separate namespaces and never appear as `error.code`: `EvidenceContentError.code` and LLD-05 `SafeError` codes, LLD-06 criterion reason and assessment-fault cause codes, LLD-07 judge fault causes, LLD-03 `ChainReport`/`KeyTimeline`/`SignatureReport` error codes, and LLD-09 bundle verification codes. They travel inside packet models or as `context["cause"]` of `assessment_failed`/`dependency_failure`.

Configuration-fault split (AD §6.9, §7.16, TD-29, TD-44). A defect in caller-controlled input is a usage error (exit `2`): configuration file content, plugin selection, a request, or a candidate DoD being registered. Configuration and plugin defects use the `configuration_error` family; a registration-time candidate artifact defect is `validation_failed` (LLD-02 §10). This holds whenever the defect is found before any assessment work begins. A valid configuration that meets an incompatible environment or persisted state at `Assessor` startup or explicit preflight is a runtime configuration failure (exit `1`, `RuntimeConfigurationFailure`) and fails closed. Examples are a persisted active compiled artifact that the configured backend cannot execute (`compiled_artifact_*` unsupported rows), key-file permissions, and an unavailable signer backend. A dependency or configuration fault found while assessing (judge budget exhausted, provider auth/config, credential missing, a declared source that redirects, a compiled artifact that became unsupported after startup) is `assessment_failed` (exit `1`) with the packet-owned cause, per LLD-06 §6. A fault LLD-06 does not classify as an assessment fault (store, local chain integrity, internal defect) propagates with its own code and records no `assessment.failed`.

### 4.4 Error-code registry

This table is exhaustive and LLD-01 is its sole owner; other packets reference these codes and must not introduce new ones without a revision of this table. Every row's envelope is `status:"error"` except the two decision rows. Context fields are the only allowed `context` keys (D2), each with the value schema given after the table; parenthesized values are the field's closed `enum` for that row; `cause` values come from the named packet's closed cause set.

| Code | Class | Exit | Retryable | Safe context fields | Raised by (reference) |
|---|---|---:|---|---|---|
| `cli_usage` | `CliUsageError` | 2 | no | `parameter`, `reason` (`no_such_command`, `no_such_option`, `missing_argument`, `bad_parameter`, `extra_argument`) | §8.2 Typer parse failures (`operation: "cli"`) |
| `input_unreadable` | `InputError` | 2 | no | `parameter`, `reason` (`missing`, `not_file`, `permission`, `not_utf8`) | §8.2 CLI input files; `verify` bundle/witness/keys path |
| `input_malformed` | `InputError` | 2 | no | `parameter`, `format` (`yaml`, `json`), `line`, `column` | §8.2 YAML/JSON decoding |
| `bundle_unreadable` | `InputError` | 2 | no | `reason` (`not_archive`, `manifest_missing`, `manifest_malformed`) | §8.4 `verify`, LLD-09 |
| `validation_failed` | `ValidationFailed` | 2 | no | `error_count`, `errors` (at most 20 objects with exactly `pointer`, `type`) | §8.2 request models; LLD-02 normalization/compile, including a registration-time candidate artifact defect; LLD-03 caller data |
| `context_value_missing` | `ValidationFailed` | 2 | no | `context_name` | AD §6.9, §9.2; LLD-05 §10; LLD-06 §6 |
| `snapshot_too_large` | `ValidationFailed` | 2 | no | `evidence_name`, `limit_bytes` | AD §5.3, §7.16; LLD-05 intake (snapshot and retained provenance) |
| `judge_budget_exceeded` | `ValidationFailed` | 2 | no | `budget`, `estimate`, `criterion_count`, `variants` | AD §6.1; LLD-07 registration |
| `invalid_actor` | `InvalidActor` | 2 | no | `source`, `reason` (`empty`, `missing_separator`, `extra_separator`, `unknown_kind`, `id_empty`, `id_whitespace`, `id_too_long`, `id_control_character`, `type`) | §5.1, §5.2 |
| `actor_reserved` | `InvalidActor` | 2 | no | `source` | §5.2 (AD §7.14.2, TD-38) |
| `actor_required` | `ActorRequired` | 2 | no | `operation` | §5.3 (AD §7.14.2) |
| `operation_forbidden` | `OperationForbidden` | 2 | no | `operation`, `actor_kind`, `rule` (`strict_mode`, `human_only`) | AD §7.14, §9.2 strict mode; LLD-08 §3 |
| `independence_violation` | `OperationForbidden` | 2 | no | `rule` (`author_is_assignee`, `worker_is_author`) | FR-A4; LLD-08 §3 |
| `signature_required` | `SignatureError` | 2 | no | `command` | LLD-08 §5 |
| `signature_invalid` | `SignatureError` | 2 | no | `command`, `reason` (`malformed`, `namespace`, `actor`, `body`, `workspace`, `window`, `verify_failed`) | LLD-08 §5 |
| `signature_nonce_reused` | `SignatureError` | 2 | no | `command` | LLD-08 §5 |
| `untrusted_verdict` | `TrustFailure` | 2 | no | `verdict_id`, `key_id`, `reason` (`key_unknown`, `signature_invalid`, `position_invalid`) | LLD-03 §10; LLD-09 import |
| `trusted_keys_missing` | `TrustFailure` | 2 | no | — | TD-37; LLD-09 import |
| `trusted_keys_invalid` | `TrustFailure` | 2 | no | `parameter`, `line` | LLD-03 `parse_trusted_keys`; import and `verify --trusted-keys` |
| `chain_segment_invalid` | `TrustFailure` | 2 | no | `verdict_id`, `check` | LLD-09 import `--chain-segment` |
| `not_found` | `NotFound` | 2 | no | `entity`, `id` | AD §6.9 unknown task; any unknown id |
| `idempotency_conflict` | `IdempotencyConflict` | 2 | no | `task_id`, `outcome_id`, `verdict_id` | TD-18; LLD-09 import same id with different bytes |
| `task_cancelled` | `StateConflict` | 2 | no | `task_id` | AD §6.9, §9.2; LLD-08 §8 |
| `record_verdict_exists` | `StateConflict` | 2 | no | `task_id`, `outcome_id` | AD §9.2 import refusal; LLD-09 |
| `readback_cancelled` | `StateConflict` | 2 | no | `verdict_id` | LLD-08 §9 |
| `readback_already_closed` | `StateConflict` | 2 | no | `verdict_id`, `state` | LLD-08 §9 |
| `state_conflict` | `StateConflict` | 2 | no | `conflict` (LLD-04 `conflict_code`) | LLD-04 §7; LLD-02 template-version mismatch; LLD-08 changed cancel reason |
| `facade_closed` | `StateConflict` | 2 | no | `operation` | §7.3 call after `close()` |
| `configuration_error` | `ConfigurationError` | 2 | no | `key`, `reason` | AD §7.16 load/schema; LLD-02 |
| `judge_not_configured` | `ConfigurationError` | 2 | no | `criterion_id` | AD §7.16 `judge.provider` absent at registration |
| `pack_not_found` | `ConfigurationError` | 2 | no | `pack` | LLD-02 pack/template resolution |
| `plugin_not_found` | `ConfigurationError` | 2 | no | `group`, `name` | §6.3 |
| `plugin_duplicate` | `ConfigurationError` | 2 | no | `group`, `name` | §6.3 |
| `plugin_invalid` | `ConfigurationError` | 2 | no | `group`, `name`, `reason` (`name_invalid`, `import`, `factory`, `protocol`, `name_mismatch`) | §6.3 |
| `template_author_unavailable` | `ConfigurationError` | 2 | no | `reason` | AD §9.6; LLD-09 ephemeral authorship |
| `assessment_failed` | `AssessmentFailure` | 1 | cause | `task_id`, `outcome_id`, `gate`, `criterion_id`, `cause`, `attempts`, `failed_outcomes` | AD §6.9, TD-29; LLD-06 §6 (cause owner); partial-capable (E4) |
| `dependency_failure` | `DependencyFailure` | 1 | cause | `cause`, `scheme`, `resolver` | LLD-05 intake dependency faults; LLD-08 readback resolver faults |
| `store_busy` | `StoreFailure` | 1 | yes | `busy_timeout_ms` | LLD-04 §7 |
| `store_failure` | `StoreFailure` | 1 | no | `reason` | LLD-04 |
| `integrity_failure` | `IntegrityFailure` | 1 | no | `check`, `seq` | LLD-03/04 local chain or projection verification |
| `compiled_artifact_corrupt` | `IntegrityFailure` | 1 | no | `task_id`, `dod_version`, `artifact_digest` | LLD-02 §7 |
| `compiled_artifact_digest_mismatch` | `IntegrityFailure` | 1 | no | `task_id`, `dod_version`, `artifact_digest` | LLD-02 §7 |
| `compiled_type_environment_mismatch` | `IntegrityFailure` | 1 | no | `task_id`, `dod_version`, `artifact_digest` | LLD-02 §7 |
| `compiled_contract_invalid` | `IntegrityFailure` | 1 | no | `task_id`, `dod_version` | LLD-02 §7; LLD-06 |
| `compiled_recompile_mismatch` | `IntegrityFailure` | 1 | no | `task_id`, `dod_version`, `artifact_digest`, `runner` | LLD-02 §7; LLD-06 |
| `compiled_artifact_unsupported` | `RuntimeConfigurationFailure` | 1 | no | `task_id`, `dod_version`, `artifact_digest`, `runner` | LLD-02 §7: a persisted active artifact found unsupported at `Assessor` startup or explicit reassessment preflight (fail closed, TD-29, TD-44). Never raised at registration: a registration-time candidate defect is `validation_failed` (exit 2). After startup, an assessment that meets it raises `assessment_failed` with the LLD-06 cause |
| `compiled_artifact_version_unsupported` | `RuntimeConfigurationFailure` | 1 | no | `task_id`, `dod_version`, `runner` | LLD-02 §7, same contexts as `compiled_artifact_unsupported` |
| `compiled_profile_unsupported` | `RuntimeConfigurationFailure` | 1 | no | `task_id`, `dod_version`, `runner` | LLD-02 §7, same contexts as `compiled_artifact_unsupported` |
| `key_permissions` | `RuntimeConfigurationFailure` | 1 | no | `key_id` | LLD-03 §8 |
| `signer_unavailable` | `RuntimeConfigurationFailure` | 1 | no | `backend`, `reason` | TD-15; LLD-03 (keyring locked, CI secret absent) |
| `plugin_failure` | `PluginFailure` | 1 | no | `group`, `name`, `method`, `exception_type` | §6.3 guarded plugin call outside an assessment |
| `canonicalization_failed` | `InternalError` | 1 | no | `record_type` | LLD-03 §10 internally built records |
| `activation_contract_invalid` | `InternalError` | 1 | no | `task_id`, `dod_version` | LLD-02 §7 |
| `shared_fetch_closed` | `InternalError` | 1 | no | — | LLD-05 §4 |
| `shared_fetch_scope_mismatch` | `InternalError` | 1 | no | — | LLD-06 §3 |
| `internal_error` | `InternalError` | 1 | no | `exception_type` | §4.2 step 6; §8.2 catch-all (also parse-time) |
| `interrupted` | `ProcessFailure` | 1 | yes | — | §4.2 step 5; §8.2 `KeyboardInterrupt` (also parse-time) |
| `output_failure` | `ProcessFailure` | 1 | no | `stream` (`stdout`, `stderr`) | §8.3 stdout/stderr write failure (also parse-time) |
| `decision_rejected` | `DecisionError` | 10 | no | — | §8.1 decision envelope only (`status:"decision"`, no `error`) |
| `decision_escalated` | `DecisionError` | 20 | no | — | §8.1 decision envelope only (`status:"decision"`, no `error`) |

Context value schemas (`ContextFieldSpec`, D2). A field name has the same schema in every row that lists it, narrowed by that row's parenthesized `enum`:

| Fields | Kind | Constraint |
|---|---|---|
| `attempts`, `busy_timeout_ms`, `budget`, `column`, `criterion_count`, `dod_version`, `error_count`, `estimate`, `gate`, `limit_bytes`, `line`, `seq`, `variants` | `int` | non-negative |
| `errors` | `object_list`, `max_items` 20 | `item_fields`: `pointer` (`str`, the `FieldRef` pointer form, `""` allowed for a root error), `type` (`str`, `^[a-z][a-z0-9_]{0,63}$`, the Pydantic error type) |
| `failed_outcomes` | `str_list`, `max_items` 32 | each an outcome id (≤ 256 code points) |
| `parameter` | `str` | `FieldRef` CLI option, CLI positional or named-parameter form; only a parameter the command declares, never an unrecognized token the caller typed (so `no_such_option` and `no_such_command` omit it) |
| `operation`, `command` | `str` | an `OperationName` value |
| `source` | `str` | enum: the `ActorSource` values |
| `actor_kind` | `str` | enum: the `ActorKind` values |
| `group` | `str` | enum: the eight §6.3 entry-point groups |
| `name`, `resolver` | `str` | `^[a-z][a-z0-9_.-]{0,63}$` (§6.1 name pattern) |
| `method` | `str` | `^[a-z_][a-z0-9_]{0,63}$` |
| `exception_type` | `str` | `^(<[a-z_]{1,62}>\|[A-Za-z_][A-Za-z0-9_.]{0,127})$` (a `__qualname__`, or a §4.2 synthetic name) |
| `artifact_digest` | `str` | `^[0-9a-f]{64}$` |
| `cause`, `check`, `conflict`, `reason`, `rule`, `state`, `entity`, `backend`, `path_category`, `format`, `stream` | `str` | `^[a-z][a-z0-9_]{0,63}$`, narrowed by the row's enum where one is given |
| `scheme` | `str` | `^[a-z][a-z0-9-]{0,63}$` |
| `task_id`, `outcome_id`, `verdict_id`, `key_id`, `criterion_id`, `target_id`, `id`, `context_name`, `evidence_name`, `pack`, `key`, `runner`, `record_type` | `str` | ≤ 256 code points, no `Cc` (identifiers already validated by their owning primitive before they reach an error) |

`key` is a configuration key in dotted form; `budget` is the judge token budget in tokens.

AD §9.2's listed usage cases map exactly: intake or assessment on a cancelled task → `task_cancelled`; changed manifest under the same ids → `idempotency_conflict`; missing caller-supplied context value → `context_value_missing`; strict-mode refusal → `operation_forbidden`; all exit `2`. Assessment failure (no verdict) → `assessment_failed`, exit `1`.

`DecisionError` exists only so the two decision exits have registry rows, which keeps the registry complete over all five exit codes. Nothing in Assay raises it: the CLI unwinds with `typer.Exit(result.exit_code)` (§7.6). It never serializes as `error`, and `to_result` treats an escaped instance as an internal defect (§4.2 step 4). The R1-02 probe raises one only for its `defect_decision_error` outcome, to test that path.

### 4.5 Warning-code registry

Warnings appear only in `OperationResult.warnings` (and the result models' own `warnings` fields) and never change status or exit code.

| Code | Safe context fields | Raised by |
|---|---|---|
| `separation_writable_path` | `path_category` | LLD-08 §4 |
| `separation_unverified` | `path_category` | LLD-08 §4 |
| `judge_model_unknown` | `criterion_id` | TD-13 `judge.distinct_model: warn`; LLD-07 |
| `sweep_conflict` | `target_id` | LLD-08 §7 sweep row lost a race |

## 5. Actor syntax and resolution

### 5.1 Actor model and parser

```python
ActorSource = Literal["call", "intake", "assessor", "cli_flag", "environment", "config", "mcp"]
ActorId = Annotated[str, AfterValidator(validate_actor_id)]

class Actor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: ActorKind
    id: ActorId

    @classmethod
    def parse(cls, token: str, /, *, source: ActorSource = "call") -> "Actor": ...
    def __str__(self) -> str: ...      # f"{kind}:{id}"

def validate_actor_id(value: str) -> str: ...
```

`validate_actor_id` accepts exactly: 1–256 Unicode code points; `value == value.strip()` (no leading/trailing whitespace by `str.strip()`); no `:`; no code point of Unicode category `Cc`. Inner whitespace is retained and ids are never case-normalized. It is applied to every `Actor`, including recorded ones.

`Actor.parse(token, source=...)` is the caller-facing string parser:

1. `t = token.strip()`; empty → reason `empty`.
2. `t.count(":") == 0` → `missing_separator`; `> 1` → `extra_separator`.
3. `kind, ident = t.split(":", 1)`; `kind == "assay"` exactly → `actor_reserved` (not `invalid_actor`); otherwise `kind` must equal one of `human`, `orchestrator`, `worker` exactly (no case folding or inner trimming, so `Worker:x`, `worker :x` and `ASSAY:x` fail) → otherwise `unknown_kind`.
4. `ident` validated by `validate_actor_id`: empty → `id_empty`; surrounding whitespace → `id_whitespace`; over 256 → `id_too_long`; `Cc` code point → `id_control_character`.

Failures raise `InvalidActor("invalid_actor", field=<D4 field for source>, context={"source": source, "reason": reason})` or `InvalidActor("actor_reserved", field=..., context={"source": source})`. The token itself is never echoed. The D4 field per source is: `call`/`intake`/`assessor` → `actor`; `cli_flag` → `--as`; `environment` → `env:ASSAY_ACTOR`; `config` → `config:actor`; `mcp` → `--actor`.

### 5.2 Caller-supplied actors and the internal `assay` actor

```python
def caller_actor(value: Actor | str, /, *, source: ActorSource) -> Actor: ...
```

`caller_actor` is the only conversion applied to a caller-supplied actor. A `str` goes through `Actor.parse(value, source=source)`. An `Actor` instance is accepted as is except that `kind == "assay"` raises `actor_reserved` with the same field/context. Any other type raises `InvalidActor("invalid_actor", field=<§5.1 field for source>, context={"source": source, "reason": "type"})`.

The `assay` kind is recorded only by Assay itself: bootstrap (`assay:bootstrap`, LLD-03 §8), deadline and readback sweeps (TD-38, LLD-08 §7), and other internal events. `Actor(kind="assay", ...)` construction stays legal so recorded events validate, but no caller path can select it. `caller_actor` is applied, for both string and object inputs, on every caller-supplied path: `Assessor(actor=)`, `Intake(actor=)`, every facade method's per-call `actor=`, `--as`, `ASSAY_ACTOR`, config `actor`, and the R2 MCP `--actor`. `initialize_workspace(actor=)` applies it too, and a derived Git identity is scaffolded as `human:<email>` (LLD-08 owns that rule).

### 5.3 Effective actor resolution

```python
def effective_actor(
    *,
    call: Actor | str | None,
    intake_default: Actor | None = None,
    assessor_default: Actor | None,
) -> Actor | None: ...

def require_actor(actor: Actor | None, /, *, operation: OperationName) -> Actor: ...
```

Effective actor precedence for each call:

1. explicit method `actor=` override (`caller_actor(call, source="call")` when not `None`);
2. `Intake(actor=...)` constructor default when called through `Intake`;
3. the underlying `Assessor(actor=...)` constructor default;
4. no actor.

For a direct `Assessor` call, step 2 is absent (`intake_default=None`). Constructor defaults are validated once by `caller_actor(..., source="assessor"|"intake")` inside `__init__`, so an invalid or reserved default fails construction rather than the first call. An invalid higher-precedence value is an error and never falls through to a lower one. The facade does not read `ASSAY_ACTOR` or config. Composition resolves CLI → environment → config into the constructor actor once (`--as`, then `ASSAY_ACTOR`, then config `actor`, each through `caller_actor` with its source; R1-02 implements `--as` only and R1-12 adds the other two). A lower-priority actor value is still parsed even when a higher-priority value selects the effective actor. A write with no effective actor raises `ActorRequired("actor_required", context={"operation": operation})` via `require_actor`, before any store, plugin or sweep call; actorless read operations are allowed only where the LLD-08 §3 matrix says so. When the resolved effective actor is not `None`, the facade records it with `record_actor` (§4.2 operation context) immediately after resolution, so the §10 record carries it; an actorless call records nothing. Per-call override is explicit and never mutates either facade default.

## 6. Public protocols

### 6.1 Protocol signatures

The following signatures are the public contracts. Packet-specific parameter/result models are defined by their owning packet, imported here by name, and re-exported publicly (§6.2).

```python
class CheckRunner(Protocol):
    @property
    def name(self) -> str: ...
    @property
    def version(self) -> str: ...
    @property
    def artifact_versions(self) -> tuple[Literal["assay/cel-artifact-v1"], ...]: ...
    def compile(self, source: str, environment: "AssertionTypeEnv") -> "PortableCelArtifact": ...
    def check_compatibility(
        self,
        artifact: "PortableCelArtifactEnvelope",
        *,
        task_id: "TaskId",
        dod_version: int,
    ) -> "CelCompatibility": ...
    def execute(
        self,
        artifact: "PortableCelArtifactEnvelope",
        activation: "CelActivation",
        *,
        task_id: "TaskId",
        dod_version: int,
    ) -> "CheckResult": ...

class JudgeProvider(Protocol):
    @property
    def name(self) -> str: ...
    def grade(self, request: "JudgeRequest") -> "JudgeResult": ...

class EvidenceResolver(Protocol):
    @property
    def name(self) -> str: ...                  # immutable; LLD-05 shared-fetch key field "resolver"
    @property
    def version(self) -> str: ...               # immutable; LLD-05 shared-fetch key field "resolver_version"
    @property
    def schemes(self) -> tuple[str, ...]: ...
    def matches(self, ref: "EvidenceRef", source: "SourceDecl") -> bool: ...
    def resolve(self, request: "EvidenceResolveRequest") -> "ResolvedEvidence": ...

class Extractor(Protocol):
    @property
    def media_types(self) -> tuple[str, ...]: ...
    def extract(self, request: "ExtractRequest") -> "ExtractResult": ...

class ContextResolver(Protocol):
    @property
    def name(self) -> str: ...
    def resolve(self, request: "ContextRequest") -> "ContextResult": ...

class Signer(Protocol):
    @property
    def key_id(self) -> str: ...
    def unlock(self) -> None: ...
    def public_key(self) -> bytes: ...
    def sign(self, canonical: bytes) -> bytes: ...

class StateStore(Protocol):
    def append(self, draft: "EventDraft") -> "Event": ...
    def compare_and_append(
        self,
        precondition: "AppendPrecondition",
        build: Callable[["CommitView"], "AppendBatch"],
    ) -> "AppendOutcome": ...
    def events(self, *, after_seq: int = 0) -> Iterator["Event"]: ...
    def get(self, model: type[T], key: object) -> T | None: ...
    def query(self, model: type[T], **filters: object) -> list[T]: ...
    def rebuild(self) -> "RebuildReport": ...
    def backup(self, destination: Path) -> "BackupReport": ...

class CommitView(Protocol):
    """Store-neutral read view inside one compare-and-append transaction."""
    @property
    def head(self) -> "ChainHead": ...
    def get(self, model: type[T], key: object) -> T | None: ...
    def query(self, model: type[T], **filters: object) -> list[T]: ...

class AppendPrecondition(Protocol):
    def check(self, view: CommitView) -> "PreconditionResult": ...

@dataclass(frozen=True, slots=True)
class StoreOpenRequest:
    """Argument of every StateStore factory (§6.3); built by composition from the workspace and `store.*` config."""
    workspace_root: Path        # absolute workspace root
    path: Path                  # absolute: AD §7.9/§7.16 `store.path` resolved against workspace_root (LLD-02 §8 path rules)
    busy_timeout_ms: int        # `store.busy_timeout` in milliseconds
    inline_max_bytes: int       # `store.inline_max_bytes` (TD-19)
```

Protocols are `@runtime_checkable` only where plugin discovery needs a structural smoke check. Capability validation invokes a packet-owned conformance fixture; `isinstance` is not sufficient.

`StateStore` and `CommitView` are store-neutral (AD §8, SA NFR-11): no public protocol, model or callback exposes `sqlite3`, a connection, a cursor, SQL text or a backend handle. Preconditions and build callbacks read only through `head`, `get` and `query`. The SQLite implementation's connection is private to `assay.store.sqlite` (LLD-04), so a later `StateStore` implementation satisfies the same callbacks unchanged.

`EvidenceResolver.name` matches `^[a-z][a-z0-9_.-]{0,63}$` and `version` is 1–64 printable ASCII characters; both are fixed for the instance's lifetime and identical on every read. LLD-05 §4 hashes them as `"resolver": resolver.name` and `"resolver_version": resolver.version` in `source_identity`, so a resolver whose name or version changes mid-operation would alias shared-fetch entries. `CheckRunner`, `JudgeProvider` and `ContextResolver` `name` properties follow the same pattern and immutability rule.

`CheckRunner` is an execution backend for the portable LLD-02 artifact, not the owner of an opaque compiled program. `compile` must emit that exact runner-neutral artifact; `check_compatibility` is pure and reports whether the backend can execute its schema/profile/overloads, copying its caller-supplied `task_id` and `dod_version` unchanged into `CelCompatibility`; and `execute` receives those same keyword-only identity values and validates the artifact envelope, digest and activation before evaluation. A backend may cache an internal loaded handle only by artifact digest, and the handle may contain no semantic input absent from the artifact and activation. A backend that must recompile source internally follows LLD-02's explicit compare-before-execute path; a recompiled candidate that is not byte-identical to the persisted portable artifact fails closed. `cel-expr-python` is the only built-in runner; the protocol remains open to a third-party runner exposing the same methods and artifact bytes.

### 6.2 Protocol-support type closure

Every type below crosses a protocol boundary. Every non-stdlib type is in `assay.__all__` and listed in `public_imports.txt`; the stdlib row is part of the closure but is imported from the standard library, never re-exported. The owning packet defines fields and validators; this packet fixes the form. Schema export includes one of these models only when the §7.2 closure rule reaches it from a public request, result or entity; the others are import-only.

| Types | Used by | Owner | Form | JSON model |
|---|---|---|---|---|
| `AssertionTypeEnvEnvelope`, `AssertionTypeEnv`, `PortableCelArtifactEnvelope`, `PortableCelArtifact`, `CelCompatibility`, `CelActivation`, `CheckResult` | `CheckRunner` | LLD-02 §7 | Pydantic, frozen | yes |
| `JudgeRequest`, `JudgeResult` and every nested model (including `JudgeUsage`) | `JudgeProvider` | LLD-07 §3 | Pydantic, frozen | yes |
| `EvidenceRef`, `EvidenceResolveRequest`, `ExtractRequest`, `ExtractResult`, `EvidenceContentError`, `ContextRequest`, `ContextResult` | resolvers, extractors | LLD-05 §4 | Pydantic, frozen | yes |
| `ResolvedEvidence` | `EvidenceResolver.resolve` | LLD-05 §4 (fields) | stdlib `@dataclass(frozen=True, slots=True)`; carries a caller-owned `BinaryIO` stream that the caller closes | no; never serialized, logged or stored |
| `SourceDecl`, `ContextBinding`, `ArtifactProducer`, `SafeError` | resolvers, extractors, reports | LLD-02 §5 | Pydantic, frozen | yes |
| `EventDraft`, `Event`, `EventActor` | `StateStore` | LLD-03 §4 | Pydantic, frozen | yes |
| `ChainHead`, `AppendBatch`, `AppendOutcome`, `PreconditionResult` | `StateStore` | LLD-04 §7 | Pydantic, frozen | yes |
| `CommitView`, `AppendPrecondition` | `StateStore` | LLD-01 §6.1 | `typing.Protocol` | no |
| `StoreOpenRequest` | `StateStore` factory (§6.3), `state_store_conformance` (§7.4) | LLD-01 §6.1 | stdlib `@dataclass(frozen=True, slots=True)` | no; never serialized |
| `RebuildReport`, `BackupReport` | `StateStore` | LLD-02 §5.1 | Pydantic, frozen | yes |
| `bytes`, `str`, `int`, `bool`, `object`, `type`, `pathlib.Path`, `typing.BinaryIO`, `collections.abc.Iterator`, `collections.abc.Callable` | `Signer`, `StateStore`, `ResolvedEvidence` (`BinaryIO` stream) | stdlib | stdlib | n/a; not re-exported |

LLD-05's request-scoped `SharedFetch`, `SharedFetchKey`, `SharedFetchEntry` and `OwnedContent` are not protocol-support types: no plugin method receives them, and they remain internal (§7.2).

### 6.3 Discovery, instantiation and duplicates

Third-party plugins are discovered in the eight AD §8 entry-point groups below. Entry-point names match `^[a-z][a-z0-9_.-]{0,63}$`. An entry point loads to the group's factory, which returns one plugin instance; a class whose constructor has that signature is a valid factory. Assay calls each loaded factory once per `Assessor` construction. Factories obtain credentials and plugin-specific settings themselves (environment or their own files), matching LLD-05's rule that credentials are absent from request models. The only argument Assay ever passes is the `StoreOpenRequest` of a store factory, which carries the workspace location and `store.*` configuration and no credential. Built-in implementations are constructed directly by composition from configuration and are not loaded through entry points.

| Group | Entry point loads to | Loaded by composition when | Identity |
|---|---|---|---|
| `assay.runners` | `Callable[[], CheckRunner]` | never in R1: no AD §7.16 key selects a CEL backend, so composition builds the sole built-in `cel-expr-python` runner (LLD-02 §7). A host may call the factory and pass the instance in `check_runners=`; how an explicit runner is chosen for compile and execute is LLD-02 §7's rule | `name` |
| `assay.judges` | `Callable[[], JudgeProvider]` | its name equals `judge.provider` and is not a built-in name | `name` |
| `assay.resolvers` | `Callable[[], EvidenceResolver]` | always; selected per evidence item by scheme and `matches` | `name` |
| `assay.context_resolvers` | `Callable[[], ContextResolver]` | always; selected per binding by `ContextBinding.resolver` (LLD-02 §5) | `name` |
| `assay.extractors` | `Callable[[], Extractor]` | always; selected by media type | entry-point name (no `name` property) |
| `assay.signers` | `Callable[[], Signer]` | never in R1: `signing.backend` is the closed built-in set `file`, `keyring`, `ci-secret` (AD §7.16, LLD-02 §8). A host may pass an instance as `signer=` | entry-point name (no `name` property; `key_id` names a key, not the plugin) |
| `assay.stores` | `Callable[[StoreOpenRequest], StateStore]` | never in R1: no AD §7.16 key selects a store backend, so composition builds the built-in SQLite store at `store.path`. A host may call the factory with a `StoreOpenRequest` and pass the instance as `store=` | entry-point name (no `name` property) |
| `assay.packs` | a pack resource per LLD-02 §6 step 5; data, never called or instantiated | template resolution names the pack (LLD-02 owns loading and layout) | entry-point name |

At `Assessor` construction, composition reads entry-point metadata in all eight groups without importing anything, checks names and duplicates across every group, and then loads only the entries the table marks as loaded. Entries in the "never in R1" groups are still inventoried and duplicate-checked, so a broken or shadowing distribution is reported the same way in every group. `assay.testing` (§7.4) accepts the same factory signatures, so a discovered factory is directly testable. Failures, all raised from construction before any operation and normalized by `to_result`:

| Condition | Code |
|---|---|
| `judge.provider` (or a pack reference, LLD-02) names nothing in its group or the built-ins | `plugin_not_found` (`pack_not_found` for packs) |
| Two entry points in one group share a name, a third-party name equals a built-in name, two loaded resolvers claim one scheme, two loaded context resolvers share a `name`, or two loaded extractors claim one media type | `plugin_duplicate` (no install-order precedence) |
| Entry-point name fails the pattern, import or factory raises, the returned object fails the structural check, or (for groups whose identity is `name`) the `name` property differs from the entry-point name | `plugin_invalid`, context `reason` ∈ `name_invalid`, `import`, `factory`, `protocol`, `name_mismatch` (context `name` is omitted for `name_invalid`, since the name fails its own schema) |

Explicit instances passed to `Assessor(...)` replace the discovered or built-in plugin with the same name, scheme or media type, as AD §9.1's "optional overrides for every plugin". Duplicates among explicit instances are `plugin_duplicate`.

Composition wraps every plugin method call in a guard: an `AssayError` raised by the plugin passes through unchanged, and any other exception becomes `PluginFailure("plugin_failure", context={group, name, method, exception_type})` with the original only as `__cause__`. Inside an assessment, LLD-06 §6 attributes that fault (an unclassified plugin exception is a non-retryable assessment fault). Outside one, it surfaces as `plugin_failure`, exit `1`.

### 6.4 Plugin concurrency and operation-scoped resources

Every plugin method must be safe to call concurrently from multiple threads on one instance. A plugin holds only immutable configuration and thread-safe internal state (for example a connection pool). It never stores per-operation state on the instance. Operation-scoped resources, including LLD-05's `SharedFetch`, are created by orchestration at ingress, passed explicitly in each call or request model, and closed by orchestration; they are never attached to, cached on, or reachable from a plugin instance. A plugin may serialize internally (a lock around a non-thread-safe client), but must not hold a lock across a call back into Assay. `StateStore` follows the same rule: concurrent `append`/`compare_and_append`/read calls from different threads are safe, serialization of writers is the implementation's transaction mechanism (TD-17's single writer), and no lock is held while judges, resolvers, context resolvers or runners run because those calls occur before `compare_and_append` (LLD-04 §8).

### 6.5 Plugin teardown

A plugin may implement an optional `close() -> None`; it is not part of any protocol and is detected with `callable(getattr(plugin, "close", None))`. `Assessor.close()` calls it once, in reverse construction order, for every plugin Assay created through a factory or built-in composition, and for the store and signer it created. Instances passed explicitly to `Assessor(...)` are caller-owned and never closed by Assay. A `close()` that raises is logged by exception type and does not stop the remaining closes; `Assessor.close()` itself then raises `PluginFailure("plugin_failure", context={"group": g, "name": n, "method": "close", "exception_type": t})` for the first failing close after all closes ran. For a built-in, `group` is the group it would occupy and `name` is its built-in name.

## 7. Facades

### 7.1 Signatures

```python
def initialize_workspace(
    workspace: str | Path,
    request: "InitializeWorkspaceRequest",
    *,
    actor: Actor | str | None = None,
) -> "InitializeWorkspaceResult": ...

def export_schemas(request: "SchemaExportRequest") -> "SchemaExportResult": ...

class Assessor:
    def __init__(
        self,
        workspace: str | Path,
        *,
        actor: Actor | str | None = None,
        config_overrides: Mapping[str, JsonValue] | None = None,
        store: StateStore | None = None,
        signer: Signer | None = None,
        check_runners: Iterable[CheckRunner] = (),
        judges: Iterable[JudgeProvider] = (),
        evidence_resolvers: Iterable[EvidenceResolver] = (),
        context_resolvers: Iterable[ContextResolver] = (),
        extractors: Iterable[Extractor] = (),
    ) -> None: ...

    def close(self) -> None: ...
    def __enter__(self) -> Self: ...
    def __exit__(self, *exc_info: object) -> None: ...   # calls close(); never suppresses

    def register_task(self, request: "RegisterTaskRequest", *, actor: Actor | str | None = None) -> "RegisterTaskResult": ...
    def cancel_task(self, request: "CancelTaskRequest", *, actor: Actor | str | None = None) -> "CancelTaskResult": ...
    def submit_outcome(self, request: "SubmitOutcomeRequest", *, actor: Actor | str | None = None) -> "SubmitOutcomeResult": ...
    def assess(self, request: "AssessRequest", *, actor: Actor | str | None = None) -> "AssessResult": ...
    def get_verdict(self, request: "GetVerdictRequest", *, actor: Actor | str | None = None) -> "GetVerdictResult": ...
    def import_verdict(self, request: "ImportVerdictRequest", *, actor: Actor | str | None = None) -> "ImportVerdictResult": ...
    def resolve(self, request: "ResolveRequest", *, actor: Actor | str | None = None) -> "ResolveResult": ...
    def list_escalations(self, query: "EscalationQuery", *, actor: Actor | str | None = None) -> "EscalationListResult": ...
    def signal(self, request: "SignalRequest", *, actor: Actor | str | None = None) -> "SignalResult": ...
    def review_audit(self, request: "AuditReviewRequest", *, actor: Actor | str | None = None) -> "AuditReview": ...
    def list_audits(self, query: "AuditQuery", *, actor: Actor | str | None = None) -> "AuditListResult": ...
    def acknowledge_followup(self, request: "FollowupAckRequest", *, actor: Actor | str | None = None) -> "Followup": ...
    def rank(self, query: "RankQuery", *, actor: Actor | str | None = None) -> "RankResult": ...
    def scorecard(self, query: "ScorecardQuery", *, actor: Actor | str | None = None) -> "ScorecardShowResult": ...
    def report_checker(self, query: "CheckerReportQuery", *, actor: Actor | str | None = None) -> "CheckerReport": ...
    def report_layer_mix(self, query: "LayerMixQuery", *, actor: Actor | str | None = None) -> "LayerMixReport": ...
    def add_calibration(self, request: "CalibrationAddRequest", *, actor: Actor | str | None = None) -> "CalibrationExample": ...
    def run_calibration(self, request: "CalibrationRunRequest", *, actor: Actor | str | None = None) -> "CalibrationRunReport": ...
    def export(self, request: "ExportRequest", *, actor: Actor | str | None = None) -> "ExportResult": ...
    def rotate_key(self, request: "RotateKeyRequest", *, actor: Actor | str | None = None) -> "RotateKeyResult": ...
    def rebuild(self, *, actor: Actor | str | None = None) -> "RebuildReport": ...
    def backup(self, request: "BackupRequest", *, actor: Actor | str | None = None) -> "BackupReport": ...

class Intake:
    def __init__(self, assessor: Assessor, *, actor: Actor | str | None = None) -> None: ...
    def submit_outcome(self, request: "SubmitOutcomeRequest", *, actor: Actor | str | None = None) -> "SubmitOutcomeResult": ...
    def get_verdict(self, request: "GetVerdictRequest", *, actor: Actor | str | None = None) -> "GetVerdictResult": ...

class AuditApi(Protocol):
    def verify(self, request: "VerifyRequest") -> "VerifyReport": ...

audit: AuditApi
```

### 7.2 Facade rules and public model surface

`Intake` is a restricted convenience, not a security boundary. `assay.audit.verify(request: VerifyRequest) -> VerifyReport` is a store/config-independent public operation; it returns `VerifyReport` for any readable, parsed bundle whether or not verification passes, and raises only for unreadable input (`input_unreadable`, `bundle_unreadable`, `trusted_keys_invalid`) or an internal verifier failure; the CLI maps these to exits 0/10/2/1 (§8.1). `initialize_workspace` is the only write operation allowed without an existing workspace; if `actor` is absent it may derive and write the local Git identity as the scaffolded config actor, but no other operation derives identity. `export_schemas` is pure with respect to workspace state and requires no actor.

The public model surface comprises every request/result named in §7–8 and every recorded entity or nested value reachable from those models in LLD-02 §5; this explicitly includes `ReadbackSourceDecl`, `ReadbackEvidenceItem`, `ReadbackEvidenceManifest`, `SignalResult.readback_manifest`, and LLD-03's `ChainReport`, `SignatureReport`, `KeyTimeline`, and `TrustedKeySet` nested by `VerifyReport`. Schema export must emit each of those concrete models, and `assay.__init__.__all__` must re-export them with the facades, protocols, every §6.2 protocol-support type, the §4 common types (`JsonScalar`, `JsonValue`, `ActorKind`, `CallerActorKind`, `Decision`, `Status`, `ExitCode`, `OperationId`, `OperationName`, `OperationSpec`, `no_decision`, `PARSE_TIME_CODES`, `CLI_SPEC`, `OPERATIONS`, `FieldRef`, `ErrorDetail`, `OperationContext`, `OperationResult`, `to_result`, `error_result`), the §5 actor API (`Actor`, `ActorSource`, `caller_actor`, `effective_actor`, `require_actor`), and every §4.3 exception class plus `ErrorCode`, `WarningCode`, `ContextFieldSpec`, `ErrorSpec`, `WarningSpec`, `ERROR_REGISTRY` and `WARNING_REGISTRY`. The `assay._internal.oplog` recorders (§4.2) are internal. Input-normalization/compiler helpers in LLD-02 §6–7 and LLD-05's request-local `SharedFetch` runtime resource remain internal unless they are themselves a field type of a public model; `SharedFetch` is explicitly excluded from schema/model dumps. The `public_imports.txt` fixture is generated from this rule and compared to both `__all__` and exported schema names, so a reachable nested type cannot be omitted silently. `OperationResult` and `ErrorDetail` are schema-exported (they are the MCP/adapter envelope); `ErrorCode` and `WarningCode` appear in that schema as string enums.

### 7.3 Concurrency and lifecycle

- `Assessor` and `Intake` instances are safe for concurrent method calls from multiple threads. A call takes no facade-level lock. Each call obtains its own store transaction through `StateStore` (§6.4), and the only serialization point is `compare_and_append` (TD-17). Construction, `close()` and attribute mutation are not concurrent-safe and must not overlap calls.
- Multiple processes may open `Assessor` instances on one workspace concurrently. Correctness comes from compare-and-append preconditions: one verdict per outcome, one import or local record, idempotent replays (LLD-04 §7–8). A writer that cannot acquire the store within `store.busy_timeout` raises `store_busy` (exit `1`, retryable).
- No facade call holds a store lock while a judge, resolver, context resolver, runner, signer unlock or prompt runs (TD-17, LLD-04 §8).
- Operation-scoped resources are created per call at ingress and closed in that call's `finally` block. Examples are LLD-05 `SharedFetch` for `assess` and `outcome submit --assess`, and per-call clocks and sweep snapshots. They are never stored on `Assessor`, `Intake` or a plugin.
- `Assessor.close()` is idempotent, waits for no in-flight call (callers must join their own threads first), closes what Assay created (§6.5), and makes every later method call raise `facade_closed`. `Intake` owns nothing and has no `close()`; it fails with `facade_closed` once its `Assessor` is closed. `initialize_workspace`, `export_schemas` and `assay.audit.verify` are stateless functions with nothing to close.

### 7.4 `assay.testing` export surface

`assay.testing` is the reusable conformance API (TD-03). Its exports are fixed here; their behavior and case corpus land in R1-29. It imports no pytest or other test-runner package, so it can be used under any runner.

```python
ProtocolName = Literal["CheckRunner", "JudgeProvider", "EvidenceResolver", "Extractor",
                       "ContextResolver", "Signer", "StateStore"]
PluginName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]   # §6.3 entry-point name

class ConformanceCase(BaseModel):
    case_id: str
    protocol: ProtocolName
    passed: bool
    failure: ErrorDetail | None = None        # code/message only; never plugin output

class ConformanceReport(BaseModel):
    protocol: ProtocolName
    plugin_name: PluginName                   # the `name` argument, never read from the plugin
    cases: tuple[ConformanceCase, ...]
    passed: bool                              # all(c.passed for c in cases)

def check_runner_conformance(factory: Callable[[], CheckRunner], /, *, name: PluginName) -> ConformanceReport: ...
def judge_provider_conformance(factory: Callable[[], JudgeProvider], /, *, name: PluginName) -> ConformanceReport: ...
def evidence_resolver_conformance(factory: Callable[[], EvidenceResolver], /, *, name: PluginName, workspace_root: Path) -> ConformanceReport: ...
def extractor_conformance(factory: Callable[[], Extractor], /, *, name: PluginName) -> ConformanceReport: ...
def context_resolver_conformance(factory: Callable[[], ContextResolver], /, *, name: PluginName) -> ConformanceReport: ...
def signer_conformance(factory: Callable[[], Signer], /, *, name: PluginName) -> ConformanceReport: ...
def state_store_conformance(factory: Callable[[StoreOpenRequest], StateStore], /, *, name: PluginName, tmp_dir: Path) -> ConformanceReport: ...
def assert_conformant(report: ConformanceReport, /) -> None: ...   # raises AssertionError listing failed case ids

__all__ = [
    "ProtocolName", "PluginName", "ConformanceCase", "ConformanceReport", "assert_conformant",
    "check_runner_conformance", "judge_provider_conformance", "evidence_resolver_conformance",
    "extractor_conformance", "context_resolver_conformance", "signer_conformance",
    "state_store_conformance",
]
```

Each factory parameter has exactly the §6.3 factory signature of its group, so the object an entry point loads can be passed unchanged. The conformance subject is always the explicit `name`: the entry-point name for a third-party plugin, or the built-in name. For the four protocols whose §6.3 identity is `name` (`CheckRunner`, `JudgeProvider`, `EvidenceResolver`, `ContextResolver`), the shared case `name_matches` asserts `plugin.name == name`. `Extractor`, `Signer` and `StateStore` have no name property and skip that case. `state_store_conformance` builds a fresh `StoreOpenRequest` per case under `tmp_dir` (`workspace_root = tmp_dir/<case_id>`, `path = workspace_root/.assay/assay.db`, `busy_timeout_ms = 5000`, `inline_max_bytes = 1048576`) and calls the factory with it.

Every suite includes the shared cases `structural` (all protocol members present), `name_stable` (each `name`/`version`/`schemes`/`media_types`/`key_id` property the protocol has returns an equal value on repeated reads, before and after a method call, and matches §6.1 patterns), `concurrent_calls` (the §6.4 rule, exercised with at least 8 threads), and `no_internal_imports` (the plugin's module tree imports nothing under `assay._internal` or a built-in implementation module), plus `name_matches` where it applies. The CEL runner portable-artifact cases of §11 are `check_runner_conformance` cases. `assay.testing` is itself public, imports only `assay` public names, and is excluded from the `assay.__all__` closure (it is imported as `assay.testing`).

### 7.5 API availability by task

A facade method, function, protocol or command exists only from the task that implements it; nothing is stubbed early (no placeholder raising `NotImplementedError`). Keyword-only constructor parameters of `Assessor` are added with their protocol's task, which is additive. Each task updates `public_imports.txt` and the shipped command inventory in the same commit.

| After task | Public library additions | Shipped CLI additions |
|---|---|---|
| R1-01 (done) | `assay.__version__` | `assay --help`, `assay --version` |
| R1-02 | §4 types, `FieldRef`, envelope, `OperationContext`, `to_result`, `error_result`, `OperationId`, `OperationSpec`, `no_decision`, `PARSE_TIME_CODES`, `CLI_SPEC`, `OPERATIONS` containing only `CLI_SPEC` (every other §8.4 entry is registered by the task that ships its command), exceptions, `ContextFieldSpec` and registries; §5 actor API; `assay._internal.oplog`; `assay.cli` `AssayApp`, `create_app`, `run`, the shared command decorator | none (`--json`/`--as` exist only on commands; the probe is test-only, §7.6) |
| R1-04 | `CheckRunner` and its §6.2 types | none |
| R1-10 | `export_schemas` | none |
| R1-11 | `initialize_workspace` | `assay init` (contract-only) |
| R1-12 | `Assessor.__init__(workspace, actor=, config_overrides=)`, `close`, context manager; CLI composition of `ASSAY_ACTOR` and config `actor` | none |
| R1-13 / R1-14 | `Signer`, `StateStore`, `CommitView`, `AppendPrecondition`, `StoreOpenRequest` and their §6.2 types; `signer=`, `store=` | none |
| R1-15 / R1-18 | `EvidenceResolver`, `Extractor`, `ContextResolver` and §6.2 types | none |
| R1-16 | `Assessor.register_task` (no `reassess`, no `sample_evidence_dir`); `OPERATIONS[OperationId.TASK_REGISTER]` with the partial flag | `assay task register <task.yaml> [--task-id]` |
| R1-17 | `Assessor.submit_outcome`, `Intake` with `submit_outcome`; `OPERATIONS[OperationId.OUTCOME_SUBMIT]` with the partial flag | `assay outcome submit <outcome.yaml>` |
| R1-21 | `Assessor.assess`; `SubmitOutcomeRequest.assess=True` path | `assay assess`, `outcome submit --assess` |
| R1-22 | `Assessor.rank` (minimal) | `assay scorecard rank` |
| R1-23 | `Assessor.export` (full), `assay.audit.verify` (bundle-only or `trusted_keys` in the request) | `assay export [--out]`, `assay verify <bundle>` |
| R1-29 | plugin discovery (§6.3), `assay.testing` (§7.4) | none |
| R1-33 / R1-42 | `register_task` `sample_evidence_dir` / `reassess` | `task register --sample-evidence` / `--reassess` |
| R1-46 | `cancel_task`, `get_verdict` (both facades), `import_verdict`, `resolve`, `list_escalations`, `acknowledge_followup`, `rebuild` | `task cancel`, `verdict show`, `verdict import`, `resolve`, `escalation list`, `followup ack`, `rebuild`, `schema export` |
| R1-56 | `rotate_key`, `signal`, `list_audits`, `review_audit`, `scorecard`, `report_checker`, `report_layer_mix`, `add_calibration`, `run_calibration`, `backup`; `export` `since_seq`; `verify` `against` | `key rotate`, `signal`, `audit list`, `audit review`, `scorecard show`, `report checker`, `report layer-mix`, `calibrate add`, `calibrate run`, `backup`, `export --since`, `verify --against`, `verify --trusted-keys` |

Every task that adds a command also registers its `OPERATIONS` entry (§8.4) in the same commit; a library function that ships before its command (for example `export_schemas` in R1-10) has no envelope until then. After R1-56 the library surface equals §7.1, `OPERATIONS` has one entry per `OperationId` member, and the command inventory equals §8.4 and AD §9.2 exactly.

### 7.6 R1-02 skeleton (test-only)

R1-02 ships no operation. It ships the conventions (§4–5), the CLI runtime (§8), and an `assay.cli` restructure that keeps R1-01's console script `assay = "assay.cli:app"` unchanged:

```python
# assay/cli/__init__.py
class AssayApp(typer.Typer):
    def __call__(self, *args: object, **kwargs: object) -> NoReturn: ...   # raise SystemExit(run(sys.argv[1:], app=self))

def create_app() -> AssayApp: ...     # fresh app: name, help, no_args_is_help, eager --version; no commands in R1-02
def run(argv: Sequence[str], /, *, app: typer.Typer | None = None) -> int: ...   # §8.2 boundary; returns the exit code
app: AssayApp = create_app()          # the only object the console script loads

# assay/cli/_runtime.py
def operation_command(spec: OperationSpec[R]) -> Callable[[Callable[..., Callable[[Actor | None], R]]], Callable[..., None]]: ...
def read_input(parameter: str, path: Path, /) -> str: ...                          # input_unreadable; parameter is a FieldRef CLI form
def decode_input(parameter: str, text: str, /, *, format: Literal["yaml", "json"]) -> JsonValue: ...   # input_malformed
```

`operation_command` adds `--json` and `--as KIND:ID` to the decorated command. The command callback it installs builds `call` and runs `result = to_result(spec, call, context=OperationContext())`, renders the result (§8.3), and raises `typer.Exit(result.exit_code)`. `call` does three things in order:

1. Request building, under the request-building guard. It resolves `--as` through `caller_actor(value, source="cli_flag")` (`None` when absent), then calls the decorated function with the parsed CLI parameters. The decorated function reads named inputs with `read_input`/`decode_input`, which raise `InputError` (`input_unreadable`, `input_malformed`) directly, and constructs the request model. It returns a callable that takes the resolved CLI actor. The guard converts a `pydantic.ValidationError` into `ValidationFailed("validation_failed")` with the §8.2 pointer rules, and lets every `AssayError` through unchanged.
2. Invocation, outside the guard. It calls the returned callable with the resolved actor. That callable constructs the facade (composition, R1-12 onward) and invokes exactly one public method. A `pydantic.ValidationError` from here is not a request defect, so it reaches `to_result` step 6 as `internal_error`.
3. Return of the method's result.

Request building therefore runs inside `to_result`. Its failures are normalized, logged and rendered exactly like facade failures, with `operation` equal to the command's `spec.id`, not `cli`.

The skeleton library call and command are test code, so they are never in the shipped inventory:

- `tests/support/probe.py` defines:
  - `InjectableErrorCode`: every `ErrorCode` except `decision_rejected` and `decision_escalated`. It is enforced by a `ProbeRequest` field validator, because a `Literal` cannot subtract.
  - `ProbeRequest(outcome: Literal["ok","accepted","rejected","escalated","crash","interrupt","defect_decision_error"] | InjectableErrorCode, note: str = "", write: bool = True, partial: bool = False)`.
  - `ProbeResult(outcome: str, actor: Actor | None, note: str)`.
  - `ProbeFacade(*, actor: Actor | str | None = None)` with `probe(request, *, actor=None) -> ProbeResult`, and `ProbeIntake(facade, *, actor=None)` with the same method.
  - `PROBE_SPEC = OperationSpec(id="test.probe", result_type=ProbeResult, decision=lambda r: r.outcome if r.outcome in ("accepted","rejected","escalated") else None)`, and `PROBE_PARTIAL_SPEC`, identical except `id="test.probe_partial"` and `partial_on_assessment_failure=True`.

  `ProbeFacade`/`ProbeIntake` apply the §5 rules exactly as `Assessor`/`Intake` will, including `record_actor` whenever an effective actor resolves and `require_actor` when `write` is true. Outcomes:
  - `ok`, `accepted`, `rejected` and `escalated` return a `ProbeResult`. The decision outcomes therefore reach the decision envelope through `PROBE_SPEC.decision` (`decision`/`rejected`/10 and `decision`/`escalated`/20), never through an exception.
  - An injectable error code raises `ERROR_REGISTRY[code].error_class(code, ...)` with registry-valid context. With `partial=True` and code `assessment_failed`, the error carries `partial=ProbeResult(...)`.
  - `crash` raises `RuntimeError(note)`; `interrupt` raises `KeyboardInterrupt`; `defect_decision_error` raises `DecisionError("decision_rejected")`, the escaped-decision defect that `to_result` step 4 turns into `internal_error`.
- `tests/support/probe_cli.py` builds `app = create_app()`, registers `probe` with `@operation_command(PROBE_SPEC)`, and, when executed as a script, exits with `run(sys.argv[1:], app=app)`. Integration tests run it as a subprocess.
- The library call `ProbeFacade().probe(request)` and the command `probe_cli.py probe ... --json` must yield the same `ProbeResult`: the envelope's `data` equals `ProbeResult.model_dump(mode="json")` and its exit code equals `to_result(PROBE_SPEC, ...)`.exit_code.

Exclusion is checked twice: R1-02's `test_shipped_app_has_no_commands` asserts `assay.cli.app` has no registered commands and no `test.*` operation; R1-56's inventory diff walks `assay.cli.app` (never a test app) and fails on any `test.*` `OperationName`.

## 8. CLI and JSON mapping

Every command accepts `--json` and `--as KIND:ID`, added uniformly by `operation_command` (§7.6) and accepted anywhere after the command path. They are not root options, so `assay --json verify x` is a parse error (still rendered as JSON per §8.2). The CLI constructs requests, invokes exactly one public method through `to_result`, renders, and exits with `OperationResult.exit_code`. Command bodies catch nothing. The normalization points are as follows:

- `run` maps Typer parse failures, and any exception raised before a command callback starts, to an exception object and passes it to `error_result(CLI_SPEC, ...)`.
- `operation_command`'s request-building guard maps request-model `pydantic.ValidationError` to `validation_failed`. Input reading and decoding raise `InputError` directly (§7.6).
- `to_result` (§4.2) wraps everything from request building onward, including facade construction.

Every envelope and every operation-complete record therefore comes from `to_result` or `error_result`. No CLI command reclassifies an error.

### 8.1 Outcome-to-exit mapping

These are the only five exit codes (AD §9.2, TD-02). The registry (§4.4) fixes each code's exit.

| Library outcome | JSON `status` | `decision` | Exit |
|---|---|---|---:|
| Success without decision (§8.4 path returns `None`) | `ok` | absent | 0 |
| Decision `accepted` (verdict, or `verify` passed) | `decision` | `accepted` | 0 |
| Decision `rejected` (record or reassessment verdict, `verify` failed, or `task register --reassess` aggregate) | `decision` | `rejected` | 10 |
| Decision `escalated` (record verdict; reassessment verdict, which opens no escalation event; or `task register --reassess` aggregate) | `decision` | `escalated` | 20 |
| `UsageError` subclass (every `exit 2` registry row, including `cli_usage`) | `error` | absent | 2 |
| `RuntimeFailure` subclass (every `exit 1` registry row, including `assessment_failed` and the runtime `PARSE_TIME_CODES`) | `error` | absent | 1 |
| `assessment_failed` after a committed prefix (`outcome submit --assess`, `task register --reassess`) | `error` with partial `data` | absent | 1 |

`assay verify` rows: a readable, parsed bundle that passes is `decision`/`accepted`/0; one that fails any check (`VerifyReport.valid == false`, including unsafe tar members, tamper, truncation, bad signatures or a `--against` mismatch) is `decision`/`rejected`/10 with the full report in `data`; a malformed invocation or unreadable input (`cli_usage`, `input_unreadable`, `bundle_unreadable`, `trusted_keys_invalid`) is exit 2; an internal verifier failure (`internal_error` or another runtime code) is exit 1.

Reassessment rows. AD §9.2 says the exit code carries the decision. AD §6.5 and TD-31 say a reassessment opens no escalation event and reports human-needed criteria `open`, but they do not exempt its exit code. So `assay assess --dod-version N` (and `verdict show` of a reassessment verdict) exits with the verdict's decision like any verdict: an `escalated` reassessment is `decision`/`escalated`/20, with no escalation event created.

`assay task register --reassess` rows: a registration failure follows the registry with no reassessment run. Otherwise the per-outcome reassessment results are aggregated worst-first with precedence **1 > 10 > 20 > 0**:

- If any reassessment hit an assessment failure (no verdict), the facade raises `assessment_failed` carrying the committed `RegisterTaskResult` as partial data (successful verdicts plus per-outcome failures, with `context.failed_outcomes` listing their outcome ids in reassessment order): exit 1. The error's `cause` and `retryable` are those of the first failed outcome, and each per-outcome cause is in the partial's `reassessment_failures`.
- Otherwise, if any reassessment verdict is `rejected`: `decision`/`rejected`/10.
- Otherwise, if any is `escalated`: `decision`/`escalated`/20.
- Otherwise (all accepted, or no eligible outcome): `ok`/0.

Exit 1 comes first because an aggregate with a missing verdict is incomplete, and reporting any decision would hide the retry signal; this is the same reason `assay assess` reports an assessment failure as exit 1 with no decision. A definitive rejection under the newer bar outranks an undetermined (escalated) reading, and both outrank acceptance. Every per-outcome result is in `data` in every case.

JSON is UTF-8, one compact object plus `\n`, produced by `json.dumps(obj, ensure_ascii=False, separators=(",", ":"))` where `obj = result.model_dump(mode="json", by_alias=True)` with only the top-level `data`, `decision` and `error` members omitted when `None`. `data` is dumped exactly as the result model's own `mode="json", by_alias=True` dump, so nested nulls are preserved and a printed signed verdict round-trips byte-for-byte into `verdict import` and `verify --against`. List order is preserved and `warnings` is always present.

### 8.2 Boundary normalization

`run(argv, app=...)` invokes the Typer app with `standalone_mode=False`, so `Exit(n)` returns `n` and usage exceptions propagate to `run`. Rows are split by phase:

- Parse time (before a command callback starts): the Typer usage row, plus `KeyboardInterrupt` and any other `Exception` raised in that phase. `run` passes the exception, or the `CliUsageError` it maps a Typer exception to, to `error_result(CLI_SPEC, exc, context=OperationContext())`. The envelope has `operation: "cli"` and one of `PARSE_TIME_CODES` (V6). Detection of `--json` for parse-time failures is a pre-scan: `--json` is in effect when a literal `--json` token occurs in `argv` before any `--` terminator.
- Command time: the `--as`, input, decoding and validation rows occur during request building inside `to_result` (§7.6), and the remaining rows occur during facade construction and invocation. All of them produce envelopes with `operation` equal to the command's `spec.id`.

| Boundary condition | Normalized to | Exit |
|---|---|---:|
| `--help` on any command, `--version` (Typer `Exit(0)`) | plain help/version text on stdout, no envelope (R1-01 behavior) | 0 |
| bare `assay` (Typer `NoArgsIsHelpError`) | help on stdout, no envelope (R1-01 behavior); a usage outcome | 2 |
| any other Typer/Click usage exception (`typer.exceptions.TyperException` with `exit_code == 2`: unknown command or option, missing or extra argument, bad option value) | `cli_usage` (`operation: "cli"`); `context.reason` ∈ `no_such_command`, `no_such_option`, `missing_argument`, `bad_parameter`, `extra_argument`; `context.parameter` (and `field`) only for `missing_argument`, `bad_parameter` and `extra_argument`, set to the declared parameter in `FieldRef` CLI form. An unrecognized token the caller typed is never echoed | 2 |
| `--as` / `ASSAY_ACTOR` / config `actor` fails §5.1 or names `assay` | `invalid_actor` / `actor_reserved` with the §5.1 field | 2 |
| named input file missing, a directory, unreadable, or not UTF-8 | `input_unreadable` with `context.parameter` and `field` (the declared parameter in `FieldRef` CLI form, never the path) | 2 |
| YAML/JSON decoding of a named input fails (safe loader only) | `input_malformed` with `parameter`, `format`, `line`, `column`; no content excerpt | 2 |
| `pydantic.ValidationError` while the command builds its request model | `validation_failed`. Each Pydantic error becomes `{pointer, type}`, with `pointer` built from its `loc` by the §4.2 `FieldRef` rules (`""` for a root or model-level error) and `type` its error type. `field` is the first error's pointer; `context.error_count` is the total; `context.errors` lists the first 20. Pydantic `msg`, `input`, `ctx` and `url` are dropped | 2 |
| `AssayError` from composition or the facade | that error (via `to_result`) | registry |
| unexpected plugin exception | `plugin_failure` (§6.3), or LLD-06 attribution inside an assessment | 1 |
| any other `Exception` | `internal_error` with `exception_type` only | 1 |
| `KeyboardInterrupt` | `interrupted` (retryable; writes are atomic) | 1 |
| write to stdout/stderr fails (`BrokenPipeError`, `OSError`) | `output_failure`, built by `error_result` with the same spec as the envelope being written (`CLI_SPEC` for a parse-time envelope) and a fresh context; rendered as a best-effort single line in the same mode to the other stream; no retry | 1 |

The catch-all envelope is sanitized: it contains the registry summary, `code`, `retryable` and `exception_type`, and never a traceback, exception message, arguments, local values, `__cause__` text, file paths, or any request, evidence, context, credential or environment value (SA NFR-7). The same applies to human-mode stderr.

### 8.3 Output streams

| Mode | stdout | stderr |
|---|---|---|
| human, `ok`/`decision` | rendered result | warning lines `warning[<code>]: <summary>` only |
| human, `error` | nothing | `error[<code>]: <summary>`, then `field: <field>` and `<key>=<value>` context lines when present |
| `--json`, any status (including parse-time failures) | exactly one envelope line | empty, except an `output_failure` line when stdout itself failed |
| `--help`, `--version`, bare `assay` | Typer text | empty |

Structured logs (§10) are not written to stdout or stderr by default. The CLI installs no log handler, so the stream rules above hold. Any CLI log sink that R1-54 adds is opt-in and never writes to stdout.

### 8.4 Complete command, operation and decision-path matrix

This matrix is exhaustive for AD §9.2. Together with `CLI_SPEC` (§4.1), it is the content of `OPERATIONS` after R1-56; each row is registered by its §7.5 task. “Eligible” means the LLD-08 sweep predicate is evaluated; it does not mean a sweep always writes. Every row also uses the registry mappings. Decision paths are pure functions over the result model:

- `none(r) = None` (`no_decision`, §4.1).
- `verdict(v) = v.decision` for every verdict kind, record or reassessment. A reassessment opens no escalation event (AD §6.5, TD-31; LLD-06 §7), but its decision still sets the exit code (§8.1).
- `reassess_aggregate(r) = "rejected" if any(v.decision == "rejected" for v in r.reassessments) else "escalated" if any(v.decision == "escalated" for v in r.reassessments) else None`. Assessment failures never reach it, because they raise (§8.1).
- `verify(r) = "accepted" if r.valid else "rejected"`.

| CLI command | `OperationId` | Public call | Request | Success/result type | Decision path | Partial on `assessment_failed` | Operation class | Pre-call sweep |
|---|---|---|---|---|---|---|---|---|
| `assay init` | `init` | `initialize_workspace(workspace, request, actor=)` | `InitializeWorkspaceRequest` | `InitializeWorkspaceResult` | `none` | no | bootstrap write | no |
| `assay task register` | `task.register` | `Assessor.register_task` | `RegisterTaskRequest` | `RegisterTaskResult` | `reassess_aggregate` | yes | owner write | eligible |
| `assay task cancel` | `task.cancel` | `Assessor.cancel_task` | `CancelTaskRequest` | `CancelTaskResult` | `none` | no | owner write | eligible |
| `assay outcome submit` | `outcome.submit` | `Assessor.submit_outcome` / `Intake.submit_outcome` | `SubmitOutcomeRequest` | `SubmitOutcomeResult` | `verdict(r.verdict)` if present, else `none` | yes | intake | human/orchestrator only |
| `assay assess` | `assess` | `Assessor.assess` | `AssessRequest` | `AssessResult` | `verdict(r.verdict)` | no | owner write | eligible |
| `assay verdict show` | `verdict.show` | `Assessor.get_verdict` / `Intake.get_verdict` | `GetVerdictRequest` | `GetVerdictResult` | `verdict(r.verdict)` | no | read eligible | human/orchestrator only |
| `assay verdict import` | `verdict.import` | `Assessor.import_verdict` | `ImportVerdictRequest` | `ImportVerdictResult` | `verdict(r.verdict)` | no | owner write | eligible |
| `assay key rotate` | `key.rotate` | `Assessor.rotate_key` | `RotateKeyRequest` | `RotateKeyResult` | `none` | no | owner write | eligible |
| `assay resolve` | `resolve` | `Assessor.resolve` | `ResolveRequest` | `ResolveResult` | `verdict(r.verdict)` | no | human only | eligible |
| `assay escalation list` | `escalation.list` | `Assessor.list_escalations` | `EscalationQuery` | `EscalationListResult` | `none` | no | read eligible | human/orchestrator only |
| `assay signal` | `signal` | `Assessor.signal` | `SignalRequest` | `SignalResult` | `none` | no | owner write | eligible |
| `assay audit list` | `audit.list` | `Assessor.list_audits` | `AuditQuery` | `AuditListResult` | `none` | no | read eligible | human/orchestrator only |
| `assay audit review` | `audit.review` | `Assessor.review_audit` | `AuditReviewRequest` | `AuditReview` | `none` | no | human only | eligible |
| `assay followup ack` | `followup.ack` | `Assessor.acknowledge_followup` | `FollowupAckRequest` | `Followup` | `none` | no | owner write | eligible |
| `assay scorecard rank` | `scorecard.rank` | `Assessor.rank` | `RankQuery` | `RankResult` | `none` | no | read eligible | human/orchestrator only |
| `assay scorecard show` | `scorecard.show` | `Assessor.scorecard` | `ScorecardQuery` | `ScorecardShowResult` | `none` | no | read eligible | human/orchestrator only |
| `assay report checker` | `report.checker` | `Assessor.report_checker` | `CheckerReportQuery` | `CheckerReport` | `none` | no | read eligible | human/orchestrator only |
| `assay report layer-mix` | `report.layer_mix` | `Assessor.report_layer_mix` | `LayerMixQuery` | `LayerMixReport` | `none` | no | read eligible | human/orchestrator only |
| `assay calibrate add` | `calibrate.add` | `Assessor.add_calibration` | `CalibrationAddRequest` | `CalibrationExample` | `none` | no | owner write | eligible |
| `assay calibrate run` | `calibrate.run` | `Assessor.run_calibration` | `CalibrationRunRequest` | `CalibrationRunReport` | `none` | no | owner write | eligible |
| `assay export` | `export` | `Assessor.export` | `ExportRequest` | `ExportResult` | `none` | no | read passive | no |
| `assay verify` | `verify` | `assay.audit.verify` | `VerifyRequest` | `VerifyReport` | `verify` | no | read passive/offline | no |
| `assay backup` | `backup` | `Assessor.backup` | `BackupRequest` | `BackupReport` | `none` | no | read passive | no |
| `assay rebuild` | `rebuild` | `Assessor.rebuild` | no request | `RebuildReport` | `none` | no | owner write | eligible |
| `assay schema export` | `schema.export` | `export_schemas` | `SchemaExportRequest` | `SchemaExportResult` | `none` | no | read passive/offline | no |

The CLI may read a named input file into the request model, but path parsing, YAML/JSON decoding, and rendering are its only responsibilities. It may not call a store, signer, resolver, judge, or sweep directly. Generated MCP schemas use the same request/result models; adapters that need a transport envelope use `OperationResult[result-type]`.

## 9. Authorization operation classes

`READ_PASSIVE`: verify/export/backup/schema export and actorless reads explicitly documented not to sweep. `READ_ELIGIBLE`: verdict show, scorecard/rank, reports, escalation/audit list; may sweep only for human/orchestrator with signer. `INTAKE`: worker may submit/get verdict. `OWNER_WRITE`: human/orchestrator subject to specific limits. `HUMAN_ONLY`: resolve and audit review. Strict-mode role details and the operation-by-operation authorization/sweep matrix are owned by LLD-08; this packet's table maps those rules to public call shapes.

## 10. Observability

Assay logs through stdlib `logging` under the `assay` logger hierarchy and installs no handler (the host or R1-54 configures sinks). The operation-complete record is emitted in exactly one place: §4.2 step 7, shared by `to_result` and `error_result`. Each invocation of either emits exactly one record. A CLI invocation therefore emits one record, plus one `output_failure` record when rendering fails (§8.2). Direct library calls and `--help`/`--version`/bare `assay` emit none. Every attribute except `operation`, `status`, `duration_ms`, `decision` and `error.*` comes from the invocation's `OperationContext` (§4.2):

| Attribute | Source | Presence |
|---|---|---|
| `operation`, `status`, `duration_ms` | envelope; step-1 timer (`0` for `error_result`) | always |
| `request_id` | surface-supplied `OperationContext(request_id=)` | only when supplied |
| `actor.kind`, `actor.id` | `record_actor` (§5.3) | only when an effective actor was recorded; absent, not null or a placeholder, for actorless operations (`verify`, `schema export`, actorless reads), for parse-time failures, and for failures before resolution |
| `workspace.mode`, `trust_tier` | `record_workspace` | only when a workspace configuration was loaded |
| `task_id`, `outcome_id`, `verdict_id` | `record_ids` | only when the request or result names them |
| `event_count` | sum of `add_events` | only when greater than zero |
| `decision` | envelope | only for `status == "decision"` |
| `error.code`, `error.retryable` | envelope | only for `status == "error"` |
| `exception_frames` | frame coordinates kept by step 6, or for `plugin_failure` taken from its `__cause__` | only for `internal_error` with an exception object, and `plugin_failure`: a list of `{module, function, lineno}` for frames inside the `assay` package, with any other frame collapsed to `{"module": "<external>"}`; no file paths, messages or locals |

Actor ids are logged as supplied, without hashing: AD §7.15/§7.16 define no hashing key or algorithm, and this packet does not invent one. Secrets, evidence bodies, context values, signatures, request headers, provider bodies, exception messages, tracebacks, raw request values and private paths are forbidden log attributes (AD §7.15, SA NFR-7). The same prohibition applies to every CLI output stream (§8.2–8.3).

Redaction is verified with sentinels. Each test injects a unique sentinel string (`ASSAY-SENTINEL-<uuid4>`) into one secret-bearing input, captures stdout, stderr and every `assay.*` log record at `DEBUG` through a test handler, and asserts the sentinel occurs nowhere. The inputs are: a plugin exception message; a `pydantic.ValidationError` input value; an invalid `--as`/`ASSAY_ACTOR` token; a YAML decode of a file whose content contains the sentinel; an `ErrorDetail.context` value outside the safe fields (must fail construction, not leak); and, from R1-17/R1-24 onward, evidence inline content, context values, resolver credential and `ASSAY_SIGNING_KEY`/`ASSAY_MCP_TOKEN_<ROLE>` environment values.

## 11. Tests and sequence

### 11.1 R1-02 fixtures and vectors (`tests/fixtures/conventions/`)

| Fixture | Exact content |
|---|---|
| `actor_valid_cases.json` | `{token, kind, id}` for: one token per caller kind; `"worker:agent 7"` (inner space kept); `"  human:alice@example.com\n"` and `"worker:a "` (token trimmed); a non-ASCII id; a 256-code-point id; ids containing `@`, `/`, `#`, `.` |
| `actor_invalid_cases.json` | `{token, source, code, reason}` for every §5.1 reason: `""`/`"   "` `empty`; `"worker"` `missing_separator`; `"worker:a:b"` `extra_separator`; `"Worker:a"`, `"worker :a"`, `"robot:a"`, `"ASSAY:x"` `unknown_kind`; `"worker:"` `id_empty`; `"worker: a"` and `"worker:\u00a0a"` `id_whitespace` (trailing whitespace is removed by the step-1 strip, so `"worker:a "` is valid and appears in the valid cases; `Actor(kind="worker", id="a ")` is the object-form `id_whitespace` vector: construction itself raises `pydantic.ValidationError` from `validate_actor_id`, so the object never reaches `caller_actor`); 257 code points `id_too_long`; `"worker:a\u0007"` `id_control_character`; `"assay:sweeper"` → `actor_reserved`. Each case is run for sources `call`, `cli_flag` and (R1-12) `environment`, `config`, with the §5.1 field asserted |
| `actor_reserved_object_cases.json` | `Actor(kind="assay", id="sweeper")` passed as `ProbeFacade(actor=)`, `ProbeIntake(actor=)` and per-call `actor=`; each → `actor_reserved` with sources `assessor`, `intake`, `call` |
| `actor_precedence_cases.json` | `{assessor_default, intake_default, call, via, write, expected}`: `orchestrator:host`/none/none/direct → `orchestrator:host`; `orchestrator:host`/`worker:w1`/none/intake → `worker:w1`; `orchestrator:host`/`worker:w1`/`human:h`/intake → `human:h`; `orchestrator:host`/none/`worker:a7`/direct → `worker:a7`, then a following call with no override → `orchestrator:host`; none/none/none/direct with `write=true` → `actor_required`; with `write=false` → no actor |
| `error_registry_vectors.json` | one entry per §4.4 code: `{code, class, category, exit, retryable, context}` and the expected compact envelope line for `operation: "test.probe"`. Error rows are produced by the probe outcome equal to the code. The two decision rows are produced by the probe outcomes `rejected` and `escalated` (a returned `ProbeResult`), so their envelope is `status:"decision"` with no `error`. Generated once from the table and committed as a golden |
| `envelope_invariant_cases.json` | valid and invalid `OperationResult` dicts covering each of V1–V7 and D1–D4. It includes: a valid `operation: "cli"` `cli_usage` envelope validated with no context spec (through `OPERATIONS["cli"]`); invalid `cli` envelopes with `validation_failed`, with `data`, and with `status:"ok"`; a shipped operation not yet registered (for example `assess` in R1-02); a context spec whose `id` differs from `operation`; `validation_failed` with nested `errors` including a root `""` pointer; `errors` items with an extra key; an `int` field given a `bool`; an enum field outside its set; a list over `max_items` |
| `field_ref_cases.json` | `{value, valid}` for every `FieldRef` form, valid and invalid: `""`, `/evidence/0/ref`, `/context/*`, `actor`, `--as`, `--trusted-keys`, `TASK_FILE`, `env:ASSAY_ACTOR`, `config:judge.provider` (valid); `/evidence/01`, `/a~1b`, `evidence/0`, `--As`, `env:assay_actor`, `config:Judge`, `/tmp/x.yaml` as a non-pointer path, a 257-character value (invalid) |
| `validation_error_cases.json` | `{model, input, expect_field, expect_errors}` for a probe request model with a missing field, a nested list item error, a model-level validator error (root pointer `""`), a mapping key containing the sentinel (segment `*`), and 25 errors (20 listed, `error_count` 25) |
| `cli_parse_vectors.json` | `{argv, expect_operation, expect_code, expect_exit, expect_parameter, stdout, stderr}` for: `["--bogus"]` (`cli`, `cli_usage`, `no_such_option`, no `parameter`); `["--json"]`; `["--json","probe"]` (root `--json`); `["probe","--bogus","--json"]` (no `parameter`, `--bogus` absent from output); `["probe","--json","--","--json"]`; `["probe","--as","nope","--json"]` → `test.probe`, `invalid_actor`, field `--as`; `["probe","--as","assay:x","--json"]` → `test.probe`, `actor_reserved`; `["probe","--as","nope"]` (human); `[]` bare → help, exit 2; `["--help"]`, `["--version"]` → plain text, exit 0 |
| `operation_ids.txt` | the 26 `OperationId` values, one per line, in §4.1 order |
| `public_imports.txt` | the exact `assay.__all__` after the current task (§7.5); R1-02's list is `__version__` plus the §7.2 names for §4–5 |
| `framework_import_denylist.txt` | top-level packages forbidden in non-CLI modules: `typer`, `rich`, `click`, `mcp`, `assay_mcp`, `assay_hermes`, `hermes`, `github`, `langgraph`, `langchain`, `crewai`, `autogen` |

Later-task fixtures named here so they stay aligned: `cel/runner_portable_artifact_conformance.json` (R1-04); `tests/fixtures/plugins/plugin_fixture_dist/` (a well-formed third-party distribution implementing every protocol), `tests/fixtures/plugins/malformed_plugin_dist/` (invalid entry-point name, import error, raising factory, protocol mismatch, entry-point/`name` mismatch, unstable `name`/`version`) and `tests/fixtures/plugins/duplicate_plugin_dist/` (same-group duplicate names in every group, built-in shadowing, duplicate scheme, duplicate context-resolver name, duplicate media type). The last three are R1-29 fixtures and are not implemented in R1-02.

### 11.2 R1-02 tests (written first, failing, then implemented)

Unit tests:

- `tests/unit/test_errors.py`: `test_registry_keys_equal_error_code_literal`, `test_every_code_has_exactly_one_concrete_class`, `test_abstract_bases_cannot_be_instantiated`, `test_code_not_owned_by_class_raises_type_error`, `test_context_outside_safe_fields_raises_type_error`, `test_context_value_schemas` (every §4.4 value-schema row: `int`, `str` pattern/enum, `str_list`, `object_list` item keys and `max_items`), `test_every_safe_field_has_a_value_schema`, `test_field_ref_grammar` (`field_ref_cases.json`), `test_retryable_required_exactly_for_cause_rows`, `test_detail_message_is_registry_summary`, `test_partial_only_accepted_by_assessment_failure`, `test_error_registry_vectors` (every row of `error_registry_vectors.json` → class, exit, envelope).
- `tests/unit/test_results.py`: `test_envelope_invariants` (`envelope_invariant_cases.json`), `test_cli_spec_registered_and_parse_time_only`, `test_operation_spec_post_init_rules`, `test_exit_code_mapping`, `test_to_result_ok_and_decision_paths`, `test_to_result_normalizes_assay_error`, `test_to_result_partial_rules_enforced_by_spec` (`PROBE_PARTIAL_SPEC` accepts the partial; `PROBE_SPEC`, a wrong partial type and a non-`assessment_failed` partial each become `internal_error` with `<partial_not_allowed>`), `test_to_result_result_type_mismatch_is_defect`, `test_to_result_escaped_decision_error_is_internal_error`, `test_to_result_catch_all_is_sanitized`, `test_to_result_keyboard_interrupt`, `test_error_result_matches_to_result_for_each_exception_kind`, `test_operation_complete_record_emitted_once_with_context` (recorded actor, ids and `request_id` present; absent for actorless calls; one record per invocation; none for a direct facade call), `test_context_reuse_is_defect`, `test_json_rendering_preserves_nested_nulls_and_aliases`, `test_operation_ids_are_stable` (`operation_ids.txt`), `test_test_operation_names_reserved`.
- `tests/unit/test_actors.py`: `test_parse_valid_cases`, `test_parse_invalid_cases`, `test_reserved_actor_rejected_for_strings`, `test_reserved_actor_rejected_for_objects`, `test_effective_actor_precedence` (`actor_precedence_cases.json`, direct and Intake), `test_override_does_not_mutate_defaults`, `test_invalid_constructor_default_fails_construction`, `test_write_without_actor_raises_actor_required`.
- `tests/unit/test_cli_runtime.py` (in-process via `run(argv, app=probe_app)` with `capsys`): `test_every_registry_error_maps_to_envelope_and_exit` (every injectable code), `test_probe_rejects_decision_error_codes`, `test_decision_envelopes_and_exits` (`accepted` 0, `rejected` 10, `escalated` 20 from returned results), `test_parse_time_vectors` (`cli_parse_vectors.json`, including `operation`), `test_request_building_failures_use_command_operation`, `test_validation_error_pointers` (`validation_error_cases.json`), `test_json_mode_writes_only_stdout`, `test_human_mode_streams`, `test_help_and_version_unchanged`, `test_validation_error_drops_input_values`, `test_sentinel_never_reaches_output_or_logs`.
- `tests/unit/test_public_imports.py`: `test_all_matches_public_imports_fixture`, `test_exports_resolve_and_are_not_private`.
- `tests/unit/test_import_boundaries.py` (AST scan of `src/assay`): `test_non_cli_modules_import_no_denylisted_package`, `test_no_non_cli_module_imports_assay_cli`, `test_cli_imports_only_composition_from_internal`.
- Extend `tests/unit/test_package_skeleton.py` in place: `test_assay_console_script_loads_the_cli_app` additionally asserts `isinstance(app, AssayApp)`; add `test_shipped_app_has_no_commands`. The existing help/version tests stay unchanged and must still pass.

Integration tests:

- `tests/integration/test_cli_contract.py` (subprocess `sys.executable tests/support/probe_cli.py ...`): `test_library_call_and_cli_command_return_same_result` (each of `ok`, `accepted`, `rejected`, `escalated`), `test_usage_and_runtime_exit_codes_in_a_real_process` (one usage code, one runtime code, `interrupted`), `test_json_envelope_on_stdout_with_empty_stderr`, `test_human_mode_error_goes_to_stderr`, `test_parse_error_envelope_in_json_mode`, `test_sentinel_absent_from_process_output`.
- Extend `tests/integration/test_distribution_install.py` in place: `_assert_installed_assay_works` additionally runs the installed `assay probe --json` and asserts exit 2 with `error.code == "cli_usage"`, through a helper that captures a non-zero exit (the existing `_run` asserts 0). `test_wheel_contains_package_and_typed_marker` additionally asserts that no wheel member starts with `tests/`. Together they prove the probe is absent from what is installed. The sdist keeps shipping `tests/` as R1-01 requires.

### 11.3 Later-task tests owned by this packet's conventions

- contract (R1-46, R1-56): every §8.4 row maps library result and error to identical JSON and exit, including `verify` 0/10/2/1, `assess --dod-version` with an escalated reassessment → 20 and no escalation event, and `task register --reassess` precedence 1 > 10 > 20 > 0;
- partial results (R1-21, R1-42): `outcome submit --assess` and `task register --reassess` assessment failures return `assessment_failed` with the committed partial of their spec's result type;
- import: the `from assay import ...` allowlist after each §7.5 task, and no private imports from adapter fixtures;
- plugin conformance (R1-29): the third-party fake passes every `assay.testing` suite through its discovered factories (including the `StoreOpenRequest` store factory and a context resolver) without importing internals; the malformed and duplicate fixtures fail with the §6.3 codes in all eight groups, including `assay.context_resolvers` duplicates and an `assay.packs` duplicate; and `EvidenceResolver` `name`/`version` stability vectors pass;
- CEL runner conformance (R1-04): the built-in runner emits/consumes the committed portable artifact bytes and reports unsupported versions before execution; a recompiling test runner rejects a deliberately divergent internal recompile before execution starts; the same `CheckRunner` contract remains available to third parties;
- concurrency (R1-21, R1-28): two threads sharing one `Assessor` and two processes on one workspace each commit one verdict, and no plugin instance retains a `SharedFetch` after the call;
- architecture: the AST scan of §11.2 runs on every task;
- scenario: constructor actor `orchestrator:host`, per-call override `worker:a7`, following call returns to constructor actor, on the real `Assessor` from R1-17.

Implementation order: errors/registry → results/`to_result`/`error_result`/`OperationContext` → actors → CLI runtime and `AssayApp` → public re-exports → (later tasks) protocols → facades → conformance fixtures. R1-02 implements only §4, §5, §7.6 and §8.1–8.3 and must not pull later behavior forward. In particular it registers only `CLI_SPEC`, references no LLD-02 result type, and records no workspace or event-count values.

## 12. Acceptance checklist

- [ ] Independent fresh-context reviewer confirms exact API/CLI equivalence and actor precedence.
- [ ] Owner confirms the public import allowlist and exception taxonomy.
- [ ] Every public write method has explicit keyword-only actor override.
- [ ] No non-CLI framework imports, no `assay.cli` imports from non-CLI modules, and no adapter private imports.
- [ ] Every registry code (§4.4) has one concrete class, one exit, a safe-field set with value schemas and a retryability rule, with a passing golden vector.
- [ ] Error/decision/exit mappings are exhaustive and tested, including `verify` 0/10/2/1, an escalated reassessment → 20, and `task register --reassess` precedence 1 > 10 > 20 > 0.
- [ ] Parse-time envelopes validate through `CLI_SPEC`; parse-time, validation and catch-all failures produce sanitized envelopes; every envelope and operation-complete record comes from `to_result`/`error_result`; sentinel redaction tests pass.
- [ ] The internal `assay` actor is rejected on every caller path for both string and object inputs.
- [ ] Every `OPERATIONS` entry has a decision path and partial flag matching §8.4, and `CLI_SPEC` is registered from R1-02.
- [ ] The R1-02 probe is test-only, injects no decision code as an exception, and the shipped app has no commands and no `test.*` operation.
- [ ] Protocol support types, `CommitView`, per-group plugin factories (including the `StoreOpenRequest` store factory), all eight entry-point groups, concurrency and teardown follow §6; the `assay.testing` surface matches §7.4.
- [ ] Every downstream impact in §13 is recorded against its named packet and section. LLD-01 acceptance requires only that record. Enforcement happens at each downstream packet's own gate: the item is applied, or explicitly waived, at that packet's independent review before it is marked Reviewed, and the workflow progress file tracks each item.
- [ ] R1 owns ephemeral behavior; R3 remains wiring only.
- [ ] Acceptance metadata above is completed by the project owner.

## 13. Downstream impact

These are changes that other packets must make to match this packet. Per the README ownership rule, this packet does not edit them. Each item below is recorded against its named packet and section; LLD-01 acceptance requires only this record. Each owner applies the item, or explicitly waives it with a reason, at that packet's own independent review, before the packet is marked Reviewed. The workflow progress file tracks each item to that gate.

- **LLD-02 §5.1 (`RegisterTaskResult`)**: add `reassessment_failures: tuple[ReassessmentFailure, ...]` with `ReassessmentFailure(outcome_id, error: ErrorDetail)` so the `assessment_failed` partial result (§8.1) can carry per-outcome failures; the `kind`/`decision` fields used by the §8.4 `verdict` path are unchanged. **LLD-02 §10 (error and observability rules) and §7 (startup compatibility paragraph)**: an active artifact unsupported by the configured backend at `Assessor` startup or explicit preflight is `RuntimeConfigurationFailure(compiled_artifact_unsupported)` (exit 1), not `ConfigurationError` (exit 2), because it is detected after configuration loading against persisted state (TD-29, TD-44 fail closed); a registration-time candidate artifact defect stays `validation_failed` (exit 2); a missing pack uses `pack_not_found` and a missing plugin `plugin_not_found`. **LLD-02 §10**: "JSON-pointer `field`" values follow the §4.2 `FieldRef` pointer form (`""` for a root error).
- **LLD-03 §10 (security and failure mapping) and §8 (bootstrap and rotation)**: `canonicalization_failed` is `InternalError`; `key_permissions` and `signer_unavailable` are `RuntimeConfigurationFailure` (§7 signer backends adopt `signer_unavailable` for a locked keyring or absent CI secret); `untrusted_verdict` is `TrustFailure`; `trusted_keys_missing`/`trusted_keys_invalid` use the §4.4 classes. The bootstrap `assay:bootstrap` actor is composed internally and is never accepted from a caller path.
- **LLD-04 §7 (`CommitView`)**: remove the public `connection: sqlite3.Connection` member; the SQLite connection becomes private to the store and `CommitView` exposes only the §6.1 store-neutral surface. **LLD-04 §8 (concurrency boundaries)**: the store must be safe for concurrent calls on one facade (§6.4, §7.3); an `AssayError` from a build callback passes through unchanged and any other exception becomes `internal_error`; `store_busy` and `state_conflict` use the §4.4 classes and retryability. **LLD-04 §7–8 (store construction and append)**: the SQLite store is constructible from a `StoreOpenRequest` (§6.1) so it satisfies the §6.3 store factory signature and `state_store_conformance`; after each committed append batch the store composition calls `add_events(len(batch))` (§4.2 operation context).
- **LLD-05 §4 (contracts)**: `ResolvedEvidence` is a frozen, slotted dataclass whose stream field is typed `typing.BinaryIO` (§6.2); context resolvers are selected by `ContextBinding.resolver` among uniquely named loaded resolvers (§6.3); the SharedFetch `source_identity` takes `resolver` and `resolver_version` from `EvidenceResolver.name` and `.version` (§6.1). **LLD-05 §7 (intake) and §11 (errors)**: intake over `max_snapshot_bytes` raises `snapshot_too_large` (usage); an intake dependency fault raises `dependency_failure` with the LLD-05 code as `cause`; LLD-05 `SafeError` codes stay in their own namespace (§4.3).
- **LLD-06 §6 (fault attribution)**: add a row for an unexpected plugin exception (non-retryable cause, attributed as `plugin_failure`). **LLD-06 §7 (decision table)**: the "reassessment, escalated result, no escalation event" row maps to exit 20 (`decision`/`escalated`), with no escalation event created (AD §9.2 "exit code carries the decision"; AD §6.5/TD-31 exempt only the event; §8.1, §8.4 `verdict` path); in a `task register --reassess` aggregate it ranks below `rejected` (precedence 1 > 10 > 20 > 0). **LLD-06 §10 (reassessment)**: a reassessment that fails during `task register --reassess` and an assessment that fails after committed intake during `outcome submit --assess` each raise `assessment_failed` with the committed partial result (§4.3 E4).
- **LLD-07 §4 (registration budget) and §9 (budget at runtime)**: registration-time budget refusal raises `judge_budget_exceeded` (usage, exit 2); a missing `judge.provider` at registration raises `judge_not_configured`; runtime `judge_budget_exhausted` stays an assessment cause code, not an `ErrorCode`.
- **LLD-08 §3, §5 (roles and sweeps)**: use the §4.4 codes (`operation_forbidden`, `independence_violation`, `signature_nonce_reused`, `task_cancelled`, `readback_cancelled`, `readback_already_closed`) and §4.5 warnings (`separation_writable_path`, `separation_unverified`, `sweep_conflict`). **LLD-08 §11 (observability)**: drop the "actor kind/id hash" attribute; actor attributes follow §10 (present only with an effective actor, unhashed).
- **LLD-09 §8 (offline verification and import) and §9 (ephemeral engine)**: `verdict import` failures use the §4.4 usage codes; `verify` maps to 0/10/2/1 per §8.1, and its per-check codes (for example `missing_evidence_manifest`) are `VerifyReport` codes, not `ErrorCode`s; `template_author_unavailable` uses its §4.4 class.

## 14. Open decisions

None. Async public APIs are intentionally excluded from R1; adding them would be additive and requires a later packet revision. AD §7.16 has no key that selects a third-party CEL runner, signer or store, so §6.3 inventories and duplicate-checks those entry points but loads them only when a host passes an instance explicitly. Adding selector keys would be an AD §7.16 change, not a packet decision.
