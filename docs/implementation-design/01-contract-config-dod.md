# LLD-02 — Contract, Configuration, and DoD Normalization

> **Status:** Accepted
> **Packet:** LLD-02
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-02 review r1 and r2, claude-opus-5-5-high, 2026-11-15 (r1 findings 1-40 applied; r2 findings 1-17 applied after the second review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§5.1–5.3, 6.1, 7.1–7.2, 7.8–7.9, 7.16, 9.3; TD-04–TD-09, TD-14, TD-20, TD-32, TD-36, TD-40–TD-44; SA FR-A1–A11, FR-B1–B7, FR-D1–D5, FR-F1, NFR-6, NFR-7, NFR-12. Direct consumers: R1-04–R1-12, R1-16–R1-21, R1-24, R1-29, R1-33, R1-35, R1-42, R1-44–R1-46, R1-52, R1-56–R1-57, R2-01–R2-03, R2-09, R3-01, R3-03.

This packet is the sole owner of primitive/entity/config/DoD field definitions, canonical content hashes, and schema generation. LLD-03 alone owns the event envelope, all versioned event payloads (including readback closure payloads), verdict-signing bytes, and event/signature canonical bytes. LLD-03 payloads embed the domain models defined here; schema export emits LLD-03's `Event` and never defines a second event or byte owner.

## 2. Scope and non-goals

In scope: exact Pydantic rules, signed-number policy, canonical DoD input/recorded forms, config model and precedence, standard/body hashes, assertion environment and compile contract, and generated schemas.

Non-goals: event payload versions (LLD-03), tables (LLD-04), fetching/extraction (LLD-05), gate behavior (LLD-06), and judge request details (LLD-07).

## 3. Package ownership

```text
src/assay/contract/
  primitives.py, entities.py, dod.py, normalize.py, standards.py
  assertions.py, schema.py, json_types.py
src/assay/config/
  models.py, load.py, environment.py, effective.py
schemas/
  json-schema/, openapi.json, mcp-tools.json
tests/fixtures/contract/
```

Contract modules are pure: no filesystem/network/store imports except loader entry points that receive trusted text/path inputs. Every model uses the following settings; input models may be mutable only while a boundary adapter is assembling them, but use the same strict validation and alias behavior:

```python
CONTRACT_CONFIG = ConfigDict(
    extra="forbid",
    frozen=True,
    strict=True,
    validate_default=True,
    validate_by_name=True,
    validate_by_alias=True,
    serialize_by_alias=True,
)

class ContractModel(BaseModel):
    model_config = CONTRACT_CONFIG

    @model_validator(mode="before")
    @classmethod
    def normalize_input_containers(cls, value: object) -> object:
        return tuples_from_lists_recursively(value)

class ContractRootModel(RootModel[T]):
    model_config = CONTRACT_CONFIG

    @model_validator(mode="before")
    @classmethod
    def normalize_input_containers(cls, value: object) -> object:
        return tuples_from_lists_recursively(value)

class SchemaAliasModel(ContractModel):
    @property
    def schema(self) -> str:              # same shipped pattern as OperationResult
        return self.schema_
```

Every serialized field named `schema` is declared in Python as `schema_ = Field(alias="schema")`; there is no bare Pydantic field named `schema`. The same configuration makes `assert_ = Field(alias="assert")` constructible by either field name or alias while still forbidding extras. Strict mode means, among other cases, that `True` is not accepted as integer `1`, `"5"` is not accepted as integer `5`, and a Python `float` is never coerced into a recorded decimal.

For compactness, `BaseModel` in the remaining sketches means `ContractModel`; generated code does not bypass `CONTRACT_CONFIG`.

Frozen models never expose mutable containers. Before strict field validation, the outermost `ContractModel` ingress performs one recursive, idempotent container-normalization pass: every JSON/YAML or Python `list` becomes a tuple, including lists nested inside `JsonValue`, and mappings are copied before their values are traversed. Nested model validators therefore see the already-normalized tree. This is the sole list-to-tuple coercion permitted by strict mode, and it applies equally to loader output and direct library callers, which may pass lists. Tuple fields remain tuples. Mapping fields are validated into an immutable `Mapping` implementation and serialized as ordinary JSON objects; the implementation uses a copy wrapped by `MappingProxyType`, never a caller-owned `dict`. Recursive `JsonValue` fields are deep-frozen (objects to immutable mappings) on the same ingress pass, then serialized back to JSON arrays/objects. The code blocks below use `FrozenMapping[K, V]` for the validated mapping type.

## 4. Primitive contract

```python
SchemaId = Literal["assay/v0.1"]
BoundedText = Annotated[str, StringConstraints(min_length=1, max_length=256), AfterValidator(reject_cc)]
CallerRecordId = Annotated[BoundedText, AfterValidator(validate_caller_record_id)]
TaskId = CallerRecordId
OutcomeId = CallerRecordId
CriterionId = BoundedText
EvidenceName = BoundedText
AgentId = BoundedText
Ulid = Annotated[str, StringConstraints(pattern=r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
KeyId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16}$")]
GitObjectId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Base64UrlNoPad = Annotated[str, AfterValidator(validate_base64url_no_pad)]
FileReference = Annotated[str, AfterValidator(validate_nonempty_path_text)]
UtcTimestamp = Annotated[
    datetime,
    BeforeValidator(parse_strict_utc_timestamp),
    PlainSerializer(serialize_utc_timestamp, return_type=str),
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
BasisPoints = Annotated[int, Field(ge=0, le=10_000)]
PositiveCount = Annotated[int, Field(ge=1)]
JsonScalar = None | bool | int | str
JsonValue = JsonScalar | tuple["JsonValue", ...] | FrozenMapping[str, "JsonValue"]

class DecimalLexeme(ContractModel):
    kind: Literal["decimal"] = "decimal"
    text: DecimalText

DecimalInput = Annotated[
    DecimalText,
    BeforeValidator(canonicalize_decimal_input),
]

ExtractedValue = (
    None | bool | int | str | DecimalLexeme
    | tuple["ExtractedValue", ...]
    | FrozenMapping[str, "ExtractedValue"]
)
CelRuntimeValue = (
    None | bool | int | float | str | datetime | timedelta
    | tuple["CelRuntimeValue", ...]
    | FrozenMapping[str, "CelRuntimeValue"]
)

EvidenceState = Literal["modeled","predicted","recommended","computed","observed"]
ReadbackState = Literal["committed"]
EVIDENCE_STATE_RANK: Final[dict[EvidenceState, int]] = {
    "modeled": 0,
    "predicted": 1,
    "recommended": 2,
    "computed": 3,
    "observed": 4,
}

class EvidenceStateOrderError(TypeError): ...

def compare_evidence_state(actual: EvidenceState, required: EvidenceState) -> int:
    if actual == "committed" or required == "committed":
        raise EvidenceStateOrderError("committed has no pre-acceptance rank")
    return (EVIDENCE_STATE_RANK[actual] > EVIDENCE_STATE_RANK[required]) - (
        EVIDENCE_STATE_RANK[actual] < EVIDENCE_STATE_RANK[required]
    )

def validate_base64url_no_pad(value: str) -> str:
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

def validate_caller_record_id(value: str) -> str:
    if value != value.strip():
        raise ValueError("caller record id must be trimmed")
    # Caller record ids are otherwise opaque BoundedText. In particular, '/'
    # and '#' are legal, so the CI form <owner>/<repo>#<number> is accepted.
    return value

def canonicalize_decimal_input(value: object) -> str:
    if isinstance(value, bool) or isinstance(value, float):
        raise PydanticCustomError("float", "binary float is not a decimal input")
    if isinstance(value, DecimalLexeme):
        return value.text
    if isinstance(value, int):
        return str(value)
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
```

Rules:

- ULIDs full-match `^[0-7][0-9A-HJKMNP-TV-Z]{25}$`; lower case, ambiguous `I/L/O/U`, and values above the ULID 128-bit range fail. Future timestamps are not rejected. Every caller-supplied task or outcome id field uses `CallerRecordId`; criterion ids, evidence names, and `agent_id` use the same LLD-01 bound of at most 256 code points with no Unicode `Cc`. Caller ids are not ULIDs. `validate_caller_record_id` accepts every trimmed opaque `BoundedText` form already allowed by this packet; separators are not reserved. It therefore accepts the ephemeral CI form `<owner>/<repo>#<number>` when owner and repo are non-empty and number is a positive decimal integer, as well as ordinary caller ids.
- YAML/JSON `UtcTimestamp` input accepts only a string in `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` form. A direct Python caller may instead provide an aware `datetime` whose UTC offset is exactly zero; the validator converts it to UTC, so `normalize_task_file(recorded_at=...)` uses the same path. Naive datetimes and aware datetimes with a non-zero offset fail. Unix integers, string offsets, a space separator, lower-case `t`/`z`, leap-second spellings, and more than six fractional digits fail; excess digits are never truncated. Serialization is UTC `Z`, omits the fraction when zero, and trims trailing zeroes (`.120000Z` serializes as `.12Z`).
- `DecimalText` grammar is `^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`, within LLD-01's existing 256-code-point bound; no exponent, `+`, negative zero (`-0`, `-0.0`, or any all-zero negative fraction), or trailing decimal point. Original fractional digits are preserved. Budget cost and observed non-integer JSON numbers use this type.
- `DecimalInput` is the one input-boundary path for decimal-valued task/config leaves. Before strict string validation, it converts a non-boolean Python/YAML integer to its base-10 text, a `DecimalLexeme` to its `text`, and a finite Python `Decimal` with `format(value, "f")`; already-canonical strings are accepted only for direct Python use and environment/CLI token conversion. It never accepts a Python float. Thus `wallclock_minutes: 30` and `threshold: 1` become `"30"` and `"1"` before strict validation. The hardened YAML loader emits `DecimalLexeme` for every accepted non-integer decimal scalar and emits `int` for accepted decimal integers; it never emits an untyped decimal string. Static context values use the same recursive `ExtractedValue` representation as extracted evidence, including `DecimalLexeme`.
- Every integer that enters canonical JSON through `JsonValue`, `DecimalInput`, or an integer primitive is limited to the inclusive range `-(2^53-1)..(2^53-1)`.
- One duration grammar serves config, criterion `deadline`, sandbox/context `timeout`, and readback `expected_within`, because these values can enter `body_hash`: positive integer plus exactly one of `ms|s|m|h|d`, converted exactly to signed-64-bit milliseconds. Validation stores the canonical largest exact unit, not merely a serialized projection, so model equality survives a JSON round trip: `86400000ms → 1d`, `7200s → 2h`, `300s → 5m`, `3000ms → 3s`, and `1500ms → 1500ms`.
- Python `float` is rejected recursively before validation in every model that may enter an event, signed verdict, hash input, or generated fixture. `Decimal` is accepted only at input boundaries and converted with `format(value, "f")`; public recorded models contain strings.
- YAML numeric scalars that are not integers are converted from the parser's lexical text to `DecimalLexeme(kind="decimal", text=...)`; they never pass through binary float. Extractors and static context bindings retain that typed node through activation, CEL activation converts it to a CEL double, and any lexical decimal copied into a signed `observed`/`expected` value uses `DecimalLexeme.text`. Persisted mutable snapshots serialize the tagged node and reconstruct it through the discriminator rather than guessing from arbitrary JSON strings; LLD-05 must use this representation.
- `JsonValue` disallows float, bytes, datetime, NaN, and Infinity. Input lists are accepted only through the one pre-validation pass and stored as tuples; object keys are strings.
- `GitObjectId` is exactly the 40-character lower-case hexadecimal object id accepted by the current R1 Git and GitHub implementations. It is not a SHA-256 content hash and is never typed as `Sha256Hex`.
- `Base64UrlNoPad` is non-empty RFC 4648 URL-safe base64 in its unique unpadded form. Validation rejects `=`, standard-base64 `+`/`/`, whitespace, non-ASCII, length modulo four equal to one, invalid/non-zero pad bits, and any text whose strict decode followed by unpadded URL-safe re-encode differs byte-for-byte. Decoders never accept an alternate spelling and strip padding only from their own re-encode.
- Pre-acceptance evidence order is exactly `modeled < predicted < recommended < computed < observed`; Gate 0 passes a minimum-state check iff `compare_evidence_state(actual, required) >= 0`. `committed` is readback-only, has no rank, and passing it to this comparator is a type/validation error.

## 5. Entity models

The field sets below are normative; `None` is permitted only where shown.

```python
class WorkerIdentity(BaseModel):
    agent_id: AgentId
    model: str | None = None
    provider: str | None = None
    version: str | None = None

class Budget(BaseModel):
    tokens: int | None = Field(default=None, ge=0)
    wallclock_minutes: DecimalText | None = None
    cost: DecimalText | None = None

class Actuals(BaseModel):
    tokens: int | None = Field(default=None, ge=0)
    wallclock_minutes: DecimalText | None = None
    cost: DecimalText | None = None

class StandardIdentity(BaseModel):
    ref: str | None
    version: str | None
    hash: Sha256Hex

class SourceDecl(BaseModel):
    source: str
    state: EvidenceState
    mutable: bool | None = None
    workflow: str | None = None
    max_tokens: int | None = Field(default=None, ge=1)

class ReadbackSourceDecl(BaseModel):
    source: str
    state: Literal["committed"]
    mutable: bool | None = None
    workflow: str | None = None
    max_tokens: int | None = Field(default=None, ge=1)

class ContextBinding(BaseModel):
    resolver: str
    value: ExtractedValue | None = None
    url: str | None = None
    select: str | None = None
    timeout: DurationText = "5s"

class Criterion(BaseModel):
    id: CriterionId
    check: Literal["deterministic", "rubric", "human"]
    assert_: str | None = Field(default=None, alias="assert")
    rubric: str | None = None
    threshold: BasisPoints | None = None
    evidence: tuple[EvidenceName, ...] = ()
    gating: bool = True
    binding: bool = False
    when: str | None = None
    min_state: Literal["modeled", "predicted", "recommended", "computed", "observed"] | None = None
    on_timeout: Literal["reject", "hold"] | None = None
    deadline: DurationText | None = None
    runner: str | None = None
    runner_sha256: Sha256Hex | None = None

class ReadbackContract(BaseModel):
    evidence: FrozenMapping[EvidenceName, ReadbackSourceDecl]
    assert_: str = Field(alias="assert")
    expected_within: DurationText

class DefinitionOfDone(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    version: int = Field(ge=1)
    author: "Actor"
    reason: str
    recorded_at: UtcTimestamp
    standard: StandardIdentity
    evidence: FrozenMapping[EvidenceName, SourceDecl]
    context: FrozenMapping[BoundedText, ContextBinding]
    criteria: tuple[Criterion, ...]
    readback: ReadbackContract | None
    compilation: "DodCompilation"
    body_hash: Sha256Hex
```

```python
class AuditPolicy(BaseModel):
    sample_rate: BasisPoints = 500

class AuditPolicyInput(BaseModel):
    sample_rate: DecimalInput | None = None

class FollowupPolicy(BaseModel):
    allowed: bool = False

class FollowupPolicyInput(BaseModel):
    allowed: bool | None = None

class TaskPolicySources(BaseModel):
    budget_tokens: Literal["builtin","file","task","environment","cli"]
    budget_wallclock_minutes: Literal["builtin","file","task","environment","cli"]
    budget_cost: Literal["builtin","file","task","environment","cli"]
    provenance: Literal["builtin","file","task","environment","cli"]
    audit_sample_rate: Literal["builtin","file","task","environment","cli"]
    followup_allowed: Literal["builtin","file","task","environment","cli"]
    readback_expected_within: Literal["builtin","file","task","environment","cli"]

class Task(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery","discovery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: bool = False
    budget: Budget = Field(default_factory=Budget)
    provenance: Literal["optional","required","retained"] = "optional"
    audit: AuditPolicy = Field(default_factory=AuditPolicy)
    followup: FollowupPolicy = Field(default_factory=FollowupPolicy)
    policy_sources: TaskPolicySources
    registered_at: UtcTimestamp
    current_dod_version: int = Field(ge=1)
    state: Literal["open","cancelled"] = "open"

class ArtifactProducer(BaseModel):
    kind: Literal["worker","resolver","git","github-actions","human"]
    id: str
    workflow_ref: str | None = None
    workflow_sha: GitObjectId | None = None
    run_id: str | None = None
    ruleset_sourced: bool | None = None

class Artifact(BaseModel):
    id: str
    type: str
    ref: str
    version: str | None = None
    producer: ArtifactProducer
    sha256: Sha256Hex | None = None
    media_type: str | None = None

class SafeError(BaseModel):
    code: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
    message: str = Field(min_length=1, max_length=512)
    retryable: bool = False

class EvidenceItem(BaseModel):
    name: EvidenceName
    media_type: str
    ref: str | None = None
    inline: JsonValue | None = None
    fetch_state: Literal["not_fetched","resolved","failed"]
    sha256: Sha256Hex | None = None
    size: int | None = Field(default=None, ge=0)
    producer: ArtifactProducer | None = None
    produced_at: UtcTimestamp | None = None
    produced_at_source: Literal["resolver","worker"] | None = None
    state: EvidenceState
    source_match: Literal["declared","undeclared","mismatch"]
    mutable: bool
    snapshot: ExtractedValue | None = None
    extract_error: SafeError | None = None
    fetch_error: SafeError | None = None
    source_drift: Literal["true","false","unknown","not_checked"] = "not_checked"
    producer_unpinned: bool = False

class ReadbackEvidenceItem(BaseModel):
    name: EvidenceName
    media_type: str
    ref: str
    fetch_state: Literal["not_fetched","resolved","failed"]
    sha256: Sha256Hex | None = None
    size: int | None = Field(default=None, ge=0)
    producer: ArtifactProducer | None = None
    produced_at: UtcTimestamp | None = None
    produced_at_source: Literal["resolver","host"] | None = None
    state: Literal["committed"] = "committed"
    source_match: Literal["declared","mismatch"]
    extracted: ExtractedValue | None = None
    fetch_error: SafeError | None = None
    extract_error: SafeError | None = None

class ReadbackEvidenceManifest(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    verdict_id: Ulid
    signal_id: Ulid
    evidence: tuple[ReadbackEvidenceItem, ...]
    manifest_hash: Sha256Hex

class OutcomeProvenance(BaseModel):
    trace_id: str | None = None
    spans_ref: str | None = None
    sha256: Sha256Hex | None = None
    stored_sha256: Sha256Hex | None = None
    size: int | None = Field(default=None, ge=0)
    span_count: int | None = Field(default=None, ge=0)
    spans: JsonValue | None = None
    error: SafeError | None = None

class ProvenanceInput(BaseModel):
    trace_id: BoundedText | None = None
    spans_ref: FileReference | None = None

class FollowupProposalInput(BaseModel):
    title: str
    rationale: str
    template: str

class FollowupProposal(BaseModel):
    followup_id: Ulid
    title: str
    rationale: str
    template: str

class EvidenceManifest(BaseModel):
    task_id: TaskId
    outcome_id: OutcomeId
    submission_dod_version: int = Field(ge=1)
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceItem, ...]
    provenance: OutcomeProvenance | None = None
    actuals: Actuals
    followups: tuple[FollowupProposal, ...] = ()
    manifest_hash: Sha256Hex

class Outcome(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    outcome_id: OutcomeId
    attempt: int = Field(ge=1)
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceItem, ...]
    actuals: Actuals = Field(default_factory=Actuals)
    provenance: OutcomeProvenance | None = None
    followups: tuple[FollowupProposal, ...] = ()
    manifest_hash: Sha256Hex
    submitted_at: UtcTimestamp
    submission_dod_version: int = Field(ge=1)
    state: Literal["submitted","assessed","withdrawn"] = "submitted"

class ContextValueRecord(BaseModel):
    name: BoundedText
    value: ExtractedValue
    resolver: str
    source: str
    response_sha256: Sha256Hex
    mode: Literal["live","reused"]

class EvidenceFailure(BaseModel):
    code: Literal[
        "missing_evidence","source_mismatch","malformed_evidence","integrity",
        "evidence_time","evidence_state","provenance_missing","provenance_invalid",
        "evidence_too_large",
    ]
    detail: str

class EvidenceUse(BaseModel):
    name: EvidenceName
    ref: str | None
    sha256: Sha256Hex | None
    source_match: Literal["declared","undeclared","mismatch"]
    state: EvidenceState
    producer: ArtifactProducer | None
    source_drift: Literal["true","false","unknown","not_checked"]
    failures: tuple[EvidenceFailure, ...] = ()

class RubricVariantRecord(BaseModel):
    variant_index: int = Field(ge=0)
    presentation_sha256: Sha256Hex
    score: BasisPoints
    rationales: tuple[str, ...]
    usage_input_tokens: int = Field(ge=0)
    usage_output_tokens: int = Field(ge=0)

class TruncationCut(BaseModel):
    evidence_name: EvidenceName
    first_omitted_chunk: int = Field(ge=0)
    omitted_chunk_count: int = Field(ge=1)
    omitted_sha256: Sha256Hex

class RubricAssessment(BaseModel):
    provider: str
    model: str
    prompt_template_hash: Sha256Hex
    sampling_parameters: FrozenMapping[str, JsonValue]
    variants: tuple[RubricVariantRecord, ...]
    aggregate_score: BasisPoints
    confidence: BasisPoints | None
    confidence_status: Literal["measured","unmeasured"]
    injection_suspected: bool
    injection_matches: tuple[str, ...]
    truncated: bool
    truncation_cuts: tuple[TruncationCut, ...] = ()

class CriterionResultRecord(BaseModel):
    criterion_id: CriterionId
    check: Literal["integrity","deterministic","rubric","human","policy"]
    gating: bool
    status: Literal["pass","fail","skipped","informational","open"]
    reason: str
    evidence: tuple[EvidenceUse, ...] = ()
    observed: JsonValue | None = None
    expected: JsonValue | None = None
    rubric: RubricAssessment | None = None
    escalation_id: Ulid | None = None

class AssessmentRecord(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    criteria: tuple[CriterionResultRecord, ...]
    context_values: tuple[ContextValueRecord, ...]
    check_runner: str
    check_runner_version: str
    executed_artifact_digests: tuple[Sha256Hex, ...]
    trust_tier: Literal["co-located","separated"]
    effective_configuration: "EffectivePolicy"
    prior_failure_ids: tuple[Ulid, ...] = ()
    warnings: tuple[SafeError, ...] = ()

class TemplateRef(BaseModel):
    path: str
    commit: GitObjectId

class VerdictWorkerIdentity(BaseModel):
    agent_id: AgentId
    model: str | None = None
    provider: str | None = None

class VerdictSubject(BaseModel):
    task_type: str
    work_type: Literal["delivery","discovery"]
    worker: VerdictWorkerIdentity
    attempt: int = Field(ge=1)
    actuals: Actuals
    budget: Budget
    repository: str | None = None
    template_ref: TemplateRef | None = None

class VerdictBody(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    verdict_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    dod_version: int = Field(ge=1)
    standard: StandardIdentity
    kind: Literal["record","reassessment"]
    subject: VerdictSubject
    decision: Literal["accepted","rejected","escalated"]
    criteria: tuple[CriterionResultRecord, ...]
    context_values: tuple[ContextValueRecord, ...]
    assessment: AssessmentRecord
    next: Literal["done","rework","reassign","escalate"]
    followups: tuple[FollowupProposal, ...] = ()
    assay_version: str
    issued_at: UtcTimestamp
    effective_at: UtcTimestamp
    chain_seq: int = Field(ge=0)
    chain_head: Sha256Hex
    key_id: KeyId
    supersedes: Ulid | None = None
    reassessment_of: Ulid | None = None

class Verdict(VerdictBody):
    signature: Base64UrlNoPad

class EscalationResolution(BaseModel):
    actor: "Actor"
    decision: Literal["accept","reject","hold"]
    reason: str
    at: UtcTimestamp

EscalationTrigger = Literal[
    "budget_breach", "low_confidence", "injection_suspected",
    "binding", "followup_signoff", "assessment_failed",
]

class Escalation(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    escalation_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    verdict_id: Ulid | None
    criterion_id: CriterionId | None
    trigger: EscalationTrigger | None
    options: tuple[Literal["accept","reject","hold"], ...]
    deadline: UtcTimestamp
    default: Literal["reject","hold"]
    opened_at: UtcTimestamp
    reopens: Ulid | None = None
    state: Literal["open","resolved","expired","cancelled"]
    resolution: EscalationResolution | None = None

class OutcomeSignal(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    signal_id: Ulid
    verdict_id: Ulid
    kind: Literal["reopened","rolled_back","complaint","defect","confirmed_good","committed","not_executed"]
    source: str
    at: UtcTimestamp
    reason: str
    criterion_id: CriterionId | None = None
    gap: bool = False
    withdraws: Ulid | None = None

class AuditReview(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    audit_id: Ulid
    verdict_id: Ulid
    requested_at: UtcTimestamp
    reviewer: "Actor | None" = None
    result: Literal["agree","disagree"] | None = None
    reason: str | None = None
    criterion_id: CriterionId | None = None
    gap: bool = False

class Followup(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    followup_id: Ulid
    verdict_id: Ulid
    title: str
    rationale: str
    template: str
    acked_task_id: TaskId | None = None

class Key(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    key_id: KeyId
    public_key: str
    backend: Literal["file","keyring","ci-secret"]
    created_at: UtcTimestamp
    retired_at: UtcTimestamp | None = None

class RateReading(BaseModel):
    value: BasisPoints | None
    n: int = Field(ge=0)
    confidence_half_width: BasisPoints | None
    statistical_half_width: BasisPoints | None = None
    disagreement_penalty: BasisPoints | None = None

class RatioReading(BaseModel):
    value: DecimalText | None
    n: int = Field(ge=0)
    confidence_half_width: DecimalText | None

class DeliveryReadings(BaseModel):
    first_pass_acceptance: RateReading
    human_needed: RateReading
    rework: RateReading
    mean_rubric_score: RateReading
    cost_ratio: RatioReading
    latency_ratio: RatioReading
    deadline_default_count: int = Field(ge=0)
    post_acceptance_failure: RateReading

class DiscoveryReadings(BaseModel):
    protocol_adherence: RateReading
    analysis_quality: RateReading
    followup_yield: RateReading | None = None
    post_acceptance_failure: RateReading

class Scorecard(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    agent_id: AgentId
    task_type: str
    work_type: Literal["delivery","discovery"]
    standard: StandardIdentity | None
    n: int = Field(ge=0)
    readings: DeliveryReadings | DiscoveryReadings
    low_sample: bool

class AuditSelection(BaseModel):
    algorithm: Literal["audit-v1"] = "audit-v1"
    seed_prefix: KeyId
    effective_rate: BasisPoints
    reason: Literal["base_rate","window_floor","new_agent_first_n","flagged"]

class CheckerGroup(BaseModel):
    task_type: str
    standard: StandardIdentity
    acceptance_precision: RateReading
    audit_disagreement: RateReading
    rubric_human_agreement: RateReading
    readback_leaks: int = Field(ge=0)
    leaks_by_criterion: FrozenMapping[CriterionId, int]
    gap_count: int = Field(ge=0)
    evaluation_error_count: int = Field(ge=0)
    injection_suspected_count: int = Field(ge=0)
    reassessment_comparison: RateReading

class LayerMixGroup(BaseModel):
    task_type: str
    standard: StandardIdentity
    deterministic: int = Field(ge=0)
    rubric: int = Field(ge=0)
    human: int = Field(ge=0)
    non_gating: int = Field(ge=0)
    total: int = Field(ge=0)
```

`SafeError` is allowed in signed records under SA NFR-7. Its `code` uses the closed packet-owned safe-error enum supplied by LLD-05/06/07/09 for the containing field, and its `message` must equal that code's fixed registry summary exactly; it is never caller or provider text and is at most the LLD-01 `ErrorDetail` limit of 512 characters. `Key.public_key` validates the single OpenSSH Ed25519 public-key grammar owned by LLD-03; this packet deliberately does not restate or fork that grammar.

Evidence invariants define failed/unfetched representation. Source mismatch is `fetch_state=not_fetched`, `source_match=mismatch`, and hash/size/producer/fetch/extract errors are null. Undeclared-policy rejection is `not_fetched/undeclared` with the same null fields. Every first-fetch source or content fault is `fetch_state=failed`, has no snapshot, and has exactly one bounded error: acquisition/stream faults (`source_missing`, `evidence_too_large`) use `fetch_error`; complete-byte content faults (`malformed_*`, `invalid_utf8`, `unsupported_media_type`) use `extract_error`. A complete-byte content fault requires full SHA-256, exact byte size and resolver producer metadata. An acquisition/stream fault has null hash because no complete byte sequence exists; size is null unless the resolver supplied an authoritative complete size, and producer/timestamp fields are populated only if the resolver authenticated them before failure. A successful declared item has `fetch_state=resolved`, `source_match=declared`, complete hash/size/producer, and null fetch/extract errors; a policy-accepted undeclared item has the same resolved fields with `source_match=undeclared`. No resolved item has `source_match=mismatch`. Exactly one of `ref`/non-null `inline` is set. Snapshot is permitted only for mutable declared resolved evidence; successful extracted JSON null is distinguished by both error fields being null. `source_drift` is checked only for mutable evidence. Architecture-mandated intake refusals (`snapshot_too_large`, retained-provenance over limit, invalid request/config, or inability to construct a complete manifest) persist no outcome, manifest, evidence row, or event.

Readback evidence is a separate recorded form. Every `ReadbackEvidenceItem.state` is the service-assigned literal `committed`, and every submitted name must have a `ReadbackSourceDecl`. Committed submissions require non-null `ref` and null `inline`; inline readback is rejected because it cannot prove readback from the declared external source. A successful item is `resolved/declared` with complete hash/size/producer, extracted JSON, and null errors. Source mismatch is `not_fetched/mismatch` with null hash/size/producer/extracted and no resolver call. Acquisition/incomplete-stream failure is `failed/declared` with `fetch_error`, null hash/extracted, and optional resolver-attested size/producer. Complete-byte parse failure is `failed/declared` with full hash/size/producer, `extract_error`, and null extracted value. Successful extracted JSON null is represented by `resolved` with both errors null. `ReadbackEvidenceManifest.evidence` is sorted by UTF-8 name, names are unique, and its manifest hash follows the canonical hash rules below. The manifest and all extracted values recursively reject floats.

### Canonical content hashes

LLD-02 owns these content preimages; LLD-03 owns event, chain, and signature bytes. For every preimage below, dump with `mode="json", by_alias=True`, include every declared null, preserve tuple order, let RFC 8785 sort object members, reject floats recursively, encode the JCS text as UTF-8, and prepend the shown ASCII domain plus NUL:

- `DefinitionOfDone.body_hash = sha256(b"ASSAY-DOD-BODY-V1\x00" || JCS({task_id, reason, evidence, context, criteria, readback, compilation}))`. The service-owned fields excluded are exactly serialized `schema`, `version`, `author`, `recorded_at`, `standard`, and `body_hash`; no other field is omitted.
- `EvidenceManifest.manifest_hash = sha256(b"ASSAY-EVIDENCE-MANIFEST-V1\x00" || JCS(manifest without manifest_hash))`. Its input therefore includes task/outcome ids, submission DoD version, worker (including outcome-only worker version), artifacts, normalized evidence, actuals, service-recorded provenance, and assigned follow-up ids/content. Changing any of them changes the manifest.
- `Outcome.manifest_hash` must equal that complete `EvidenceManifest.manifest_hash`; the equality validator above prevents a replay from changing worker, artifacts, follow-ups, or another manifest member while retaining the old hash.
- `ReadbackEvidenceManifest.manifest_hash = sha256(b"ASSAY-READBACK-MANIFEST-V1\x00" || JCS(manifest without manifest_hash))`.
- Intake separately computes `submission_request_hash = sha256(b"ASSAY-SUBMIT-OUTCOME-REQUEST-V1\x00" || JCS(the complete alias-mode SubmitOutcomeRequest))` before side effects. TD-18 idempotency compares this whole submitted request content, including `assess`; it is projection metadata, not a new signed `Outcome` field.

`dod_body_hash_vectors.json`, `outcome_manifest_hash_vectors.json`, `readback_manifest_vectors.json`, and `submission_idempotency_hash_vectors.json` pin full preimages, alias spelling, included nulls, ordering, domain prefixes, and digests. LLD-03's event/signature vectors consume these hashes but do not redefine them.

Other validators: a CEL deterministic criterion (`runner is None`) has `assert` only; rubric has rubric text/threshold only; human has neither. A criterion with a custom `runner` remains in the automated gate for AD ordering but is not a CEL “deterministic criterion” for this field rule: it has `runner` plus `runner_sha256` and no CEL `assert`; under `sandbox.runner=subprocess` registration refuses it unless `sandbox.allow_unisolated` is true (AD §7.5). Binding requires readback; discovery alone permits followups; ordinary declarations and outcomes use `EvidenceState` only, while `ReadbackSourceDecl` requires literal `committed`; reassessment has `reassessment_of` and no `supersedes`; reissue may have `supersedes` and is record kind; escalation has exactly one of criterion/trigger, and null verdict only for `assessment_failed`; signal/review attribution uses exactly one of criterion id/gap where required; all identifiers are unique within their containing tuple. The `EscalationTrigger` literals are exactly AD §6.2/§6.9's policy/infrastructure trigger list; human and open-rubric escalations identify their criterion instead. A committed `SignalResult` requires a manifest with matching verdict/signal ids; every other signal result requires null manifest. `SignalResult.escalations` follows atomic event order: duplicate escalation first, mismatch escalation second; no other signal result may return more than one escalation. Intake assigns one new ULID to each `FollowupProposalInput` in tuple order and stores the resulting `FollowupProposal`; callers cannot provide proposal ids. Pending audit reviews have null reviewer/result/reason/attribution; resolved reviews require reviewer, result and non-empty reason, and disagreement requires exactly one of criterion/gap. A `RateReading` with `n=0` has all value/confidence fields null; ordinary rates set `statistical_half_width == confidence_half_width` and `disagreement_penalty=0`; rubric means populate both components and set the final half-width to their clamped sum as specified by LLD-09. A `RatioReading` with `n=0` has null value/width, and with `n=1` has a value but null width. `RubricAssessment.truncated` is true iff `truncation_cuts` is non-empty; each cut records the evidence name, first omitted chunk, omitted chunk count, and hash of the omitted canonical rendering as AD §7.6 requires. Fractional judge sampling parameters are `DecimalText`, never binary floats.

Signed-record duplication is checked, not trusted: `VerdictBody` model validation requires `criteria == assessment.criteria` and `context_values == assessment.context_values`; `DefinitionOfDone` model validation requires every `DodCompilation.criteria[i].criterion` to equal its corresponding `criteria[i]` in order. Because `Outcome` stores only the manifest hash rather than embedding the manifest, the constructor/replay service runs one pair validator before append or projection: it requires the outcome's evidence, worker, artifacts, actuals, provenance, followups, ids, and submission DoD version to equal `EvidenceManifest`, then verifies the hash. A candidate mismatch is validation failure and a persisted mismatch is an integrity failure; no unchecked duplicate copy is signed.

### 5.1 Public request and result models

```python
class InitializeWorkspaceRequest(BaseModel):
    task_type: str | None = None
    work_type: Literal["delivery","discovery"] = "delivery"
    pack: str | None = None
    mode: Literal["persistent","ephemeral"] = "persistent"
    tier: Literal["co-located","separated"] = "co-located"

class InitializeWorkspaceResult(BaseModel):
    workspace: str
    created_paths: tuple[str, ...]
    existing_paths: tuple[str, ...]
    mode: Literal["persistent","ephemeral"]
    trust_tier: Literal["co-located","separated"]
    guidance: tuple[str, ...]

class TaskDocumentSource(BaseModel):
    path: FileReference
    trusted_ref: BoundedText | None = None

class RegisterTaskRequest(BaseModel):
    document: str | None = None
    source: TaskDocumentSource | None = None
    task_id: TaskId | None = None
    sample_evidence_dir: str | None = None
    reassess: bool = False
    signature_file: str | None = None

class ReassessmentFailure(BaseModel):
    outcome_id: OutcomeId
    error: ErrorDetail

class RegisterTaskResult(BaseModel):
    task: Task
    dod: DefinitionOfDone
    standard_created: bool
    reassessments: tuple[Verdict, ...] = ()
    reassessment_failures: tuple[ReassessmentFailure, ...] = ()

class CancelTaskRequest(BaseModel):
    task_id: TaskId
    reason: str
    signature_file: str | None = None

class CancelTaskResult(BaseModel):
    task_id: TaskId
    cancelled_escalations: tuple[Ulid, ...]
    withdrawn_outcomes: tuple[OutcomeId, ...]
    closed_readbacks: tuple[Ulid, ...]

class EvidenceSubmission(BaseModel):
    name: EvidenceName
    media_type: str
    ref: str | None = None
    inline: JsonValue | None = None
    produced_at: UtcTimestamp | None = None
    state: EvidenceState | None = None

class SubmitOutcomeRequest(BaseModel):
    task_id: TaskId
    outcome_id: OutcomeId
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceSubmission, ...]
    actuals: Actuals = Field(default_factory=Actuals)
    provenance: ProvenanceInput | None = None
    followups: tuple[FollowupProposalInput, ...] = ()
    assess: bool = False

class SubmitOutcomeResult(BaseModel):
    outcome: Outcome
    idempotent: bool
    verdict: Verdict | None = None

class AssessRequest(BaseModel):
    task_id: TaskId
    outcome_id: OutcomeId | None = None
    context: FrozenMapping[BoundedText, JsonValue] = Field(default_factory=dict)
    dod_version: int | None = Field(default=None, ge=1)
    context_live: bool = False

class AssessResult(BaseModel):
    verdict: Verdict
    existing: bool
    sweep_event_ids: tuple[Ulid, ...] = ()

class GetVerdictRequest(BaseModel):
    verdict_id: Ulid

class GetVerdictResult(BaseModel):
    verdict: Verdict
    sweep_event_ids: tuple[Ulid, ...] = ()

class ImportVerdictRequest(BaseModel):
    verdict: Verdict
    chain_segment: FileReference | None = None

class ImportVerdictResult(BaseModel):
    verdict: Verdict
    idempotent: bool
    signed_attempt: int = Field(ge=1)
    effective_attempt: int = Field(ge=1)
    fact_written: bool
    segment_verified: bool

class ResolveRequest(BaseModel):
    escalation_id: Ulid
    decision: Literal["accept","reject"]
    reason: str
    signature_file: str | None = None

class ResolveResult(BaseModel):
    escalation: Escalation
    verdict: Verdict

class EscalationQuery(BaseModel):
    task_id: TaskId | None = None
    state: Literal["open","resolved","expired","cancelled"] | None = "open"

class EscalationListResult(BaseModel):
    items: tuple[Escalation, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()

class SignalRequest(BaseModel):
    verdict_id: Ulid
    kind: Literal["reopened","rolled_back","complaint","defect","confirmed_good","committed","not_executed"]
    source: str
    at: UtcTimestamp
    reason: str
    criterion_id: CriterionId | None = None
    gap: bool = False
    committed_evidence: tuple[EvidenceSubmission, ...] = ()
    withdraws: Ulid | None = None

class SignalResult(BaseModel):
    signal: OutcomeSignal
    readback_state: Literal["not_applicable","committed","not_executed","leaked"]
    readback_manifest: ReadbackEvidenceManifest | None = None
    escalations: tuple[Escalation, ...] = ()

class AuditQuery(BaseModel):
    task_type: str | None = None
    state: Literal["pending","resolved"] | None = "pending"

class AuditQueueItem(BaseModel):
    audit_id: Ulid
    verdict_id: Ulid
    task_type: str
    standard: StandardIdentity
    state: Literal["pending","resolved"]
    requested_at: UtcTimestamp
    selection: AuditSelection
    review: AuditReview | None = None

class AuditListResult(BaseModel):
    items: tuple[AuditQueueItem, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()

class PendingQuery(BaseModel):
    task_id: TaskId | None = None
    kinds: tuple[Literal["escalation","audit"], ...] = ("escalation", "audit")

class PendingListResult(BaseModel):
    escalations: tuple[Escalation, ...] = ()
    audits: tuple[AuditQueueItem, ...] = ()
    sweep_event_ids: tuple[Ulid, ...] = ()

class AuditReviewRequest(BaseModel):
    audit_id: Ulid
    result: Literal["agree","disagree"]
    reason: str
    criterion_id: CriterionId | None = None
    gap: bool = False
    signature_file: str | None = None

class FollowupAckRequest(BaseModel):
    followup_id: Ulid
    task_id: TaskId

class RankQuery(BaseModel):
    task_type: str
    work_type: Literal["delivery","discovery"]
    days: int | None = Field(default=None, ge=1)
    last: int | None = Field(default=None, ge=1)
    standard: str | None = None

class RankComponents(BaseModel):
    eligible_sample: bool
    first_pass_acceptance: RateReading
    post_acceptance_failure: RateReading
    cost_ratio: RatioReading

class RankedAgent(BaseModel):
    rank: int = Field(ge=1)
    scorecard: Scorecard
    components: RankComponents
    composite_display: DecimalText | None

class RankResult(BaseModel):
    query: RankQuery
    agents: tuple[RankedAgent, ...]

class ScorecardQuery(BaseModel):
    agent_id: AgentId
    task_type: str | None = None
    work_type: Literal["delivery","discovery"] | None = None
    days: int | None = Field(default=None, ge=1)
    last: int | None = Field(default=None, ge=1)
    standard: str | None = None

class ScorecardShowResult(BaseModel):
    cards: tuple[Scorecard, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()

class CheckerReportQuery(BaseModel):
    task_type: str | None = None
    standard: str | None = None

class CheckerReport(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    groups: tuple[CheckerGroup, ...]

class LayerMixQuery(BaseModel):
    task_type: str | None = None
    standard: str | None = None

class LayerMixReport(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    groups: tuple[LayerMixGroup, ...]

class CalibrationAddRequest(BaseModel):
    rubric_id: str
    evidence_hashes: tuple[Sha256Hex, ...]
    clause_grades: FrozenMapping[str, int]
    rationale: str

class CalibrationExample(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    example_id: Ulid
    rubric_id: str
    evidence_hashes: tuple[Sha256Hex, ...]
    clause_grades: FrozenMapping[str, int]
    rationale: str
    recorded_at: UtcTimestamp

class CalibrationRunRequest(BaseModel):
    rubric_id: str
    example_ids: tuple[Ulid, ...] = ()

class CalibrationRunReport(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    run_id: Ulid
    rubric_id: str
    example_count: int = Field(ge=1)
    agreement: BasisPoints
    per_clause: FrozenMapping[str, BasisPoints]
    started_at: UtcTimestamp
    completed_at: UtcTimestamp

class ExportRequest(BaseModel):
    destination: str = "bundle.tar"
    since_seq: int | None = Field(default=None, ge=0)

class ExportResult(BaseModel):
    path: str
    first_seq: int = Field(ge=1)
    last_seq: int = Field(ge=1)
    head: Sha256Hex
    sha256: Sha256Hex
    entry_count: int = Field(ge=1)

class VerifyRequest(BaseModel):
    bundle: str
    against: str | None = None
    trusted_keys: str | None = None

class VerifyReport(BaseModel):
    valid: bool
    integrity: bool
    authenticity: bool
    continuity: bool
    trust_source: Literal["bundle-only","pinned","against","pinned+against"]
    trust_tier: Literal["co-located","separated"] | None
    head_seq: int = Field(ge=0)
    head_hash: Sha256Hex
    chain: "ChainReport"
    key_timeline: "KeyTimeline"
    signatures: tuple["SignatureReport", ...]
    trusted_keys: "TrustedKeySet | None" = None
    errors: tuple[SafeError, ...] = ()

class RotateKeyRequest(BaseModel):
    pass

class RotateKeyResult(BaseModel):
    created: Key
    retired: Key

class RebuildReport(BaseModel):
    event_count: int = Field(ge=0)
    head_seq: int = Field(ge=0)
    head_hash: Sha256Hex
    table_counts: FrozenMapping[str, int]
    projector_versions: FrozenMapping[str, int]

class BackupRequest(BaseModel):
    destination: str

class BackupReport(BaseModel):
    destination: str
    source_snapshot_seq: int = Field(ge=0)
    source_snapshot_hash: Sha256Hex
    destination_seq: int = Field(ge=0)
    destination_hash: Sha256Hex
    source_after_seq: int = Field(ge=0)
    source_after_hash: Sha256Hex
    event_count: int = Field(ge=0)

class SchemaExportRequest(BaseModel):
    destination: str = "schemas"

class SchemaExportResult(BaseModel):
    destination: str
    files: tuple[str, ...]
    aggregate_sha256: Sha256Hex
```

Request validators enforce at most one of `days`/`last` (neither means all history), exactly one non-null ordinary evidence `ref`/`inline` (top-level JSON null is not a valid inline item), committed evidence only for committed signals, at least one committed item with `ref` non-null/`inline` null, attribution exclusivity, non-empty reasons, unique ids, valid clause grades 0..4, and path arguments as non-empty strings. `EvidenceSubmission.state` accepts every pre-acceptance `EvidenceState`; a worker-supplied `computed` or `observed` value is valid request syntax and is recorded for attribution, then Gate 0 fails it with `evidence_state` under AD §5.3/TD-08. `committed` is rejected by the request model.

`SubmitOutcomeRequest.provenance` accepts only `ProvenanceInput(trace_id, spans_ref)`; callers cannot submit service-computed hashes, stored spans, sizes, or counts. `RegisterTaskRequest.document` is already-decoded UTF-8 text, not bytes. Ordinarily exactly one of `document` or `source` is present. If `dod.trusted_root` or `dod.trusted_ref` is configured, `source` is required, inline `document` is forbidden, and the service reads the file itself after enforcing the root/ref; an ephemeral trusted-ref read resolves the commit and fills `VerdictSubject.template_ref {path, commit}`. `TaskDocumentSource.trusted_ref` is either null or exactly equal to the configured `dod.trusted_ref`; when null, the service uses the configured ref, and when no ref is configured it must remain null. A caller cannot select or substitute another ref. Path containment, Git resolution, ref equality, and filesystem existence are service checks, not standalone model validators.

`ImportVerdictResult.segment_verified` is true exactly when a supplied chain segment proved the verdict's `chain_seq`/`chain_head` position; it is false when no segment was supplied. Signature/trusted-key verification is mandatory in either case and is not what this flag reports (TD-37, TD-40).

LLD-03 owns `ChainReport`, `KeyTimeline`, `SignatureReport`, and `TrustedKeySet`; they are public nested types of `VerifyReport`, not alternate report definitions. `head_seq/head_hash` must equal `chain.head`; `continuity == chain.valid` plus any `--against` anchor match; `integrity` additionally requires every bundle artifact/manifest/payload check owned by LLD-09; `authenticity` requires every signature report valid and, when supplied, every timeline signing key to match the pinned set; `valid` is true exactly when integrity, authenticity, and continuity are true and `errors` is empty. `signatures` is ordered by containing source event sequence then verdict id. `key_timeline.chain_head` equals `chain.head`. `trusted_keys` is non-null exactly when `VerifyRequest.trusted_keys` is supplied. `trust_source` is `bundle-only` with neither external input, `pinned` with only trusted keys, `against` with only an external verdict/head witness, and `pinned+against` when both independent checks are supplied. Bundle-only can report cryptographic authenticity but must retain its documented unpinned trust warning.

## 6. DoD input and normalization

Input-only models are not event models. Version, author, recorded time, body hash, and standard identity are forbidden input keys.

```python
ThresholdInput = DecimalInput

class BudgetInput(BaseModel):
    tokens: int | None = Field(default=None, ge=0)
    wallclock_minutes: DecimalInput | None = None
    cost: DecimalInput | None = None

class CriterionInput(BaseModel):
    id: CriterionId
    check: Literal["deterministic","rubric","human"]
    assert_: str | None = Field(default=None, alias="assert")
    rubric: str | None = None
    threshold: ThresholdInput | None = None
    evidence: tuple[EvidenceName, ...] = ()
    gating: bool = True
    binding: bool = False
    when: str | None = None
    min_state: EvidenceState | None = None
    on_timeout: Literal["reject","hold"] | None = None
    deadline: DurationText | None = None
    runner: str | None = None
    runner_sha256: Sha256Hex | None = None

class ReadbackInput(BaseModel):
    evidence: FrozenMapping[EvidenceName, ReadbackSourceDecl]
    assert_: str = Field(alias="assert")
    expected_within: DurationText | None = None

class CanonicalDodInput(BaseModel):
    extends: str | None = None
    reason: str
    evidence: FrozenMapping[EvidenceName, SourceDecl] = Field(default_factory=dict)
    context: FrozenMapping[BoundedText, ContextBinding] = Field(default_factory=dict)
    criteria: tuple[CriterionInput, ...] = ()
    readback: ReadbackInput | None = None

class NormalizedTaskPolicyOverrides(BaseModel):
    budget: BudgetInput | None = None
    provenance: Literal["optional","required","retained"] | None = None
    audit_sample_rate: BasisPoints | None = None
    followup_allowed: bool | None = None
    readback_expected_within: DurationText | None = None

class CanonicalTaskFile(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task: TaskId | None = None
    task_type: str
    work_type: Literal["delivery","discovery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: bool = False
    budget: BudgetInput | None = None
    provenance: Literal["optional","required","retained"] | None = None
    audit: AuditPolicyInput | None = None
    followup: FollowupPolicyInput | None = None
    dod: CanonicalDodInput

class ShorthandTaskFile(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task: TaskId | None = None
    task_type: str
    work_type: Literal["delivery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: Literal[False] = False
    budget: BudgetInput | None = None
    provenance: Literal["optional","required","retained"] | None = None
    audit: AuditPolicyInput | None = None
    followup: FollowupPolicyInput | None = None
    definition_of_done: tuple[CriterionInput, ...] = Field(min_length=1)

class TaskFile(ContractRootModel[CanonicalTaskFile | ShorthandTaskFile]):
    """Before-validation dispatch: `dod` XOR `definition_of_done`; no wire discriminator."""

class TemplateReference(BaseModel):
    ref: Annotated[str, AfterValidator(validate_template_ref)]
    version: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]*$")]

class ResolvedTemplate(BaseModel):
    reference: TemplateReference
    document: CanonicalTaskFile
    source: Literal["builtin","entry-point"]
    body_sha256: Sha256Hex

class TemplateRegistry(Protocol):
    def resolve(self, reference: TemplateReference) -> ResolvedTemplate: ...

class EvidenceAlias(BaseModel):
    original: EvidenceName
    alias: Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")]

class CompiledCriterion(BaseModel):
    criterion: Criterion
    assertion: "PortableCelArtifact | None" = None
    guard: "PortableCelArtifact | None" = None
    guard_dependencies: "GuardDependencyPlan"

class DodCompilation(SchemaAliasModel):
    schema_: Literal["assay/compilation-v1"] = Field(
        default="assay/compilation-v1", alias="schema"
    )
    evidence_aliases: tuple[EvidenceAlias, ...]
    criteria: tuple[CompiledCriterion, ...]
    readback: "PortableCelArtifact | None" = None
    compilation_digest: Sha256Hex

class NormalizedRegistration(BaseModel):
    task: Task
    dod: DefinitionOfDone
    normalized_body: JsonValue
    standard_body: JsonValue
    standard: StandardIdentity
    template: ResolvedTemplate | None = None
    task_policy_overrides: NormalizedTaskPolicyOverrides
```

`TaskFile` dispatch is exact: presence of `dod` selects `CanonicalTaskFile`, presence of `definition_of_done` selects `ShorthandTaskFile`, both or neither fails before union validation. All models forbid extras. Canonical `reason` is trimmed and non-empty. Shorthand cannot be discovery or binding and expands with reason `initial registration`; richer tasks use canonical form. AD provides no default task type, so shorthand requires explicit `task_type`; the invented `task_type="general"` default is removed. `task_type`, task id, criterion ids, evidence/context names, template refs, and expression strings are trimmed/non-empty; identifier uniqueness and check-specific field rules are the recorded-model rules in §5. Canonical `criteria` may be empty before template resolution so a file containing only `extends` plus required task metadata can validate; `min_length=1` is enforced on the merged criteria after step 6. Shorthand still requires at least one criterion because it cannot extend a template. Task policy appears only at the architecture-owned locations: top-level `budget`, `provenance`, `audit`, and `followup`, plus `dod.readback`; a `config` map or dotted task key is an unknown field and is rejected. Policy fields have no parser defaults: omitted fields normalize to null in `NormalizedTaskPolicyOverrides`, while explicit YAML null for a policy object/member is rejected. `BudgetInput` may contain only explicitly non-null limits; omitted members do not clear a configured limit.

`AuditPolicyInput.sample_rate` and `CriterionInput.threshold` accept only human decimal lexical values in inclusive `0..1`; YAML/environment/CLI integers are numeric values, so `threshold: 1` means 100%, never one basis point, while `True` is not `1`. More than four fractional digits or a value whose multiplication by 10,000 is non-integral fails. Integer `BasisPoints` are accepted only at the Python recorded/config model boundary (`Criterion`, `AuditPolicy`, `JudgeConfig`, `AuditConfig`), never from YAML, environment, or CLI. `sample_rate_bp` does not exist. Omitted or empty `audit` produces no task override; explicit `sample_rate: 0.05` normalizes to 500 bp, while the built-in 500-bp default is applied only by final configuration resolution.

The two architecture examples and both SA scenario files are executable fixtures, not illustrative near-misses:

- `dod/ad-5.2-canonical.yaml` is AD §5.2 canonical; YAML `wallclock_minutes: 30` normalizes to decimal text `"30"`.
- `dod/ad-5.2-shorthand.yaml` is AD §5.2 shorthand with explicit `task_type` (AD supplies no default); scalar `evidence: perf-trace` normalizes to `("perf-trace",)`.
- `dod/sa-s2-billing-dispute.yaml` is SA S2.
- `dod/sa-s3-applied-science.yaml` is SA S3 and exercises `metrics.lift >= 0.05` on the built-in CEL runner.

`ResolvedTemplate.document.task` must be null and its reference must equal the requested parsed reference. Built-in refs full-match `packs/<domain>/<name>@<version>`; third-party refs full-match `<pack-name>/<name>@<version>`, where every name segment full-matches `[a-z][a-z0-9-]*`, `version` full-matches `[1-9][0-9]*`, and the third-party pack name `packs` is reserved. The final `@` is the only version separator. An `assay.packs` entry-point value is an importable package, and its template is exactly `<pkg>/<name>/<version>.yaml`; path refs, empty/traversal segments, nested `extends`, and version aliases are forbidden.

`ResolvedTemplate.body_sha256 = sha256(b"ASSAY-TEMPLATE-BODY-V1\x00" || JCS(the normalized template content without task identity))`. A task override never changes that template hash. Template immutability is keyed by `(ref, version)` and `ResolvedTemplate.body_sha256`, and is checked inside the registration compare-and-append precondition. Standards are keyed by `(ref, version, StandardIdentity.hash)`; the standard hash is the domain-separated expanded-criteria hash after task overrides, so variants remain distinguishable without mutating template identity. Template-supplied policy participates as the task layer, not as file or built-in configuration.

One hardened YAML loader is used for task and config files. Its resolver table is exact: plain booleans are only lower-case `true`/`false`; decimal integers accept `_` separators (`150_000`) and normalize to strict Python integers; accepted non-integer decimal scalars retain lexical text as `DecimalLexeme(kind="decimal", text=...)`. That is the same typed lexical form used by extraction; the loader never returns a bare `DecimalText` for a YAML decimal. Spellings `1e3`, `.5`, `+1.0`, and `1.` are rejected as registration error type `float`, as are binary floats supplied by a library caller. The YAML 1.1 float regex matching `1.2.3`, `.`, `-.`, `+.`, and `1..` is a known erratum; these scalars remain strings and are not rejected. The loader also rejects implicit timestamps, sexagesimal, octal/hex spellings, `.inf`/`.nan`, explicit tags, aliases, merge keys, and duplicate mapping keys. A YAML syntax error while parsing the document is `input_malformed` with `parameter="document"`, `format="yaml"`, and one-based line and column on CLI, MCP, HTTP, and direct-library surfaces; it is never wrapped as `validation_failed`. No additional document-byte, nesting-depth, regex-length, or startup-cost ceiling is introduced here.

Context values have two accepted forms: a scalar/list/map shorthand becomes `ContextBinding(resolver="static", value=<that value>)`, while an object form is validated by its selected resolver. `static` requires `value` and forbids `url/select`; `https` requires an absolute URL template and permits `select`; plugin resolvers supply equivalent per-resolver validators. `select` must compile as JMESPath at registration. In an HTTPS template the scheme, host, and port are literal text with no braces; interpolation is allowed only in path/query components and is URL-encoded, enforcing AD §7.7's SSRF control.

The evidence name `provenance` is reserved for `provenance: retained`: retained mode requires it as `dod.evidence.provenance`, and other provenance modes forbid that name. Criteria, context dependencies/templates, readback, and every CEL expression are forbidden from referencing it (AD §5.3, TD-41). `DodCompilation.evidence_aliases` covers the union of ordinary and readback evidence names: ordinary declaration order first, then previously unseen readback names in readback declaration order. It records each original name and normalized CEL alias once, and collision checks run across that union. Submissions, manifests, `AssertionEnv.evidence`, and both `ReadbackEnv` maps are keyed by original names; only the CEL activation uses aliases.

Normalization is a pure function:

```python
def normalize_task_file(
    document: str,
    *,
    task_id_override: TaskId | None,
    actor: Actor,
    next_version: int,
    recorded_at: datetime,
    template_registry: TemplateRegistry,
    config_layers: "ConfigLayers",
    runner: CheckRunner,
) -> NormalizedRegistration: ...
```

Algorithm:

1. Parse the already-decoded UTF-8 text with the single hardened YAML loader above and require one mapping.
2. Reject aliases/merge keys/tags, duplicate mapping keys, unknown fields, disallowed resolver forms, and floats; do not add a document-byte or depth ceiling.
3. If `definition_of_done` exists, reject simultaneous `dod`; expand the list to `dod.criteria`; default `work_type=delivery`; convert a scalar criterion `evidence` name to a one-item tuple; infer no source declaration.
4. Determine identity: file `task` XOR `task_id_override`; both or neither is an error.
5. Resolve `extends` only through the exact built-in/entry-point pack grammar and layout above. Reject nested `extends` in the resolved template.
6. Deep-merge template then task override: maps merge by key; `criteria` replace by matching criterion id and append new ids in task order; scalar fields replace. Duplicate ids fail. Validate `min_length=1` on the merged criteria, not on the pre-merge canonical file.
7. Normalize the union of ordinary and readback evidence names to CEL identifiers by replacing `-` with `_`; require `^[A-Za-z_][A-Za-z0-9_]*$`; persist every original/alias pair in the order above; reject collisions, CEL names, reserved roots `context`, `outcome`, `task`, `proposal`, `committed`, and all non-provenance uses of reserved `provenance`.
8. Apply source mutable defaults: `https=true`; `file/git/gh-artifact=false`; explicit value wins.
9. Convert rubric threshold decimal in `[0,1]` to exact basis points; more than four fractional digits fails rather than rounds.
10. Preserve presence while normalizing top-level budget/provenance/audit/followup and readback `expected_within` into `NormalizedTaskPolicyOverrides`; resolve each task-policy leaf once using §8, construct recorded `Task`/`ReadbackContract` fields from those values, and record every winning source in `Task.policy_sources`. Assessment reads the recorded Task/DoD and never re-resolves task policy. Require readback for any binding flag. Reject explicit policy nulls, any `config` map, or dotted task-policy key rather than applying precedence.
11. Compile `assert`, `when`, and readback expressions through the explicit `runner`; for each guard, persist its direct roots and exact `GuardDependencyPlan`. Build `DodCompilation`, then set `compilation_digest = sha256(b"ASSAY-DOD-COMPILATION-V1\x00" || JCS(compilation without compilation_digest))`; no I/O or sample evaluation occurs.
12. Compute `body_hash` from the exact §5 preimage.
13. Compute `expanded_criteria_hash = sha256(b"ASSAY-STANDARD-CRITERIA-V1\x00" || JCS(criteria))`. Standard is `{ref, version, hash}` when extended, otherwise `{null,null,expanded_criteria_hash}`.
14. Embed the immutable `DodCompilation` in the recorded `DefinitionOfDone` and return recorded models plus template body/hash and normalized task-policy overrides. Persistence and author checks occur in the registration service.

The registration caller chooses `runner` deterministically before invoking this pure function: the first explicit `check_runners=` entry wins; with none, use the sole built-in `cel-expr-python` runner. No plugin discovery or platform-specific handle enters normalization, and every choice must emit the same runner-neutral artifact (R1-08, LLD-01 §6.3).

On a later DoD registration, the compare-and-append precondition requires existing immutable Task metadata to equal the proposed values; only `current_dod_version`, `assigned_to`, and `state` may differ under AD §5.1. A change to task type, work type, binding, effective policy, registration time, or other immutable metadata raises `state_conflict`. The same transaction checks template immutability and standard identity before appending.

## 7. CEL contract

```python
class CelFieldDecl(BaseModel):
    name: str
    type: "CelTypeRef"

class CelTypeRef(BaseModel):
    kind: Literal["dyn","null","bool","int","double","string","timestamp","duration","list","map","object"]
    element: "CelTypeRef | None" = None
    key: "CelTypeRef | None" = None
    value: "CelTypeRef | None" = None
    object_name: str | None = None
    fields: tuple[CelFieldDecl, ...] = ()

class CelVariableDecl(BaseModel):
    name: str
    type: CelTypeRef

class AssertionTypeEnv(SchemaAliasModel):
    schema_: Literal["assay/cel-type-env-v1"] = Field(
        default="assay/cel-type-env-v1", alias="schema"
    )
    profile: Literal["assay/cel-profile-v1"] = "assay/cel-profile-v1"
    variables: tuple[CelVariableDecl, ...]
    environment_digest: Sha256Hex

class PortableCelArtifact(SchemaAliasModel):
    schema_: Literal["assay/cel-artifact-v1"] = Field(
        default="assay/cel-artifact-v1", alias="schema"
    )
    profile: Literal["assay/cel-profile-v1"] = "assay/cel-profile-v1"
    profile_sha256: Sha256Hex
    checked_expr_descriptor_sha256: Sha256Hex
    source: str
    rewritten: str
    type_environment: AssertionTypeEnv
    checked_expr_b64url: Base64UrlNoPad
    checked_expr_sha256: Sha256Hex
    direct_evidence_roots: tuple[str, ...]
    direct_context_roots: tuple[str, ...]
    artifact_digest: Sha256Hex

class AssertionTypeEnvEnvelope(SchemaAliasModel):
    schema_: str = Field(alias="schema")
    profile: str
    variables: tuple[CelVariableDecl, ...]
    environment_digest: Sha256Hex

class PortableCelArtifactEnvelope(SchemaAliasModel):
    schema_: str = Field(alias="schema")
    profile: str
    profile_sha256: Sha256Hex
    checked_expr_descriptor_sha256: Sha256Hex
    source: str
    rewritten: str
    type_environment: AssertionTypeEnvEnvelope
    checked_expr_b64url: Base64UrlNoPad
    checked_expr_sha256: Sha256Hex
    direct_evidence_roots: tuple[str, ...]
    direct_context_roots: tuple[str, ...]
    artifact_digest: Sha256Hex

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

class CelCompatibility(BaseModel):
    task_id: TaskId
    dod_version: int = Field(ge=1)
    artifact_digest: Sha256Hex
    compatible: bool
    runner: str
    runner_version: str
    artifact_schema: str
    error_code: CelCompatibilityCode | None
    error_context: FrozenMapping[str, JsonValue]

class CelActivation(BaseModel):
    artifact_digest: Sha256Hex
    values: FrozenMapping[str, "CelRuntimeValue"]

class ContextDependency(BaseModel):
    name: str
    direct_evidence_roots: tuple[str, ...]
    direct_context_roots: tuple[str, ...]

class GuardDependencyPlan(BaseModel):
    criterion_id: CriterionId
    guard_evidence_roots: tuple[str, ...]
    guard_context_roots: tuple[str, ...]
    stage_a_evidence: tuple[str, ...]
    stage_a_context_order: tuple[str, ...]
    stage_b_evidence: tuple[str, ...]
    stage_b_context_order: tuple[str, ...]

class TaskView(BaseModel):
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery","discovery"]
    budget: Budget
    registered_at: UtcTimestamp

class OutcomeView(BaseModel):
    actuals: Actuals
    submitted_at: UtcTimestamp
    attempt: int = Field(ge=1)
    worker: WorkerIdentity

class AssertionEnv(BaseModel):
    task: TaskView
    outcome: OutcomeView
    evidence: FrozenMapping[EvidenceName, "ExtractedValue"]
    context: FrozenMapping[str, "ExtractedValue"]

class ReadbackEnv(BaseModel):
    proposal: FrozenMapping[EvidenceName, "ExtractedValue"]
    committed: FrozenMapping[EvidenceName, "ExtractedValue"]

class CheckResult(BaseModel):
    status: Literal["pass","fail","evaluation_error"]
    reason: str
    observed: JsonValue | None = None
    expected: JsonValue | None = None

def build_type_environment(
    *,
    expression_kind: Literal["assert","when","readback"],
    evidence_identifiers: tuple[str, ...],
    context_identifiers: tuple[str, ...],
) -> AssertionTypeEnv: ...
def rewrite_expression(source: str, *, evidence: tuple[EvidenceAlias, ...]) -> str: ...
def compile_expression(source: str, env: AssertionTypeEnv, runner: CheckRunner) -> PortableCelArtifact: ...
def build_activation(
    artifact: PortableCelArtifact,
    env: AssertionEnv | ReadbackEnv,
    evidence_aliases: tuple[EvidenceAlias, ...],
) -> CelActivation: ...
def plan_guard_dependencies(
    criterion: Criterion,
    guard: PortableCelArtifact | None,
    assertion: PortableCelArtifact | None,
    contexts: dict[str, ContextDependency],
) -> GuardDependencyPlan: ...

def check_active_artifacts(
    dods: Iterable[DefinitionOfDone], runner: CheckRunner
) -> tuple[CelCompatibility, ...]: ...
```

`CheckRunner.check_compatibility(artifact, *, task_id, dod_version)` is pure. The
runner copies the caller-supplied `task_id` and `dod_version` unchanged into
`CelCompatibility`; neither identity is inferred from, nor added to, the
runner-neutral artifact.

`CheckRunner.execute(artifact, activation, *, task_id, dod_version)` takes the
same caller-supplied identity. Artifact, activation and recompile failures use
those values in error context; no placeholder task id or DoD version is added.

`assay/cel-profile-v1` permits CEL literals including doubles, field selection, constant-key indexing, list/map literals, conditionals, the standard logical/comparison/arithmetic operators, macros `has/all/exists/exists_one/filter/map`, and overloads for `size`, `contains`, `startsWith`, `endsWith`, `matches`, `int`, `double`, `string`, `bool`, `timestamp`, and `duration`. Doubles exist only in the transient CEL type environment and activation: source/extracted decimal lexical values become CEL doubles, while artifact metadata, events, manifests, verdicts, and all other signed records still contain no floats (TD-14). SA S3's `metrics.lift >= 0.05` is therefore valid. Mixed `int`/`double` comparison is part of the pinned profile: `500 == 500.0`, and ordering/equality overload selection cannot change a verdict or diverge between backends. The complete sorted overload-id set and the `cel.expr.CheckedExpr` `FileDescriptorSet` are committed fixtures; their JCS/protobuf SHA-256 values are `profile_sha256` and `checked_expr_descriptor_sha256`. Unknown extensions, `now()`, host callbacks, and I/O functions are compile errors.

The portable checked artifact is runner-neutral. `checked_expr_b64url` is unpadded base64url of deterministic protobuf serialization of the fixture-pinned `cel.expr.CheckedExpr`: expression ids are reassigned by depth-first pre-order starting at 1; every node has one type-map entry; reference-map entries contain sorted overload ids; map fields serialize by ascending numeric id; `source_info` and unknown protobuf fields are absent. A double constant is encoded by protobuf's fixed IEEE-754 field, but no decoded float is ever placed in the artifact's JSON/JCS preimage. `checked_expr_sha256` hashes the raw protobuf bytes. Type-environment variables, object fields, direct roots and all set-like tuples are unique and sorted by UTF-8 bytes. `environment_digest = sha256(b"ASSAY-CEL-TYPE-ENV-V1\x00" || JCS(type environment without environment_digest))`. `artifact_digest = sha256(b"ASSAY-CEL-ARTIFACT-V1\x00" || JCS(artifact without artifact_digest))`. Base64 text, roots and both embedded hashes are therefore covered. `CelTypeRef` permits `element` only for list, `key/value` only for map, and `object_name/UTF-8-sorted unique fields` only for object; all irrelevant fields must be null/empty.

Direct-root activation is normative. Reserved roots are `task`, `outcome`, `context`, `proposal`, and `committed`; evidence aliases normalize to top-level roots such as `refund_record`, never `evidence.refund_record`. Assert and `when` environments expose `TaskView` and `OutcomeView` with exactly AD §7.2's fields, plus `context` and the criterion's declared evidence aliases; they never expose evidence snapshots, retained provenance spans, or any other `Task`/`Outcome` field. Readback environments contain `proposal` and `committed` only: a `task`, `outcome`, `context`, or ordinary evidence reference in readback is a registration compile error. `AssertionEnv.evidence`, `ReadbackEnv.proposal`, and `ReadbackEnv.committed` are all keyed by original evidence names. `build_activation` receives the persisted original-to-alias map, converts ordinary evidence to top-level alias roots, converts proposal/committed member keys to aliases, and emits exactly the direct names in the artifact. Readback names are therefore present in `DodCompilation.evidence_aliases`; there is no second readback alias rule.

Typed decimal lexical nodes become CEL doubles; `UtcTimestamp` fields become CEL timestamps; `DurationText` fields become CEL durations. Nullable `Budget.wallclock_minutes`, `Budget.cost`, `Actuals.wallclock_minutes`, and `Actuals.cost` are declared as nullable CEL `double` fields in `TaskView`/`OutcomeView`, not strings, so `outcome.actuals.cost <= task.budget.cost` is numeric. Their recorded models and signed records continue to store canonical decimal text. A lexical decimal that cannot be represented as a finite CEL double is never silently rounded to infinity: a compile-time literal/static value is registration error type `cel_type` and a runtime value is `activation_contract_invalid`. Missing/extra names or a non-map readback binding is also `activation_contract_invalid`. The same builder is used for guards, deterministic assertions, and readback.

Each expression gets its own type environment. An assert and its `when` can name only the criterion's declared evidence. A guard's direct and transitive evidence roots must be a subset of that declaration. A readback expression gets only the readback declaration under `proposal` and `committed`. `cel/timestamp_duration_activation.json`, `cel/double_activation.json`, `cel/budget_actuals_numeric.json`, and `cel/mixed_numeric_comparison.json` run against the built-in runner and pin conversions, nullable numeric comparisons, `double()`, and mixed `int`/`double` behavior.

A finite CEL double produced by an expression is converted before entering `CheckResult.observed` or `expected` to the shortest decimal text that round-trips to the same IEEE-754 value; finite negative zero records `"0"` to preserve the packet's no-negative-zero decimal rule. A lexical decimal carried in from evidence or context retains its original `DecimalLexeme.text` when it is the value being recorded. NaN and positive/negative infinity are `evaluation_error`, never recorded values.

Evidence aliases colliding with any reserved root, with a CEL keyword/function/macro, or with another normalized alias are registration errors before compilation. Rewriting is AST-based, never regex. With exactly one declared evidence item, an unqualified field root becomes a selection on that evidence root except CEL keywords, functions/macros, bound variables, and reserved roots. The rewriter inserts the normalized alias plus `.` at the original identifier's byte offset reported by the parsed AST; every other source byte, including whitespace, comments, quotes, and line endings, remains unchanged. That exact rewritten text is covered by `artifact_digest`. With zero or multiple evidence items, an unknown unqualified root is a compile error. Compilation walks the checked AST and records every direct evidence root and every `context.<name>` selection; computed indexing of an evidence or context root is `dynamic_dependency` and registration fails. Context URL templates may interpolate declared evidence roots, `context.<name>` roots, and static literal parameters only. Parsing each template produces one `ContextDependency`; the context graph must be acyclic. A stable topological order uses UTF-8 context name order for simultaneous ready nodes.

`matches()` accepts only a string-literal pattern in this explicit allow-list grammar: literal characters; escaped regex metacharacters; concatenation and `|`; ordinary capturing groups and `(?:...)`; `.`, `^`; explicit character classes and ranges (including negated classes); and greedy quantifiers `?`, `*`, `+`, `{m}`, `{m,}`, and `{m,n}` with decimal bounds. Patterns are compiled without case-folding or other flags. The validator additionally requires both RE2 and Python `re` to compile the pattern, but dual compilation does not expand the allow-list. It rejects backreferences, look-around, conditionals, named groups, inline flags/case folding, lazy quantifiers, `$`, and the shorthand/boundary escapes `\d`, `\w`, `\s`, and `\b`; these exclusions cover known RE2/Python differences including `$` before a trailing newline. `cel/matches_intersection_vectors.json` is the sole fixture name for accepted and rejected vectors. No regex-length ceiling is added. CEL signed-64-bit integer overflow and division by zero both fail closed as `evaluation_error` on the built-in runner; neither wraps, saturates, nor raises outside the runner boundary. Runner conformance fixtures pin boundary arithmetic, overflow, division by zero, and doubles.

`plan_guard_dependencies` takes transitive closure from the guard's context roots through the context graph. The returned `GuardDependencyPlan.criterion_id` must equal the `Criterion.id` passed to the function and the corresponding `CompiledCriterion.criterion.id`; model validation rejects any mismatch. `stage_a_context_order` is that closure's topological order and `stage_a_evidence` is the union of direct guard evidence plus every evidence root required by those contexts. Stage B is exactly `(criterion.evidence ∪ evidence required by Stage-B context closure) - stage_a_evidence`; registration checks Stage A and Stage B are disjoint and that all context dependencies are declared by the criterion. `stage_b_context_order` is the topological closure of assertion context roots not already in Stage A. An unguarded criterion has empty guard/Stage-A tuples and the same complete Stage-B calculation. Every tuple is de-duplicated and sorted by UTF-8 bytes except context orders, which retain topological order. Unknown roots, undeclared evidence dependencies, cycles, and a Stage-B context needed to evaluate the guard are registration errors, never runtime choices. At runtime the Stage-A/Stage-B merge rejects every duplicate key, even when values compare equal, as `compiled_contract_invalid`; AD defines this as a compiled-contract fault, not last-write-wins or activation collision.

The built-in `cel-expr-python` adapter implements the LLD-01 artifact interface and executes `CheckedExpr` bytes directly. Compilation must normalize to the exact artifact above. The `CheckRunner` protocol remains open to third-party backends. Any backend that internally recompiles must make that path observable as `cel.internal_recompile=true`, compile `rewritten` under the persisted type environment to a candidate portable artifact, and require equality of canonical checked-expression bytes, roots, environment digest, profile/descriptor digests and final artifact digest before execution; it may then execute its private handle but may never persist or silently substitute it. A mismatch is non-retryable `compiled_recompile_mismatch`. R1-04 proves this ordering with a recompiling test runner whose execution spy remains untouched when comparison fails.

The persisted `DefinitionOfDone.compilation` is authoritative for assessment and rebuild. Registration stores each complete portable artifact, every `GuardDependencyPlan`, and the domain-separated aggregate digest in `task.registered`/`dod.version_recorded`. Artifact load first validates `PortableCelArtifactEnvelope`, whose `schema` version and `profile` are non-empty open strings rather than literals. This allows a structurally valid unknown version or profile to reach the corresponding unsupported classification. Load order is:

1. validate envelope field shape, canonical base64, and protobuf parse (`compiled_artifact_corrupt`);
2. recompute the checked-expression hash, require the pinned `CheckedExpr` descriptor hash, and require outer/type-environment profile strings to agree (`compiled_artifact_corrupt`);
3. recompute `environment_digest` (`compiled_type_environment_mismatch`);
4. recompute `artifact_digest` over the open-string envelope (`compiled_artifact_digest_mismatch`);
5. derive direct roots from the checked AST and compare persisted roots (`compiled_contract_invalid`);
6. recompute the DoD aggregate compilation digest (`compiled_contract_invalid`);
7. for the supported profile name, verify its pinned `profile_sha256` before capability checks (`compiled_artifact_corrupt`); for an unknown profile, the self-consistent hash remains covered by steps 4 and 6 because no local semantic pin exists;
8. classify an unknown artifact schema as `compiled_artifact_version_unsupported`, an unknown profile as `compiled_profile_unsupported`, and an unsupported checked overload as `compiled_artifact_unsupported`;
9. after recognized names pass, validate the strict `PortableCelArtifact` model and execute no source-only fallback.

Thus shape/base64/protobuf, checked-expression and descriptor hashes, environment digest, artifact digest, derived roots, aggregate digest, and any locally known profile pin are checked before unsupported capability is reported. Each check raises the listed LLD-01 code and none may trigger source-only execution. Steps 1–7 are `IntegrityFailure`; step 8 is `RuntimeConfigurationFailure`, exit 1, at startup/explicit preflight. A registration-time candidate fault is `validation_failed`. An explicit new DoD version may compile source to new artifacts, but an event upcaster cannot alter artifact bytes under an existing DoD version.

`check_active_artifacts(dods, runner)` is the pure R1-09 compatibility function. Its caller supplies, in stable task/version order, each open task's current DoD, every submitted/unassessed outcome's submission DoD, and every DoD referenced by a non-cancelled readback expectation (including terminal expectations that can receive duplicate signal facts). An explicit reassessment target outside that set is checked before its work begins. The function yields exactly one `CelCompatibility` per artifact, in artifact input order, including repeated digests; every result carries `task_id`, `dod_version`, and `artifact_digest`. A compatible result has `error_code=None` and an empty `error_context`. A failure carries the exact LLD-01 code, never a collapsed `corrupt_artifact` reason, and exactly that registry row's required context: corrupt/digest/type-environment failures use `{task_id,dod_version,artifact_digest}`; contract-invalid uses `{task_id,dod_version}`; recompile mismatch adds `{artifact_digest,runner}`; generic unsupported adds `{artifact_digest,runner}`; version/profile unsupported add `runner` but omit `artifact_digest` from context. The result's top-level identity fields remain present even when the registry context omits one of them.

R1-14 wires the function after store migration and R1-16 wires registration/current-DoD changes. Per TD-44 it runs before enabling writes: a failure disables write-capable operations and reports the runtime-configuration error, while passive reads, export, verify, backup, and rebuild remain available and do not instantiate a runner.

`AssessmentRecord.executed_artifact_digests` records execution order, retaining repeats: first all evaluated guards in DoD criterion order, then assertions for applicable CEL deterministic criteria in DoD order. A false guard contributes its guard digest but makes its assertion inapplicable. Readback never appears in this tuple; signal processing records it only in readback diagnostics. Runner name/version identify the backend, never the artifact format.

## 8. Configuration contract

`AssayConfig` has sections and keys exactly matching AD §7.16; every nested model forbids extras. Duration values normalize to the canonical largest exact unit (`300s` remains accepted, recorded effective form is `5m`). Decimal config thresholds convert to basis points in `EffectivePolicy`.

```python
class WorkspaceConfig(BaseModel):
    mode: Literal["persistent","ephemeral"] = "persistent"
    trust_tier: Literal["co-located","separated"] = "co-located"

class IdentityConfig(BaseModel):
    require_signature: tuple[Literal["resolve","audit.review","task.register","task.cancel"], ...] = ()
    allowed_signers: str | None = None
    trusted_keys: str | None = None

class DodConfig(BaseModel):
    trusted_root: str | None = None
    trusted_ref: str | None = None

class JudgeConfig(BaseModel):
    provider: str | None = None
    model: str | None = None
    base_url: str | None = None
    distinct_model: Literal["warn","strict"] = "warn"
    variants: int = Field(default=2, ge=1)
    min_confidence: BasisPoints = 6000
    on_low_confidence: Literal["record","escalate"] = "record"
    on_injection: Literal["open","fail","record"] = "open"
    max_evidence_tokens: int = Field(default=32_000, ge=1)
    token_budget: int = Field(default=250_000, ge=1)

class RubricConfig(BaseModel):
    always_run: bool = False

class AssessmentConfig(BaseModel):
    max_retries: int = Field(default=2, ge=0)
    escalate_after: int = Field(default=3, ge=1)

class EvidenceConfig(BaseModel):
    time_tolerance: DurationText = "5m"
    undeclared: Literal["accept","reject"] = "accept"
    max_extract_bytes: int = Field(default=10_485_760, ge=1)
    max_snapshot_bytes: int = Field(default=1_048_576, ge=1)

class ProvenanceConfig(BaseModel):
    mode: Literal["optional","required","retained"] = "optional"
    max_bytes: int = Field(default=8_388_608, ge=1)

class ReadbackConfig(BaseModel):
    expected_within: DurationText = "24h"

class HttpsResolverConfig(BaseModel):
    allow_hosts: tuple[str, ...] = ()

class ResolverConfig(BaseModel):
    https: HttpsResolverConfig = Field(default_factory=HttpsResolverConfig)
    credentials: FrozenMapping[str, str] = Field(default_factory=dict)

class BudgetConfig(BaseModel):
    tokens: int | None = Field(default=None, ge=0)
    wallclock_minutes: DecimalInput | None = None
    cost: DecimalInput | None = None
    on_breach: Literal["escalate","record"] = "escalate"

class EscalationConfig(BaseModel):
    deadline: DurationText = "72h"
    default: Literal["reject","hold"] = "reject"

class FollowupConfig(BaseModel):
    allowed: bool = False
    require_signoff: bool = False

class PolicyConfig(BaseModel):
    max_rework: int = Field(default=2, ge=0)
    min_n: int = Field(default=5, ge=1)

class ScorecardWeights(BaseModel):
    first_pass_acceptance: DecimalInput = "1"
    post_acceptance_failure: DecimalInput = "1"
    cost_ratio: DecimalInput = "1"
    latency_ratio: DecimalInput = "1"
    rubric_score: DecimalInput = "1"
    protocol_adherence: DecimalInput = "1"

class ScorecardConfig(BaseModel):
    weights: ScorecardWeights = Field(default_factory=ScorecardWeights)
    count_deadline_defaults: bool = False

class AuditConfig(BaseModel):
    sample_rate: BasisPoints = 500
    window_days: int = Field(default=30, ge=1)
    floor_per_window: int = Field(default=1, ge=0)
    new_agent_first_n: int = Field(default=3, ge=0)
    flagged_rate: BasisPoints = 5000

class CalibrationConfig(BaseModel):
    signal_window: DurationText = "30d"

class IndependenceConfig(BaseModel):
    process: Literal["strict","off"] = "strict"

class SandboxConfig(BaseModel):
    runner: Literal["subprocess","container"] = "subprocess"
    timeout: DurationText = "60s"
    memory_mb: int = Field(default=512, ge=1)
    allow_unisolated: bool = False

class StoreConfig(BaseModel):
    path: str = ".assay/assay.db"
    inline_max_bytes: int = Field(default=1_048_576, ge=0)
    busy_timeout: DurationText = "5s"

class SigningConfig(BaseModel):
    backend: Literal["file","keyring","ci-secret"] = "file"
    key_dir: str = ".assay/keys"

class McpHttpConfig(BaseModel):
    bind: str = "127.0.0.1"

class McpConfig(BaseModel):
    transport: Literal["stdio","streamable-http"] = "stdio"
    http: McpHttpConfig = Field(default_factory=McpHttpConfig)

BUILTIN_SECRET_PATTERNS: tuple[str, ...] = (
    r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{16,}\b",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"(?i)\b(?:api[_-]?key|secret|token)[ \t]*[:=][ \t]*['\"]?[A-Za-z0-9._~+/=-]{16,}",
    r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |)PRIVATE KEY-----",
)

class RedactionConfig(BaseModel):
    patterns: tuple[str, ...] = BUILTIN_SECRET_PATTERNS

class TelemetryConfig(BaseModel):
    otel: bool = False

class AssayConfig(BaseModel):
    actor: str | None = None
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    dod: DodConfig = Field(default_factory=DodConfig)
    judge: JudgeConfig = Field(default_factory=JudgeConfig)
    rubric: RubricConfig = Field(default_factory=RubricConfig)
    assessment: AssessmentConfig = Field(default_factory=AssessmentConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    provenance: ProvenanceConfig = Field(default_factory=ProvenanceConfig)
    readback: ReadbackConfig = Field(default_factory=ReadbackConfig)
    resolvers: ResolverConfig = Field(default_factory=ResolverConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    escalation: EscalationConfig = Field(default_factory=EscalationConfig)
    followup: FollowupConfig = Field(default_factory=FollowupConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    scorecard: ScorecardConfig = Field(default_factory=ScorecardConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    calibration: CalibrationConfig = Field(default_factory=CalibrationConfig)
    independence: IndependenceConfig = Field(default_factory=IndependenceConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    store: StoreConfig = Field(default_factory=StoreConfig)
    signing: SigningConfig = Field(default_factory=SigningConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)

class EffectiveJudgePolicy(BaseModel):
    provider: str | None
    model: str | None
    base_url_origin: str | None
    distinct_model: Literal["warn","strict"]
    variants: int = Field(ge=1)
    min_confidence: BasisPoints
    on_low_confidence: Literal["record","escalate"]
    on_injection: Literal["open","fail","record"]
    max_evidence_tokens: int = Field(ge=1)
    token_budget: int = Field(ge=1)

class EffectiveAuditPolicy(BaseModel):
    sample_rate: BasisPoints
    window_days: int = Field(ge=1)
    floor_per_window: int = Field(ge=0)
    new_agent_first_n: int = Field(ge=0)
    flagged_rate: BasisPoints

class EffectivePolicy(BaseModel):
    workspace: WorkspaceConfig
    judge: EffectiveJudgePolicy
    rubric: RubricConfig
    assessment: AssessmentConfig
    evidence: EvidenceConfig
    provenance: ProvenanceConfig
    readback: ReadbackConfig
    budget: BudgetConfig
    escalation: EscalationConfig
    followup: FollowupConfig
    policy: PolicyConfig
    audit: EffectiveAuditPolicy
    calibration: CalibrationConfig
    independence: IndependenceConfig
    sandbox: SandboxConfig

class EffectiveTaskPolicy(BaseModel):
    budget: Budget
    provenance: Literal["optional","required","retained"]
    audit: AuditPolicy
    followup: FollowupPolicy
    readback_expected_within: DurationText

ConfigLayerValue = ExtractedValue

class ConfigLayers(BaseModel):
    file: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)
    environment: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)
    cli: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)

class LoadedConfig(BaseModel):
    config: AssayConfig
    effective_policy: EffectivePolicy
    task_policy: EffectiveTaskPolicy
    source_by_leaf: FrozenMapping[
        str, Literal["builtin","file","task","environment","cli"]
    ]
```

`config_defaults.json` is the sole defaults golden and byte-pins the AD §7.16 surface text, including `sandbox.timeout: "60s"`, `escalation.deadline: "72h"`, `readback.expected_within: "24h"`, and `judge.min_confidence: 0.6`. The model stores parsed canonical values: durations use the largest exact unit (`60s` becomes `1m`) and rates use basis points (`0.6` becomes `6000`). Golden/default equality compares parsed model values, never reserialized source spelling, so canonical serialization does not create a false `60s` versus `1m` mismatch. There is no implicit Pydantic-only default. Secret-bearing config values are references to environment variable names, not secret text.

All config validators are normative:

- Every string path, provider/model name, host and environment-variable reference is trimmed and must be non-empty when non-null. `actor` is parsed by LLD-01; config cannot select the internal `assay` kind.
- `identity.require_signature` uses the canonical command ids `task.register`, `task.cancel`, `resolve`, and `audit.review`; duplicates are invalid and serialization sorts them by UTF-8 bytes. A non-empty set requires `allowed_signers`.
- `judge.provider` and `judge.model` are either both set or both null; `base_url` requires them. A DoD containing a rubric requires provider and model. `base_url`, when set, is an absolute HTTPS origin with no userinfo/query/fragment/path except `/`; HTTP is accepted only for loopback. `base_url_origin` records the normalized origin, never credentials.
- Human decimal rates `0..1` supplied through any `ConfigLayers` source for `min_confidence`, `sample_rate`, or `flagged_rate` convert exactly to basis points. This includes file, environment, CLI, direct `ConfigLayers` construction, and `Assessor.config_overrides`; `{"audit.sample_rate": 1}` always means 100% (`10000` bp), never one basis point. Integral `0..10000` basis points are accepted only when constructing the recorded/effective `JudgeConfig`, `AuditConfig`, or policy models directly, after the input-layer conversion boundary. More than four fractional digits is invalid. No binary float is accepted.
- Scorecard weights are non-negative `DecimalText`, and at least one is greater than zero. They only calculate `composite_display`; no validator or ranking path may use them to alter TD-26 ordering.
- Resolver allow-host entries normalize with IDNA and lower-case, contain only host plus optional explicit port, and reject userinfo/path/query/fragment. Credential-map keys use the same normalization and values match `^[A-Z_][A-Z0-9_]*$`; values name environment variables and are never treated as credentials themselves. A credential-key fault uses `field="config:resolvers.credentials"` (the LLD-01 configuration-key form), never a bare pointer or a host embedded in `field`.
- Every redaction pattern must compile with Python `re`, and duplicate patterns are invalid. The generated default is exactly `BUILTIN_SECRET_PATTERNS`; an explicit list replaces that default and the effective list is recorded by SHA-256, not plaintext, in diagnostics.
- In the co-located tier, relative paths are resolved against the workspace root and may not escape it. In the separated tier, the config source itself and `store.path`, `signing.key_dir`, `identity.allowed_signers`, `identity.trusted_keys`, and `dod.trusted_root` may be absolute so config, store, keys, signer lists, and trusted DoD root can live outside the worker's workspace (AD §7.14.1). Empty paths and NUL always fail; filesystem existence is checked only by the consuming operation.
- `workspace.mode=ephemeral` requires `dod.trusted_ref` and `signing.backend=ci-secret`; `ci-secret` is invalid in persistent mode. Ephemeral registration additionally rejects human/binding criteria under LLD-09. `sandbox.allow_unisolated=true` is meaningful only for `runner=subprocess`; it is normalized to false for `container`.
- Durations are positive, use only `ms|s|m|h|d`, and must convert to an integral millisecond count within signed 64-bit range. Host timeout/size enforcement uses the parsed integer, never wall-clock floats.
- `mcp.transport=stdio` ignores the HTTP bind at runtime but retains its default in the complete config; `streamable-http` validates an IP literal or DNS host with optional port. Authentication token material is environment-only and is not a config field.

Task files never contain general configuration overrides. Their only policy-bearing input is the canonical top-level `budget`, `provenance`, `audit`, and `followup` fields plus `dod.readback`; normalization produces presence-aware `NormalizedTaskPolicyOverrides`. A null in that normalized model means the raw field was omitted; an explicit raw null is invalid and is never interpreted as “apply the built-in.” Budget overrides merge per non-null limit; provenance, audit rate, followup allowed and readback window are scalar leaves. A present empty policy object produces no override. Template policy and direct task policy are one task layer, with the direct task overriding its template. Budget/provenance config defaults live at `budget.{tokens,wallclock_minutes,cost}` and `provenance.mode`; `budget.on_breach` and `provenance.max_bytes` remain separate global behavior. Judge budget, undeclared-evidence policy, size limits, breach policy, credentials, and every other setting cannot be changed by a task. A `config` block, a dotted task key, an explicit null policy value, or a duplicate policy value in another task-file location is validation failure, not a precedence case. The effective values and their leaf sources are resolved once at registration and copied into `Task`, `ReadbackContract`, and `Task.policy_sources`; assessment does not consult later configuration for immutable task policy.

```python
def load_config_layers(
    *,
    file_bytes: bytes | None,
    environment: Mapping[str, str],
    cli_overrides: Mapping[str, ConfigLayerValue],
) -> ConfigLayers: ...

def resolve_config(
    layers: ConfigLayers,
    *,
    task_overrides: NormalizedTaskPolicyOverrides,
) -> LoadedConfig: ...
```

`ConfigLayers` is flat: each of `file`, `environment`, and `cli` maps canonical dotted leaf names such as `resolvers.https.allow_hosts` to a parsed value. No nested object appears in one layer. Values use the same typed lexical tree as task input, so non-integer decimals are `DecimalLexeme`, integers remain integers, and input lists pass through the single list-to-tuple pre-validation pass. `load_config_layers` validates and retains only explicitly supplied leaves; it does not instantiate `AssayConfig` or apply Pydantic defaults. `resolve_config` resolves each leaf independently in order CLI → environment → canonical task override → file → built-in, then validates the complete `AssayConfig`. Task participation is limited to budget limits, `provenance.mode`, `audit.sample_rate`, `followup.allowed`, and `readback.expected_within`; all other leaves skip the task layer. Built-ins are read from `config_defaults.json` only after every higher layer is absent. `LoadedConfig.source_by_leaf` records the winner for every leaf and is copied into the immutable task policy source record.

Environment names are generated from known schema leaves as `ASSAY_<SECTION>_<NESTED_KEY>` upper snake case; `ASSAY_ACTOR` is the sole top-level exception. `ASSAY_RESOLVERS_HTTPS_ALLOW_HOSTS`, for example, maps only to `resolvers.https.allow_hosts`. Startup builds the complete name table and fails `configuration_error` if two dotted leaves would map to one environment name. Tuple values are JSON arrays, mappings are JSON objects, booleans are exactly lower-case `true`/`false`, integers use the decimal YAML grammar (including `_`), durations use `DurationText`, and rates/thresholds are decimal `0..1`; CLI string overrides use the same conversions. A conversion fault identifies `env:NAME` or `config:dotted.key` per LLD-01, never a bare JSON pointer.

The reserved secret variables are exactly `ASSAY_SIGNING_KEY` and `ASSAY_MCP_TOKEN_<ROLE>` (AD §7.16, §9.3). Config loading never reads them, they never enter `ConfigLayers`, diagnostics, or logs, and they are consumed only by the signer/MCP boundary. Other unknown `ASSAY_*` variables are ignored unless their prefix names a known config section and the remaining name is an unknown key, which is a configuration error; the secret names are removed before that rule. Required goldens prove that file `audit.sample_rate=0.25` becomes 2500 bp and survives an omitted task `audit`, while explicit task `audit.sample_rate=0.05` yields 500 bp when CLI/environment are absent; companion cases prove CLI/environment still outrank that task value.

`EffectivePolicy` contains exactly the model members shown above and the prose list is the same: workspace; judge; rubric; assessment; evidence; provenance; readback; budget; escalation; follow-up; policy; audit; calibration; independence; and sandbox. These are the fully resolved values that can shape an assessment under AD §7.16. It intentionally excludes actor, identity/key paths, resolver credentials, store, signing, MCP, redaction, and telemetry; secrets and absolute credential paths are absent, and the model contains no floats.

## 9. Canonical JSON and schemas

Recorded JSON uses model field aliases, excludes no required nulls, UTF-8, and RFC 8785 only where hashing/signing requires it. Arrays preserve semantic order; maps are sorted only by JCS. Every signed/event-bound model runs `assert_no_float(model_dump(mode="json"))`.

`schema export` produces deterministic JSON Schema 2020-12 for every FR-F1 entity and public root, OpenAPI 3.1, and MCP tool schemas. `$id` remains `https://schemas.assay.dev/assay/v0.1/<name>.schema.json`; `$defs` names are stable class names. The root-file inventory is exactly:

```text
json-schema/{task,definition-of-done,outcome,evidence-item,evidence-manifest,readback-evidence-manifest,
assessment-record,verdict,escalation,outcome-signal,audit-review,followup,key,scorecard,
checker-report,layer-mix-report,calibration-example,calibration-run-report,event,
initialize-workspace-request,initialize-workspace-result,register-task-request,
register-task-result,cancel-task-request,cancel-task-result,submit-outcome-request,
submit-outcome-result,assess-request,assess-result,get-verdict-request,get-verdict-result,
import-verdict-request,import-verdict-result,resolve-request,resolve-result,escalation-query,
escalation-list-result,signal-request,signal-result,audit-query,audit-list-result,
pending-query,pending-list-result,audit-review-request,followup-ack-request,rank-query,
rank-result,scorecard-query,scorecard-show-result,checker-report-query,layer-mix-query,
calibration-add-request,calibration-run-request,export-request,export-result,verify-request,
verify-report,rotate-key-request,rotate-key-result,rebuild-report,backup-request,
backup-report,schema-export-request,schema-export-result,assay-config,effective-policy,
task-file,portable-cel-artifact,assertion-type-env,operation-result,error-detail}.schema.json
openapi.json
mcp-tools.json
```

Nested public models are emitted once in the corresponding stable `$defs`; LLD-03 supplies `event.schema.json` and its payload `$defs`, while this generator imports them and emits no alternate event. Generation sorts files and object keys and ends every file with `\n`.

OpenAPI has one `POST /v0/{operation_id}` operation for each non-parse-time `OperationId` from LLD-01, with dots retained in the path segment. `OperationId.CLI` is the parse-time sentinel and has no public call. The request body is that operation's request model (the empty request model for no-argument operations), and HTTP 200 is `OperationResult[result-type]` for success, decision, and typed error envelopes. No other status-code contract and no `securitySchemes` or operation `security` member is generated.

The MCP inventory is exactly nine tools:

- `assay_register_task`: `RegisterTaskRequest → OperationResult[RegisterTaskResult]`;
- `assay_submit_outcome`: `SubmitOutcomeRequest → OperationResult[SubmitOutcomeResult]`;
- `assay_assess`: `AssessRequest → OperationResult[AssessResult]`;
- `assay_get_verdict`: `GetVerdictRequest → OperationResult[GetVerdictResult]`;
- `assay_rank_agents`: `RankQuery → OperationResult[RankResult]`;
- `assay_resolve_escalation`: `ResolveRequest → OperationResult[ResolveResult]`;
- `assay_report_signal`: `SignalRequest → OperationResult[SignalResult]`;
- `assay_ack_followup`: `FollowupAckRequest → OperationResult[Followup]`;
- `assay_list_pending`: `PendingQuery → OperationResult[PendingListResult]`.

`RegisterTaskRequest.document` is represented as UTF-8 JSON text in OpenAPI/MCP, never base64 bytes. Role filtering belongs to LLD-08/the MCP adapter and does not change these schemas.

`SchemaExportResult.files` is the UTF-8-sorted inventory above. For each generated file, hash its exact newline-terminated bytes. Then:

```text
aggregate_sha256 =
  sha256("ASSAY-SCHEMA-EXPORT-V1\0" ||
         concat(path_utf8 || "\0" || raw_sha256(file_bytes)
                for path in files))
```

Generated schemas are artifacts, not independently edited sources.

## 10. Error and observability rules

Normalization/compile request defects are `ValidationFailed("validation_failed")`. Structural errors use pointers rooted at `/document/...` (for example `/document/dod/criteria/0/assert`) and the Pydantic error type; a whole-document fault uses `/document`. The following table is the closed mapping for every `dod/invalid` fixture and every registration fault Pydantic does not name itself:

| Fixture/fault | `errors[].type` |
|---|---|
| `author.yaml`, `version.yaml` | `extra_forbidden` |
| `float.yaml`; `1e3`, `.5`, `+1.0`, `1.`, `.inf`, `.nan`; any Python float | `float` |
| `reserved_name.yaml` | `reserved_name` |
| `name_collision.yaml` | `alias_collision` |
| `binding_no_readback.yaml` | `binding_without_readback` |
| `duplicate_key.yaml` | `duplicate_key` |
| `yaml_alias.yaml` | `yaml_alias` |
| `merge_key.yaml` | `yaml_merge_key` |
| `tag.yaml` | `yaml_tag` |
| `implicit_timestamp.yaml` | `implicit_timestamp` |
| `sexagesimal.yaml` | `sexagesimal` |
| `octal_hex.yaml` | `non_decimal_integer` |
| `inf_nan.yaml` | `float` |
| `nested_extends.yaml` | `nested_extends` |
| `provenance_reference.yaml` | `provenance_reference` |
| `explicit_policy_null.yaml` | `explicit_policy_null` |
| `config_map.yaml` | `config_map_forbidden` |
| `dotted_policy.yaml` | `dotted_policy_forbidden` |
| `duplicate_policy.yaml` | `duplicate_policy` |
| `task_id_xor.yaml` | `task_id_xor` |
| `cel_syntax.yaml` | `cel_syntax` |
| `cel_type.yaml` | `cel_type` |
| `cel_unknown_root.yaml` | `cel_unknown_root` |
| `matches_pattern.yaml` | `matches_pattern` |
| `dynamic_dependency.yaml` | `dynamic_dependency` |
| `context_cycle.yaml` | `cycle` |
| `guard_stage_b_context.yaml` | `guard_stage_b_dependency` |
| `unisolated_runner.yaml` | `unisolated_runner` |

Unknown/extra/missing/wrong-type structural faults retain their Pydantic type strings. A YAML syntax error inside `RegisterTaskRequest.document` is handled by the hardened document loader on every surface and is `input_malformed` with `parameter="document"`, `format="yaml"`, one-based `line`, and `column`; it is not wrapped as `validation_failed`.

Configuration faults use LLD-01 `FieldRef` forms: `config:<dotted.key>` for file/merged configuration and `env:<ASSAY_NAME>` for environment conversion, never a bare JSON pointer. A missing pack is `pack_not_found`; a missing selected plugin is `plugin_not_found`; missing rubric judge configuration is `judge_not_configured`. A `(ref, version)` template-body mismatch and a later DoD version that changes immutable Task metadata are `state_conflict`. A registration-time candidate artifact defect remains `validation_failed`. Persisted integrity faults use the §7 `IntegrityFailure` codes. An otherwise valid active artifact unsupported by the configured backend uses `RuntimeConfigurationFailure` (`compiled_artifact_unsupported`, `compiled_artifact_version_unsupported`, or `compiled_profile_unsupported`), exit 1, not `ConfigurationError`. If a newly current DoD races past preflight, LLD-06 emits its non-retryable assessment-fault cause before resolver calls and no verdict. No partial normalized model is returned.

Logs may include operation, source form (`canonical|shorthand`), task/template refs, criterion/evidence counts, content hashes, runner name/version, and config source per non-secret key. They never include document bodies, context values, credentials, secret environment values, or expression source/rewritten text, even when an expression contains no obvious secret.

## 11. Tests and fixtures

Fixtures and tests have one owner each:

- **R1-05 primitives:** owns `contract/{decimal_vectors,timestamp_vectors,duration_vectors,ulid_vectors,no_float_vectors,container_normalization_vectors}.json`. Vectors cover negative zero, the existing length bound, strict upper-case RFC 3339 plus Python zero-offset datetime acceptance, excess fractional digits, trimmed serialization, duration largest-exact-unit model storage/JSON round trips, strict bool/int/string rejection, caller-id bounds and the ephemeral caller-id form, recursive signed-record float rejection, and list-to-tuple normalization including lists nested in `JsonValue`. LLD-03 owns `crypto/base64url_canonical_vectors.json`; R1-05 cites and consumes it for `Base64UrlNoPad` and does not create a second base64 fixture.
- **R1-06 entities:** owns `contract/{entity_invariants,signed_duplicate_equality,outcome_manifest_hash_vectors,readback_manifest_vectors,submission_idempotency_hash_vectors,safe_error_vectors}.json`, plus `events/readback_closure_reason_vectors.json` and `events/readback_duplicate_mismatch_order.json`. It covers every readback closure reason, the duplicate-first/mismatch-second result, `VerdictBody`/signature separation, exact manifest preimages, provenance input exclusion of computed fields, equality copies, immutable mappings, and valid/invalid entity states. Event envelope/payload vector bytes remain LLD-03-owned.
- **R1-07 configuration:** owns the sole defaults golden `config/config_defaults.json` and `config/{precedence_cases,canonical_task_policy_cases,task_policy_presence_cases,environment_conversion,reserved_secret_environment,nested_environment_collisions,path_tier_cases,unknown_keys}.yaml|json`. It covers all AD §7.16 keys/defaults, parsed-value default comparison, flat layers, bool/int/tuple/duration/rate conversion, every `ConfigLayers` source including `Assessor.config_overrides`, `ASSAY_SIGNING_KEY`/MCP token exclusion, `config:`/`env:` fields, absolute separated-tier paths, and every task-policy leaf/source.
- **R1-08 normalization:** owns `dod/{ad-5.2-canonical,ad-5.2-shorthand,sa-s2-billing-dispute,sa-s3-applied-science,template_without_task}.yaml`, `dod/invalid/{author,version,float,reserved_name,name_collision,binding_no_readback,duplicate_key,yaml_alias,merge_key,tag,implicit_timestamp,sexagesimal,octal_hex,inf_nan,config_map,dotted_policy,duplicate_policy,nested_extends,provenance_reference,explicit_policy_null,task_id_xor,cel_syntax,cel_type,cel_unknown_root,matches_pattern,dynamic_dependency,context_cycle,guard_stage_b_context,unisolated_runner}.yaml`, and `dod/{dod_body_hash_vectors,standard_hash_vectors,template_hash_vectors,yaml_resolver_vectors,context_binding_vectors}.json`. It proves integer/typed-lexeme decimal normalization, scalar/list-to-tuple normalization, static-context typed decimals, original/readback-name aliases, post-template-merge criteria validation, exact pack layout/ref grammar, JMESPath/URL-template checks, compare-and-append template immutability, and every closed registration error type above.
- **R1-09 CEL:** owns `cel/{null,missing_key,collision,has,timestamp_duration_activation,double_activation,budget_actuals_numeric,mixed_numeric_comparison,runner_conformance,integer_faults,portable_artifact,portable_artifact_bytes,portable_artifact_mutations,unsupported_artifact,recompile_mismatch,compilation_digest,guard_plan,activation_roots,expression_splice,active_artifact_matrix}.json` and the sole regex fixture `cel/matches_intersection_vectors.json`. It covers the built-in runner and third-party runner seam, source-byte-preserving rewrite, expression-kind environments, numeric Budget/Actuals activation, `double()`, mixed numeric comparison, finite-double recording and NaN/Inf refusal, Stage disjointness/duplicate failure, criterion/plan identity, integrity-before-support load order (including unknown open-string version/profile and tampered known `profile_sha256`), one ordered compatibility result per artifact with exact LLD-01 codes/context, read-only startup degradation, and exact executed-digest order. LLD-01 owns `cel/runner_portable_artifact_conformance.json`; R1-09 cites and consumes it rather than duplicating it.
- **R1-10 schemas:** owns generated `schemas/json-schema/`, `schemas/openapi.json`, `schemas/mcp-tools.json`, `schemas/schema_file_inventory.txt`, `schemas/schema_aggregate_vectors.json`, `schemas/openapi_operation_vectors.json`, and `schemas/mcp_tool_vectors.json`. It independently validates representative documents, asserts one non-CLI path per `OperationId`, no OpenAPI security schemes, all nine MCP tools, UTF-8 task documents, LLD-03 `Event` inclusion, exact file inventory, and aggregate preimage.

Unit and integration tests are written failing before each task's implementation and extend an existing test module whenever that module already owns the behavior. The suite includes cross-process content-hash stability, schema regeneration no-diff, built-in CEL execution, and third-party runner conformance. No live credential is required for R1-05–R1-10.

Implementation order: primitives → entity skeletons → config models/defaults → input models → normalization/template registry → CEL rewrite/compile → schemas. R1-05–R1-10 remain contract-only and do not perform store/network side effects.

## 12. Acceptance checklist

- [ ] Independent fresh-context review confirms every AD §5 field and AD §7.16 key/default.
- [ ] Owner confirms normalization/merge and threshold conversion.
- [ ] Signed/event-bound models recursively reject floats.
- [ ] Canonical and shorthand examples normalize deterministically.
- [ ] Standard/body hash vectors are exact and cross-process stable.
- [ ] Portable CEL bytes, type environments, activation roots, domain-separated digests and built-in execution match TD-04/06/44; a recompiling test runner proves no silent recompilation.
- [ ] Omitted task policy leaves every configured value intact; explicit canonical policy obeys leaf-level precedence.
- [ ] Schema generation is deterministic and independently validated.
- [ ] Acceptance metadata is completed by the project owner.

## 13. Downstream impact

- **LLD-03:** review LLD-03 before R1-06 begins and before R1-10/schema export needs `Event`. Keep sole ownership of the `Event` envelope, all versioned payloads including readback closure payloads, OpenSSH Ed25519 public-key grammar, `verdict_signing_bytes`, and event/signature canonical bytes. Its signing function must accept this packet's signature-free `VerdictBody`; its schema is the `Event` root emitted by R1-10. Consume LLD-02 content hashes unchanged and retain ownership of `crypto/base64url_canonical_vectors.json`; do not introduce a second content-hash preimage or event model.
- **LLD-01/CLI document path:** `decode_input` remains the CLI boundary for generic YAML/JSON inputs. Task documents, config documents, outcome YAML, and `signal --committed` YAML must then use this packet's hardened loader and typed decimal/container normalization; no adapter may introduce a second PyYAML `safe_load` path. YAML syntax inside a task document reports `input_malformed` with `parameter="document"`.
- **LLD-05:** extraction must carry non-integer JSON/YAML numbers as typed lexical decimals, preserve that type through retained snapshots, convert them only at CEL activation, and return original decimal text for signed `observed`/`expected`. Use this packet's one hardened YAML resolver table for evidence YAML. Context resolver validation must enforce literal HTTPS scheme/host/port, JMESPath `select`, and the no-provenance-reference rule.
- **LLD-06:** Gate 0 accepts request-model `computed`/`observed` worker declarations and fails them as criterion reason `evidence_state`; do not reclassify them as usage errors. Stage-B merge rejects any duplicate key, equal or unequal, as `compiled_contract_invalid`. Gate 1 records original decimal text, uses the digest order in §7, and never places readback in `executed_artifact_digests`. Verdict assembly must build and equality-check `VerdictBody` before LLD-03 signs it.

## 14. Open decisions

None. YAML duplicate-key and alias rejection is a deliberate security restriction consistent with the canonical contract; it does not remove any documented shape.
