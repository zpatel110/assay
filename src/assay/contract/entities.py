"""Persisted Assay entity contracts (LLD-02 §5)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Any, Literal, Self, TypeAlias

from pydantic import (
    AfterValidator,
    Field,
    SerializerFunctionWrapHandler,
    StringConstraints,
    model_serializer,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from assay.actors import Actor
from assay.config.models import EffectivePolicy
from assay.contract.assertions import PortableCelArtifact, domain_digest
from assay.contract.primitives import (
    AgentId,
    Base64UrlNoPad,
    BasisPoints,
    BoundedText,
    ContractModel,
    CriterionId,
    DecimalText,
    DurationText,
    EvidenceName,
    EvidenceState,
    ExtractedValue,
    FrozenMapping,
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
    assert_no_float,
    validate_canonical_integer,
)

_NonNegativeInt = Annotated[
    int,
    Field(ge=0),
    AfterValidator(validate_canonical_integer),
]
_Gate = Annotated[
    int,
    Field(ge=0, le=3),
    AfterValidator(validate_canonical_integer),
]
_SafeCode = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$"),
]
_MANIFEST_PREFIX = b"ASSAY-EVIDENCE-MANIFEST-V1\x00"
_READBACK_MANIFEST_PREFIX = b"ASSAY-READBACK-MANIFEST-V1\x00"


def _unique(values: Sequence[str], *, label: str) -> None:
    if len(values) != len(set(values)):
        raise ValueError(f"{label} must be unique")


def _utf8_sorted_unique(values: Sequence[str], *, label: str) -> None:
    if tuple(values) != tuple(
        sorted(set(values), key=lambda item: item.encode("utf-8"))
    ):
        raise ValueError(f"{label} must be unique and UTF-8 sorted")


class _NoFloatModel(ContractModel):
    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return assert_no_float(value)


class _NoFloatSchemaModel(SchemaAliasModel):
    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return assert_no_float(value)


class WorkerIdentity(_NoFloatModel):
    agent_id: AgentId
    model: str | None = None
    provider: str | None = None
    version: str | None = None


class Budget(_NoFloatModel):
    tokens: _NonNegativeInt | None = None
    wallclock_minutes: DecimalText | None = None
    cost: DecimalText | None = None


class Actuals(_NoFloatModel):
    tokens: _NonNegativeInt | None = None
    wallclock_minutes: DecimalText | None = None
    cost: DecimalText | None = None


class TaskView(_NoFloatModel):
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery", "discovery"]
    budget: Budget
    registered_at: UtcTimestamp


class OutcomeView(_NoFloatModel):
    actuals: Actuals
    submitted_at: UtcTimestamp
    attempt: PositiveCount
    worker: WorkerIdentity


class AssertionEnv(_NoFloatModel):
    task: TaskView
    outcome: OutcomeView
    evidence: FrozenMapping[EvidenceName, ExtractedValue]
    context: FrozenMapping[str, ExtractedValue]


class ReadbackEnv(_NoFloatModel):
    proposal: FrozenMapping[EvidenceName, ExtractedValue]
    committed: FrozenMapping[EvidenceName, ExtractedValue]


class StandardIdentity(_NoFloatModel):
    ref: str | None
    version: str | None
    hash: Sha256Hex

    @model_validator(mode="after")
    def validate_reference(self) -> Self:
        if (self.ref is None) != (self.version is None):
            raise ValueError("standard ref and version are both null or both present")
        return self


class SourceDecl(_NoFloatModel):
    source: str
    state: EvidenceState
    mutable: bool | None = None
    workflow: str | None = None
    max_tokens: PositiveCount | None = None


class ReadbackSourceDecl(_NoFloatModel):
    source: str
    state: Literal["committed"]
    mutable: bool | None = None
    workflow: str | None = None
    max_tokens: PositiveCount | None = None


class ContextBinding(_NoFloatModel):
    resolver: str
    value: ExtractedValue | None = None
    url: str | None = None
    select: str | None = None
    timeout: DurationText = "5s"

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        if self.resolver == "static":
            if (
                "value" not in self.model_fields_set
                or self.url is not None
                or self.select is not None
            ):
                raise ValueError("static context requires value and forbids url/select")
        elif self.resolver == "https" and (self.url is None or self.value is not None):
            raise ValueError("https context requires url and forbids value")
        return self


class Criterion(_NoFloatModel):
    id: CriterionId
    check: Literal["deterministic", "rubric", "human"]
    assert_: str | None = Field(default=None, alias="assert")
    rubric: str | None = None
    threshold: BasisPoints | None = None
    evidence: tuple[EvidenceName, ...] = ()
    gating: bool = True
    binding: bool = False
    when: str | None = None
    min_state: EvidenceState | None = None
    on_timeout: Literal["reject", "hold"] | None = None
    deadline: DurationText | None = None
    runner: str | None = None
    runner_sha256: Sha256Hex | None = None

    @model_validator(mode="after")
    def validate_check_shape(self) -> Self:
        _unique(self.evidence, label="criterion evidence identifiers")
        if self.check == "deterministic":
            if self.runner is None:
                if (
                    self.assert_ is None
                    or self.rubric is not None
                    or self.threshold is not None
                    or self.runner_sha256 is not None
                ):
                    raise ValueError("CEL deterministic criteria require assert only")
            elif (
                self.runner_sha256 is None
                or self.assert_ is not None
                or self.rubric is not None
                or self.threshold is not None
            ):
                raise ValueError(
                    "custom deterministic criteria require runner and runner_sha256"
                )
        elif self.check == "rubric":
            if (
                self.rubric is None
                or self.threshold is None
                or self.assert_ is not None
                or self.runner is not None
                or self.runner_sha256 is not None
            ):
                raise ValueError("rubric criteria require rubric and threshold only")
        elif any(
            value is not None
            for value in (
                self.assert_,
                self.rubric,
                self.threshold,
                self.runner,
                self.runner_sha256,
            )
        ):
            raise ValueError("human criteria cannot carry automated check fields")
        return self


class ReadbackContract(_NoFloatModel):
    evidence: FrozenMapping[EvidenceName, ReadbackSourceDecl]
    assert_: str = Field(alias="assert")
    expected_within: DurationText

    @model_validator(mode="after")
    def validate_contract(self) -> Self:
        if not self.evidence:
            raise ValueError("readback evidence must not be empty")
        if not self.assert_:
            raise ValueError("readback assert must not be empty")
        return self


class AuditPolicy(_NoFloatModel):
    sample_rate: BasisPoints = 500


class FollowupPolicy(_NoFloatModel):
    allowed: bool = False


PolicySource: TypeAlias = Literal["builtin", "file", "task", "environment", "cli"]


class TaskPolicySources(_NoFloatModel):
    budget_tokens: PolicySource
    budget_wallclock_minutes: PolicySource
    budget_cost: PolicySource
    provenance: PolicySource
    audit_sample_rate: PolicySource
    followup_allowed: PolicySource
    readback_expected_within: PolicySource


class Task(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery", "discovery"] = "delivery"
    assigned_to: AgentId | None = None
    binding: bool = False
    budget: Budget = Field(default_factory=Budget)
    provenance: Literal["optional", "required", "retained"] = "optional"
    audit: AuditPolicy = Field(default_factory=AuditPolicy)
    followup: FollowupPolicy = Field(default_factory=FollowupPolicy)
    policy_sources: TaskPolicySources
    registered_at: UtcTimestamp
    current_dod_version: PositiveCount
    state: Literal["open", "cancelled"] = "open"


class ArtifactProducer(_NoFloatModel):
    kind: Literal["worker", "resolver", "git", "github-actions", "human"]
    id: str
    workflow_ref: str | None = None
    workflow_sha: GitObjectId | None = None
    run_id: str | None = None
    ruleset_sourced: bool | None = None


class Artifact(_NoFloatModel):
    id: str
    type: str
    ref: str
    version: str | None = None
    producer: ArtifactProducer
    sha256: Sha256Hex | None = None
    media_type: str | None = None


def _omit_schema_default(schema: dict[str, Any]) -> None:
    schema.pop("default", None)


class SafeError(_NoFloatModel):
    code: _SafeCode
    message: str = Field(min_length=1, max_length=512)
    retryable: bool = False
    context: FrozenMapping[_SafeCode, _SafeCode] | SkipJsonSchema[None] = Field(
        default=None, json_schema_extra=_omit_schema_default
    )

    @model_serializer(mode="wrap")
    def _omit_absent_context(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if self.context is None:
            data.pop("context", None)
        return data


class EvidenceItem(_NoFloatModel):
    name: EvidenceName
    media_type: str
    ref: str | None = None
    inline: JsonValue | None = None
    fetch_state: Literal["not_fetched", "resolved", "failed"]
    sha256: Sha256Hex | None = None
    size: _NonNegativeInt | None = None
    producer: ArtifactProducer | None = None
    produced_at: UtcTimestamp | None = None
    produced_at_source: Literal["resolver", "worker"] | None = None
    state: EvidenceState
    source_match: Literal["declared", "undeclared", "mismatch"]
    mutable: bool
    snapshot: ExtractedValue | None = None
    extract_error: SafeError | None = None
    fetch_error: SafeError | None = None
    source_drift: Literal["true", "false", "unknown", "not_checked"] = "not_checked"
    producer_unpinned: bool = False

    @model_validator(mode="after")
    def validate_state(self) -> Self:
        if (self.ref is None) == (self.inline is None):
            raise ValueError("exactly one of ref and non-null inline is required")
        if (self.produced_at is None) != (self.produced_at_source is None):
            raise ValueError("produced_at and produced_at_source must appear together")
        if not self.mutable and self.source_drift != "not_checked":
            raise ValueError("source_drift is checked only for mutable evidence")

        complete = self.sha256 is not None and self.size is not None
        errors = int(self.fetch_error is not None) + int(self.extract_error is not None)
        if self.fetch_state == "not_fetched":
            if (
                self.source_match not in {"mismatch", "undeclared"}
                or complete
                or self.sha256 is not None
                or self.size is not None
                or self.producer is not None
                or self.produced_at is not None
                or errors
                or self.snapshot is not None
            ):
                raise ValueError("not-fetched evidence has no fetched metadata")
        elif self.fetch_state == "resolved":
            if (
                self.source_match == "mismatch"
                or not complete
                or self.producer is None
                or errors
            ):
                raise ValueError(
                    "resolved evidence requires complete declared/undeclared metadata"
                )
        elif self.source_match == "mismatch":
            raise ValueError("failed evidence cannot have a source mismatch")
        elif self.snapshot is not None or errors != 1:
            raise ValueError("failed evidence has no snapshot and exactly one error")
        elif self.fetch_error is not None:
            if self.sha256 is not None or self.extract_error is not None:
                raise ValueError("acquisition failure cannot have a content hash")
        elif not complete or self.producer is None or self.fetch_error is not None:
            raise ValueError("content failure requires complete-byte metadata")

        if self.snapshot is not None and not (
            self.mutable
            and self.source_match == "declared"
            and self.fetch_state == "resolved"
        ):
            raise ValueError(
                "snapshot is allowed only for mutable declared resolved evidence"
            )
        return self


class ReadbackEvidenceItem(_NoFloatModel):
    name: EvidenceName
    media_type: str
    ref: str
    fetch_state: Literal["not_fetched", "resolved", "failed"]
    sha256: Sha256Hex | None = None
    size: _NonNegativeInt | None = None
    producer: ArtifactProducer | None = None
    produced_at: UtcTimestamp | None = None
    produced_at_source: Literal["resolver", "host"] | None = None
    state: Literal["committed"] = "committed"
    source_match: Literal["declared", "mismatch"]
    extracted: ExtractedValue | None = None
    fetch_error: SafeError | None = None
    extract_error: SafeError | None = None

    @model_validator(mode="after")
    def validate_state(self) -> Self:
        if (self.produced_at is None) != (self.produced_at_source is None):
            raise ValueError("produced_at and produced_at_source must appear together")
        complete = self.sha256 is not None and self.size is not None
        errors = int(self.fetch_error is not None) + int(self.extract_error is not None)
        if self.source_match == "mismatch":
            if (
                self.fetch_state != "not_fetched"
                or self.sha256 is not None
                or self.size is not None
                or self.producer is not None
                or self.produced_at is not None
                or self.extracted is not None
                or errors
            ):
                raise ValueError("readback mismatch is not fetched")
        elif self.fetch_state == "resolved":
            if not complete or self.producer is None or errors:
                raise ValueError("resolved readback requires complete metadata")
        elif self.fetch_state == "failed":
            if self.extracted is not None or errors != 1:
                raise ValueError("failed readback has no extraction and one error")
            if self.fetch_error is not None and self.sha256 is not None:
                raise ValueError("readback acquisition failure has no content hash")
            if self.extract_error is not None and (
                not complete or self.producer is None
            ):
                raise ValueError(
                    "readback content failure requires complete-byte metadata"
                )
        else:
            raise ValueError("declared readback cannot remain not_fetched")
        return self


class ReadbackEvidenceManifest(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    verdict_id: Ulid
    signal_id: Ulid
    evidence: tuple[ReadbackEvidenceItem, ...] = Field(min_length=1)
    manifest_hash: Sha256Hex

    @model_validator(mode="after")
    def validate_manifest(self) -> Self:
        _utf8_sorted_unique(
            tuple(item.name for item in self.evidence),
            label="readback evidence names",
        )
        payload = self.model_dump(
            mode="json",
            by_alias=True,
            exclude={"manifest_hash"},
        )
        if self.manifest_hash != domain_digest(_READBACK_MANIFEST_PREFIX, payload):
            raise ValueError("manifest_hash does not match the readback manifest")
        return self


class OutcomeProvenance(_NoFloatModel):
    trace_id: str | None = None
    spans_ref: str | None = None
    sha256: Sha256Hex | None = None
    stored_sha256: Sha256Hex | None = None
    size: _NonNegativeInt | None = None
    span_count: _NonNegativeInt | None = None
    spans: JsonValue | None = None
    error: SafeError | None = None


class FollowupProposal(_NoFloatModel):
    followup_id: Ulid
    title: str
    rationale: str
    template: str


class EvidenceManifest(_NoFloatModel):
    task_id: TaskId
    outcome_id: OutcomeId
    submission_dod_version: PositiveCount
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceItem, ...]
    provenance: OutcomeProvenance | None = None
    actuals: Actuals
    followups: tuple[FollowupProposal, ...] = ()
    manifest_hash: Sha256Hex

    @model_validator(mode="after")
    def validate_manifest(self) -> Self:
        _unique(tuple(item.id for item in self.artifacts), label="artifact ids")
        _unique(tuple(item.name for item in self.evidence), label="evidence names")
        _unique(
            tuple(item.followup_id for item in self.followups),
            label="followup ids",
        )
        payload = self.model_dump(
            mode="json",
            by_alias=True,
            exclude={"manifest_hash"},
        )
        if self.manifest_hash != domain_digest(_MANIFEST_PREFIX, payload):
            raise ValueError("manifest_hash does not match the evidence manifest")
        return self


class Outcome(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    outcome_id: OutcomeId
    attempt: PositiveCount
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceItem, ...]
    actuals: Actuals = Field(default_factory=Actuals)
    provenance: OutcomeProvenance | None = None
    followups: tuple[FollowupProposal, ...] = ()
    manifest_hash: Sha256Hex
    submitted_at: UtcTimestamp
    submission_dod_version: PositiveCount
    state: Literal["submitted", "assessed", "withdrawn"] = "submitted"

    @model_validator(mode="after")
    def validate_identifiers(self) -> Self:
        _unique(tuple(item.id for item in self.artifacts), label="artifact ids")
        _unique(tuple(item.name for item in self.evidence), label="evidence names")
        _unique(
            tuple(item.followup_id for item in self.followups),
            label="followup ids",
        )
        return self


def validate_outcome_manifest_pair(
    outcome: Outcome,
    manifest: EvidenceManifest,
) -> None:
    """Validate the duplicated intake record before append or replay."""

    fields = (
        "task_id",
        "outcome_id",
        "submission_dod_version",
        "worker",
        "artifacts",
        "evidence",
        "actuals",
        "provenance",
        "followups",
        "manifest_hash",
    )
    if any(getattr(outcome, field) != getattr(manifest, field) for field in fields):
        raise ValueError("outcome and evidence manifest do not match")


class ContextValueRecord(_NoFloatModel):
    name: BoundedText
    value: ExtractedValue
    resolver: str
    source: str
    response_sha256: Sha256Hex
    mode: Literal["live", "reused"]


class EvidenceFailure(_NoFloatModel):
    code: Literal[
        "missing_evidence",
        "source_mismatch",
        "malformed_evidence",
        "integrity",
        "evidence_time",
        "evidence_state",
        "provenance_missing",
        "provenance_invalid",
        "evidence_too_large",
    ]
    detail: str


class EvidenceUse(_NoFloatModel):
    name: EvidenceName
    ref: str | None
    sha256: Sha256Hex | None
    source_match: Literal["declared", "undeclared", "mismatch"]
    state: EvidenceState
    producer: ArtifactProducer | None
    source_drift: Literal["true", "false", "unknown", "not_checked"]
    failures: tuple[EvidenceFailure, ...] = ()


class RubricVariantRecord(_NoFloatModel):
    variant_index: _NonNegativeInt
    presentation_sha256: Sha256Hex
    score: BasisPoints
    rationales: tuple[str, ...]
    usage_input_tokens: _NonNegativeInt
    usage_output_tokens: _NonNegativeInt


class TruncationCut(_NoFloatModel):
    evidence_name: EvidenceName
    first_omitted_chunk: _NonNegativeInt
    omitted_chunk_count: PositiveCount
    omitted_sha256: Sha256Hex


class RubricAssessment(_NoFloatModel):
    provider: str
    model: str
    prompt_template_hash: Sha256Hex
    sampling_parameters: FrozenMapping[str, JsonValue]
    variants: tuple[RubricVariantRecord, ...]
    aggregate_score: BasisPoints
    confidence: BasisPoints | None
    confidence_status: Literal["measured", "unmeasured"]
    injection_suspected: bool
    injection_matches: tuple[str, ...]
    truncated: bool
    truncation_cuts: tuple[TruncationCut, ...] = ()

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        if self.truncated != bool(self.truncation_cuts):
            raise ValueError(
                "truncated is true exactly when truncation_cuts is non-empty"
            )
        if (self.confidence is None) != (self.confidence_status == "unmeasured"):
            raise ValueError("confidence is present exactly when measured")
        return self


class CriterionResultRecord(_NoFloatModel):
    criterion_id: CriterionId
    check: Literal["integrity", "deterministic", "rubric", "human", "policy"]
    gating: bool
    status: Literal["pass", "fail", "skipped", "informational", "open"]
    reason: str
    evidence: tuple[EvidenceUse, ...] = ()
    observed: JsonValue | None = None
    expected: JsonValue | None = None
    rubric: RubricAssessment | None = None
    escalation_id: Ulid | None = None

    @model_validator(mode="after")
    def validate_rubric(self) -> Self:
        _unique(tuple(item.name for item in self.evidence), label="criterion evidence")
        return self


class AssessmentRecord(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    criteria: tuple[CriterionResultRecord, ...]
    context_values: tuple[ContextValueRecord, ...]
    check_runner: str
    check_runner_version: str
    executed_artifact_digests: tuple[Sha256Hex, ...]
    trust_tier: Literal["co-located", "separated"]
    effective_configuration: EffectivePolicy
    prior_failure_ids: tuple[Ulid, ...] = ()
    warnings: tuple[SafeError, ...] = ()

    @model_validator(mode="after")
    def validate_identifiers(self) -> Self:
        _unique(
            tuple(item.criterion_id for item in self.criteria),
            label="assessment criterion ids",
        )
        _unique(
            tuple(item.name for item in self.context_values),
            label="assessment context names",
        )
        _unique(self.prior_failure_ids, label="prior failure ids")
        return self


class TemplateRef(_NoFloatModel):
    path: str
    commit: GitObjectId


class VerdictWorkerIdentity(_NoFloatModel):
    agent_id: AgentId
    model: str | None = None
    provider: str | None = None


class VerdictSubject(_NoFloatModel):
    task_type: str
    work_type: Literal["delivery", "discovery"]
    worker: VerdictWorkerIdentity
    attempt: PositiveCount
    actuals: Actuals
    budget: Budget
    repository: str | None = None
    template_ref: TemplateRef | None = None


class VerdictBody(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    verdict_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    dod_version: PositiveCount
    standard: StandardIdentity
    kind: Literal["record", "reassessment"]
    subject: VerdictSubject
    decision: Literal["accepted", "rejected", "escalated"]
    criteria: tuple[CriterionResultRecord, ...]
    context_values: tuple[ContextValueRecord, ...]
    assessment: AssessmentRecord
    next: Literal["done", "rework", "reassign", "escalate"]
    followups: tuple[FollowupProposal, ...] = ()
    assay_version: str
    issued_at: UtcTimestamp
    effective_at: UtcTimestamp
    chain_seq: _NonNegativeInt
    chain_head: Sha256Hex
    key_id: KeyId
    supersedes: Ulid | None = None
    reassessment_of: Ulid | None = None

    @model_validator(mode="after")
    def validate_signed_duplication(self) -> Self:
        if self.criteria != self.assessment.criteria:
            raise ValueError("criteria must equal assessment criteria")
        if self.context_values != self.assessment.context_values:
            raise ValueError("context_values must equal assessment context_values")
        if self.kind == "reassessment":
            if self.reassessment_of is None or self.supersedes is not None:
                raise ValueError(
                    "reassessment requires reassessment_of and no supersedes"
                )
        elif self.reassessment_of is not None:
            raise ValueError("record verdict cannot carry reassessment_of")
        _unique(
            tuple(item.criterion_id for item in self.criteria),
            label="verdict criterion ids",
        )
        _unique(
            tuple(item.name for item in self.context_values),
            label="verdict context names",
        )
        _unique(
            tuple(item.followup_id for item in self.followups),
            label="verdict followup ids",
        )
        if self.followups and self.subject.work_type != "discovery":
            raise ValueError("verdict followups are allowed only for discovery work")
        return self


class Verdict(VerdictBody):
    signature: Base64UrlNoPad

    @model_validator(mode="after")
    def validate_chain_position(self) -> Self:
        if self.chain_seq < 1:
            raise ValueError("chain_seq must be at least 1 on a signed verdict")
        return self


class EscalationResolution(_NoFloatModel):
    actor: Actor
    decision: Literal["accept", "reject", "hold"]
    reason: str
    at: UtcTimestamp


EscalationTrigger: TypeAlias = Literal[
    "budget_breach",
    "low_confidence",
    "injection_suspected",
    "binding",
    "followup_signoff",
    "assessment_failed",
    "readback_mismatch",
    "readback_duplicate",
    "readback_missing",
]


class Escalation(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    escalation_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    verdict_id: Ulid | None
    criterion_id: CriterionId | None
    trigger: EscalationTrigger | None
    options: tuple[Literal["accept", "reject", "hold"], ...]
    deadline: UtcTimestamp
    default: Literal["reject", "hold"]
    opened_at: UtcTimestamp
    reopens: Ulid | None = None
    state: Literal["open", "resolved", "expired", "cancelled"]
    resolution: EscalationResolution | None = None

    @model_validator(mode="after")
    def validate_state(self) -> Self:
        if (self.criterion_id is None) == (self.trigger is None):
            raise ValueError("escalation has exactly one of criterion_id and trigger")
        if (self.verdict_id is None) != (self.trigger == "assessment_failed"):
            raise ValueError(
                "verdict_id is null exactly for assessment_failed escalation"
            )
        if not self.options or len(self.options) != len(set(self.options)):
            raise ValueError("escalation options must be non-empty and unique")
        requires_resolution = self.state in {"resolved", "expired"}
        if requires_resolution != (self.resolution is not None):
            raise ValueError(
                "resolved and expired escalations require a resolution; "
                "open and cancelled escalations forbid one"
            )
        if (
            self.state == "expired"
            and self.resolution is not None
            and (
                self.resolution.actor.kind != "assay"
                or self.resolution.reason != "deadline_default"
                or self.resolution.decision != self.default
            )
        ):
            raise ValueError(
                "expired escalation resolution must record the assay deadline default"
            )
        if self.reopens == self.escalation_id:
            raise ValueError("escalation cannot reopen itself")
        return self


class OutcomeSignal(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    signal_id: Ulid
    verdict_id: Ulid
    kind: Literal[
        "reopened",
        "rolled_back",
        "complaint",
        "defect",
        "confirmed_good",
        "committed",
        "not_executed",
    ]
    source: str
    at: UtcTimestamp
    reason: str
    criterion_id: CriterionId | None = None
    gap: bool = False
    withdraws: Ulid | None = None

    @model_validator(mode="after")
    def validate_attribution(self) -> Self:
        adverse = self.kind in {"reopened", "rolled_back", "complaint", "defect"}
        attributed = int(self.criterion_id is not None) + int(self.gap)
        if adverse and attributed != 1:
            raise ValueError(
                "adverse signals require exactly one criterion_id or gap attribution"
            )
        if not adverse and attributed:
            raise ValueError("this signal kind does not carry failure attribution")
        if self.withdraws == self.signal_id:
            raise ValueError("signal cannot withdraw itself")
        return self


class AuditReview(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    audit_id: Ulid
    verdict_id: Ulid
    requested_at: UtcTimestamp
    reviewer: Actor | None = None
    result: Literal["agree", "disagree"] | None = None
    reason: str | None = None
    criterion_id: CriterionId | None = None
    gap: bool = False

    @model_validator(mode="after")
    def validate_state(self) -> Self:
        resolved = self.result is not None
        if not resolved:
            if (
                self.reviewer is not None
                or self.reason is not None
                or self.criterion_id is not None
                or self.gap
            ):
                raise ValueError("pending audit fields must all be null")
            return self
        if self.reviewer is None or self.reason is None or not self.reason:
            raise ValueError("resolved audit requires reviewer and non-empty reason")
        attribution = int(self.criterion_id is not None) + int(self.gap)
        if self.result == "disagree" and attribution != 1:
            raise ValueError(
                "disagreement requires exactly one criterion_id or gap attribution"
            )
        if self.result == "agree" and attribution:
            raise ValueError("agreement cannot carry disagreement attribution")
        return self


class Followup(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    followup_id: Ulid
    verdict_id: Ulid
    title: str
    rationale: str
    template: str
    acked_task_id: TaskId | None = None


class Key(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    key_id: KeyId
    public_key: str
    backend: Literal["file", "keyring", "ci-secret"]
    created_at: UtcTimestamp
    retired_at: UtcTimestamp | None = None

    @model_validator(mode="after")
    def validate_times(self) -> Self:
        if self.retired_at is not None and self.retired_at < self.created_at:
            raise ValueError("retired_at cannot precede created_at")
        return self


class RateReading(_NoFloatModel):
    value: BasisPoints | None
    n: _NonNegativeInt
    confidence_half_width: BasisPoints | None
    statistical_half_width: BasisPoints | None = None
    disagreement_penalty: BasisPoints | None = None

    @model_validator(mode="after")
    def validate_reading(self) -> Self:
        components = (
            self.value,
            self.confidence_half_width,
            self.statistical_half_width,
            self.disagreement_penalty,
        )
        if self.n == 0:
            if any(value is not None for value in components):
                raise ValueError("empty rate readings have null values and confidence")
            return self
        if self.value is None or self.confidence_half_width is None:
            raise ValueError("non-empty rate readings require value and confidence")
        if (
            self.statistical_half_width is None
            or self.disagreement_penalty is None
            or self.confidence_half_width
            != min(
                10_000,
                self.statistical_half_width + self.disagreement_penalty,
            )
        ):
            raise ValueError("rate confidence components are inconsistent")
        return self


class RatioReading(_NoFloatModel):
    value: DecimalText | None
    n: _NonNegativeInt
    confidence_half_width: DecimalText | None

    @model_validator(mode="after")
    def validate_reading(self) -> Self:
        if self.n == 0 and (
            self.value is not None or self.confidence_half_width is not None
        ):
            raise ValueError("empty ratio readings have null value and confidence")
        if self.n > 0 and self.value is None:
            raise ValueError("non-empty ratio readings require a value")
        if self.n == 1 and self.confidence_half_width is not None:
            raise ValueError("a single ratio sample has no confidence width")
        if self.n > 1 and self.confidence_half_width is None:
            raise ValueError("multiple ratio samples require a confidence width")
        return self


class DeliveryReadings(_NoFloatModel):
    first_pass_acceptance: RateReading
    human_needed: RateReading
    rework: RateReading
    mean_rubric_score: RateReading
    cost_ratio: RatioReading
    latency_ratio: RatioReading
    deadline_default_count: _NonNegativeInt
    post_acceptance_failure: RateReading


class DiscoveryReadings(_NoFloatModel):
    protocol_adherence: RateReading
    analysis_quality: RateReading
    followup_yield: RateReading | None = None
    post_acceptance_failure: RateReading


class Scorecard(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    agent_id: AgentId
    task_type: str
    work_type: Literal["delivery", "discovery"]
    standard: StandardIdentity | None
    n: _NonNegativeInt
    readings: DeliveryReadings | DiscoveryReadings
    low_sample: bool

    @model_validator(mode="after")
    def validate_readings(self) -> Self:
        if (self.work_type == "delivery") != isinstance(
            self.readings, DeliveryReadings
        ):
            raise ValueError("scorecard readings must match work_type")
        return self


class AuditSelection(_NoFloatModel):
    algorithm: Literal["audit-v1"] = "audit-v1"
    seed_prefix: KeyId
    effective_rate: BasisPoints
    reason: Literal["base_rate", "window_floor", "new_agent_first_n", "flagged"]


class EvidenceAlias(_NoFloatModel):
    original: EvidenceName
    alias: Annotated[
        str,
        StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$"),
    ]


class GuardDependencyPlan(_NoFloatModel):
    criterion_id: CriterionId
    guard_evidence_roots: tuple[str, ...]
    guard_context_roots: tuple[str, ...]
    stage_a_evidence: tuple[str, ...]
    stage_a_context_order: tuple[str, ...]
    stage_b_evidence: tuple[str, ...]
    stage_b_context_order: tuple[str, ...]

    @model_validator(mode="after")
    def validate_sets(self) -> Self:
        for label, values in (
            ("guard evidence roots", self.guard_evidence_roots),
            ("guard context roots", self.guard_context_roots),
            ("stage A evidence", self.stage_a_evidence),
            ("stage B evidence", self.stage_b_evidence),
        ):
            _utf8_sorted_unique(values, label=label)
        for label, values in (
            ("stage A context order", self.stage_a_context_order),
            ("stage B context order", self.stage_b_context_order),
        ):
            _unique(values, label=label)
        if set(self.stage_a_evidence) & set(self.stage_b_evidence):
            raise ValueError("stage A and stage B evidence must be disjoint")
        return self


class CompiledCriterion(_NoFloatModel):
    criterion: Criterion
    assertion: PortableCelArtifact | None = None
    guard: PortableCelArtifact | None = None
    guard_dependencies: GuardDependencyPlan

    @model_validator(mode="after")
    def validate_compilation(self) -> Self:
        if self.guard_dependencies.criterion_id != self.criterion.id:
            raise ValueError("guard dependency criterion_id must match criterion")
        requires_assertion = (
            self.criterion.check == "deterministic" and self.criterion.runner is None
        )
        if requires_assertion != (self.assertion is not None):
            raise ValueError(
                "portable assertion is present exactly for CEL deterministic criteria"
            )
        if (self.criterion.when is not None) != (self.guard is not None):
            raise ValueError(
                "portable guard is present exactly when criterion.when exists"
            )
        if self.guard is None and any(
            (
                self.guard_dependencies.guard_evidence_roots,
                self.guard_dependencies.guard_context_roots,
                self.guard_dependencies.stage_a_evidence,
                self.guard_dependencies.stage_a_context_order,
            )
        ):
            raise ValueError(
                "unguarded criteria require empty guard and Stage-A tuples"
            )
        return self


class DodCompilation(_NoFloatSchemaModel):
    schema_: Literal["assay/compilation-v1"] = Field(
        default="assay/compilation-v1",
        alias="schema",
    )
    evidence_aliases: tuple[EvidenceAlias, ...]
    criteria: tuple[CompiledCriterion, ...]
    readback: PortableCelArtifact | None = None
    compilation_digest: Sha256Hex

    @model_validator(mode="after")
    def validate_identifiers(self) -> Self:
        _unique(
            tuple(alias.original for alias in self.evidence_aliases),
            label="evidence alias originals",
        )
        _unique(
            tuple(alias.alias for alias in self.evidence_aliases),
            label="evidence aliases",
        )
        _unique(
            tuple(item.criterion.id for item in self.criteria),
            label="compiled criterion ids",
        )
        return self


class DefinitionOfDone(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    task_id: TaskId
    version: PositiveCount
    author: Actor
    reason: str
    recorded_at: UtcTimestamp
    standard: StandardIdentity
    evidence: FrozenMapping[EvidenceName, SourceDecl]
    context: FrozenMapping[BoundedText, ContextBinding]
    criteria: tuple[Criterion, ...]
    readback: ReadbackContract | None
    compilation: DodCompilation
    body_hash: Sha256Hex

    @model_validator(mode="after")
    def validate_compilation(self) -> Self:
        _unique(tuple(item.id for item in self.criteria), label="criterion ids")
        if tuple(item.criterion for item in self.compilation.criteria) != self.criteria:
            raise ValueError("compiled criteria must equal criteria in order")
        if any(item.binding for item in self.criteria) and self.readback is None:
            raise ValueError("binding criteria require readback")
        if (self.readback is None) != (self.compilation.readback is None):
            raise ValueError(
                "portable readback artifact is present exactly with readback contract"
            )
        expected_aliases = {*self.evidence}
        expected_aliases.update(
            name for criterion in self.criteria for name in criterion.evidence
        )
        if self.readback is not None:
            expected_aliases.update(self.readback.evidence)
        if {
            item.original for item in self.compilation.evidence_aliases
        } != expected_aliases:
            raise ValueError("compilation aliases must cover evidence declarations")
        return self


class SignalResult(_NoFloatModel):
    signal: OutcomeSignal
    readback_state: Literal["not_applicable", "committed", "not_executed", "leaked"]
    readback_manifest: ReadbackEvidenceManifest | None = None
    escalations: tuple[Escalation, ...] = ()

    @model_validator(mode="after")
    def validate_result(self) -> Self:
        committed = self.signal.kind == "committed"
        if committed != (self.readback_manifest is not None):
            raise ValueError(
                "committed signal results require exactly one readback manifest"
            )
        if self.readback_manifest is not None and (
            self.readback_manifest.verdict_id != self.signal.verdict_id
            or self.readback_manifest.signal_id != self.signal.signal_id
        ):
            raise ValueError("readback manifest ids must match the signal")
        if committed:
            if self.readback_state not in {"committed", "leaked"}:
                raise ValueError(
                    "committed signals require committed or leaked readback state"
                )
        elif self.signal.kind == "not_executed":
            if self.readback_state != "not_executed":
                raise ValueError(
                    "not-executed signals require not_executed readback state"
                )
        elif self.readback_state != "not_applicable":
            raise ValueError("ordinary signals require not_applicable readback state")
        if len(self.escalations) > 2:
            raise ValueError("signal result has at most two escalations")
        if self.escalations and (not committed or self.readback_state != "leaked"):
            raise ValueError(
                "signal result escalations require a leaked committed signal"
            )
        if any(item.verdict_id != self.signal.verdict_id for item in self.escalations):
            raise ValueError(
                "signal result escalation verdict ids must match the signal"
            )
        triggers = tuple(item.trigger for item in self.escalations)
        if len(triggers) == 2 and triggers != (
            "readback_duplicate",
            "readback_mismatch",
        ):
            raise ValueError(
                "duplicate and mismatch escalations must use duplicate then mismatch order"
            )
        if len(triggers) == 1 and triggers[0] not in {
            "readback_duplicate",
            "readback_mismatch",
        }:
            raise ValueError("signal result escalation must be readback-triggered")
        return self


class CalibrationExample(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    example_id: Ulid
    rubric_id: str
    evidence_hashes: tuple[Sha256Hex, ...]
    clause_grades: FrozenMapping[str, int]
    rationale: str
    recorded_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_example(self) -> Self:
        _unique(self.evidence_hashes, label="calibration evidence hashes")
        for value in self.clause_grades.values():
            validate_canonical_integer(value)
        return self


class CalibrationRunReport(_NoFloatSchemaModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    run_id: Ulid
    rubric_id: str
    example_count: PositiveCount
    agreement: BasisPoints
    per_clause: FrozenMapping[str, BasisPoints]
    started_at: UtcTimestamp
    completed_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_times(self) -> Self:
        if self.completed_at < self.started_at:
            raise ValueError("completed_at cannot precede started_at")
        return self


__all__ = [
    "Actuals",
    "Artifact",
    "ArtifactProducer",
    "AssertionEnv",
    "AssessmentRecord",
    "AuditPolicy",
    "AuditReview",
    "AuditSelection",
    "Budget",
    "CalibrationExample",
    "CalibrationRunReport",
    "CompiledCriterion",
    "ContextBinding",
    "ContextValueRecord",
    "Criterion",
    "CriterionResultRecord",
    "DefinitionOfDone",
    "DeliveryReadings",
    "DiscoveryReadings",
    "DodCompilation",
    "Escalation",
    "EscalationResolution",
    "EscalationTrigger",
    "EvidenceAlias",
    "EvidenceFailure",
    "EvidenceItem",
    "EvidenceManifest",
    "EvidenceUse",
    "Followup",
    "FollowupPolicy",
    "FollowupProposal",
    "GuardDependencyPlan",
    "Key",
    "Outcome",
    "OutcomeProvenance",
    "OutcomeSignal",
    "OutcomeView",
    "RateReading",
    "RatioReading",
    "ReadbackContract",
    "ReadbackEnv",
    "ReadbackEvidenceItem",
    "ReadbackEvidenceManifest",
    "ReadbackSourceDecl",
    "RubricAssessment",
    "RubricVariantRecord",
    "SafeError",
    "Scorecard",
    "SignalResult",
    "SourceDecl",
    "StandardIdentity",
    "Task",
    "TaskPolicySources",
    "TaskView",
    "TemplateRef",
    "TruncationCut",
    "Verdict",
    "VerdictBody",
    "VerdictSubject",
    "VerdictWorkerIdentity",
    "WorkerIdentity",
    "validate_outcome_manifest_pair",
]
