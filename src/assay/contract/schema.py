"""Deterministic public contract schema generation (LLD-02 §9)."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal, Self, cast

from pydantic import BaseModel, Field, model_validator

from assay.config.models import AssayConfig, EffectivePolicy
from assay.contract.assertions import AssertionTypeEnv, PortableCelArtifact
from assay.contract.dod import TaskFile
from assay.contract.entities import (
    Actuals,
    Artifact,
    AssessmentRecord,
    AuditReview,
    AuditSelection,
    CalibrationExample,
    CalibrationRunReport,
    DefinitionOfDone,
    Escalation,
    EvidenceItem,
    EvidenceManifest,
    Followup,
    Key,
    Outcome,
    OutcomeSignal,
    RateReading,
    RatioReading,
    ReadbackEvidenceManifest,
    SafeError,
    Scorecard,
    SignalResult,
    StandardIdentity,
    Task,
    Verdict,
    WorkerIdentity,
)
from assay.contract.primitives import (
    AgentId,
    Base64UrlNoPad,
    BoundedText,
    ContractModel,
    CriterionId,
    DecimalText,
    EvidenceName,
    EvidenceState,
    FileReference,
    FrozenMapping,
    JsonValue,
    KeyId,
    OutcomeId,
    SchemaAliasModel,
    SchemaId,
    Sha256Hex,
    TaskId,
    Ulid,
    UtcTimestamp,
)
from assay.contract.registration import RegisterTaskRequest, RegisterTaskResult
from assay.contract.workspace import (
    InitializeWorkspaceRequest,
    InitializeWorkspaceResult,
)
from assay.errors import ErrorDetail, OperationId
from assay.events.models import Event
from assay.events.registry import EVENT_PAYLOAD_REGISTRY
from assay.results import OperationResult
from assay.signing.ed25519 import (
    decode_base64url_nopad,
    derive_key_id,
    serialize_openssh_public_key,
)

_JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_SCHEMA_BASE = "https://schemas.assay.dev/assay/v0.1"
_AGGREGATE_PREFIX = b"ASSAY-SCHEMA-EXPORT-V1\x00"
_NonNegativeInt = Annotated[int, Field(ge=0)]
_PositiveInt = Annotated[int, Field(ge=1)]

_LOCATED_REPORT_SUMMARIES = {
    "chain_start": "Chain does not start at the expected position.",
    "chain_gap": "Chain sequence has a gap.",
    "chain_prev_hash": "Previous hash does not match the prior event.",
    "chain_hash": "Event hash is invalid.",
    "duplicate_event_id": "Event id is duplicated.",
    "event_invalid": "Event envelope or payload is invalid.",
    "unsupported_event_version": "Event type or version is unsupported.",
    "key_encoding": "Key encoding is invalid.",
    "key_id_mismatch": "Key id does not match the raw public key.",
    "key_duplicate": "Key id or raw public key is duplicated.",
    "key_retirement_invalid": "Key retirement or replacement is invalid.",
    "key_multiple_active": "More than one key is active outside a rotation pair.",
    "key_timeline_head_mismatch": (
        "Key timeline head does not match the verified chain head."
    ),
    "genesis_invalid": "Genesis key and workspace events are invalid.",
}
_SIGNATURE_REPORT_SUMMARIES = {
    "verdict_event_mismatch": "Verdict does not match its containing event.",
    "verdict_chain_position": (
        "Verdict chain position does not match its containing event."
    ),
    "import_event_mismatch": "Imported verdict does not match its import event.",
    "key_unknown": "Signing key is unknown.",
    "key_not_yet_created": "Signing key was not active at the signed position.",
    "key_retired": "Signing key was retired at the signed position.",
    "trusted_key_mismatch": "Signing key does not match the trusted key.",
    "signature_encoding": "Signature encoding is invalid.",
    "signature_invalid": "Verdict signature is invalid.",
}
_SIGNATURE_ERROR_ORDER = {
    code: index for index, code in enumerate(_SIGNATURE_REPORT_SUMMARIES)
}


class CancelTaskRequest(ContractModel):
    task_id: TaskId
    reason: str
    signature_file: str | None = None


class CancelTaskResult(ContractModel):
    task_id: TaskId
    cancelled_escalations: tuple[Ulid, ...]
    withdrawn_outcomes: tuple[OutcomeId, ...]
    closed_readbacks: tuple[Ulid, ...]


class EvidenceSubmission(ContractModel):
    name: EvidenceName
    media_type: str
    ref: str | None = None
    inline: JsonValue | None = None
    produced_at: UtcTimestamp | None = None
    state: EvidenceState | None = None


class ProvenanceInput(ContractModel):
    trace_id: str | None = None
    spans_ref: str | None = None


class FollowupProposalInput(ContractModel):
    title: str
    rationale: str
    template: str


class SubmitOutcomeRequest(ContractModel):
    task_id: TaskId
    outcome_id: OutcomeId
    worker: WorkerIdentity
    artifacts: tuple[Artifact, ...] = ()
    evidence: tuple[EvidenceSubmission, ...]
    actuals: Actuals = Field(default_factory=Actuals)
    provenance: ProvenanceInput | None = None
    followups: tuple[FollowupProposalInput, ...] = ()
    assess: bool = False


class SubmitOutcomeResult(ContractModel):
    outcome: Outcome
    idempotent: bool
    verdict: Verdict | None = None
    trust_tier: Literal["co-located", "separated"] = "co-located"
    trust_warnings: tuple[ErrorDetail, ...] = ()


class AssessRequest(ContractModel):
    task_id: TaskId
    outcome_id: OutcomeId | None = None
    context: FrozenMapping[BoundedText, JsonValue] = Field(default_factory=dict)
    dod_version: _PositiveInt | None = None
    context_live: bool = False


class AssessResult(ContractModel):
    verdict: Verdict
    existing: bool
    sweep_event_ids: tuple[Ulid, ...] = ()


class GetVerdictRequest(ContractModel):
    verdict_id: Ulid


class GetVerdictResult(ContractModel):
    verdict: Verdict
    sweep_event_ids: tuple[Ulid, ...] = ()


class ImportVerdictRequest(ContractModel):
    verdict: Verdict
    chain_segment: FileReference | None = None


class ImportVerdictResult(ContractModel):
    verdict: Verdict
    idempotent: bool
    signed_attempt: _PositiveInt
    effective_attempt: _PositiveInt
    fact_written: bool
    segment_verified: bool


class ResolveRequest(ContractModel):
    escalation_id: Ulid
    decision: Literal["accept", "reject"]
    reason: str
    signature_file: str | None = None


class ResolveResult(ContractModel):
    escalation: Escalation
    verdict: Verdict


class EscalationQuery(ContractModel):
    task_id: TaskId | None = None
    state: Literal["open", "resolved", "expired", "cancelled"] | None = "open"


class EscalationListResult(ContractModel):
    items: tuple[Escalation, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()


class SignalRequest(ContractModel):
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
    committed_evidence: tuple[EvidenceSubmission, ...] = ()
    withdraws: Ulid | None = None


class AuditQuery(ContractModel):
    task_type: str | None = None
    state: Literal["pending", "resolved"] | None = "pending"


class AuditQueueItem(ContractModel):
    audit_id: Ulid
    verdict_id: Ulid
    task_type: str
    standard: StandardIdentity
    state: Literal["pending", "resolved"]
    requested_at: UtcTimestamp
    selection: AuditSelection
    review: AuditReview | None = None


class AuditListResult(ContractModel):
    items: tuple[AuditQueueItem, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()


class PendingQuery(ContractModel):
    task_id: TaskId | None = None
    kinds: tuple[Literal["escalation", "audit"], ...] = ("escalation", "audit")


class PendingListResult(ContractModel):
    escalations: tuple[Escalation, ...] = ()
    audits: tuple[AuditQueueItem, ...] = ()
    sweep_event_ids: tuple[Ulid, ...] = ()


class AuditReviewRequest(ContractModel):
    audit_id: Ulid
    result: Literal["agree", "disagree"]
    reason: str
    criterion_id: CriterionId | None = None
    gap: bool = False
    signature_file: str | None = None


class FollowupAckRequest(ContractModel):
    followup_id: Ulid
    task_id: TaskId


class RankQuery(ContractModel):
    task_type: str
    work_type: Literal["delivery", "discovery"]
    days: _PositiveInt | None = None
    last: _PositiveInt | None = None
    standard: str | None = None


class RankComponents(ContractModel):
    eligible_sample: bool
    first_pass_acceptance: RateReading
    post_acceptance_failure: RateReading
    cost_ratio: RatioReading


class RankedAgent(ContractModel):
    rank: _PositiveInt
    scorecard: Scorecard
    components: RankComponents
    composite_display: DecimalText | None


class RankResult(ContractModel):
    query: RankQuery
    agents: tuple[RankedAgent, ...]


class ScorecardQuery(ContractModel):
    agent_id: AgentId
    task_type: str | None = None
    work_type: Literal["delivery", "discovery"] | None = None
    days: _PositiveInt | None = None
    last: _PositiveInt | None = None
    standard: str | None = None


class ScorecardShowResult(ContractModel):
    cards: tuple[Scorecard, ...]
    sweep_event_ids: tuple[Ulid, ...] = ()


class CheckerGroup(ContractModel):
    task_type: str
    standard: StandardIdentity
    acceptance_precision: RateReading
    audit_disagreement: RateReading
    rubric_human_agreement: RateReading
    readback_leaks: _NonNegativeInt
    leaks_by_criterion: FrozenMapping[CriterionId, _NonNegativeInt]
    gap_count: _NonNegativeInt
    evaluation_error_count: _NonNegativeInt
    injection_suspected_count: _NonNegativeInt
    reassessment_comparison: RateReading


class CheckerReport(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    groups: tuple[CheckerGroup, ...]


class CheckerReportQuery(ContractModel):
    task_type: str | None = None
    standard: str | None = None


class LayerMixGroup(ContractModel):
    task_type: str
    standard: StandardIdentity
    deterministic: _NonNegativeInt
    rubric: _NonNegativeInt
    human: _NonNegativeInt
    non_gating: _NonNegativeInt
    total: _NonNegativeInt


class LayerMixReport(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    groups: tuple[LayerMixGroup, ...]


class LayerMixQuery(ContractModel):
    task_type: str | None = None
    standard: str | None = None


class CalibrationAddRequest(ContractModel):
    rubric_id: str
    evidence_hashes: tuple[Sha256Hex, ...]
    clause_grades: FrozenMapping[str, Annotated[int, Field(ge=0, le=4)]]
    rationale: str


class CalibrationRunRequest(ContractModel):
    rubric_id: str
    example_ids: tuple[Ulid, ...] = ()


class ExportRequest(ContractModel):
    destination: str = "bundle.tar"
    since_seq: _NonNegativeInt | None = None


class ExportResult(ContractModel):
    path: str
    first_seq: _PositiveInt
    last_seq: _PositiveInt
    head: Sha256Hex
    sha256: Sha256Hex
    entry_count: _PositiveInt


class VerifyRequest(ContractModel):
    bundle: str
    against: str | None = None
    trusted_keys: str | None = None


class ChainHead(ContractModel):
    seq: _NonNegativeInt
    hash: Sha256Hex


class LocatedReportError(ContractModel):
    code: Literal[
        "chain_start",
        "chain_gap",
        "chain_prev_hash",
        "chain_hash",
        "duplicate_event_id",
        "event_invalid",
        "unsupported_event_version",
        "key_encoding",
        "key_id_mismatch",
        "key_duplicate",
        "key_retirement_invalid",
        "key_multiple_active",
        "key_timeline_head_mismatch",
        "genesis_invalid",
    ]
    summary: str
    seq: _NonNegativeInt
    event_id: Ulid | None

    @model_validator(mode="after")
    def validate_summary(self) -> Self:
        if self.summary != _LOCATED_REPORT_SUMMARIES[self.code]:
            raise ValueError("summary must be the fixed report summary")
        if self.seq == 0 and self.event_id is not None:
            raise ValueError("sequence zero report errors have no event id")
        return self


class SignatureReportError(ContractModel):
    code: Literal[
        "verdict_event_mismatch",
        "verdict_chain_position",
        "import_event_mismatch",
        "key_unknown",
        "key_not_yet_created",
        "key_retired",
        "trusted_key_mismatch",
        "signature_encoding",
        "signature_invalid",
    ]
    summary: str

    @model_validator(mode="after")
    def validate_summary(self) -> Self:
        if self.summary != _SIGNATURE_REPORT_SUMMARIES[self.code]:
            raise ValueError("summary must be the fixed report summary")
        return self


class ChainReport(ContractModel):
    valid: bool
    expected_start: ChainHead | None = None
    first_seq: _PositiveInt | None = None
    last_seq: _PositiveInt | None = None
    event_count: _NonNegativeInt
    head: ChainHead
    errors: tuple[LocatedReportError, ...] = ()

    @model_validator(mode="after")
    def validate_report(self) -> Self:
        if self.valid != (not self.errors):
            raise ValueError("valid must equal whether errors is empty")
        if (self.first_seq is None) != (self.last_seq is None):
            raise ValueError("chain report sequence bounds have equal nullability")
        if self.first_seq is not None and self.last_seq is not None:
            if self.first_seq > self.last_seq:
                raise ValueError("chain report sequence bounds must be ordered")
        elif self.event_count == 0 and self.head.seq != (
            self.expected_start.seq if self.expected_start is not None else 0
        ):
            raise ValueError("empty chain report head must equal its starting position")
        if self.errors != tuple(
            sorted(self.errors, key=lambda item: (item.seq, item.code))
        ):
            raise ValueError("chain report errors must be sorted by sequence and code")
        return self


class KeyTimelineEntry(ContractModel):
    key_id: KeyId
    raw_public_key: Base64UrlNoPad
    backend: Literal["file", "keyring", "ci-secret"]
    created_seq: _PositiveInt
    created_at: UtcTimestamp
    retired_seq: _PositiveInt | None = None
    retired_at: UtcTimestamp | None = None
    replacement_key_id: KeyId | None = None

    @model_validator(mode="after")
    def validate_retirement(self) -> Self:
        retired = (
            self.retired_seq,
            self.retired_at,
            self.replacement_key_id,
        )
        if any(value is None for value in retired) != all(
            value is None for value in retired
        ):
            raise ValueError("retirement fields are all null or all present")
        if self.retired_seq is not None and self.retired_seq <= self.created_seq:
            raise ValueError("retired sequence must follow created sequence")
        return self


class KeyTimeline(ContractModel):
    entries: tuple[KeyTimelineEntry, ...]
    chain_head: ChainHead
    valid: bool
    errors: tuple[LocatedReportError, ...] = ()

    @model_validator(mode="after")
    def validate_timeline(self) -> Self:
        if self.valid != (not self.errors):
            raise ValueError("valid must equal whether errors is empty")
        if self.entries != tuple(
            sorted(self.entries, key=lambda item: item.created_seq)
        ):
            raise ValueError("key timeline entries must be sorted by creation sequence")
        if self.errors != tuple(
            sorted(self.errors, key=lambda item: (item.seq, item.code))
        ):
            raise ValueError("key timeline errors must be sorted by sequence and code")
        return self


class TrustedKey(ContractModel):
    key_id: KeyId
    raw_public_key: Base64UrlNoPad

    @model_validator(mode="after")
    def validate_key(self) -> Self:
        raw = decode_base64url_nopad(self.raw_public_key, expected_length=32)
        if derive_key_id(raw) != self.key_id:
            raise ValueError("trusted key id must match the complete raw key")
        return self


class TrustedKeySet(ContractModel):
    keys: tuple[TrustedKey, ...]
    canonical_sha256: Sha256Hex

    @model_validator(mode="after")
    def validate_set(self) -> Self:
        if not self.keys:
            raise ValueError("trusted key set must not be empty")
        if self.keys != tuple(sorted(self.keys, key=lambda item: item.key_id)):
            raise ValueError("trusted keys must be sorted by key id")
        raw_keys = tuple(
            decode_base64url_nopad(item.raw_public_key, expected_length=32)
            for item in self.keys
        )
        if len({item.key_id for item in self.keys}) != len(self.keys) or len(
            set(raw_keys)
        ) != len(raw_keys):
            raise ValueError("trusted keys must have unique ids and raw keys")
        lines = b"".join(
            (f"{item.key_id} {serialize_openssh_public_key(raw)}\n".encode("ascii"))
            for item, raw in zip(self.keys, raw_keys, strict=True)
        )
        expected = hashlib.sha256(b"ASSAY-TRUSTED-KEYS-V1\x00" + lines).hexdigest()
        if self.canonical_sha256 != expected:
            raise ValueError("trusted key set hash does not match its canonical lines")
        return self


class SignatureReport(ContractModel):
    verdict_id: Ulid
    key_id: KeyId
    chain_position: ChainHead
    origin: Literal["local", "imported"]
    key_source: Literal["chain", "import_record", "trusted_keys"]
    position: Literal["proven", "unproven", "invalid"]
    containing_event_seq: _PositiveInt | None = None
    importing_event_seq: _PositiveInt | None = None
    key_valid: bool
    signature_valid: bool
    valid: bool
    errors: tuple[SignatureReportError, ...] = ()

    @model_validator(mode="after")
    def validate_report(self) -> Self:
        expected_valid = (
            self.key_valid
            and self.signature_valid
            and self.position in {"proven", "unproven"}
            and not self.errors
        )
        if self.valid != expected_valid:
            raise ValueError("valid must match key, signature, position, and errors")
        ordered = tuple(
            sorted(self.errors, key=lambda item: _SIGNATURE_ERROR_ORDER[item.code])
        )
        if self.errors != ordered:
            raise ValueError("signature errors must use registry order")
        if self.origin == "local":
            if (
                self.containing_event_seq is None
                or self.importing_event_seq is not None
                or self.key_source == "import_record"
            ):
                raise ValueError("local signature report locations are inconsistent")
        elif self.importing_event_seq is None or self.key_source != "import_record":
            raise ValueError("imported signature report locations are inconsistent")
        return self


class VerifyReport(ContractModel):
    valid: bool
    integrity: bool
    authenticity: bool
    continuity: bool
    trust_source: Literal["bundle-only", "pinned", "against", "pinned+against"]
    trust_tier: Literal["co-located", "separated"] | None
    head_seq: _NonNegativeInt
    head_hash: Sha256Hex
    chain: ChainReport
    key_timeline: KeyTimeline
    signatures: tuple[SignatureReport, ...]
    trusted_keys: TrustedKeySet | None = None
    errors: tuple[SafeError, ...] = ()


class RotateKeyRequest(ContractModel):
    pass


class RotateKeyResult(ContractModel):
    created: Key
    retired: Key


class RebuildReport(ContractModel):
    event_count: _NonNegativeInt
    head_seq: _NonNegativeInt
    head_hash: Sha256Hex
    table_counts: FrozenMapping[str, _NonNegativeInt]
    projector_versions: FrozenMapping[str, _NonNegativeInt]


class BackupRequest(ContractModel):
    destination: str


class BackupReport(ContractModel):
    destination: str
    source_snapshot_seq: _NonNegativeInt
    source_snapshot_hash: Sha256Hex
    destination_seq: _NonNegativeInt
    destination_hash: Sha256Hex
    source_after_seq: _NonNegativeInt
    source_after_hash: Sha256Hex
    event_count: _NonNegativeInt


class SchemaExportRequest(ContractModel):
    destination: str = "schemas"


class SchemaExportResult(ContractModel):
    destination: str
    files: tuple[str, ...]
    aggregate_sha256: Sha256Hex


class EmptyRequest(ContractModel):
    pass


_RootModel = type[BaseModel]
ROOT_MODELS: tuple[tuple[str, _RootModel], ...] = (
    ("task", Task),
    ("definition-of-done", DefinitionOfDone),
    ("outcome", Outcome),
    ("evidence-item", EvidenceItem),
    ("evidence-manifest", EvidenceManifest),
    ("readback-evidence-manifest", ReadbackEvidenceManifest),
    ("assessment-record", AssessmentRecord),
    ("verdict", Verdict),
    ("escalation", Escalation),
    ("outcome-signal", OutcomeSignal),
    ("audit-review", AuditReview),
    ("followup", Followup),
    ("key", Key),
    ("scorecard", Scorecard),
    ("checker-report", CheckerReport),
    ("layer-mix-report", LayerMixReport),
    ("calibration-example", CalibrationExample),
    ("calibration-run-report", CalibrationRunReport),
    ("event", Event),
    ("initialize-workspace-request", InitializeWorkspaceRequest),
    ("initialize-workspace-result", InitializeWorkspaceResult),
    ("register-task-request", RegisterTaskRequest),
    ("register-task-result", RegisterTaskResult),
    ("cancel-task-request", CancelTaskRequest),
    ("cancel-task-result", CancelTaskResult),
    ("submit-outcome-request", SubmitOutcomeRequest),
    ("submit-outcome-result", SubmitOutcomeResult),
    ("assess-request", AssessRequest),
    ("assess-result", AssessResult),
    ("get-verdict-request", GetVerdictRequest),
    ("get-verdict-result", GetVerdictResult),
    ("import-verdict-request", ImportVerdictRequest),
    ("import-verdict-result", ImportVerdictResult),
    ("resolve-request", ResolveRequest),
    ("resolve-result", ResolveResult),
    ("escalation-query", EscalationQuery),
    ("escalation-list-result", EscalationListResult),
    ("signal-request", SignalRequest),
    ("signal-result", SignalResult),
    ("audit-query", AuditQuery),
    ("audit-list-result", AuditListResult),
    ("pending-query", PendingQuery),
    ("pending-list-result", PendingListResult),
    ("audit-review-request", AuditReviewRequest),
    ("followup-ack-request", FollowupAckRequest),
    ("rank-query", RankQuery),
    ("rank-result", RankResult),
    ("scorecard-query", ScorecardQuery),
    ("scorecard-show-result", ScorecardShowResult),
    ("checker-report-query", CheckerReportQuery),
    ("layer-mix-query", LayerMixQuery),
    ("calibration-add-request", CalibrationAddRequest),
    ("calibration-run-request", CalibrationRunRequest),
    ("export-request", ExportRequest),
    ("export-result", ExportResult),
    ("verify-request", VerifyRequest),
    ("verify-report", VerifyReport),
    ("rotate-key-request", RotateKeyRequest),
    ("rotate-key-result", RotateKeyResult),
    ("rebuild-report", RebuildReport),
    ("backup-request", BackupRequest),
    ("backup-report", BackupReport),
    ("schema-export-request", SchemaExportRequest),
    ("schema-export-result", SchemaExportResult),
    ("assay-config", AssayConfig),
    ("effective-policy", EffectivePolicy),
    ("task-file", TaskFile),
    ("portable-cel-artifact", PortableCelArtifact),
    ("assertion-type-env", AssertionTypeEnv),
    ("operation-result", OperationResult[JsonValue]),
    ("error-detail", ErrorDetail),
)
ROOT_MODEL_BY_NAME: Mapping[str, _RootModel] = dict(ROOT_MODELS)

_OperationContract = tuple[_RootModel, _RootModel]
OPERATION_CONTRACTS: Mapping[OperationId, _OperationContract] = {
    OperationId.INIT: (InitializeWorkspaceRequest, InitializeWorkspaceResult),
    OperationId.TASK_REGISTER: (RegisterTaskRequest, RegisterTaskResult),
    OperationId.TASK_CANCEL: (CancelTaskRequest, CancelTaskResult),
    OperationId.OUTCOME_SUBMIT: (SubmitOutcomeRequest, SubmitOutcomeResult),
    OperationId.ASSESS: (AssessRequest, AssessResult),
    OperationId.VERDICT_SHOW: (GetVerdictRequest, GetVerdictResult),
    OperationId.VERDICT_IMPORT: (ImportVerdictRequest, ImportVerdictResult),
    OperationId.KEY_ROTATE: (RotateKeyRequest, RotateKeyResult),
    OperationId.RESOLVE: (ResolveRequest, ResolveResult),
    OperationId.ESCALATION_LIST: (EscalationQuery, EscalationListResult),
    OperationId.SIGNAL: (SignalRequest, SignalResult),
    OperationId.AUDIT_LIST: (AuditQuery, AuditListResult),
    OperationId.AUDIT_REVIEW: (AuditReviewRequest, AuditReview),
    OperationId.FOLLOWUP_ACK: (FollowupAckRequest, Followup),
    OperationId.SCORECARD_RANK: (RankQuery, RankResult),
    OperationId.SCORECARD_SHOW: (ScorecardQuery, ScorecardShowResult),
    OperationId.REPORT_CHECKER: (CheckerReportQuery, CheckerReport),
    OperationId.REPORT_LAYER_MIX: (LayerMixQuery, LayerMixReport),
    OperationId.CALIBRATE_ADD: (CalibrationAddRequest, CalibrationExample),
    OperationId.CALIBRATE_RUN: (CalibrationRunRequest, CalibrationRunReport),
    OperationId.EXPORT: (ExportRequest, ExportResult),
    OperationId.VERIFY: (VerifyRequest, VerifyReport),
    OperationId.BACKUP: (BackupRequest, BackupReport),
    OperationId.REBUILD: (EmptyRequest, RebuildReport),
    OperationId.SCHEMA_EXPORT: (SchemaExportRequest, SchemaExportResult),
}

MCP_CONTRACTS: tuple[tuple[str, _RootModel, _RootModel], ...] = (
    ("assay_register_task", RegisterTaskRequest, RegisterTaskResult),
    ("assay_submit_outcome", SubmitOutcomeRequest, SubmitOutcomeResult),
    ("assay_assess", AssessRequest, AssessResult),
    ("assay_get_verdict", GetVerdictRequest, GetVerdictResult),
    ("assay_rank_agents", RankQuery, RankResult),
    ("assay_resolve_escalation", ResolveRequest, ResolveResult),
    ("assay_report_signal", SignalRequest, SignalResult),
    ("assay_ack_followup", FollowupAckRequest, Followup),
    ("assay_list_pending", PendingQuery, PendingListResult),
)


def _schema_id(name: str) -> str:
    return f"{_SCHEMA_BASE}/{name}.schema.json"


def _schema_for_model(model: _RootModel, name: str) -> dict[str, Any]:
    schema = model.model_json_schema(
        by_alias=True,
        ref_template="#/$defs/{model}",
        mode="validation",
    )
    schema["$schema"] = _JSON_SCHEMA_DIALECT
    schema["$id"] = _schema_id(name)
    return schema


def _merge_definition(
    definitions: dict[str, Any],
    name: str,
    value: dict[str, Any],
) -> None:
    existing = definitions.get(name)
    if existing is not None and existing != value:
        raise RuntimeError(f"conflicting JSON Schema definition: {name}")
    definitions[name] = value


def _event_schema() -> dict[str, Any]:
    schema = _schema_for_model(Event, "event")
    definitions = schema.setdefault("$defs", {})
    variants: list[dict[str, Any]] = []
    event_types: list[str] = []
    versions: set[int] = set()
    for (event_type, version), payload_model in EVENT_PAYLOAD_REGISTRY.items():
        payload_schema = payload_model.model_json_schema(
            by_alias=True,
            ref_template="#/$defs/{model}",
            mode="validation",
        )
        for name, definition in payload_schema.pop("$defs", {}).items():
            _merge_definition(definitions, name, definition)
        payload_name = payload_model.__name__
        _merge_definition(definitions, payload_name, payload_schema)
        event_types.append(event_type)
        versions.add(version)
        variants.append(
            {
                "if": {
                    "properties": {
                        "type": {"const": event_type},
                        "type_version": {"const": version},
                    },
                    "required": ["type", "type_version"],
                },
                "then": {
                    "properties": {
                        "payload": {"$ref": f"#/$defs/{payload_name}"},
                    }
                },
            }
        )
    schema["properties"]["type"] = {"enum": event_types, "type": "string"}
    schema["properties"]["type_version"] = {
        "enum": sorted(versions),
        "type": "integer",
    }
    schema["allOf"] = variants
    return schema


def _root_schemas() -> dict[str, dict[str, Any]]:
    schemas = {name: _schema_for_model(model, name) for name, model in ROOT_MODELS}
    schemas["event"] = _event_schema()
    return schemas


def _operation_schema(
    model: _RootModel,
    operation: OperationId,
    direction: Literal["request", "response"],
) -> dict[str, Any]:
    return _schema_for_model(
        model,
        f"interface/{operation.value}/{direction}",
    )


def _mcp_schema(
    model: _RootModel,
    tool_name: str,
    direction: Literal["input", "output"],
) -> dict[str, Any]:
    return _schema_for_model(model, f"mcp/{tool_name}/{direction}")


def _operation_result_model(result_model: _RootModel) -> _RootModel:
    return cast(_RootModel, OperationResult.__class_getitem__(result_model))


def _openapi_document() -> tuple[dict[str, Any], dict[str, Any]]:
    paths: dict[str, Any] = {}
    vectors: list[dict[str, str]] = []
    for operation in OperationId:
        if operation is OperationId.CLI:
            continue
        request_model, result_model = OPERATION_CONTRACTS[operation]
        response_model = _operation_result_model(result_model)
        path = f"/v0/{operation.value}"
        paths[path] = {
            "post": {
                "operationId": operation.value,
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": _operation_schema(
                                request_model,
                                operation,
                                "request",
                            )
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "Typed Assay operation envelope.",
                        "content": {
                            "application/json": {
                                "schema": _operation_schema(
                                    response_model,
                                    operation,
                                    "response",
                                )
                            }
                        },
                    }
                },
            }
        }
        vectors.append(
            {
                "operation_id": operation.value,
                "path": path,
                "request_model": request_model.__name__,
                "result_model": result_model.__name__,
            }
        )
    document = {
        "openapi": "3.1.0",
        "jsonSchemaDialect": _JSON_SCHEMA_DIALECT,
        "info": {
            "title": "Assay public operation contract",
            "version": "0.1.0",
        },
        "paths": paths,
        "components": {"schemas": {}},
    }
    return document, {"operations": vectors}


def _mcp_document() -> tuple[dict[str, Any], dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    vectors: list[dict[str, str]] = []
    for tool_name, request_model, result_model in MCP_CONTRACTS:
        response_model = _operation_result_model(result_model)
        tools.append(
            {
                "name": tool_name,
                "description": f"Assay {tool_name.removeprefix('assay_')} operation.",
                "inputSchema": _mcp_schema(
                    request_model,
                    tool_name,
                    "input",
                ),
                "outputSchema": _mcp_schema(
                    response_model,
                    tool_name,
                    "output",
                ),
            }
        )
        vectors.append(
            {
                "name": tool_name,
                "request_model": request_model.__name__,
                "result_model": result_model.__name__,
            }
        )
    return {"tools": tools}, {"tools": vectors}


def _json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            separators=(",", ": "),
        )
        + "\n"
    ).encode("utf-8")


def _write_bytes(destination: Path, relative_path: str, value: bytes) -> None:
    path = destination / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)


def _public_file_inventory() -> tuple[str, ...]:
    files = [
        *(f"json-schema/{name}.schema.json" for name, _ in ROOT_MODELS),
        "openapi.json",
        "mcp-tools.json",
    ]
    return tuple(sorted(files, key=lambda value: value.encode("utf-8")))


def _aggregate_vector(
    destination: Path,
    files: Sequence[str],
) -> dict[str, object]:
    preimage = bytearray(_AGGREGATE_PREFIX)
    file_hashes: dict[str, str] = {}
    for relative_path in files:
        digest = hashlib.sha256((destination / relative_path).read_bytes()).digest()
        file_hashes[relative_path] = digest.hex()
        preimage.extend(relative_path.encode("utf-8"))
        preimage.append(0)
        preimage.extend(digest)
    return {
        "domain": "ASSAY-SCHEMA-EXPORT-V1",
        "files": list(files),
        "file_sha256": file_hashes,
        "aggregate_sha256": hashlib.sha256(preimage).hexdigest(),
    }


def _write_public_schemas(
    destination: Path,
) -> tuple[tuple[str, ...], dict[str, object]]:
    destination.mkdir(parents=True, exist_ok=True)
    for name, schema in _root_schemas().items():
        _write_bytes(
            destination,
            f"json-schema/{name}.schema.json",
            _json_bytes(schema),
        )

    openapi, _ = _openapi_document()
    mcp, _ = _mcp_document()
    _write_bytes(destination, "openapi.json", _json_bytes(openapi))
    _write_bytes(destination, "mcp-tools.json", _json_bytes(mcp))

    files = _public_file_inventory()
    return files, _aggregate_vector(destination, files)


def export_schemas(request: SchemaExportRequest) -> SchemaExportResult:
    """Write the public schema files without altering other destination files."""
    destination = Path(request.destination)
    files, aggregate = _write_public_schemas(destination)
    return SchemaExportResult(
        destination=str(destination),
        files=files,
        aggregate_sha256=str(aggregate["aggregate_sha256"]),
    )


def generate_schemas(destination: Path) -> SchemaExportResult:
    """Generate the complete deterministic schema tree under ``destination``."""

    json_schema_dir = destination / "json-schema"
    if json_schema_dir.exists():
        shutil.rmtree(json_schema_dir)
    for filename in (
        "openapi.json",
        "mcp-tools.json",
        "schema_file_inventory.txt",
        "schema_aggregate_vectors.json",
        "openapi_operation_vectors.json",
        "mcp_tool_vectors.json",
    ):
        path = destination / filename
        if path.exists():
            path.unlink()

    files, aggregate = _write_public_schemas(destination)
    _, openapi_vectors = _openapi_document()
    _, mcp_vectors = _mcp_document()
    _write_bytes(
        destination,
        "schema_file_inventory.txt",
        "".join(f"{path}\n" for path in files).encode("utf-8"),
    )
    _write_bytes(
        destination,
        "schema_aggregate_vectors.json",
        _json_bytes(aggregate),
    )
    _write_bytes(
        destination,
        "openapi_operation_vectors.json",
        _json_bytes(openapi_vectors),
    )
    _write_bytes(
        destination,
        "mcp_tool_vectors.json",
        _json_bytes(mcp_vectors),
    )
    return SchemaExportResult(
        destination=str(destination),
        files=files,
        aggregate_sha256=str(aggregate["aggregate_sha256"]),
    )


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate Assay public schemas.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("schemas"),
        help="destination directory (default: schemas)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    generate_schemas(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "MCP_CONTRACTS",
    "OPERATION_CONTRACTS",
    "ROOT_MODELS",
    "SchemaExportResult",
    "export_schemas",
    "generate_schemas",
    "main",
]
