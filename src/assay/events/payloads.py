"""Version-one event payload contracts (LLD-03 §4.1)."""

from __future__ import annotations

import base64
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from assay.actors import Actor
from assay.contract.assertions import domain_digest
from assay.contract.entities import (
    Actuals,
    AuditReview,
    AuditSelection,
    Budget,
    CalibrationExample,
    CalibrationRunReport,
    DefinitionOfDone,
    Escalation,
    EscalationResolution,
    EvidenceManifest,
    Outcome,
    OutcomeSignal,
    ReadbackEvidenceManifest,
    StandardIdentity,
    Task,
    Verdict,
    validate_outcome_manifest_pair,
)
from assay.contract.primitives import (
    AgentId,
    Base64UrlNoPad,
    BasisPoints,
    ContractModel,
    CriterionId,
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
from assay.errors import ErrorDetail
from assay.signing.ed25519 import (
    decode_base64url_nopad,
    derive_key_id,
    parse_openssh_public_key,
)

_Fingerprint = Annotated[
    str,
    StringConstraints(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$"),
]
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
_TEMPLATE_BODY_PREFIX = b"ASSAY-TEMPLATE-BODY-V1\x00"
_DOD_COMPILATION_PREFIX = b"ASSAY-DOD-COMPILATION-V1\x00"


def _utf8_sorted_unique(values: tuple[str, ...], *, label: str) -> None:
    if values != tuple(sorted(set(values), key=lambda item: item.encode("utf-8"))):
        raise ValueError(f"{label} must be unique and UTF-8 sorted")


def _validate_dod_compilation_digest(dod: DefinitionOfDone) -> None:
    payload = dod.compilation.model_dump(
        mode="json",
        by_alias=True,
        exclude={"compilation_digest"},
    )
    expected = domain_digest(_DOD_COMPILATION_PREFIX, payload)
    if dod.compilation.compilation_digest != expected:
        raise ValueError("compilation_digest does not match the DoD compilation")


class _PayloadModel(ContractModel):
    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return assert_no_float(value)


class SignedHumanRequest(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    command: Literal["task.register", "task.cancel", "resolve", "audit.review"]
    actor: Actor
    issued_at: UtcTimestamp
    nonce: Ulid
    body_sha256: Sha256Hex
    workspace_id: Sha256Hex

    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return assert_no_float(value)

    @model_validator(mode="after")
    def validate_actor(self) -> Self:
        if self.actor.kind != "human":
            raise ValueError("signed human request actor must be human")
        return self


class SignedRequestProof(_PayloadModel):
    request: SignedHumanRequest
    openssh_signature: str
    signer_fingerprint: _Fingerprint

    @model_validator(mode="after")
    def validate_fingerprint(self) -> Self:
        encoded = self.signer_fingerprint.removeprefix("SHA256:")
        try:
            raw = base64.b64decode(encoded + "=", validate=True)
        except (ValueError, UnicodeEncodeError) as error:
            raise ValueError("signer fingerprint is not canonical") from error
        canonical = base64.b64encode(raw).decode("ascii").rstrip("=")
        if len(raw) != 32 or canonical != encoded:
            raise ValueError("signer fingerprint is not canonical")
        return self


class WorkspaceOpenedV1(_PayloadModel):
    mode: Literal["persistent", "ephemeral"]
    trust_tier: Literal["co-located", "separated"]
    repository: str | None = None
    workflow_ref: str | None = None
    workflow_sha: GitObjectId | None = None
    run_id: str | None = None
    run_attempt: PositiveCount | None = None
    base_ref: str | None = None
    base_commit: GitObjectId | None = None
    event_name: str | None = None

    @model_validator(mode="after")
    def validate_ci_metadata(self) -> Self:
        metadata = (
            self.repository,
            self.workflow_ref,
            self.workflow_sha,
            self.run_id,
            self.run_attempt,
            self.base_ref,
            self.base_commit,
            self.event_name,
        )
        if self.mode == "persistent" and any(value is not None for value in metadata):
            raise ValueError("persistent mode has null CI metadata")
        if self.mode == "ephemeral" and any(value is None for value in metadata):
            raise ValueError("ephemeral mode requires complete CI metadata")
        return self


class KeyCreatedV1(_PayloadModel):
    key_id: KeyId
    public_key: str
    backend: Literal["file", "keyring", "ci-secret"]
    created_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_public_key(self) -> Self:
        raw_public_key = parse_openssh_public_key(self.public_key)
        if derive_key_id(raw_public_key) != self.key_id:
            raise ValueError("key_id must match the complete raw public key")
        return self


class KeyRetiredV1(_PayloadModel):
    key_id: KeyId
    replacement_key_id: KeyId
    retired_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_replacement(self) -> Self:
        if self.key_id == self.replacement_key_id:
            raise ValueError("replacement key must differ from retired key")
        return self


class StandardRecordedV1(_PayloadModel):
    standard: StandardIdentity
    template_ref: str
    template_version: str
    body: JsonValue
    body_hash: Sha256Hex

    @model_validator(mode="after")
    def validate_identity(self) -> Self:
        if (
            self.standard.ref is None
            or self.standard.version is None
            or self.template_ref != self.standard.ref
            or self.template_version != self.standard.version
        ):
            raise ValueError(
                "recorded standard template ref/version must match standard identity"
            )
        if self.body_hash != domain_digest(_TEMPLATE_BODY_PREFIX, self.body):
            raise ValueError("body_hash does not match the recorded standard body")
        return self


class TaskRegisteredV1(_PayloadModel):
    task: Task
    dod: DefinitionOfDone
    standard_recorded: bool
    signed_request: SignedRequestProof | None = None

    @model_validator(mode="after")
    def validate_task(self) -> Self:
        if self.task.task_id != self.dod.task_id:
            raise ValueError("task and DoD task ids must match")
        if self.task.current_dod_version != self.dod.version:
            raise ValueError("task current DoD version must match registered DoD")
        _validate_dod_compilation_digest(self.dod)
        return self


class DodVersionRecordedV1(_PayloadModel):
    task_id: TaskId
    dod: DefinitionOfDone
    previous_version: PositiveCount
    assigned_to: AgentId | None
    standard_recorded: bool
    signed_request: SignedRequestProof | None = None

    @model_validator(mode="after")
    def validate_version(self) -> Self:
        if self.dod.task_id != self.task_id:
            raise ValueError("DoD task id must match payload task id")
        _validate_dod_compilation_digest(self.dod)
        return self


class TaskCancelledV1(_PayloadModel):
    task_id: TaskId
    reason: str
    cancelled_escalation_ids: tuple[Ulid, ...]
    withdrawn_outcome_ids: tuple[OutcomeId, ...]
    closed_readback_verdict_ids: tuple[Ulid, ...]
    signed_request: SignedRequestProof | None = None

    @model_validator(mode="after")
    def validate_order(self) -> Self:
        for label, values in (
            ("cancelled escalation ids", self.cancelled_escalation_ids),
            ("withdrawn outcome ids", self.withdrawn_outcome_ids),
            ("closed readback verdict ids", self.closed_readback_verdict_ids),
        ):
            _utf8_sorted_unique(values, label=label)
        return self


class OutcomeSubmittedV1(_PayloadModel):
    outcome: Outcome
    evidence_manifest: EvidenceManifest
    submission_request_hash: Sha256Hex

    @model_validator(mode="after")
    def validate_pair(self) -> Self:
        validate_outcome_manifest_pair(self.outcome, self.evidence_manifest)
        return self


class OutcomeWithdrawnV1(_PayloadModel):
    task_id: TaskId
    outcome_id: OutcomeId
    reason: Literal["task_cancelled"]


class AssessmentFailureCauseV1(_PayloadModel):
    code: str
    gate: _Gate | None = None
    criterion_id: CriterionId | None = None
    dependency: str | None = None
    retryable: bool
    safe_message: str


class AssessmentFailedV1(_PayloadModel):
    failure_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    gate: _Gate | None = None
    criterion_id: CriterionId | None = None
    cause: AssessmentFailureCauseV1
    internal_attempts: PositiveCount
    consecutive_failures: PositiveCount

    @model_validator(mode="after")
    def validate_cause(self) -> Self:
        if self.gate != self.cause.gate or self.criterion_id != self.cause.criterion_id:
            raise ValueError("gate and criterion_id must exactly match the cause")
        return self


class VerdictIssuedV1(_PayloadModel):
    verdict: Verdict


class VerdictImportedV1(_PayloadModel):
    verdict: Verdict
    trusted_key_id: KeyId
    trusted_public_key: Base64UrlNoPad
    signed_attempt: PositiveCount
    effective_attempt: PositiveCount

    @model_validator(mode="after")
    def validate_trusted_key(self) -> Self:
        raw = decode_base64url_nopad(
            self.trusted_public_key,
            expected_length=32,
        )
        derived = derive_key_id(raw)
        if derived != self.trusted_key_id or self.trusted_key_id != self.verdict.key_id:
            raise ValueError("trusted key ids must match the verdict signing key")
        if self.signed_attempt != self.verdict.subject.attempt:
            raise ValueError("signed_attempt must match the signed verdict subject")
        return self


class VerdictSupersededV1(_PayloadModel):
    previous_verdict_id: Ulid
    replacement_verdict_id: Ulid

    @model_validator(mode="after")
    def validate_replacement(self) -> Self:
        if self.previous_verdict_id == self.replacement_verdict_id:
            raise ValueError("replacement verdict must differ from previous verdict")
        return self


class EscalationOpenedV1(_PayloadModel):
    escalation: Escalation


class EscalationResolvedV1(_PayloadModel):
    escalation_id: Ulid
    resolution: EscalationResolution
    reissued_verdict_id: Ulid | None
    signed_request: SignedRequestProof | None = None


class EscalationExpiredV1(_PayloadModel):
    escalation_id: Ulid
    deadline: UtcTimestamp
    default: Literal["reject", "hold"]
    reissued_verdict_id: Ulid | None = None
    reopened_escalation_id: Ulid | None = None

    @model_validator(mode="after")
    def validate_reopen(self) -> Self:
        if (self.default == "hold") != (self.reopened_escalation_id is not None):
            raise ValueError("reopened escalation is present exactly for hold expiry")
        return self


class EscalationCancelledV1(_PayloadModel):
    escalation_id: Ulid
    task_id: TaskId
    reason: Literal["task_cancelled"]


class ScorecardFactV1(_PayloadModel):
    verdict_id: Ulid
    agent_id: AgentId
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery", "discovery"]
    standard: StandardIdentity
    signed_attempt: PositiveCount
    effective_attempt: PositiveCount
    decision: Literal["accepted", "rejected", "escalated"]
    effective_at: UtcTimestamp
    origin: Literal["local", "imported"]
    deadline_default: bool
    human_required: bool
    actuals: Actuals
    budget: Budget
    rubric_scores: tuple[BasisPoints, ...]
    protocol_passed: _NonNegativeInt
    protocol_total: _NonNegativeInt

    @model_validator(mode="after")
    def validate_protocol(self) -> Self:
        if self.protocol_passed > self.protocol_total:
            raise ValueError("protocol_passed cannot exceed protocol_total")
        return self


class ScorecardUpdatedV1(_PayloadModel):
    fact: ScorecardFactV1
    replaces_verdict_id: Ulid | None = None


class AuditRequestedV1(_PayloadModel):
    review: AuditReview
    selection: AuditSelection

    @model_validator(mode="after")
    def validate_pending(self) -> Self:
        if self.review.result is not None:
            raise ValueError("audit.requested requires a pending review")
        return self


class AuditReviewedV1(_PayloadModel):
    review: AuditReview
    signed_request: SignedRequestProof | None = None

    @model_validator(mode="after")
    def validate_resolved(self) -> Self:
        if self.review.result is None:
            raise ValueError("audit.reviewed requires a resolved review")
        return self


class SignalRecordedV1(_PayloadModel):
    signal: OutcomeSignal
    readback_manifest: ReadbackEvidenceManifest | None = None

    @model_validator(mode="after")
    def validate_manifest(self) -> Self:
        committed = self.signal.kind == "committed"
        if committed != (self.readback_manifest is not None):
            raise ValueError(
                "readback manifest is required exactly for committed signals"
            )
        if self.readback_manifest is not None and (
            self.readback_manifest.verdict_id != self.signal.verdict_id
            or self.readback_manifest.signal_id != self.signal.signal_id
        ):
            raise ValueError("readback manifest ids must match the signal")
        return self


class FollowupAcknowledgedV1(_PayloadModel):
    followup_id: Ulid
    task_id: TaskId


class ReadbackMismatchDiagnosticsV1(_PayloadModel):
    manifest_hash: Sha256Hex
    artifact_digest: Sha256Hex
    early: bool
    assertion_status: Literal["pass", "assertion_false", "evaluation_error"]
    assertion_reason: str
    observed: JsonValue | None = None
    expected: JsonValue | None = None
    evidence_failure_codes: tuple[str, ...] = ()


class ReadbackMismatchV1(_PayloadModel):
    verdict_id: Ulid
    signal_id: Ulid
    reason: Literal["early", "evaluation_error", "assertion_false"]
    diagnostics: ReadbackMismatchDiagnosticsV1
    escalation_id: Ulid

    @model_validator(mode="after")
    def validate_precedence(self) -> Self:
        expected: str | None
        if self.diagnostics.early:
            expected = "early"
        elif self.diagnostics.assertion_status == "evaluation_error":
            expected = "evaluation_error"
        elif self.diagnostics.assertion_status == "assertion_false":
            expected = "assertion_false"
        else:
            expected = None
        if self.reason != expected:
            raise ValueError(
                "mismatch reason must follow early/evaluation/assertion precedence"
            )
        return self


class ReadbackDuplicateV1(_PayloadModel):
    verdict_id: Ulid
    signal_id: Ulid
    first_signal_id: Ulid
    escalation_id: Ulid

    @model_validator(mode="after")
    def validate_first_signal(self) -> Self:
        if self.first_signal_id == self.signal_id:
            raise ValueError("first_signal_id must name the earlier signal")
        return self


class ReadbackMissingV1(_PayloadModel):
    verdict_id: Ulid
    due_at: UtcTimestamp
    escalation_id: Ulid


class ReadbackClosedV1(_PayloadModel):
    verdict_id: Ulid
    reason: Literal[
        "committed",
        "mismatch",
        "duplicate",
        "not_executed",
        "missing",
        "task_cancelled",
    ]
    signal_id: Ulid | None = None

    @model_validator(mode="after")
    def validate_signal_id(self) -> Self:
        signal_required = self.reason in {
            "committed",
            "mismatch",
            "duplicate",
            "not_executed",
        }
        if signal_required != (self.signal_id is not None):
            raise ValueError("signal_id nullability must match closure reason")
        return self


class CalibrationExampleAddedV1(_PayloadModel):
    example: CalibrationExample


class CalibrationRunStartedV1(_PayloadModel):
    run_id: Ulid
    rubric_id: str
    example_ids: tuple[Ulid, ...]
    started_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_examples(self) -> Self:
        if not self.example_ids:
            raise ValueError("calibration run requires examples")
        _utf8_sorted_unique(self.example_ids, label="calibration example ids")
        return self


class CalibrationRunCompletedV1(_PayloadModel):
    run_id: Ulid
    report: CalibrationRunReport
    completed_at: UtcTimestamp

    @model_validator(mode="after")
    def validate_report(self) -> Self:
        if self.report.run_id != self.run_id:
            raise ValueError("calibration report run id must match")
        if self.report.completed_at != self.completed_at:
            raise ValueError("calibration report completion time must match")
        return self


class CalibrationRunFailedV1(_PayloadModel):
    run_id: Ulid
    error: ErrorDetail
    failed_at: UtcTimestamp


__all__ = [
    "AssessmentFailedV1",
    "AssessmentFailureCauseV1",
    "AuditRequestedV1",
    "AuditReviewedV1",
    "CalibrationExampleAddedV1",
    "CalibrationRunCompletedV1",
    "CalibrationRunFailedV1",
    "CalibrationRunStartedV1",
    "DodVersionRecordedV1",
    "EscalationCancelledV1",
    "EscalationExpiredV1",
    "EscalationOpenedV1",
    "EscalationResolvedV1",
    "FollowupAcknowledgedV1",
    "KeyCreatedV1",
    "KeyRetiredV1",
    "OutcomeSubmittedV1",
    "OutcomeWithdrawnV1",
    "ReadbackClosedV1",
    "ReadbackDuplicateV1",
    "ReadbackMismatchDiagnosticsV1",
    "ReadbackMismatchV1",
    "ReadbackMissingV1",
    "ScorecardFactV1",
    "ScorecardUpdatedV1",
    "SignalRecordedV1",
    "SignedHumanRequest",
    "SignedRequestProof",
    "StandardRecordedV1",
    "TaskCancelledV1",
    "TaskRegisteredV1",
    "VerdictImportedV1",
    "VerdictIssuedV1",
    "VerdictSupersededV1",
    "WorkspaceOpenedV1",
]
