"""Closed event type/version registry and known-payload validation."""

from __future__ import annotations

from types import MappingProxyType
from typing import Literal, TypeAlias, cast

from pydantic import ValidationError

from assay.contract.primitives import ContractModel
from assay.events.models import EventDraft
from assay.events.payloads import (
    AssessmentFailedV1,
    AuditRequestedV1,
    AuditReviewedV1,
    CalibrationExampleAddedV1,
    CalibrationRunCompletedV1,
    CalibrationRunFailedV1,
    CalibrationRunStartedV1,
    DodVersionRecordedV1,
    EscalationCancelledV1,
    EscalationExpiredV1,
    EscalationOpenedV1,
    EscalationResolvedV1,
    FollowupAcknowledgedV1,
    KeyCreatedV1,
    KeyRetiredV1,
    OutcomeSubmittedV1,
    OutcomeWithdrawnV1,
    ReadbackClosedV1,
    ReadbackDuplicateV1,
    ReadbackMismatchV1,
    ReadbackMissingV1,
    ScorecardUpdatedV1,
    SignalRecordedV1,
    SignedRequestProof,
    StandardRecordedV1,
    TaskCancelledV1,
    TaskRegisteredV1,
    VerdictImportedV1,
    VerdictIssuedV1,
    VerdictSupersededV1,
    WorkspaceOpenedV1,
)

EventType: TypeAlias = Literal[
    "workspace.opened",
    "key.created",
    "key.retired",
    "standard.recorded",
    "task.registered",
    "dod.version_recorded",
    "task.cancelled",
    "outcome.submitted",
    "outcome.withdrawn",
    "assessment.failed",
    "verdict.issued",
    "verdict.imported",
    "verdict.superseded",
    "escalation.opened",
    "escalation.resolved",
    "escalation.expired",
    "escalation.cancelled",
    "scorecard.updated",
    "audit.requested",
    "audit.reviewed",
    "signal.recorded",
    "followup.acknowledged",
    "readback.mismatch",
    "readback.duplicate",
    "readback.missing",
    "readback.closed",
    "calibration.example_added",
    "calibration.run_started",
    "calibration.run_completed",
    "calibration.run_failed",
]
PayloadModel: TypeAlias = type[ContractModel]
RegistryKey: TypeAlias = tuple[str, int]

_REGISTRY: dict[RegistryKey, PayloadModel] = {
    ("workspace.opened", 1): WorkspaceOpenedV1,
    ("key.created", 1): KeyCreatedV1,
    ("key.retired", 1): KeyRetiredV1,
    ("standard.recorded", 1): StandardRecordedV1,
    ("task.registered", 1): TaskRegisteredV1,
    ("dod.version_recorded", 1): DodVersionRecordedV1,
    ("task.cancelled", 1): TaskCancelledV1,
    ("outcome.submitted", 1): OutcomeSubmittedV1,
    ("outcome.withdrawn", 1): OutcomeWithdrawnV1,
    ("assessment.failed", 1): AssessmentFailedV1,
    ("verdict.issued", 1): VerdictIssuedV1,
    ("verdict.imported", 1): VerdictImportedV1,
    ("verdict.superseded", 1): VerdictSupersededV1,
    ("escalation.opened", 1): EscalationOpenedV1,
    ("escalation.resolved", 1): EscalationResolvedV1,
    ("escalation.expired", 1): EscalationExpiredV1,
    ("escalation.cancelled", 1): EscalationCancelledV1,
    ("scorecard.updated", 1): ScorecardUpdatedV1,
    ("audit.requested", 1): AuditRequestedV1,
    ("audit.reviewed", 1): AuditReviewedV1,
    ("signal.recorded", 1): SignalRecordedV1,
    ("followup.acknowledged", 1): FollowupAcknowledgedV1,
    ("readback.mismatch", 1): ReadbackMismatchV1,
    ("readback.duplicate", 1): ReadbackDuplicateV1,
    ("readback.missing", 1): ReadbackMissingV1,
    ("readback.closed", 1): ReadbackClosedV1,
    ("calibration.example_added", 1): CalibrationExampleAddedV1,
    ("calibration.run_started", 1): CalibrationRunStartedV1,
    ("calibration.run_completed", 1): CalibrationRunCompletedV1,
    ("calibration.run_failed", 1): CalibrationRunFailedV1,
}
EVENT_PAYLOAD_REGISTRY = MappingProxyType(_REGISTRY)
EVENT_TYPES: tuple[str, ...] = tuple(
    name for name, version in EVENT_PAYLOAD_REGISTRY if version == 1
)

_SIGNED_COMMANDS: dict[str, str] = {
    "task.registered": "task.register",
    "dod.version_recorded": "task.register",
    "task.cancelled": "task.cancel",
    "escalation.resolved": "resolve",
    "audit.reviewed": "audit.review",
}


def payload_model_for(event_type: str, type_version: int) -> PayloadModel | None:
    """Return the exact registered payload model, without inferring a version."""

    return EVENT_PAYLOAD_REGISTRY.get((event_type, type_version))


def validate_event_payload(event: EventDraft) -> ContractModel:
    """Validate a known payload after the version-neutral envelope has parsed."""

    model = payload_model_for(event.type, event.type_version)
    if model is None:
        raise ValueError("unsupported_event_version")
    raw_payload = event.model_dump(mode="json", by_alias=True)["payload"]
    try:
        payload = model.model_validate(raw_payload)
    except ValidationError as error:
        raise ValueError("event_invalid") from error
    if raw_payload != payload.model_dump(mode="json", by_alias=True):
        raise ValueError("event_invalid")
    _validate_signed_request_binding(event, payload)
    return payload


def _validate_signed_request_binding(
    event: EventDraft,
    payload: ContractModel,
) -> None:
    proof = cast(SignedRequestProof | None, getattr(payload, "signed_request", None))
    if proof is None:
        return
    expected_command = _SIGNED_COMMANDS.get(event.type)
    request_actor = proof.request.actor
    if (
        expected_command is None
        or proof.request.command != expected_command
        or event.actor.kind != "human"
        or event.actor.identity != "signed"
        or event.actor.id != request_actor.id
        or event.actor.kind != request_actor.kind
    ):
        raise ValueError("event_invalid")


__all__ = [
    "EVENT_PAYLOAD_REGISTRY",
    "EVENT_TYPES",
    "EventType",
    "PayloadModel",
    "payload_model_for",
    "validate_event_payload",
]
