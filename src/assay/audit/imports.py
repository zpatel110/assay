"""Pinned-key verdict import and its effective attempt (LLD-09 §3, §8)."""

from __future__ import annotations

import json
import tarfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import BaseModel

from assay._internal.separation import workspace_opened
from assay.audit.verify import verify
from assay.contract.entities import Verdict
from assay.contract.primitives import new_ulid
from assay.contract.schema import (
    ImportVerdictRequest,
    ImportVerdictResult,
    SignatureReport,
    TrustedKeySet,
)
from assay.errors import TrustFailure
from assay.events.models import EventActor, EventDraft
from assay.events.payloads import (
    ScorecardFactV1,
    ScorecardUpdatedV1,
    VerdictImportedV1,
)
from assay.signing.canonical import verdict_body_from_signed, verdict_signing_bytes
from assay.signing.ed25519 import decode_base64url_nopad, verify_ed25519
from assay.store.models import AppendBatch
from assay.store.preconditions import ImportVerdictPrecondition
from assay.stores import CommitView

_CARRYING_EVENTS = frozenset({"verdict.issued", "verdict.imported"})


def derive_effective_attempt(signed_attempt: int | None, held_record_count: int) -> int:
    """Copy a signed attempt, or count one past the task's held record verdicts."""
    if signed_attempt is not None:
        return signed_attempt
    return 1 + held_record_count


def import_verdict(
    request: ImportVerdictRequest,
    *,
    store: Any,
    trusted_keys: TrustedKeySet | None,
) -> ImportVerdictResult:
    """Verify a signed verdict against pinned keys and append it once (§8).

    Every refusal raises before the transaction or inside its precondition, so
    nothing is appended.
    """
    if trusted_keys is None:
        raise TrustFailure("trusted_keys_missing")
    verdict = request.verdict
    trusted_public_key = _verify_signature(verdict, trusted_keys)
    segment_verified = False
    if request.chain_segment is not None:
        segment = Path(request.chain_segment)
        report = verify(segment, trusted_keys=trusted_keys)
        if (
            not report.valid
            or not _signature_proven(report.signatures, verdict)
            or not _segment_carries(segment, verdict)
        ):
            raise TrustFailure(
                "chain_segment_invalid",
                context={"verdict_id": verdict.verdict_id, "check": "verify_failed"},
            )
        segment_verified = True
    persistent = workspace_opened(store).mode == "persistent"
    signed_attempt = verdict.subject.attempt
    effective_attempt = derive_effective_attempt(signed_attempt, 0)

    def build(view: CommitView) -> AppendBatch:
        del view
        now = datetime.now(UTC)
        events = [
            _draft(
                "verdict.imported",
                VerdictImportedV1(
                    verdict=verdict,
                    trusted_key_id=verdict.key_id,
                    trusted_public_key=trusted_public_key,
                    signed_attempt=signed_attempt,
                    effective_attempt=effective_attempt,
                ),
                now,
            )
        ]
        if persistent and verdict.kind == "record":
            events.append(
                _draft(
                    "scorecard.updated",
                    ScorecardUpdatedV1(
                        fact=_imported_fact(verdict, effective_attempt),
                        replaces_verdict_id=None,
                    ),
                    now,
                )
            )
        return AppendBatch(events=tuple(events))

    appended = store.compare_and_append(ImportVerdictPrecondition(verdict), build)
    if not appended.committed:
        stored = Verdict.model_validate(appended.existing)
        return ImportVerdictResult(
            verdict=stored,
            idempotent=True,
            signed_attempt=stored.subject.attempt,
            effective_attempt=_stored_effective_attempt(store, stored),
            fact_written=False,
            segment_verified=segment_verified,
        )
    return ImportVerdictResult(
        verdict=verdict,
        idempotent=False,
        signed_attempt=signed_attempt,
        effective_attempt=effective_attempt,
        fact_written=any(
            event.type == "scorecard.updated" for event in appended.events
        ),
        segment_verified=segment_verified,
    )


def _verify_signature(verdict: Verdict, trusted_keys: TrustedKeySet) -> str:
    pinned = next(
        (key for key in trusted_keys.keys if key.key_id == verdict.key_id), None
    )
    if pinned is None:
        raise _untrusted(verdict, "key_unknown")
    raw_public_key = decode_base64url_nopad(pinned.raw_public_key, expected_length=32)
    message = verdict_signing_bytes(
        verdict_body_from_signed(verdict, seq=verdict.chain_seq)
    )
    try:
        signature = decode_base64url_nopad(verdict.signature, expected_length=64)
    except ValueError:
        raise _untrusted(verdict, "signature_invalid") from None
    if not verify_ed25519(raw_public_key, message, signature):
        raise _untrusted(verdict, "signature_invalid")
    return pinned.raw_public_key


def _signature_proven(signatures: Iterable[SignatureReport], verdict: Verdict) -> bool:
    return any(
        signature.verdict_id == verdict.verdict_id
        and signature.valid
        and signature.key_valid
        and signature.signature_valid
        and signature.position == "proven"
        and signature.chain_position.seq == verdict.chain_seq
        and signature.chain_position.hash == verdict.chain_head
        for signature in signatures
    )


def _segment_carries(segment: Path, verdict: Verdict) -> bool:
    """Count events.jsonl events in the tar that issue or import this verdict."""
    try:
        with tarfile.open(segment) as archive:
            members = [
                member
                for member in archive.getmembers()
                if member.isfile() and PurePosixPath(member.name).name == "events.jsonl"
            ]
            if len(members) != 1:
                return False
            stream = archive.extractfile(members[0])
            if stream is None:
                return False
            lines = stream.read().decode("utf-8").splitlines()
    except (tarfile.TarError, OSError, UnicodeDecodeError):
        return False
    matches = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                continue
            if event.get("type") not in _CARRYING_EVENTS:
                continue
            payload = event.get("payload")
            if not isinstance(payload, dict):
                continue
            carried = Verdict.model_validate(payload.get("verdict"))
        except ValueError:
            continue
        if carried == verdict:
            matches += 1
    return matches == 1


def _untrusted(verdict: Verdict, reason: str) -> TrustFailure:
    return TrustFailure(
        "untrusted_verdict",
        context={
            "verdict_id": verdict.verdict_id,
            "key_id": verdict.key_id,
            "reason": reason,
        },
    )


def _stored_effective_attempt(store: Any, stored: Verdict) -> int:
    for event in store.events():
        if event.type != "verdict.imported":
            continue
        imported = VerdictImportedV1.model_validate(event.payload)
        if imported.verdict.verdict_id == stored.verdict_id:
            return imported.effective_attempt
    return derive_effective_attempt(stored.subject.attempt, 0)


def _imported_fact(verdict: Verdict, effective_attempt: int) -> ScorecardFactV1:
    gating = tuple(
        result
        for result in verdict.criteria
        if result.gating and result.status in {"pass", "fail"}
    )
    return ScorecardFactV1(
        verdict_id=verdict.verdict_id,
        agent_id=verdict.subject.worker.agent_id,
        task_id=verdict.task_id,
        task_type=verdict.subject.task_type,
        work_type=verdict.subject.work_type,
        standard=verdict.standard,
        signed_attempt=verdict.subject.attempt,
        effective_attempt=effective_attempt,
        decision=verdict.decision,
        effective_at=verdict.effective_at,
        origin="imported",
        deadline_default=False,
        human_required=verdict.decision == "escalated",
        actuals=verdict.subject.actuals,
        budget=verdict.subject.budget,
        rubric_scores=tuple(
            result.rubric.aggregate_score
            for result in verdict.criteria
            if result.rubric is not None
        ),
        protocol_passed=sum(1 for result in gating if result.status == "pass"),
        protocol_total=len(gating),
    )


def _draft(event_type: str, payload: BaseModel, at: datetime) -> EventDraft:
    return EventDraft(
        event_id=new_ulid(at),
        type=event_type,
        type_version=1,
        at=at,
        effective_at=at,
        actor=EventActor(kind="assay", id="assay", identity="asserted"),
        payload=payload.model_dump(mode="json", by_alias=True),
    )


__all__ = ["derive_effective_attempt", "import_verdict"]
