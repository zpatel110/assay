"""Outcome intake service (LLD-04 §7, LLD-05 §7)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from assay._internal import oplog
from assay.actors import Actor
from assay.contract.assertions import domain_digest
from assay.contract.entities import (
    DefinitionOfDone,
    EvidenceItem,
    EvidenceManifest,
    Outcome,
    OutcomeProvenance,
    Task,
)
from assay.contract.primitives import ContractModel, JsonValue, new_ulid
from assay.contract.schema import SubmitOutcomeRequest, SubmitOutcomeResult
from assay.errors import DependencyFailure, InternalError, NotFound, ValidationFailed
from assay.events.models import EventDraft
from assay.events.payloads import OutcomeSubmittedV1
from assay.intake.evidence import EvidenceIntake
from assay.intake.shared_fetch import RetainedFetch, SharedFetch, install_intake
from assay.resolvers.models import EvidencePolicy
from assay.resolvers.normalize import ReferenceNormalizationError, normalize_pattern
from assay.signing.canonical import canonicalize
from assay.store.models import AppendBatch
from assay.store.preconditions import OutcomeIntakePrecondition
from assay.stores import CommitView, StateStore

SUBMIT_OUTCOME_REQUEST_PREIMAGE: Final = b"ASSAY-SUBMIT-OUTCOME-REQUEST-V1\x00"
_MANIFEST_PREIMAGE: Final = b"ASSAY-EVIDENCE-MANIFEST-V1\x00"

_Fetched = tuple[EvidenceItem, RetainedFetch | None]


def _invalid(kind: str, pointer: str) -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field=pointer,
        context={"error_count": 1, "errors": ({"pointer": pointer, "type": kind},)},
    )


def _refuse_duplicates(values: Iterable[str], pointer: str) -> None:
    seen: set[str] = set()
    for index, value in enumerate(values):
        if value in seen:
            raise _invalid("unique", pointer.format(index=index))
        seen.add(value)


def refuse_unsupported_request(request: SubmitOutcomeRequest) -> None:
    """Refuse request shapes outside this slice before any side effect."""
    for index, evidence in enumerate(request.evidence):
        if evidence.inline is not None:
            raise _invalid("unsupported", f"/evidence/{index}/inline")
    _refuse_duplicates(
        (item.name for item in request.evidence), "/evidence/{index}/name"
    )
    _refuse_duplicates((item.id for item in request.artifacts), "/artifacts/{index}/id")
    if request.followups:
        raise _invalid("unsupported", "/followups")
    if request.provenance is not None and request.provenance.spans_ref is not None:
        raise _invalid("unsupported", "/provenance/spans_ref")


def submission_request_hash(request: SubmitOutcomeRequest) -> str:
    """TD-18 idempotency key: the alias-mode request without ``assess``."""
    preimage = canonicalize(
        request.model_dump(mode="json", by_alias=True, exclude={"assess"})
    )
    return hashlib.sha256(SUBMIT_OUTCOME_REQUEST_PREIMAGE + preimage).hexdigest()


def _declared_hosts(dod: DefinitionOfDone, workspace_root: Path) -> tuple[str, ...]:
    hosts: dict[str, None] = {}
    for declaration in dod.evidence.values():
        try:
            pattern = normalize_pattern(declaration.source, workspace_root)
        except ReferenceNormalizationError:
            continue
        if pattern.scheme == "https":
            hosts[urlsplit(pattern.normalized).netloc] = None
    return tuple(hosts)


def _references(text: str, identifier: str) -> bool:
    pattern = rf"(?<![A-Za-z0-9_]){re.escape(identifier)}(?![A-Za-z0-9_])"
    return re.search(pattern, text) is not None


def _consumed_evidence(dod: DefinitionOfDone) -> frozenset[str]:
    """Names a criterion lists in ``evidence`` and reads in ``assert`` or ``when``."""
    aliases = {item.original: item.alias for item in dod.compilation.evidence_aliases}
    consumed: set[str] = set()
    for criterion in dod.criteria:
        text = "\n".join(
            part for part in (criterion.assert_, criterion.when) if part is not None
        )
        if not text:
            continue
        for name in criterion.evidence:
            if _references(text, name) or _references(text, aliases.get(name, name)):
                consumed.add(name)
    return frozenset(consumed)


def _intake(
    request: SubmitOutcomeRequest,
    dod: DefinitionOfDone,
    *,
    intake: EvidenceIntake,
    policy: EvidencePolicy,
    workspace_root: Path,
) -> list[_Fetched]:
    declared_hosts = _declared_hosts(dod, workspace_root)
    consumed = _consumed_evidence(dod)
    fetched: list[_Fetched] = []
    for submission in request.evidence:
        result, retained = intake.intake_retained(
            submission,
            dod.evidence.get(submission.name),
            declared_hosts,
            policy,
            consumed=submission.name in consumed,
        )
        if result.refusal is not None:
            raise DependencyFailure(
                "dependency_failure",
                context={"cause": result.refusal.code},
                retryable=result.refusal.retryable,
            )
        if result.item is None:
            raise InternalError(
                "internal_error", context={"exception_type": "<intake_item_missing>"}
            )
        fetched.append((result.item, retained))
    return fetched


def _manifest(
    request: SubmitOutcomeRequest,
    dod_version: int,
    evidence: Sequence[EvidenceItem],
) -> EvidenceManifest:
    fields: dict[str, Any] = {
        "task_id": request.task_id,
        "outcome_id": request.outcome_id,
        "submission_dod_version": dod_version,
        "worker": request.worker,
        "artifacts": request.artifacts,
        "evidence": tuple(evidence),
        "provenance": (
            None
            if request.provenance is None
            else OutcomeProvenance(trace_id=request.provenance.trace_id)
        ),
        "actuals": request.actuals,
        "followups": (),
    }
    payload = EvidenceManifest.model_construct(**fields).model_dump(
        mode="json", by_alias=True, exclude={"manifest_hash"}
    )
    return EvidenceManifest.model_validate(
        {**payload, "manifest_hash": domain_digest(_MANIFEST_PREIMAGE, payload)}
    )


def _draft(
    event_type: str, payload: ContractModel, *, actor: Actor, at: datetime
) -> EventDraft:
    return EventDraft.model_validate(
        {
            "event_id": new_ulid(at),
            "type": event_type,
            "type_version": 1,
            "at": at,
            "effective_at": at,
            "actor": {"kind": actor.kind, "id": actor.id, "identity": "asserted"},
            "payload": payload.model_dump(mode="json", by_alias=True),
        }
    )


def _replayed(existing: JsonValue | None) -> SubmitOutcomeResult:
    return SubmitOutcomeResult(
        outcome=Outcome.model_validate(existing), idempotent=True
    )


def _submit(
    request: SubmitOutcomeRequest,
    request_hash: str,
    *,
    actor: Actor,
    store: StateStore,
    intake: EvidenceIntake,
    policy: EvidencePolicy,
    workspace_root: Path,
    now: Callable[[], datetime],
    shared_fetch: SharedFetch | None,
) -> SubmitOutcomeResult:
    oplog.record_ids(task_id=request.task_id, outcome_id=request.outcome_id)
    task = store.get(Task, request.task_id)
    if task is None:
        raise NotFound("not_found", context={"entity": "task", "id": request.task_id})
    precondition = OutcomeIntakePrecondition(
        task_id=task.task_id,
        outcome_id=request.outcome_id,
        submission_request_hash=request_hash,
        submission_dod_version=task.current_dod_version,
        worker_agent_id=request.worker.agent_id,
    )
    admitted = precondition.admit(store)
    if not admitted.satisfied:
        return _replayed(admitted.existing)
    dod = store.get(DefinitionOfDone, (task.task_id, task.current_dod_version))
    if dod is None:
        raise InternalError(
            "internal_error", context={"exception_type": "<dod_projection_missing>"}
        )

    fetched = _intake(
        request, dod, intake=intake, policy=policy, workspace_root=workspace_root
    )
    manifest = _manifest(request, dod.version, [item for item, _ in fetched])
    at = now()
    built: list[Outcome] = []

    def build(view: CommitView) -> AppendBatch:
        outcome = Outcome(
            task_id=manifest.task_id,
            outcome_id=manifest.outcome_id,
            attempt=len(view.query(Outcome, task_id=manifest.task_id)) + 1,
            worker=manifest.worker,
            artifacts=manifest.artifacts,
            evidence=manifest.evidence,
            actuals=manifest.actuals,
            provenance=manifest.provenance,
            followups=manifest.followups,
            manifest_hash=manifest.manifest_hash,
            submitted_at=at,
            submission_dod_version=manifest.submission_dod_version,
        )
        built.append(outcome)
        payload = OutcomeSubmittedV1(
            outcome=outcome,
            evidence_manifest=manifest,
            submission_request_hash=request_hash,
        )
        return AppendBatch(
            events=(_draft("outcome.submitted", payload, actor=actor, at=at),)
        )

    appended = store.compare_and_append(precondition, build)
    if not appended.committed:
        return _replayed(appended.existing)
    if shared_fetch is not None:
        install_intake(shared_fetch, manifest.manifest_hash, fetched)
    return SubmitOutcomeResult(outcome=built[0], idempotent=False)


def submit_outcome(
    request: SubmitOutcomeRequest,
    request_hash: str,
    *,
    actor: Actor,
    store: StateStore,
    intake: EvidenceIntake,
    policy: EvidencePolicy,
    workspace_root: Path,
    now: Callable[[], datetime],
) -> SubmitOutcomeResult:
    """Fetch every item, then append one ``outcome.submitted`` or replay the stored one."""
    shared_fetch = SharedFetch() if request.assess else None
    try:
        return _submit(
            request,
            request_hash,
            actor=actor,
            store=store,
            intake=intake,
            policy=policy,
            workspace_root=workspace_root,
            now=now,
            shared_fetch=shared_fetch,
        )
    finally:
        if shared_fetch is not None:
            shared_fetch.close()


__all__ = [
    "SUBMIT_OUTCOME_REQUEST_PREIMAGE",
    "refuse_unsupported_request",
    "submission_request_hash",
    "submit_outcome",
]
