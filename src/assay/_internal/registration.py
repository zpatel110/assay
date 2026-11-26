"""Deterministic-only task registration service (LLD-02 §6, LLD-04 §7)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Literal

from assay._internal import oplog
from assay._internal.cel import (
    build_activation,
    check_active_artifacts,
    preflight_active_artifacts,
    select_startup_dods,
)
from assay._internal.rubric import estimate_registration, parse_clauses
from assay.actors import Actor
from assay.checks import CheckRunner
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.assertions import PortableCelArtifact
from assay.contract.dod import NormalizedRegistration, TemplateRegistry
from assay.contract.entities import (
    Actuals,
    AssertionEnv,
    DefinitionOfDone,
    Outcome,
    OutcomeView,
    Task,
    TaskView,
    WorkerIdentity,
)
from assay.contract.normalize import load_task_file, normalize_task_file
from assay.contract.primitives import ContractModel, new_ulid
from assay.contract.registration import RegisterTaskRequest, RegisterTaskResult
from assay.contract.standards import template_body
from assay.errors import (
    ConfigurationError,
    InternalError,
    OperationForbidden,
    ValidationFailed,
    validation_pointer,
)
from assay.events.models import EventDraft
from assay.events.payloads import (
    DodVersionRecordedV1,
    SignedRequestProof,
    StandardRecordedV1,
    TaskRegisteredV1,
)
from assay.extractors.csv import CsvExtractor
from assay.extractors.json_yaml import JsonExtractor, YamlExtractor
from assay.extractors.junit import JUnitExtractor
from assay.extractors.models import ExtractRequest
from assay.extractors.sarif import SarifExtractor
from assay.extractors.text import TextExtractor
from assay.pipeline.ephemeral import refuse_ephemeral_criteria
from assay.resolvers.models import EvidencePolicy
from assay.store.models import AppendBatch, RecordedStandard
from assay.store.preconditions import RegistrationPrecondition
from assay.stores import CommitView, StateStore


def _invalid(kind: str, pointer: str) -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field=pointer,
        context={"error_count": 1, "errors": ({"pointer": pointer, "type": kind},)},
    )


def refuse_unsupported_request(
    request: RegisterTaskRequest, *, trusted_source_configured: bool
) -> str:
    """Return the inline document, refusing request paths outside this slice."""
    if request.reassess:
        raise _invalid("unsupported", "/reassess")
    if request.signature_file is not None:
        raise _invalid("unsupported", "/signature_file")
    if request.source is not None or trusted_source_configured:
        raise _invalid("unsupported", "/source")
    if request.document is None:
        raise _invalid("missing", "/document")
    return request.document


def preflight_persisted_artifacts(store: StateStore, runner: CheckRunner) -> None:
    """Refuse writes while a persisted active artifact is incompatible (TD-44)."""

    def current(task_id: str, version: int) -> DefinitionOfDone | None:
        return store.get(DefinitionOfDone, (task_id, version))

    open_dods = (
        current(task.task_id, task.current_dod_version)
        for task in store.query(Task, state="open")
    )
    submitted_dods = (
        current(outcome.task_id, outcome.submission_dod_version)
        for outcome in store.query(Outcome, state="submitted")
    )
    preflight_active_artifacts(
        select_startup_dods(
            open_task_dods=(dod for dod in open_dods if dod is not None),
            submitted_outcome_dods=(dod for dod in submitted_dods if dod is not None),
            readback_expectations=(),
        ),
        runner,
    )


def _refuse_outside_slice(normalized: NormalizedRegistration) -> None:
    if normalized.task.binding:
        raise _invalid("unsupported", "/document/binding")
    for index, criterion in enumerate(normalized.dod.criteria):
        pointer = f"/document/dod/criteria/{index}"
        if criterion.check == "human":
            raise _invalid("unsupported", f"{pointer}/check")
        if criterion.binding:
            raise _invalid("unsupported", f"{pointer}/binding")
    if normalized.dod.readback is not None:
        raise _invalid("unsupported", "/document/dod/readback")


def _check_rubric_budget(dod: DefinitionOfDone, config_layers: ConfigLayers) -> None:
    """Refuse rubric criteria without a judge or above the registration budget."""
    rubrics = [
        (index, criterion)
        for index, criterion in enumerate(dod.criteria)
        if criterion.check == "rubric"
    ]
    if not rubrics:
        return
    judge = resolve_config(config_layers).effective_policy.judge
    if judge.provider is None:
        raise ConfigurationError(
            "judge_not_configured", context={"criterion_id": rubrics[0][1].id}
        )
    estimate = 0
    for index, criterion in rubrics:
        try:
            clauses = parse_clauses(criterion.rubric or "")
        except ValueError as exc:
            raise _invalid("invalid", f"/document/dod/criteria/{index}/rubric") from exc
        slot_maxes = []
        for name in criterion.evidence:
            source = dod.evidence.get(name)
            declared = None if source is None else source.max_tokens
            slot_maxes.append(
                judge.max_evidence_tokens if declared is None else declared
            )
        estimate += estimate_registration(
            clauses,
            variants=judge.variants,
            max_evidence_tokens=judge.max_evidence_tokens,
            evidence_slot_maxes=tuple(slot_maxes),
        )
    if estimate > judge.token_budget:
        raise ValidationFailed(
            "judge_budget_exceeded",
            context={
                "budget": judge.token_budget,
                "estimate": estimate,
                "criterion_count": len(rubrics),
                "variants": judge.variants,
            },
        )


_SAMPLE_MEDIA = {
    ".json": "application/json",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".xml": "application/junit+xml",
    ".csv": "text/csv",
    ".txt": "text/plain",
    ".sarif": "application/sarif+json",
}
_SAMPLE_EXTRACTORS = {
    media_type: extractor
    for extractor in (
        JsonExtractor(),
        YamlExtractor(),
        JUnitExtractor(),
        SarifExtractor(),
        CsvExtractor(),
        TextExtractor(),
    )
    for media_type in extractor.media_types
}


def _sample_names(dod: DefinitionOfDone) -> tuple[str, ...]:
    names = set(dod.evidence)
    for criterion in dod.criteria:
        names.update(criterion.evidence)
    return tuple(sorted(names, key=lambda name: name.encode("utf-8")))


def _sample_files(
    directory: Path, names: tuple[str, ...]
) -> dict[str, tuple[str, bytes]]:
    if not directory.is_dir():
        raise _invalid("missing", validation_pointer(("sample_evidence_dir",)))
    found: dict[str, tuple[str, bytes]] = {}
    for path in sorted(directory.iterdir(), key=lambda item: item.name.encode("utf-8")):
        pointer = validation_pointer(("sample_evidence_dir", path.name))
        if path.is_symlink() or not path.is_file():
            raise _invalid("invalid", pointer)
        media_type = _SAMPLE_MEDIA.get(path.suffix.lower())
        if media_type is None:
            raise _invalid("unsupported", pointer)
        if path.stem in found:
            raise _invalid(
                "duplicate", validation_pointer(("sample_evidence_dir", path.stem))
            )
        found[path.stem] = (media_type, path.read_bytes())
    for name in names:
        if name not in found:
            raise _invalid("missing", validation_pointer(("sample_evidence_dir", name)))
    for name in found:
        if name not in names:
            raise _invalid(
                "unexpected", validation_pointer(("sample_evidence_dir", name))
            )
    return found


def _evaluate_sample(
    directory: Path,
    task: Task,
    dod: DefinitionOfDone,
    runner: CheckRunner,
    config_layers: ConfigLayers,
    at: datetime,
) -> None:
    """Extract sample files and evaluate compiled CEL without recording events."""
    policy = EvidencePolicy.from_config(resolve_config(config_layers).config)
    files = _sample_files(directory, _sample_names(dod))
    evidence = {}
    for name, (media_type, content) in files.items():
        pointer = validation_pointer(("sample_evidence_dir", name))
        if len(content) > policy.max_bytes:
            raise _invalid("evidence_too_large", pointer)
        extracted = _SAMPLE_EXTRACTORS[media_type].extract(
            ExtractRequest(
                media_type=media_type,
                content=content,
                max_output_bytes=policy.max_bytes,
            )
        )
        if extracted.error is not None or extracted.value is None:
            code = "malformed" if extracted.error is None else extracted.error.code
            raise _invalid(code, pointer)
        evidence[name] = extracted.value
    environment = AssertionEnv(
        task=TaskView(
            task_id=task.task_id,
            task_type=task.task_type,
            work_type=task.work_type,
            budget=task.budget,
            registered_at=task.registered_at,
        ),
        outcome=OutcomeView(
            actuals=Actuals(),
            submitted_at=at,
            attempt=1,
            worker=WorkerIdentity(agent_id="sample"),
        ),
        evidence=evidence,
        context={},
    )
    for compiled in dod.compilation.criteria:
        for artifact in (compiled.guard, compiled.assertion):
            if not isinstance(artifact, PortableCelArtifact):
                continue
            pointer = validation_pointer(
                ("document", "dod", "criteria", compiled.criterion.id)
            )
            try:
                activation = build_activation(
                    artifact, environment, dod.compilation.evidence_aliases
                )
                outcome = runner.execute(
                    artifact,
                    activation,
                    task_id=dod.task_id,
                    dod_version=dod.version,
                )
            except InternalError as exc:
                raise _invalid(exc.code, pointer) from exc
            if outcome.status == "evaluation_error":
                raise _invalid(outcome.reason, pointer)


def _check_candidate(dod: DefinitionOfDone, runner: CheckRunner) -> None:
    for result in check_active_artifacts((dod,), runner):
        if result.error_code is not None:
            raise _invalid(result.error_code, "/document/dod")


def _draft(
    event_type: str,
    payload: ContractModel,
    *,
    actor: Actor,
    at: datetime,
    identity: Literal["asserted", "signed"] = "asserted",
) -> EventDraft:
    return EventDraft.model_validate(
        {
            "event_id": new_ulid(at),
            "type": event_type,
            "type_version": 1,
            "at": at,
            "effective_at": at,
            "actor": {"kind": actor.kind, "id": actor.id, "identity": identity},
            "payload": payload.model_dump(mode="json", by_alias=True),
        }
    )


def register_task(
    request: RegisterTaskRequest,
    document: str,
    *,
    actor: Actor,
    store: StateStore,
    config_layers: ConfigLayers,
    runner: CheckRunner,
    template_registry: TemplateRegistry,
    now: Callable[[], datetime],
    signed_request: SignedRequestProof | None = None,
    allow_worker: bool = False,
) -> RegisterTaskResult:
    """Normalize one task file and append its registration batch atomically."""
    loaded = load_task_file(document).root
    task_id = loaded.task if loaded.task is not None else request.task_id
    stored = None if task_id is None else store.get(Task, task_id)
    at = now()
    normalized = normalize_task_file(
        document,
        task_id_override=request.task_id,
        actor=actor,
        next_version=1 if stored is None else stored.current_dod_version + 1,
        recorded_at=at,
        template_registry=template_registry,
        config_layers=config_layers,
        runner=runner,
    )
    if normalized.task.assigned_to in (actor.id, str(actor)):
        raise OperationForbidden(
            "independence_violation", context={"rule": "author_is_assignee"}
        )
    mode = resolve_config(config_layers).config.workspace.mode
    refuse_ephemeral_criteria(normalized.dod.criteria, mode=mode)
    _refuse_outside_slice(normalized)
    _check_rubric_budget(normalized.dod, config_layers)
    _check_candidate(normalized.dod, runner)

    dod = normalized.dod
    task = (
        normalized.task
        if stored is None
        else normalized.task.model_copy(update={"registered_at": stored.registered_at})
    )
    template = normalized.template
    if request.sample_evidence_dir is not None:
        _evaluate_sample(
            Path(request.sample_evidence_dir),
            task,
            dod,
            runner,
            config_layers,
            at,
        )
        return RegisterTaskResult(task=task, dod=dod, standard_created=False)

    def build(view: CommitView) -> AppendBatch:
        standard = dod.standard
        record_standard = (
            template is not None
            and standard.ref is not None
            and standard.version is not None
            and not view.query(
                RecordedStandard,
                standard_ref=standard.ref,
                standard_version=standard.version,
            )
        )
        drafts: list[EventDraft] = []
        identity: Literal["asserted", "signed"] = (
            "signed" if signed_request is not None else "asserted"
        )
        if record_standard:
            assert template is not None
            drafts.append(
                _draft(
                    "standard.recorded",
                    StandardRecordedV1(
                        standard=standard,
                        template_ref=template.reference.ref,
                        template_version=template.reference.version,
                        body=template_body(template.document),
                        body_hash=template.body_sha256,
                    ),
                    actor=actor,
                    at=at,
                    identity=identity,
                )
            )
        if dod.version == 1:
            drafts.append(
                _draft(
                    "task.registered",
                    TaskRegisteredV1(
                        task=task,
                        dod=dod,
                        standard_recorded=record_standard,
                        signed_request=signed_request,
                    ),
                    actor=actor,
                    at=at,
                    identity=identity,
                )
            )
        else:
            drafts.append(
                _draft(
                    "dod.version_recorded",
                    DodVersionRecordedV1(
                        task_id=task.task_id,
                        dod=dod,
                        previous_version=dod.version - 1,
                        assigned_to=task.assigned_to,
                        standard_recorded=record_standard,
                        signed_request=signed_request,
                    ),
                    actor=actor,
                    at=at,
                    identity=identity,
                )
            )
        return AppendBatch(events=tuple(drafts))

    outcome = store.compare_and_append(
        RegistrationPrecondition(
            task=task,
            dod=dod,
            template_body_hash=None if template is None else template.body_sha256,
            allow_worker=allow_worker,
        ),
        build,
    )
    if not outcome.committed:
        raise RuntimeError("the registration precondition raises its refusals")
    oplog.record_ids(task_id=task.task_id)
    return RegisterTaskResult(
        task=task,
        dod=dod,
        standard_created=outcome.events[0].type == "standard.recorded",
    )


__all__ = [
    "preflight_persisted_artifacts",
    "refuse_unsupported_request",
    "register_task",
]
