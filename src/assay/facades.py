"""Public Assay facade lifecycle and constructor composition."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self, cast

from pydantic import ValidationError

from assay._internal import registration, submission
from assay._internal.cel import CelExprCheckRunner
from assay._internal.composition import (
    open_workspace_store,
    resolve_constructor_actor,
    resolve_runtime_config,
)
from assay._internal.human_signature import verify_signed_request
from assay._internal.oplog import record_actor, record_workspace
from assay._internal.separation import (
    persisted_trust_tier,
    probe_separation,
    workspace_config,
)
from assay.actors import Actor, caller_actor, effective_actor, require_actor
from assay.checks import CheckRunner
from assay.config import load_config_layers
from assay.config.models import ConfigLayers, ConfigLayerValue
from assay.contract.entities import (
    AuditReview,
    AuditSelection,
    CalibrationExample,
    CalibrationRunReport,
    DefinitionOfDone,
    Escalation,
    Followup,
    Outcome,
    OutcomeSignal,
    Scorecard,
    SignalResult,
    Task,
    Verdict,
)
from assay.contract.normalize import PackageTemplateRegistry
from assay.contract.primitives import ContractModel, JsonValue, new_ulid
from assay.contract.registration import RegisterTaskRequest, RegisterTaskResult
from assay.contract.schema import (
    AssessRequest,
    AssessResult,
    AuditListResult,
    AuditQuery,
    AuditQueueItem,
    AuditReviewRequest,
    BackupReport,
    BackupRequest,
    CalibrationAddRequest,
    CalibrationRunRequest,
    CancelTaskRequest,
    CancelTaskResult,
    CheckerReport,
    CheckerReportQuery,
    EscalationListResult,
    EscalationQuery,
    ExportRequest,
    ExportResult,
    FollowupAckRequest,
    GetVerdictRequest,
    GetVerdictResult,
    ImportVerdictRequest,
    ImportVerdictResult,
    LayerMixGroup,
    LayerMixQuery,
    LayerMixReport,
    RankQuery,
    RankResult,
    RebuildReport,
    ResolveRequest,
    ResolveResult,
    RotateKeyRequest,
    RotateKeyResult,
    ScorecardQuery,
    ScorecardShowResult,
    SignalRequest,
    SubmitOutcomeRequest,
    SubmitOutcomeResult,
    TrustedKeySet,
    VerifyReport,
    VerifyRequest,
)
from assay.errors import (
    ActorSource,
    InputError,
    IntegrityFailure,
    InternalError,
    NotFound,
    OperationForbidden,
    OperationId,
    OperationName,
    SignatureError,
    StateConflict,
    ValidationFailed,
    validation_failed_from_pydantic,
    validation_pointer,
)
from assay.events import EventDraft
from assay.events.payloads import (
    AuditRequestedV1,
    AuditReviewedV1,
    CalibrationExampleAddedV1,
    EscalationCancelledV1,
    FollowupAcknowledgedV1,
    OutcomeWithdrawnV1,
    ReadbackClosedV1,
    ScorecardUpdatedV1,
    SignalRecordedV1,
    TaskCancelledV1,
)
from assay.extractors.models import Extractor
from assay.intake.evidence import EvidenceIntake
from assay.judges import FakeJudgeProvider
from assay.pipeline.signals import active_signals, is_negative
from assay.plugins import LoadedPlugins, apply_overrides, close_plugins, load_plugins
from assay.resolvers.context import ContextResolver
from assay.resolvers.models import EvidencePolicy, EvidenceResolver
from assay.scorecard import rank as rank_scorecard
from assay.scorecard.metrics import select_window
from assay.scorecard.rank import (
    _MIN_N,
    _epoch_microseconds,
    _first_pass_reading,
    _readings,
    _WindowedFact,
)
from assay.scorecard.reports import group_checker, layer_counts
from assay.signers import Signer
from assay.signing.verify import parse_trusted_keys
from assay.store.models import AppendBatch, ScorecardFact
from assay.store.preconditions import (
    ALWAYS,
    AuditReviewPrecondition,
    CancellationPrecondition,
    FollowupAckPrecondition,
)
from assay.stores import CommitView, StateStore

_SECONDS_PER_DAY = 86_400
_MICROSECONDS_PER_SECOND = 1_000_000


def _draft(
    event_type: str,
    payload: ContractModel,
    *,
    actor: Actor,
    at: datetime,
    signed: bool = False,
) -> EventDraft:
    return EventDraft.model_validate(
        {
            "event_id": new_ulid(at),
            "type": event_type,
            "type_version": 1,
            "at": at,
            "effective_at": at,
            "actor": {
                "kind": actor.kind,
                "id": actor.id,
                "identity": "signed" if signed else "asserted",
            },
            "payload": payload.model_dump(mode="json", by_alias=True),
        }
    )


class Assessor:
    """Library entry point; operation methods are added by their owning tasks."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        actor: Actor | str | None = None,
        config_overrides: Mapping[str, JsonValue] | None = None,
        store: StateStore | None = None,
        signer: Signer | None = None,
        check_runners: Iterable[CheckRunner] = (),
        judges: Iterable[object] = (),
        evidence_resolvers: Iterable[EvidenceResolver] = (),
        context_resolvers: Iterable[ContextResolver] = (),
        extractors: Iterable[Extractor] = (),
    ) -> None:
        layers = load_config_layers(
            file_bytes=None,
            environment={},
            cli_overrides=cast(
                Mapping[str, ConfigLayerValue],
                config_overrides or {},
            ),
        )
        self._initialize(
            workspace,
            layers=layers,
            actor=actor,
            actor_source="assessor",
            store=store,
            signer=signer,
            check_runners=check_runners,
            judges=judges,
            evidence_resolvers=evidence_resolvers,
            context_resolvers=context_resolvers,
            extractors=extractors,
        )

    @classmethod
    def _from_layers(
        cls,
        workspace: str | Path,
        *,
        layers: ConfigLayers,
        actor: Actor | str | None,
        actor_source: ActorSource,
        signer: Signer | None = None,
    ) -> Self:
        assessor = cls.__new__(cls)
        assessor._initialize(
            workspace,
            layers=layers,
            actor=actor,
            actor_source=actor_source,
            store=None,
            signer=signer,
            check_runners=(),
            judges=(),
            evidence_resolvers=(),
            context_resolvers=(),
            extractors=(),
        )
        return assessor

    def _initialize(
        self,
        workspace: str | Path,
        *,
        layers: ConfigLayers,
        actor: Actor | str | None,
        actor_source: ActorSource,
        store: StateStore | None,
        signer: Signer | None,
        check_runners: Iterable[CheckRunner],
        judges: Iterable[object],
        evidence_resolvers: Iterable[EvidenceResolver],
        context_resolvers: Iterable[ContextResolver],
        extractors: Iterable[Extractor],
    ) -> None:
        self._workspace = Path(workspace)
        self._default_actor = resolve_constructor_actor(
            layers=layers,
            actor=actor,
            actor_source=actor_source,
        )
        self._layers = layers
        self._loaded_config = resolve_runtime_config(layers)
        self._closed = False
        self._store = store
        self._signer = signer
        self._check_runners = tuple(check_runners)
        explicit_judges = tuple(judges)
        explicit_resolvers = tuple(evidence_resolvers)
        explicit_contexts = tuple(context_resolvers)
        explicit_extractors = tuple(extractors)
        self._builtin_runner: CheckRunner | None = None
        self._template_registry: PackageTemplateRegistry | None = None
        self._evidence_intake: EvidenceIntake | None = None
        self._artifacts_preflighted = False
        self._owned: list[tuple[str, str, object]] = []
        record_workspace(
            mode=self._loaded_config.config.workspace.mode,
            trust_tier=self._loaded_config.config.workspace.trust_tier,
        )
        apply_overrides(
            LoadedPlugins(),
            check_runners=self._check_runners,
            judges=explicit_judges,
            evidence_resolvers=explicit_resolvers,
            context_resolvers=explicit_contexts,
            extractors=explicit_extractors,
        )
        loaded = load_plugins(judge_provider=self._loaded_config.config.judge.provider)
        selected = apply_overrides(
            loaded,
            check_runners=self._check_runners,
            judges=explicit_judges,
            evidence_resolvers=explicit_resolvers,
            context_resolvers=explicit_contexts,
            extractors=explicit_extractors,
        )
        self._evidence_resolvers = selected.resolvers
        self._context_resolvers = selected.context_resolvers
        self._extractors = selected.extractors
        self._judges = selected.judges
        self._owned.extend(selected.created)
        if self._loaded_config.config.judge.provider == "fake" and not explicit_judges:
            fake_judge = FakeJudgeProvider({})
            self._judges = (fake_judge,)
            self._owned.append(("assay.judges", "fake", fake_judge))

    @property
    def default_actor(self) -> Actor | None:
        return self._default_actor

    def close(self) -> None:
        """Close factory-created and composition-created plugins in reverse order."""
        self._closed = True
        created = tuple(self._owned)
        self._owned.clear()
        close_plugins(created)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        del exc_info
        self.close()

    def _require_open(self, operation: OperationName) -> None:
        if self._closed:
            raise StateConflict("facade_closed", context={"operation": str(operation)})

    def _check_runner(self) -> CheckRunner:
        if self._check_runners:
            return self._check_runners[0]
        if self._builtin_runner is None:
            self._builtin_runner = CelExprCheckRunner()
            self._owned.append(
                ("assay.runners", "cel-expr-python", self._builtin_runner)
            )
        return self._builtin_runner

    def _resolve_actor(
        self,
        operation: OperationId,
        *,
        call: Actor | str | None,
        intake_default: Actor | None = None,
    ) -> Actor:
        selected = effective_actor(
            call=call,
            intake_default=intake_default,
            assessor_default=self._default_actor,
        )
        if selected is not None:
            record_actor(selected)
        return require_actor(selected, operation=operation)

    def _refuse_role(self, actor: Actor, operation: OperationId) -> None:
        if actor.kind != "worker" or operation is not OperationId.INIT:
            return
        raise OperationForbidden(
            "operation_forbidden",
            context={
                "operation": str(operation),
                "actor_kind": "worker",
                "rule": "strict_mode",
            },
        )

    def _refuse_worker(self, actor: Actor, operation: OperationId) -> None:
        if actor.kind != "worker":
            return
        raise OperationForbidden(
            "operation_forbidden",
            context={
                "operation": str(operation),
                "actor_kind": "worker",
                "rule": "strict_mode",
            },
        )

    def _refuse_unsigned(
        self, operation: OperationId, *, signature_file: str | None
    ) -> None:
        if operation not in self._loaded_config.config.identity.require_signature:
            return
        if signature_file is None or signature_file == "":
            raise SignatureError(
                "signature_missing", context={"command": str(operation)}
            )

    def _open_store(self) -> StateStore:
        if self._store is None:
            self._store = open_workspace_store(
                self._workspace.expanduser().resolve(), self._loaded_config.config
            )
            self._owned.append(("assay.stores", "sqlite", self._store))
        return self._store

    def _write_store(self, runner: CheckRunner) -> StateStore:
        store = self._open_store()
        if not self._artifacts_preflighted:
            registration.preflight_persisted_artifacts(store, runner)
            self._artifacts_preflighted = True
        return store

    def register_task(
        self,
        request: RegisterTaskRequest,
        *,
        actor: Actor | str | None = None,
    ) -> RegisterTaskResult:
        """Register a deterministic-only task file or record its next DoD version."""
        operation = OperationId.TASK_REGISTER
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_role(selected, operation)
        config = self._loaded_config.config
        required = operation in config.identity.require_signature
        if required:
            self._refuse_unsigned(operation, signature_file=request.signature_file)
        checked = (
            request.model_copy(update={"signature_file": None}) if required else request
        )
        if request.sample_evidence_dir is not None:
            workspace = self._workspace.expanduser().resolve()
            sample_dir = Path(request.sample_evidence_dir)
            if not sample_dir.is_absolute():
                sample_dir = workspace / sample_dir
            sample_dir = sample_dir.resolve()
            if not sample_dir.is_relative_to(workspace):
                raise ValidationFailed(
                    "validation_failed",
                    field="/sample_evidence_dir",
                    context={
                        "error_count": 1,
                        "errors": (
                            {
                                "pointer": validation_pointer(("sample_evidence_dir",)),
                                "type": "invalid",
                            },
                        ),
                    },
                )
            request = request.model_copy(
                update={"sample_evidence_dir": str(sample_dir)}
            )
        document = registration.refuse_unsupported_request(
            checked,
            trusted_source_configured=(
                config.dod.trusted_root is not None
                or config.dod.trusted_ref is not None
            ),
        )
        proof = None
        if required:
            assert request.signature_file is not None
            assert config.identity.allowed_signers is not None
            proof = verify_signed_request(
                command="task.register",
                body={
                    "document_sha256": hashlib.sha256(
                        document.encode("utf-8")
                    ).hexdigest(),
                    "task_id": request.task_id,
                    "sample_evidence_sha256": None,
                    "reassess": request.reassess,
                },
                signature_file=request.signature_file,
                workspace=self._workspace.expanduser().resolve(),
                allowed_signers=config.identity.allowed_signers,
            )
            selected = proof.request.actor
        runner = self._check_runner()
        store = self._write_store(runner)
        if self._template_registry is None:
            self._template_registry = PackageTemplateRegistry()
        return registration.register_task(
            request,
            document,
            actor=selected,
            store=store,
            config_layers=self._layers,
            runner=runner,
            template_registry=self._template_registry,
            now=lambda: datetime.now(UTC),
            signed_request=proof,
            allow_worker=config.independence.process == "off",
        )

    def submit_outcome(
        self,
        request: SubmitOutcomeRequest,
        *,
        actor: Actor | str | None = None,
    ) -> SubmitOutcomeResult:
        """Record one worker outcome, or replay the stored one for the same request."""
        return self._submit_outcome(request, call=actor, intake_default=None)

    def _submit_outcome(
        self,
        request: SubmitOutcomeRequest,
        *,
        call: Actor | str | None,
        intake_default: Actor | None,
    ) -> SubmitOutcomeResult:
        operation = OperationId.OUTCOME_SUBMIT
        self._require_open(operation)
        selected = self._resolve_actor(
            operation, call=call, intake_default=intake_default
        )
        submission.refuse_unsupported_request(request)
        self._refuse_unsigned(operation, signature_file=None)
        request_hash = submission.submission_request_hash(request)
        config = self._loaded_config.config
        store = self._write_store(self._check_runner())
        workspace_root = self._workspace.expanduser().resolve()
        if self._evidence_intake is None:
            self._evidence_intake = EvidenceIntake.from_config(workspace_root, config)
        trust_config = workspace_config(workspace_root, self._layers)
        persisted = persisted_trust_tier(store)
        if persisted is not None:
            trust_tier = persisted
        elif trust_config is not None:
            trust_tier = trust_config.workspace.trust_tier
        else:
            trust_tier = "co-located"
        trust_warnings = (
            probe_separation(workspace_root, trust_config)
            if trust_tier == "separated"
            else ()
        )
        result = submission.submit_outcome(
            request,
            request_hash,
            actor=selected,
            store=store,
            intake=self._evidence_intake,
            policy=EvidencePolicy.from_config(config),
            workspace_root=workspace_root,
            now=lambda: datetime.now(UTC),
        )
        return result.model_copy(
            update={"trust_tier": trust_tier, "trust_warnings": trust_warnings}
        )

    def cancel_task(
        self,
        request: CancelTaskRequest,
        *,
        actor: Actor | str | None = None,
    ) -> CancelTaskResult:
        """Cancel an open task with its open companions, or replay the same reason."""
        operation = OperationId.TASK_CANCEL
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        if selected.kind == "worker":
            raise OperationForbidden(
                "operation_forbidden",
                context={
                    "operation": str(operation),
                    "actor_kind": "worker",
                    "rule": "strict_mode",
                },
            )
        config = self._loaded_config.config
        proof = None
        if operation in config.identity.require_signature:
            self._refuse_unsigned(operation, signature_file=request.signature_file)
            assert request.signature_file is not None
            assert config.identity.allowed_signers is not None
            proof = verify_signed_request(
                command="task.cancel",
                body={"task_id": request.task_id, "reason": request.reason},
                signature_file=request.signature_file,
                workspace=self._workspace.expanduser().resolve(),
                allowed_signers=config.identity.allowed_signers,
            )
            selected = proof.request.actor
        store = self._write_store(self._check_runner())
        precondition = CancellationPrecondition(request.task_id)
        now = datetime.now(UTC)
        built: list[TaskCancelledV1] = []

        def build(view: CommitView) -> AppendBatch:
            companions = precondition.companions(view)
            payload = TaskCancelledV1(
                task_id=request.task_id,
                reason=request.reason,
                cancelled_escalation_ids=tuple(
                    row.escalation_id for row in companions.escalations
                ),
                withdrawn_outcome_ids=tuple(
                    row.outcome_id for row in companions.outcomes
                ),
                closed_readback_verdict_ids=tuple(
                    row.verdict_id for row in companions.readbacks
                ),
                signed_request=proof,
            )
            built.append(payload)
            signed = proof is not None
            events = [
                _draft("task.cancelled", payload, actor=selected, at=now, signed=signed)
            ]
            events.extend(
                _draft(
                    "escalation.cancelled",
                    EscalationCancelledV1(
                        escalation_id=row.escalation_id,
                        task_id=request.task_id,
                        reason="task_cancelled",
                    ),
                    actor=selected,
                    at=now,
                    signed=signed,
                )
                for row in companions.escalations
            )
            events.extend(
                _draft(
                    "readback.closed",
                    ReadbackClosedV1(
                        verdict_id=row.verdict_id, reason="task_cancelled"
                    ),
                    actor=selected,
                    at=now,
                    signed=signed,
                )
                for row in companions.readbacks
            )
            events.extend(
                _draft(
                    "outcome.withdrawn",
                    OutcomeWithdrawnV1(
                        task_id=request.task_id,
                        outcome_id=row.outcome_id,
                        reason="task_cancelled",
                    ),
                    actor=selected,
                    at=now,
                    signed=signed,
                )
                for row in companions.outcomes
            )
            return AppendBatch(events=tuple(events))

        appended = store.compare_and_append(precondition, build)
        if appended.committed:
            return _cancel_result(built[-1])
        if appended.conflict != "cancellation_replay":
            raise InternalError("internal_error")
        stored = _stored_cancellation(store, request.task_id)
        if stored.reason != request.reason:
            raise StateConflict(
                "state_conflict", context={"conflict": "cancel_reason_changed"}
            )
        return _cancel_result(stored)

    def assess(
        self,
        request: AssessRequest,
        *,
        actor: Actor | str | None = None,
    ) -> AssessResult:
        """Return the current record verdict for a stored task outcome."""
        operation = OperationId.ASSESS
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        store = self._open_store()
        if store.get(Task, request.task_id) is None:
            raise NotFound(
                "not_found", context={"entity": "task", "id": request.task_id}
            )
        if request.outcome_id is not None:
            if store.get(Outcome, (request.task_id, request.outcome_id)) is None:
                raise NotFound(
                    "not_found",
                    context={"entity": "outcome", "id": request.outcome_id},
                )
            if (
                request.dod_version is None
                and not request.context_live
                and not request.context
            ):
                current = store.query(
                    Verdict,
                    task_id=request.task_id,
                    outcome_id=request.outcome_id,
                    kind="record",
                    current=True,
                )
                if len(current) == 1:
                    return AssessResult(verdict=current[0], existing=True)
                if len(current) > 1:
                    raise IntegrityFailure(
                        "integrity_failure",
                        context={"check": "projection_invalid", "seq": 0},
                    )
        raise InternalError("internal_error")

    def get_verdict(
        self,
        request: GetVerdictRequest,
        *,
        actor: Actor | str | None = None,
    ) -> GetVerdictResult:
        """Return one stored verdict."""
        return self._get_verdict(request, call=actor, intake_default=None)

    def _get_verdict(
        self,
        request: GetVerdictRequest,
        *,
        call: Actor | str | None,
        intake_default: Actor | None,
    ) -> GetVerdictResult:
        operation = OperationId.VERDICT_SHOW
        self._require_open(operation)
        self._resolve_actor(operation, call=call, intake_default=intake_default)
        verdict = self._open_store().get(Verdict, request.verdict_id)
        if verdict is None:
            raise NotFound(
                "not_found", context={"entity": "verdict", "id": request.verdict_id}
            )
        return GetVerdictResult(verdict=verdict)

    def import_verdict(
        self,
        request: ImportVerdictRequest,
        *,
        actor: Actor | str | None = None,
    ) -> ImportVerdictResult:
        """Import a verdict issued by another workspace."""
        # assay.audit imports the assay package, which imports this module.
        from assay.audit.imports import import_verdict as import_verdict_bundle

        operation = OperationId.VERDICT_IMPORT
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        trusted_keys = None
        configured = self._loaded_config.config.identity.trusted_keys
        if configured is not None:
            keys_path = Path(configured)
            if not keys_path.is_absolute():
                keys_path = self._workspace.expanduser().resolve() / keys_path
            try:
                raw = keys_path.read_bytes()
            except OSError as exc:
                raise InputError(
                    "input_unreadable", context={"parameter": "trusted_keys"}
                ) from exc
            trusted_keys = parse_trusted_keys(raw)
        store = self._write_store(self._check_runner())
        return import_verdict_bundle(request, store=store, trusted_keys=trusted_keys)

    def resolve(
        self,
        request: ResolveRequest,
        *,
        actor: Actor | str | None = None,
    ) -> ResolveResult:
        """Resolve an open escalation; only a human may resolve."""
        operation = OperationId.RESOLVE
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        if selected.kind != "human":
            raise OperationForbidden(
                "operation_forbidden",
                context={
                    "operation": str(operation),
                    "actor_kind": selected.kind,
                    "rule": "human_only",
                },
            )
        escalation = self._open_store().get(Escalation, request.escalation_id)
        if escalation is None:
            raise NotFound(
                "not_found",
                context={"entity": "escalation", "id": request.escalation_id},
            )
        if escalation.state != "open":
            raise StateConflict("state_conflict", context={"conflict": "target_closed"})
        raise InternalError("internal_error")

    def list_escalations(
        self,
        request: EscalationQuery,
        *,
        actor: Actor | str | None = None,
    ) -> EscalationListResult:
        """List stored escalations matching the query."""
        operation = OperationId.ESCALATION_LIST
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        filters: dict[str, object] = {}
        if request.task_id is not None:
            filters["task_id"] = request.task_id
        if request.state is not None:
            filters["state"] = request.state
        items = self._open_store().query(Escalation, **filters)
        return EscalationListResult(items=tuple(items))

    def acknowledge_followup(
        self,
        request: FollowupAckRequest,
        *,
        actor: Actor | str | None = None,
    ) -> Followup:
        """Link an open follow-up to the registered task that addresses it."""
        operation = OperationId.FOLLOWUP_ACK
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        store = self._write_store(self._check_runner())
        precondition = FollowupAckPrecondition(request.followup_id)
        now = datetime.now(UTC)

        def build(view: CommitView) -> AppendBatch:
            if view.get(Task, request.task_id) is None:
                raise NotFound(
                    "not_found", context={"entity": "task", "id": request.task_id}
                )
            payload = FollowupAcknowledgedV1(
                followup_id=request.followup_id, task_id=request.task_id
            )
            return AppendBatch(
                events=(
                    _draft("followup.acknowledged", payload, actor=selected, at=now),
                )
            )

        store.compare_and_append(precondition, build)
        followup = store.get(Followup, request.followup_id)
        if followup is None:
            raise InternalError("internal_error")
        return followup

    def rank(
        self,
        query: RankQuery,
        *,
        actor: Actor | str | None = None,
    ) -> RankResult:
        """Rank agents by their projected scorecard facts."""
        operation = OperationId.SCORECARD_RANK
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        if query.last is not None and query.days is not None:
            raise ValidationFailed(
                "validation_failed",
                field="/last",
                context={
                    "error_count": 1,
                    "errors": (
                        {
                            "pointer": validation_pointer(("last",)),
                            "type": "exclusive",
                        },
                    ),
                },
            )
        return rank_scorecard(query, workspace=self._workspace.expanduser().resolve())

    def list_audits(
        self,
        query: AuditQuery,
        *,
        actor: Actor | str | None = None,
    ) -> AuditListResult:
        """List stored audit reviews matching the query."""
        operation = OperationId.AUDIT_LIST
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._open_store()
        reviews = store.query(AuditReview)
        selections = _audit_selections(store) if reviews else {}
        items: list[AuditQueueItem] = []
        for review in reviews:
            state: Literal["pending", "resolved"] = (
                "pending" if review.result is None else "resolved"
            )
            if query.state is not None and state != query.state:
                continue
            verdict = store.get(Verdict, review.verdict_id)
            task = None if verdict is None else store.get(Task, verdict.task_id)
            selection = selections.get(review.audit_id)
            if verdict is None or task is None or selection is None:
                raise _projection_invalid()
            if query.task_type is not None and task.task_type != query.task_type:
                continue
            items.append(
                AuditQueueItem(
                    audit_id=review.audit_id,
                    verdict_id=review.verdict_id,
                    task_type=task.task_type,
                    standard=verdict.standard,
                    state=state,
                    requested_at=review.requested_at,
                    selection=selection,
                )
            )
        return AuditListResult(items=tuple(items))

    def review_audit(
        self,
        request: AuditReviewRequest,
        *,
        actor: Actor | str | None = None,
    ) -> AuditReview:
        """Record a human review of a pending audit; the verdict is unchanged."""
        operation = OperationId.AUDIT_REVIEW
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        config = self._loaded_config.config
        proof = None
        if operation in config.identity.require_signature:
            self._refuse_unsigned(operation, signature_file=request.signature_file)
            assert request.signature_file is not None
            assert config.identity.allowed_signers is not None
            proof = verify_signed_request(
                command="audit.review",
                body={
                    "audit_id": request.audit_id,
                    "result": request.result,
                    "reason": request.reason,
                    "criterion_id": request.criterion_id,
                    "gap": request.gap,
                },
                signature_file=request.signature_file,
                workspace=self._workspace.expanduser().resolve(),
                allowed_signers=config.identity.allowed_signers,
            )
            selected = proof.request.actor
        if selected.kind != "human":
            raise OperationForbidden(
                "operation_forbidden",
                context={
                    "operation": str(operation),
                    "actor_kind": selected.kind,
                    "rule": "human_only",
                },
            )
        store = self._write_store(self._check_runner())
        precondition = AuditReviewPrecondition(request.audit_id)
        now = datetime.now(UTC)

        def build(view: CommitView) -> AppendBatch:
            pending = view.get(AuditReview, request.audit_id)
            if pending is None:
                raise InternalError("internal_error")
            try:
                review = AuditReview(
                    audit_id=pending.audit_id,
                    verdict_id=pending.verdict_id,
                    requested_at=pending.requested_at,
                    reviewer=selected,
                    result=request.result,
                    reason=request.reason,
                    criterion_id=request.criterion_id,
                    gap=request.gap,
                )
            except ValidationError as exc:
                raise validation_failed_from_pydantic(exc) from exc
            return AppendBatch(
                events=(
                    _draft(
                        "audit.reviewed",
                        AuditReviewedV1(review=review, signed_request=proof),
                        actor=selected,
                        at=now,
                        signed=proof is not None,
                    ),
                )
            )

        store.compare_and_append(precondition, build)
        stored = store.get(AuditReview, request.audit_id)
        if stored is None:
            raise InternalError("internal_error")
        return stored

    def signal(
        self,
        request: SignalRequest,
        *,
        actor: Actor | str | None = None,
    ) -> SignalResult:
        """Record an ordinary post-verdict signal, or withdraw an active one."""
        operation = OperationId.SIGNAL
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._write_store(self._check_runner())
        now = datetime.now(UTC)
        built: list[OutcomeSignal] = []

        def build(view: CommitView) -> AppendBatch:
            if view.get(Verdict, request.verdict_id) is None:
                raise NotFound(
                    "not_found",
                    context={"entity": "verdict", "id": request.verdict_id},
                )
            if request.kind in ("committed", "not_executed"):
                raise InternalError("internal_error")
            if request.withdraws is not None:
                siblings = view.query(OutcomeSignal, verdict_id=request.verdict_id)
                if all(row.signal_id != request.withdraws for row in siblings):
                    raise NotFound(
                        "not_found",
                        context={"entity": "signal", "id": request.withdraws},
                    )
                active = active_signals(siblings)
                if request.withdraws not in {row.signal_id for row in active}:
                    raise StateConflict(
                        "state_conflict", context={"conflict": "target_closed"}
                    )
            try:
                signal = OutcomeSignal(
                    signal_id=new_ulid(now),
                    verdict_id=request.verdict_id,
                    kind=request.kind,
                    source=request.source,
                    at=request.at,
                    reason=request.reason,
                    criterion_id=request.criterion_id,
                    gap=request.gap,
                    withdraws=request.withdraws,
                )
            except ValidationError as exc:
                raise validation_failed_from_pydantic(exc) from exc
            built.append(signal)
            return AppendBatch(
                events=(
                    _draft(
                        "signal.recorded",
                        SignalRecordedV1(signal=signal),
                        actor=selected,
                        at=now,
                    ),
                )
            )

        store.compare_and_append(ALWAYS, build)
        return SignalResult(signal=built[-1], readback_state="not_applicable")

    def scorecard(
        self,
        query: ScorecardQuery,
        *,
        actor: Actor | str | None = None,
    ) -> ScorecardShowResult:
        """Show one agent's scorecards per task type, work type, and standard."""
        operation = OperationId.SCORECARD_SHOW
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        if query.last is not None and query.days is not None:
            raise ValidationFailed(
                "validation_failed",
                field="/last",
                context={
                    "error_count": 1,
                    "errors": (
                        {
                            "pointer": validation_pointer(("last",)),
                            "type": "exclusive",
                        },
                    ),
                },
            )
        store = self._open_store()
        filters: dict[str, object] = {"agent_id": query.agent_id}
        if query.task_type is not None:
            filters["task_type"] = query.task_type
        if query.work_type is not None:
            filters["work_type"] = query.work_type
        if query.standard is not None:
            filters["standard_hash"] = query.standard
        stored = store.query(ScorecardFact, **filters)
        seqs = _scorecard_event_seqs(store) if stored else {}
        windowed = [
            _WindowedFact(
                agent_id=fact.agent_id,
                effective_at=_epoch_microseconds(fact.effective_at),
                event_seq=seqs.get(fact.verdict_id, 0),
                fact=fact,
            )
            for fact in stored
        ]
        if query.days is not None:
            cutoff = (
                int(time.time()) - query.days * _SECONDS_PER_DAY
            ) * _MICROSECONDS_PER_SECOND
            windowed = [item for item in windowed if item.effective_at >= cutoff]
        elif query.last is not None:
            windowed = select_window(windowed, last=query.last)
        grouped: dict[tuple[str, str, str], list[ScorecardFact]] = {}
        for item in windowed:
            fact = item.fact
            grouped.setdefault(
                (fact.task_type, fact.work_type, fact.standard.hash), []
            ).append(fact)
        cards = []
        for key in sorted(grouped):
            facts = grouped[key]
            first = facts[0]
            cards.append(
                Scorecard(
                    agent_id=first.agent_id,
                    task_type=first.task_type,
                    work_type=first.work_type,
                    standard=first.standard,
                    n=len(facts),
                    readings=_readings(
                        RankQuery(task_type=first.task_type, work_type=first.work_type),
                        _first_pass_reading(facts),
                    ),
                    low_sample=len(facts) < _MIN_N,
                )
            )
        return ScorecardShowResult(cards=tuple(cards))

    def report_checker(
        self,
        query: CheckerReportQuery,
        *,
        actor: Actor | str | None = None,
    ) -> CheckerReport:
        """Report checker precision and audit disagreement per task type and standard."""
        operation = OperationId.REPORT_CHECKER
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._open_store()
        resolved: dict[str, list[AuditReview]] = {}
        for review in store.query(AuditReview):
            if review.result is not None:
                resolved.setdefault(review.verdict_id, []).append(review)
        rows = []
        for fact in store.query(ScorecardFact):
            audits = resolved.get(fact.verdict_id, [])
            active = active_signals(
                store.query(OutcomeSignal, verdict_id=fact.verdict_id)
            )
            rows.append(
                _CheckerRow(
                    task_type=fact.task_type,
                    standard_hash=fact.standard.hash,
                    standard_ref=fact.standard.ref,
                    standard_version=fact.standard.version,
                    accepted=fact.decision == "accepted",
                    negative=any(is_negative(row.kind) for row in active),
                    reviewed=bool(audits),
                    disagree=any(review.result == "disagree" for review in audits),
                )
            )
        report = group_checker(rows)
        groups = tuple(
            group
            for group in report.groups
            if (query.task_type is None or group.task_type == query.task_type)
            and (query.standard is None or group.standard.hash == query.standard)
        )
        return report.model_copy(update={"groups": groups})

    def report_layer_mix(
        self,
        query: LayerMixQuery,
        *,
        actor: Actor | str | None = None,
    ) -> LayerMixReport:
        """Count criteria per check layer for each task type and standard."""
        operation = OperationId.REPORT_LAYER_MIX
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._open_store()
        latest: dict[tuple[str, str], DefinitionOfDone] = {}
        for dod in store.query(DefinitionOfDone):
            task = store.get(Task, dod.task_id)
            if task is None:
                raise _projection_invalid()
            key = (task.task_type, dod.standard.hash)
            current = latest.get(key)
            if current is None or dod.version > current.version:
                latest[key] = dod
        groups = []
        for (task_type, standard_hash), dod in sorted(latest.items()):
            if query.task_type is not None and task_type != query.task_type:
                continue
            if query.standard is not None and standard_hash != query.standard:
                continue
            counts = layer_counts(dod.criteria)
            groups.append(
                LayerMixGroup(
                    task_type=task_type,
                    standard=dod.standard,
                    deterministic=counts.deterministic,
                    rubric=counts.rubric,
                    human=counts.human,
                    non_gating=counts.non_gating,
                    total=counts.total,
                )
            )
        return LayerMixReport(schema="assay/v0.1", groups=tuple(groups))

    def add_calibration(
        self,
        request: CalibrationAddRequest,
        *,
        actor: Actor | str | None = None,
    ) -> CalibrationExample:
        """Pin one graded calibration example for a rubric."""
        operation = OperationId.CALIBRATE_ADD
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._write_store(self._check_runner())
        now = datetime.now(UTC)
        example = CalibrationExample(
            example_id=new_ulid(now),
            rubric_id=request.rubric_id,
            evidence_hashes=request.evidence_hashes,
            clause_grades=request.clause_grades,
            rationale=request.rationale,
            recorded_at=now,
        )

        def build(view: CommitView) -> AppendBatch:
            del view
            return AppendBatch(
                events=(
                    _draft(
                        "calibration.example_added",
                        CalibrationExampleAddedV1(example=example),
                        actor=selected,
                        at=now,
                    ),
                )
            )

        store.compare_and_append(ALWAYS, build)
        return example

    def run_calibration(
        self,
        request: CalibrationRunRequest,
        *,
        actor: Actor | str | None = None,
    ) -> CalibrationRunReport:
        """Grade a rubric against its pinned calibration examples."""
        operation = OperationId.CALIBRATE_RUN
        self._require_open(operation)
        selected = self._resolve_actor(operation, call=actor)
        self._refuse_worker(selected, operation)
        store = self._open_store()
        if not request.example_ids:
            if not store.query(CalibrationExample, rubric_id=request.rubric_id):
                raise NotFound(
                    "not_found", context={"entity": "example", "id": request.rubric_id}
                )
            raise InternalError("internal_error")
        for example_id in request.example_ids:
            example = store.get(CalibrationExample, example_id)
            if example is None or example.rubric_id != request.rubric_id:
                raise NotFound(
                    "not_found", context={"entity": "example", "id": example_id}
                )
        raise InternalError("internal_error")

    def export(
        self,
        request: ExportRequest,
        *,
        actor: Actor | str | None = None,
    ) -> ExportResult:
        """Write an audit bundle of the workspace event chain."""
        from assay.audit.export import export as export_bundle

        operation = OperationId.EXPORT
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        return export_bundle(self._workspace.expanduser().resolve(), request)

    def verify(
        self,
        request: VerifyRequest,
        *,
        actor: Actor | str | None = None,
    ) -> VerifyReport:
        """Verify an audit bundle offline."""
        from assay.audit.verify import verify as verify_bundle

        operation = OperationId.VERIFY
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        trusted_keys = None
        if request.trusted_keys is not None:
            try:
                raw = Path(request.trusted_keys).read_bytes()
            except OSError as exc:
                raise InputError(
                    "input_unreadable", context={"parameter": "trusted_keys"}
                ) from exc
            try:
                trusted_keys = TrustedKeySet.model_validate_json(raw)
            except ValueError as exc:
                raise InputError(
                    "input_malformed", context={"parameter": "trusted_keys"}
                ) from exc
        preceding = None if request.against is None else Path(request.against)
        return verify_bundle(Path(request.bundle), trusted_keys, preceding)

    def rebuild(self) -> RebuildReport:
        """Rebuild every projection from the event chain."""
        operation = OperationId.REBUILD
        self._require_open(operation)
        self._resolve_actor(operation, call=None)
        return self._open_store().rebuild()

    def backup(
        self,
        request: BackupRequest,
        *,
        actor: Actor | str | None = None,
    ) -> BackupReport:
        """Copy a verified snapshot of the workspace store inside the workspace."""
        operation = OperationId.BACKUP
        self._require_open(operation)
        self._resolve_actor(operation, call=actor)
        workspace = self._workspace.expanduser().resolve()
        destination = (workspace / Path(request.destination).expanduser()).resolve()
        if not destination.is_relative_to(workspace):
            raise ValidationFailed(
                "validation_failed",
                field="/destination",
                context={
                    "error_count": 1,
                    "errors": (
                        {
                            "pointer": validation_pointer(("destination",)),
                            "type": "unsupported",
                        },
                    ),
                },
            )
        return self._open_store().backup(destination)

    def rotate_key(
        self,
        request: RotateKeyRequest,
        *,
        actor: Actor | str | None = None,
    ) -> RotateKeyResult:
        """Create a new workspace key and retire the active one."""
        from assay.store.bootstrap import rotate_workspace_key
        from assay.store.sqlite import SqliteStateStore

        del request
        operation = OperationId.KEY_ROTATE
        self._require_open(operation)
        resolved = self._resolve_actor(operation, call=actor)
        store = self._open_store()
        if not isinstance(store, SqliteStateStore):
            raise InternalError("internal_error")
        result = rotate_workspace_key(
            store,
            key_dir=self._workspace.expanduser().resolve() / ".assay" / "keys",
            actor=resolved,
        )
        if not isinstance(result, RotateKeyResult):
            raise InternalError("internal_error")
        return result


def _cancel_result(payload: TaskCancelledV1) -> CancelTaskResult:
    return CancelTaskResult(
        task_id=payload.task_id,
        cancelled_escalations=payload.cancelled_escalation_ids,
        withdrawn_outcomes=payload.withdrawn_outcome_ids,
        closed_readbacks=payload.closed_readback_verdict_ids,
    )


def _stored_cancellation(store: StateStore, task_id: str) -> TaskCancelledV1:
    for event in store.events():
        if event.type != "task.cancelled":
            continue
        payload = TaskCancelledV1.model_validate(event.payload)
        if payload.task_id == task_id:
            return payload
    raise InternalError("internal_error")


def _projection_invalid() -> IntegrityFailure:
    return IntegrityFailure(
        "integrity_failure", context={"check": "projection_invalid", "seq": 0}
    )


def _audit_selections(store: StateStore) -> dict[str, AuditSelection]:
    selections: dict[str, AuditSelection] = {}
    for event in store.events():
        if event.type != "audit.requested":
            continue
        payload = AuditRequestedV1.model_validate(event.payload)
        selections[payload.review.audit_id] = payload.selection
    return selections


def _scorecard_event_seqs(store: StateStore) -> dict[str, int]:
    seqs: dict[str, int] = {}
    for event in store.events():
        if event.type != "scorecard.updated":
            continue
        payload = ScorecardUpdatedV1.model_validate(event.payload)
        seqs[payload.fact.verdict_id] = event.seq
    return seqs


@dataclass(frozen=True, slots=True)
class _CheckerRow:
    task_type: str
    standard_hash: str
    standard_ref: str | None
    standard_version: str | None
    accepted: bool
    negative: bool
    reviewed: bool
    disagree: bool
    leak_criterion: str | None = None
    gap: bool = False
    evaluation_error: bool = False
    injection: bool = False
    reassessment: bool = False
    reassessment_match: bool | None = None
    agreement_match: int | None = None


class Intake:
    """Restricted intake-class view of an ``Assessor``; not a security boundary."""

    def __init__(self, assessor: Assessor, *, actor: Actor | str | None = None) -> None:
        self._assessor = assessor
        self._default_actor = (
            None if actor is None else caller_actor(actor, source="intake")
        )

    def submit_outcome(
        self,
        request: SubmitOutcomeRequest,
        *,
        actor: Actor | str | None = None,
    ) -> SubmitOutcomeResult:
        """Record one worker outcome through the underlying ``Assessor``."""
        return self._assessor._submit_outcome(
            request, call=actor, intake_default=self._default_actor
        )

    def get_verdict(
        self,
        request: GetVerdictRequest,
        *,
        actor: Actor | str | None = None,
    ) -> GetVerdictResult:
        """Return one stored verdict through the underlying ``Assessor``."""
        return self._assessor._get_verdict(
            request, call=actor, intake_default=self._default_actor
        )


__all__ = ["Assessor", "Intake"]
