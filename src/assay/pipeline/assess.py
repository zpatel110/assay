"""Assessment caller sequence, Gates 0–1 orchestration, and candidate derivation.

LLD-06 §3, §4, §7–§9. One ``SharedFetch`` is created per ingress call and closed
exactly once; every stage call borrows that same object.
"""

from __future__ import annotations

import base64
import copy
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, is_dataclass, replace
from datetime import UTC, datetime
from importlib import metadata
from typing import Any, Literal

from pydantic import BaseModel

from assay._internal.separation import (
    probe_separation,
    workspace_config,
    workspace_opened,
)
from assay.config.models import EffectivePolicy
from assay.contract.entities import (
    AssessmentRecord,
    ContextValueRecord,
    CriterionResultRecord,
    DefinitionOfDone,
    FollowupProposal,
    Outcome,
    SafeError,
    Task,
    TemplateRef,
    Verdict,
    VerdictBody,
    VerdictSubject,
    VerdictWorkerIdentity,
)
from assay.contract.primitives import new_ulid
from assay.errors import IntegrityFailure, InternalError, RuntimeConfigurationFailure
from assay.events.models import EventActor, EventDraft
from assay.events.payloads import (
    ScorecardFactV1,
    ScorecardUpdatedV1,
    VerdictIssuedV1,
)
from assay.intake.shared_fetch import SharedFetch
from assay.pipeline.ephemeral import (
    ephemeral_attempt,
    ephemeral_decision,
    require_ephemeral_subject,
    writes_scorecard,
)
from assay.pipeline.gate0 import (
    AssessmentFault,
    CriterionResult,
    evaluate_guard,
    gate0_results,
    prepare_stage_a,
    prepare_stage_b,
    resolve_stage_a_context,
    resolve_stage_b_context,
)
from assay.pipeline.gate1 import assemble_criterion_context, gate1_deterministic
from assay.pipeline.reassessment import reuse_context
from assay.signing.canonical import verdict_signing_bytes
from assay.store.models import AppendBatch, PreconditionResult
from assay.store.preconditions import ReassessmentPrecondition
from assay.stores import CommitView

Decision = Literal["accepted", "rejected", "escalated"]
NextAction = Literal["done", "rework", "escalate"]

RETRYABLE_FAULT_CODES: frozenset[str] = frozenset(
    {
        "dependency_timeout",
        "dependency_dns",
        "dependency_tls",
        "dependency_service",
        "judge_unreachable",
        "sandbox_infrastructure",
    }
)
_GATE0_TERMINAL = frozenset({"fail", "skipped"})
_GUARD_RESULT_STATUSES = frozenset({"false", "evaluation_error"})
_EXECUTED_GUARD_STATUSES = frozenset({"true", "false", "evaluation_error"})
_PROCEEDS_TO_STAGE_B = frozenset({"true", "unguarded"})
_LATER_GATES: tuple[int, ...] = (1, 2, 3)
_CHECK_RUNNER = "cel-expr-python"
_SEPARATION_WARNING_CODES = frozenset(
    {"separation_writable_path", "separation_unverified"}
)
_NOT_ASSESSABLE = "<not_assessable>"


@dataclass(frozen=True, slots=True)
class PipelineCandidate:
    """Pre-commit candidate; ``next`` is assigned only inside commit (§8)."""

    results: tuple[Any, ...]
    decision: Decision
    context_values: Mapping[str, Any] = field(default_factory=dict)
    escalations: tuple[Any, ...] = ()
    assessment: Any = None
    followups: tuple[Any, ...] = ()
    executed_artifact_digests: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AssessmentFailure:
    fault: AssessmentFault
    attempts: int = 1


@dataclass(frozen=True, slots=True)
class AssessResult:
    kind: Literal["issued", "existing", "failed", "not_assessable"]
    verdict: Any = None
    failure: AssessmentFailure | None = None
    consecutive_failures: int | None = None
    escalation_id: str | None = None


def assess(
    load: Callable[[], Any],
    *,
    intake: Callable[[SharedFetch], None] | None = None,
    store: Any = None,
    signer: Any = None,
    evidence_port: Any = None,
    context_port: Any = None,
    rubric: Any = None,
    human: Any = None,
    clock: Callable[[], datetime] | None = None,
) -> Any:
    """Run the only ingress caller sequence (§9) with one request-scoped cache."""

    shared_fetch = SharedFetch()
    try:
        if intake is not None:
            intake(shared_fetch)
        assessment_input = load()
        outcome = run_assessment(
            assessment_input,
            shared_fetch=shared_fetch,
            evidence_port=evidence_port,
            context_port=context_port,
            rubric=rubric,
            human=human,
        )
        if isinstance(outcome, AssessmentFailure):
            return commit_failure(assessment_input, outcome, store)
        return commit_candidate(assessment_input, outcome, store, signer, clock=clock)
    finally:
        shared_fetch.close()


def run_assessment(
    input: Any,
    *,
    shared_fetch: Any,
    evidence_port: Any,
    context_port: Any,
    rubric: Any = None,
    human: Any = None,
) -> PipelineCandidate | AssessmentFailure:
    """Run Stage A/B preparation, Gate 0, and Gate 1 without writing.

    Every stage port call has returned before this function returns. Gates 2 and
    3 are outside this slice, so ``rubric`` and ``human`` are never called.
    """

    del rubric, human
    compiled_criteria = tuple(input.compilation.criteria)
    if tuple(compiled.criterion.id for compiled in compiled_criteria) != tuple(
        criterion.id for criterion in input.dod.criteria
    ):
        return _failure(
            AssessmentFault(
                code="compiled_contract_invalid",
                gate=None,
                criterion_id=None,
                dependency=None,
                retryable=False,
                safe_message="The stored compilation does not match the DoD.",
            )
        )
    stages: list[Any] = []
    guards: list[Any] = []
    contexts: list[Any] = []
    stage_contexts: list[Any] = []
    criteria_with_failures: set[str] = set()
    try:
        for compiled in compiled_criteria:
            stage_a = prepare_stage_a(input, compiled, shared_fetch, evidence_port)
            if stage_a.assessment_fault is not None:
                return _failure(stage_a.assessment_fault)
            context_a = resolve_stage_a_context(
                input, compiled, stage_a, shared_fetch, context_port
            )
            if context_a.assessment_fault is not None:
                return _failure(context_a.assessment_fault)
            guard = evaluate_guard(input, compiled, stage_a, context_a)
            if guard.assessment_fault is not None:
                return _failure(guard.assessment_fault)
            stage_b = prepare_stage_b(
                input, compiled, stage_a, guard, shared_fetch, evidence_port
            )
            if stage_b.assessment_fault is not None:
                return _failure(stage_b.assessment_fault)
            context_b = resolve_stage_b_context(
                input,
                compiled,
                stage_a,
                context_a,
                stage_b,
                shared_fetch,
                context_port,
            )
            if context_b.assessment_fault is not None:
                return _failure(context_b.assessment_fault)
            stages.extend((stage_a, context_a, guard, stage_b, context_b))
            guards.append(guard)
            stage_contexts.extend((context_a, context_b))
            if any(
                stage.criterion_failures
                for stage in (stage_a, context_a, stage_b, context_b)
            ):
                criteria_with_failures.add(compiled.criterion.id)
            elif guard.status in _PROCEEDS_TO_STAGE_B:
                contexts.append(
                    assemble_criterion_context(
                        compiled, stage_a, context_a, stage_b, context_b
                    )
                )
        context_values = _resolved_context_values(stage_contexts)
        gate0 = gate0_results(input, tuple(stages))
        if gate0.assessment_fault is not None:
            return _failure(gate0.assessment_fault)
        gate1 = gate1_deterministic(input, tuple(contexts), gate0)
        if gate1.assessment_fault is not None:
            return _failure(gate1.assessment_fault)
    except (IntegrityFailure, RuntimeConfigurationFailure) as error:
        return _failure(
            AssessmentFault(
                code=error.code,
                gate=None,
                criterion_id=None,
                dependency=None,
                retryable=error.code in RETRYABLE_FAULT_CODES,
                safe_message=error.detail.message,
            )
        )
    candidate = derive_candidate(input, tuple(guards), (gate0, gate1))
    return replace(
        candidate,
        context_values=context_values,
        executed_artifact_digests=_executed_artifact_digests(
            compiled_criteria, tuple(guards), gate0, criteria_with_failures
        ),
    )


def derive_candidate(
    input: Any, guards: tuple[Any, ...], gates: tuple[Any, ...]
) -> PipelineCandidate:
    """Emit one result per ``dod.criteria`` entry, in order, and decide (§4, §7)."""

    gate_results = {gate.gate: _by_criterion_id(gate.results) for gate in gates}
    guard_results = {
        guard.criterion_id: guard.result
        for guard in guards
        if guard.status in _GUARD_RESULT_STATUSES
        and getattr(guard, "result", None) is not None
    }
    results = tuple(
        _final_status(_criterion_result(criterion, gate_results, guard_results))
        for criterion in input.dod.criteria
    )
    return PipelineCandidate(results=results, decision=_decision(results))


def derive_next(input: Any, decision: str, attempt: int) -> NextAction:
    """Map a decision and the transaction-view attempt to ``next`` (§8)."""

    if decision == "accepted":
        return "done"
    if decision == "rejected":
        policy = getattr(input.effective_policy, "policy", None)
        maximum = getattr(policy, "max_rework", None)
        if maximum is not None and attempt < maximum:
            return "rework"
    return "escalate"


def commit_candidate(
    input: Any,
    candidate: Any,
    store: Any,
    signer: Any,
    *,
    clock: Callable[[], datetime] | None = None,
) -> AssessResult:
    """Commit the verdict batch through the LLD-04 compare-and-append (§9).

    ``next`` is assigned once from ``derive_next`` inside the transaction.
    """

    if input.kind not in {"record", "reassessment"}:
        raise InternalError("internal_error")
    workspace = _workspace_facts(store)
    if not workspace.persistent:
        ephemeral_decision(candidate.decision)
    trust_warnings = _trust_warnings(store, workspace)
    signer.unlock()
    if input.kind == "reassessment":
        return _commit_reassessment(
            input, candidate, store, signer, workspace, trust_warnings, clock
        )
    predicate = _RecordVerdictPredicate(
        task_id=input.task.task_id, outcome_id=input.outcome.outcome_id
    )
    issued: list[Verdict] = []

    def build(view: CommitView) -> AppendBatch:
        task, outcome = predicate.task, predicate.outcome
        if task is None or outcome is None:
            raise InternalError("internal_error")
        issued_at = _issued_at(clock)
        verdict = _signed_verdict(
            input,
            candidate,
            view,
            signer,
            task,
            outcome,
            workspace,
            trust_warnings,
            issued_at,
        )
        issued.append(verdict)
        events = [_draft("verdict.issued", VerdictIssuedV1(verdict=verdict), issued_at)]
        if writes_scorecard(workspace.mode):
            events.append(
                _draft(
                    "scorecard.updated",
                    ScorecardUpdatedV1(fact=_scorecard_fact(verdict, task)),
                    issued_at,
                )
            )
        return AppendBatch(events=tuple(events))

    try:
        appended = store.compare_and_append(predicate, build)
    except InternalError as error:
        if error.detail.context.get("exception_type") != _NOT_ASSESSABLE:
            raise
        return AssessResult(
            kind="not_assessable",
            failure=_failure(
                AssessmentFault(
                    code="not_assessable",
                    gate=None,
                    criterion_id=None,
                    dependency=None,
                    retryable=False,
                    safe_message="The task or outcome is not assessable.",
                )
            ),
        )
    if not appended.committed:
        return AssessResult(
            kind="existing", verdict=Verdict.model_validate(appended.existing)
        )
    return AssessResult(kind="issued", verdict=issued[-1])


def _commit_reassessment(
    input: Any,
    candidate: Any,
    store: Any,
    signer: Any,
    workspace: _WorkspaceFacts,
    trust_warnings: tuple[SafeError, ...],
    clock: Callable[[], datetime] | None,
) -> AssessResult:
    """Commit one reassessment ``verdict.issued`` under the LLD-04 predicate (§9, §10).

    A ``StateConflict`` from the predicate propagates and appends nothing.
    """

    predicate = ReassessmentPrecondition(
        task_id=input.task.task_id,
        outcome_id=input.outcome.outcome_id,
        dod_version=input.dod.version,
    )
    issued: list[Verdict] = []

    def build(view: CommitView) -> AppendBatch:
        task = view.get(Task, predicate.task_id)
        outcome = view.get(Outcome, (predicate.task_id, predicate.outcome_id))
        current = _current_record_verdict(view, predicate.task_id, predicate.outcome_id)
        dod = view.get(DefinitionOfDone, (predicate.task_id, predicate.dod_version))
        if task is None or outcome is None or current is None or dod is None:
            raise InternalError("internal_error")
        issued_at = _issued_at(clock)
        verdict = _signed_verdict(
            input,
            candidate,
            view,
            signer,
            task,
            outcome,
            workspace,
            trust_warnings,
            issued_at,
            reassessment=_ReassessmentFacts(
                dod_version=predicate.dod_version,
                dod=dod,
                reassessment_of=current.verdict_id,
                context_values=reuse_context(
                    current.context_values,
                    tuple(candidate.context_values.values()),
                    context_live=bool(getattr(input, "context_live", False)),
                ),
            ),
        )
        issued.append(verdict)
        return AppendBatch(
            events=(
                _draft("verdict.issued", VerdictIssuedV1(verdict=verdict), issued_at),
            )
        )

    appended = store.compare_and_append(predicate, build)
    if not appended.committed:
        return AssessResult(
            kind="existing", verdict=Verdict.model_validate(appended.existing)
        )
    return AssessResult(kind="issued", verdict=issued[-1])


def commit_failure(input: Any, failure: Any, store: Any) -> AssessResult:
    """Commit the ``assessment.failed`` batch through compare-and-append (§6).

    The record predicate is evaluated under the transaction view; when it is
    false nothing is appended. The store transaction is not bound in this slice.
    """

    del input, failure, store
    raise InternalError("internal_error")


def _criterion_result(
    criterion: Any,
    gate_results: Mapping[int, Mapping[str, Any]],
    guard_results: Mapping[str, Any],
) -> Any:
    gate0 = gate_results.get(0, {}).get(criterion.id)
    if gate0 is not None and gate0.status in _GATE0_TERMINAL:
        return gate0
    guard_result = guard_results.get(criterion.id)
    if guard_result is not None:
        return guard_result
    for gate in _LATER_GATES:
        result = gate_results.get(gate, {}).get(criterion.id)
        if result is not None:
            return result
    return _prior_gate_failed(criterion)


def _prior_gate_failed(criterion: Any) -> CriterionResult:
    return CriterionResult(
        criterion_id=criterion.id,
        check=criterion.check,
        gating=criterion.gating,
        status="skipped",
        reason="prior_gate_failed",
        evidence=(),
    )


def _final_status(result: Any) -> Any:
    if result.gating or result.status not in {"pass", "fail"}:
        return result
    return _updated(result, status="informational")


def _decision(results: Iterable[Any]) -> Decision:
    gating = tuple(result for result in results if result.gating)
    if any(result.status == "fail" for result in gating):
        return "rejected"
    if any(result.status == "open" for result in gating):
        return "escalated"
    return "accepted"


def _failure(fault: Any) -> AssessmentFailure:
    return AssessmentFailure(fault=fault, attempts=1)


def _resolved_context_values(stage_contexts: Iterable[Any]) -> dict[str, Any]:
    resolved: dict[str, Any] = {}
    for stage_context in stage_contexts:
        for name, record in stage_context.context.values.items():
            existing = resolved.setdefault(name, record)
            if existing is not record and existing != record:
                raise IntegrityFailure("compiled_contract_invalid")
    return resolved


def _executed_artifact_digests(
    compiled_criteria: tuple[Any, ...],
    guards: tuple[Any, ...],
    gate0: Any,
    criteria_with_failures: set[str],
) -> tuple[str, ...]:
    gate0_terminal = {
        result.criterion_id
        for result in gate0.results
        if result.status in _GATE0_TERMINAL
    }
    guard_digests: list[str] = []
    assertion_digests: list[str] = []
    for compiled, guard in zip(compiled_criteria, guards, strict=True):
        guard_digest = getattr(compiled.guard, "artifact_digest", None)
        if guard.status in _EXECUTED_GUARD_STATUSES and isinstance(guard_digest, str):
            guard_digests.append(guard_digest)
        criterion_id = compiled.criterion.id
        assertion_digest = getattr(compiled.assertion, "artifact_digest", None)
        if (
            guard.status in _PROCEEDS_TO_STAGE_B
            and criterion_id not in criteria_with_failures
            and criterion_id not in gate0_terminal
            and isinstance(assertion_digest, str)
        ):
            assertion_digests.append(assertion_digest)
    return (*guard_digests, *assertion_digests)


def _by_criterion_id(items: Iterable[Any]) -> dict[str, Any]:
    indexed: dict[str, Any] = {}
    for item in items:
        if item.criterion_id in indexed:
            raise InternalError("internal_error")
        indexed[item.criterion_id] = item
    return indexed


def _not_assessable() -> InternalError:
    """Signal a missing task or outcome without claiming a second error class."""
    return InternalError("internal_error", context={"exception_type": _NOT_ASSESSABLE})


@dataclass(slots=True)
class _RecordVerdictPredicate:
    """Record predicate (§9 step 1), evaluated under the transaction view."""

    task_id: str
    outcome_id: str
    task: Task | None = None
    outcome: Outcome | None = None

    def check(self, view: CommitView) -> PreconditionResult:
        current = _current_record_verdict(view, self.task_id, self.outcome_id)
        if current is not None:
            return PreconditionResult(
                satisfied=False,
                conflict_code="record_verdict_current",
                existing=current.model_dump(mode="json", by_alias=True),
            )
        task = view.get(Task, self.task_id)
        outcome = view.get(Outcome, (self.task_id, self.outcome_id))
        if (
            task is None
            or outcome is None
            or task.state != "open"
            or outcome.state != "submitted"
        ):
            raise _not_assessable()
        self.task, self.outcome = task, outcome
        return PreconditionResult(satisfied=True)


@dataclass(frozen=True, slots=True)
class _WorkspaceFacts:
    persistent: bool
    trust_tier: Literal["co-located", "separated"]
    mode: str = "persistent"
    repository: str | None = None


def _workspace_facts(store: Any) -> _WorkspaceFacts:
    opened = workspace_opened(store)
    return _WorkspaceFacts(
        persistent=opened.mode == "persistent",
        trust_tier=opened.trust_tier,
        mode=opened.mode,
        repository=opened.repository,
    )


def _subject_ephemeral_fields(
    input: Any, outcome: Outcome, workspace: _WorkspaceFacts
) -> tuple[int, str | None, TemplateRef | None]:
    if workspace.persistent:
        return outcome.attempt, None, None
    subject = require_ephemeral_subject(
        workspace.repository,
        getattr(input, "template_path", None),
        getattr(input, "template_commit", None),
    )
    return ephemeral_attempt(), subject.repository, subject.template_ref


def _trust_warnings(store: Any, workspace: _WorkspaceFacts) -> tuple[SafeError, ...]:
    if workspace.trust_tier != "separated":
        return ()
    root = store.workspace_root
    return tuple(
        SafeError(
            code=warning.code,
            message=warning.message,
            retryable=False,
            context={"path_category": _path_category(warning)},
        )
        for warning in probe_separation(root, workspace_config(root))
    )


def _path_category(warning: Any) -> str:
    category = (warning.context or {}).get("path_category")
    if not isinstance(category, str):
        raise InternalError("internal_error")
    return category


def _current_record_verdict(
    view: CommitView, task_id: str, outcome_id: str
) -> Verdict | None:
    verdicts = [
        verdict
        for verdict in view.query(Verdict, task_id=task_id, outcome_id=outcome_id)
        if verdict.kind == "record"
    ]
    superseded = {verdict.supersedes for verdict in verdicts}
    current = [verdict for verdict in verdicts if verdict.verdict_id not in superseded]
    return current[-1] if current else None


@dataclass(frozen=True, slots=True)
class _ReassessmentFacts:
    dod_version: int
    dod: DefinitionOfDone
    reassessment_of: str
    context_values: tuple[ContextValueRecord, ...]


def _signed_verdict(
    input: Any,
    candidate: Any,
    view: CommitView,
    signer: Any,
    task: Task,
    outcome: Outcome,
    workspace: _WorkspaceFacts,
    trust_warnings: tuple[SafeError, ...],
    issued_at: datetime,
    *,
    reassessment: _ReassessmentFacts | None = None,
) -> Verdict:
    if reassessment is None:
        dod_version = outcome.submission_dod_version
        dod = view.get(DefinitionOfDone, (task.task_id, dod_version))
        if dod is None:
            raise InternalError("internal_error")
        context_values = tuple(
            ContextValueRecord.model_validate(_plain(value))
            for value in candidate.context_values.values()
        )
    else:
        dod_version = reassessment.dod_version
        dod = reassessment.dod
        context_values = reassessment.context_values
    criteria = tuple(_criterion_record(result) for result in candidate.results)
    attempt, repository, template_ref = _subject_ephemeral_fields(
        input, outcome, workspace
    )
    head = view.head
    body = VerdictBody(
        verdict_id=new_ulid(issued_at),
        task_id=task.task_id,
        outcome_id=outcome.outcome_id,
        dod_version=dod_version,
        standard=dod.standard,
        kind="record" if reassessment is None else "reassessment",
        subject=VerdictSubject(
            task_type=task.task_type,
            work_type=task.work_type,
            worker=VerdictWorkerIdentity(
                agent_id=outcome.worker.agent_id,
                model=outcome.worker.model,
                provider=outcome.worker.provider,
            ),
            attempt=attempt,
            actuals=outcome.actuals,
            budget=task.budget,
            repository=repository,
            template_ref=template_ref,
        ),
        decision=candidate.decision,
        criteria=criteria,
        context_values=context_values,
        assessment=_assessment_record(
            input, candidate, criteria, context_values, workspace, trust_warnings
        ),
        next=derive_next(input, candidate.decision, outcome.attempt),
        followups=_followups(candidate, task, outcome),
        assay_version=_assay_version(),
        issued_at=issued_at,
        effective_at=issued_at,
        chain_seq=head.seq,
        chain_head=head.hash,
        key_id=signer.key_id,
        reassessment_of=(
            None if reassessment is None else reassessment.reassessment_of
        ),
    )
    signature = signer.sign(verdict_signing_bytes(body))
    return Verdict.model_validate(
        body.model_dump(mode="json", by_alias=True)
        | {
            "signature": base64.urlsafe_b64encode(signature)
            .rstrip(b"=")
            .decode("ascii")
        }
    )


def _assessment_record(
    input: Any,
    candidate: Any,
    criteria: tuple[CriterionResultRecord, ...],
    context_values: tuple[ContextValueRecord, ...],
    workspace: _WorkspaceFacts,
    trust_warnings: tuple[SafeError, ...],
) -> AssessmentRecord:
    digests = tuple(getattr(candidate, "executed_artifact_digests", ()))
    if isinstance(candidate.assessment, AssessmentRecord):
        return candidate.assessment.model_copy(
            update={
                "criteria": criteria,
                "context_values": context_values,
                "executed_artifact_digests": (
                    candidate.assessment.executed_artifact_digests or digests
                ),
                "trust_tier": workspace.trust_tier,
                "warnings": (
                    *(
                        warning
                        for warning in candidate.assessment.warnings
                        if warning.code not in _SEPARATION_WARNING_CODES
                    ),
                    *trust_warnings,
                ),
            }
        )
    return AssessmentRecord(
        criteria=criteria,
        context_values=context_values,
        check_runner=_CHECK_RUNNER,
        check_runner_version=_distribution_version(_CHECK_RUNNER),
        executed_artifact_digests=digests,
        trust_tier=workspace.trust_tier,
        effective_configuration=_effective_policy(input.effective_policy),
        warnings=trust_warnings,
    )


def _effective_policy(value: Any) -> EffectivePolicy:
    if isinstance(value, EffectivePolicy):
        return value
    if isinstance(value, BaseModel):
        return EffectivePolicy.model_validate(value.model_dump(mode="json"))
    return EffectivePolicy.model_validate(value, from_attributes=True)


def _criterion_record(result: Any) -> CriterionResultRecord:
    if isinstance(result, CriterionResultRecord):
        return result
    source = _plain(result)
    values = {
        name: (
            source.get(name) if isinstance(source, Mapping) else getattr(result, name)
        )
        for name in CriterionResultRecord.model_fields
        if (name in source if isinstance(source, Mapping) else hasattr(result, name))
    }
    values["evidence"] = tuple(_plain(item) for item in values.get("evidence") or ())
    values["rubric"] = _plain(values.get("rubric"))
    return CriterionResultRecord.model_validate(values)


def _followups(
    candidate: Any, task: Task, outcome: Outcome
) -> tuple[FollowupProposal, ...]:
    if (
        candidate.decision == "accepted"
        and task.work_type == "discovery"
        and task.followup.allowed
    ):
        return outcome.followups
    return ()


def _scorecard_fact(verdict: Verdict, task: Task) -> ScorecardFactV1:
    gating = tuple(
        result
        for result in verdict.criteria
        if result.gating and result.status in {"pass", "fail"}
    )
    return ScorecardFactV1(
        verdict_id=verdict.verdict_id,
        agent_id=verdict.subject.worker.agent_id,
        task_id=verdict.task_id,
        task_type=task.task_type,
        work_type=task.work_type,
        standard=verdict.standard,
        signed_attempt=verdict.subject.attempt,
        effective_attempt=verdict.subject.attempt,
        decision=verdict.decision,
        effective_at=verdict.effective_at,
        origin="local",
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


def _draft(event_type: str, payload: BaseModel, issued_at: datetime) -> EventDraft:
    return EventDraft(
        event_id=new_ulid(issued_at),
        type=event_type,
        type_version=1,
        at=issued_at,
        effective_at=issued_at,
        actor=EventActor(kind="assay", id="assay", identity="asserted"),
        payload=payload.model_dump(mode="json", by_alias=True),
    )


def _plain(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True)
    return value


def _issued_at(clock: Callable[[], datetime] | None) -> datetime:
    if clock is None:
        return datetime.now(UTC)
    moment = clock()
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _assay_version() -> str:
    return _distribution_version("assay")


def _distribution_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "unknown"


def _updated(target: Any, **changes: Any) -> Any:
    if is_dataclass(target) and not isinstance(target, type):
        return replace(target, **changes)
    model_copy = getattr(target, "model_copy", None)
    if callable(model_copy):
        return model_copy(update=changes)
    duplicate = copy.copy(target)
    for name, value in changes.items():
        setattr(duplicate, name, value)
    return duplicate


__all__ = [
    "RETRYABLE_FAULT_CODES",
    "AssessResult",
    "AssessmentFailure",
    "PipelineCandidate",
    "SharedFetch",
    "assess",
    "commit_candidate",
    "commit_failure",
    "derive_candidate",
    "derive_next",
    "run_assessment",
]
