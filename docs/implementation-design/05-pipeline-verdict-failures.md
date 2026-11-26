# LLD-06 — Pipeline, Verdicts, and Failure Attribution

> **Status:** Accepted
> **Packet:** LLD-06
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-06 review r1 and r2, grok-4.7-xhigh, 2026-11-16 (r1 findings applied; r2 approved after the second review; no third review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§6.2–6.6, 6.9, 7.4, 7.8; TD-07, TD-10, TD-29, TD-31, TD-36, TD-42–TD-44; SA FR-C1–C8, FR-D1–D6, FR-K1–K3. Consumers: R1-19–R1-21, R1-28, R1-37–R1-46, R1-54, R1-57–R1-60; R2-03, R2-05, R2-07; R3-05–R3-06.

Depends on LLD-01 conventions, LLD-02 contract, LLD-04 atomic append, and LLD-05 evidence. It defines the integration contracts implemented by LLD-07 (rubric) and LLD-08 (human gate); it does not depend on either packet. This packet owns gate orchestration, decision table, failure attribution/retry, verdict assembly, and commit batch shape.

## 2. Scope and non-goals

In scope: typed pipeline inputs/results, gate ordering/skip semantics, criterion results, context timing, assessment-failure taxonomy, verdict/reassessment/reissue assembly, compare-and-append boundary.

Non-goals: resolver internals, judge prompts, human identity verification, scorecard formulas, or Action mapping.

## 3. Contracts

```python
class AssessmentEvidence(BaseModel):
    item: EvidenceItem
    extracted: JsonValue | None = None
    failures: tuple[EvidenceFailure, ...] = ()
    previously_resolved: bool = False

class ExtractedEvidence(BaseModel):
    values: dict[str, JsonValue]
    uses: dict[str, EvidenceUse]

class ContextResolution(BaseModel):
    values: dict[str, ContextValueRecord]
    unavailable: dict[str, SafeError] = Field(default_factory=dict)

class AssessmentPolicy(BaseModel):
    max_retries: NonNegativeInt      # effective policy key assessment.max_retries
    escalate_after: PositiveInt      # effective policy key assessment.escalate_after

class AssessmentInput(BaseModel):
    kind: Literal["record","reassessment"]
    task: Task
    dod: DefinitionOfDone
    compilation: DodCompilation
    outcome: Outcome
    evidence: dict[str, AssessmentEvidence]
    caller_context: dict[str, JsonValue]
    effective_policy: EffectivePolicy
    assessment_policy: AssessmentPolicy
    context_mode: Literal["record","live","reuse_unchanged"]
    record_verdict: Verdict | None = None

@dataclass(frozen=True, slots=True)
class StageEvidenceRequest:
    criterion_id: str
    stage: Literal["A","B"]
    evidence_names: tuple[str, ...]
    assessment: AssessmentInput
    shared_fetch: SharedFetch

class StagePreparationResult(BaseModel):
    criterion_id: str
    stage: Literal["A","B"]
    extracted: ExtractedEvidence
    criterion_failures: tuple[EvidenceFailure, ...] = ()
    assessment_fault: "AssessmentFault | None" = None

@dataclass(frozen=True, slots=True)
class StageContextRequest:
    criterion_id: str
    stage: Literal["A","B"]
    context_order: tuple[str, ...]
    evidence: ExtractedEvidence
    assessment: AssessmentInput
    shared_fetch: SharedFetch
    prior_context: Mapping[str, ContextValueRecord] = field(default_factory=dict)

class StageContextResult(BaseModel):
    criterion_id: str
    stage: Literal["A","B"]
    context: ContextResolution
    criterion_failures: tuple[EvidenceFailure, ...] = ()
    assessment_fault: "AssessmentFault | None" = None

class GuardEvaluationResult(BaseModel):
    criterion_id: str
    status: Literal["unguarded","true","false","blocked","evaluation_error","assessment_failure"]
    result: "CriterionResult | None" = None
    assessment_fault: "AssessmentFault | None" = None

class CriterionExecutionContext(BaseModel):
    criterion_id: str
    evidence: ExtractedEvidence
    context: ContextResolution

class CriterionResult(BaseModel):
    criterion_id: str
    check: Literal["integrity","deterministic","rubric","human","policy"]
    gating: bool
    status: Literal["pass","fail","skipped","informational","open"]
    reason: str
    evidence: tuple[EvidenceUse, ...] = ()
    observed: JsonValue | None = None
    expected: JsonValue | None = None
    rubric: RubricAssessment | None = None
    escalation_id: Ulid | None = None

class GateResult(BaseModel):
    gate: Literal[0,1,2,3]
    results: tuple[CriterionResult, ...]
    warnings: tuple[SafeError, ...] = ()

class EscalationDraft(BaseModel):
    escalation_id: Ulid
    task_id: str
    outcome_id: str
    verdict_id: None = None
    criterion_id: str | None = None
    trigger: str | None = None
    options: tuple[Literal["accept","reject","hold"], ...]
    deadline: UtcTimestamp
    default: Literal["reject","hold"]
    reopens: Ulid | None = None

class PipelineCandidate(BaseModel):
    results: tuple[CriterionResult, ...]
    context_values: dict[str, ContextValueRecord]
    escalations: tuple[EscalationDraft, ...]
    assessment: AssessmentRecord
    decision: Literal["accepted","rejected","escalated"]
    followups: tuple[FollowupProposal, ...]

class AssessmentFault(BaseModel):
    code: str
    gate: int | None
    criterion_id: str | None
    dependency: str | None
    retryable: bool                  # always code in RETRYABLE_FAULT_CODES
    safe_message: str

RETRYABLE_FAULT_CODES: frozenset[str] = frozenset({
    "dependency_timeout", "dependency_dns", "dependency_tls", "dependency_service",
    "judge_unreachable", "sandbox_infrastructure",
})

class AssessmentFailure(BaseModel):
    fault: AssessmentFault
    attempts: PositiveInt            # calls made for the failing dependency, 1 + retries used

class AssessResult(BaseModel):
    kind: Literal["issued","existing","failed","not_assessable"]
    verdict: Verdict | None = None
    failure: AssessmentFailure | None = None
    consecutive_failures: NonNegativeInt | None = None
    escalation_id: Ulid | None = None

class RubricEvaluationRequest(BaseModel):
    task: Task
    outcome: Outcome
    criterion: Criterion
    evidence: ExtractedEvidence
    worker: WorkerIdentity
    policy: EffectiveJudgePolicy

class RubricEvaluationResult(BaseModel):
    result: CriterionResult
    warnings: tuple[SafeError, ...] = ()

class HumanGateRequest(BaseModel):
    task: Task
    outcome: Outcome
    dod: DefinitionOfDone
    prior_results: tuple[CriterionResult, ...]
    policy: EffectivePolicy
    now: UtcTimestamp

class RubricPort(Protocol):
    def evaluate(self, request: "RubricEvaluationRequest") -> "RubricEvaluationResult": ...

class HumanGatePort(Protocol):
    def drafts(self, request: "HumanGateRequest") -> tuple["EscalationDraft", ...]: ...

class StageEvidencePort(Protocol):
    def prepare(self, request: "StageEvidenceRequest") -> "StagePreparationResult": ...

class StageContextPort(Protocol):
    def resolve(self, request: "StageContextRequest") -> "StageContextResult": ...
```

Pipeline functions are explicit:

```python
def run_assessment(
    input: AssessmentInput,
    *,
    shared_fetch: SharedFetch,
    evidence_port: StageEvidencePort,
    context_port: StageContextPort,
    rubric: RubricPort,
    human: HumanGatePort,
) -> PipelineCandidate | AssessmentFailure: ...
def prepare_stage_a(input: AssessmentInput, compiled: CompiledCriterion, shared_fetch: SharedFetch, port: StageEvidencePort) -> StagePreparationResult: ...
def resolve_stage_a_context(input: AssessmentInput, compiled: CompiledCriterion, prepared: StagePreparationResult, shared_fetch: SharedFetch, port: StageContextPort) -> StageContextResult: ...
def evaluate_guard(input: AssessmentInput, compiled: CompiledCriterion, prepared: StagePreparationResult, context: StageContextResult) -> GuardEvaluationResult: ...
def prepare_stage_b(input: AssessmentInput, compiled: CompiledCriterion, stage_a: StagePreparationResult, guard: GuardEvaluationResult, shared_fetch: SharedFetch, port: StageEvidencePort) -> StagePreparationResult: ...
def merge_extracted_evidence(stage_a: ExtractedEvidence, stage_b: ExtractedEvidence) -> ExtractedEvidence: ...
def resolve_stage_b_context(input: AssessmentInput, compiled: CompiledCriterion, stage_a: StagePreparationResult, stage_a_context: StageContextResult, stage_b: StagePreparationResult, shared_fetch: SharedFetch, port: StageContextPort) -> StageContextResult: ...
def assemble_criterion_context(compiled: CompiledCriterion, stage_a: StagePreparationResult, stage_a_context: StageContextResult, stage_b: StagePreparationResult, stage_b_context: StageContextResult) -> CriterionExecutionContext: ...
def gate0_results(input: AssessmentInput, stages: tuple[StagePreparationResult | StageContextResult | GuardEvaluationResult, ...]) -> GateResult: ...
def deterministic_result(criterion: Criterion, run: RunnerResult, uses: tuple[EvidenceUse, ...]) -> CriterionResult: ...
def skipped_result(criterion: Criterion, *, reason: Literal["condition_false","prior_gate_failed"], evidence: tuple[EvidenceUse, ...]) -> CriterionResult: ...
def gate1_deterministic(input: AssessmentInput, contexts: tuple[CriterionExecutionContext, ...], gate0: GateResult) -> GateResult: ...
def gate2_rubric(input: AssessmentInput, contexts: tuple[CriterionExecutionContext, ...], prior: tuple[GateResult, ...], rubric: RubricPort) -> GateResult: ...
def gate3_human(input: AssessmentInput, prior: tuple[GateResult, ...], human: HumanGatePort) -> GateResult: ...
def derive_candidate(input: AssessmentInput, guards: tuple[GuardEvaluationResult, ...], gates: tuple[GateResult, ...]) -> PipelineCandidate: ...
def commit_candidate(input: AssessmentInput, candidate: PipelineCandidate, store: StateStore, signer: Signer) -> AssessResult: ...
def commit_failure(input: AssessmentInput, failure: AssessmentFailure, store: StateStore) -> AssessResult: ...
```

`RunnerResult` is the LLD-02 `execute` return; this packet reads only its outcome, error, `observed`, and `expected`. `kind == "reassessment"` exactly when `record_verdict is not None`. The service copies `assessment_policy` from the effective policy keys `assessment.max_retries` and `assessment.escalate_after` at load; policy resolution owns their defaults and this packet adds none.

Stage/gate functions do not write. `AssessmentInput.compilation` must equal `dod.compilation`, its domain-separated aggregate digest must recompute, every portable artifact must pass LLD-02 byte/hash/type-environment validation and backend compatibility, and its criterion ids/order must equal `dod.criteria`; mismatch is non-retryable `compiled_contract_invalid` before any resolver call. Unsupported artifact/profile/overload is `compiled_artifact_unsupported`; corruption/digest/type-environment faults retain their LLD-02 code; explicit backend recompile divergence is `compiled_recompile_mismatch`. None falls back to source-only execution. Non-deterministic calls cross only the two stage ports and are represented in result records so decision assembly is pure.

`shared_fetch` is the exact LLD-05 request resource, never an `AssessmentInput` field or serializable record. `run_assessment` borrows one open instance and passes that same object explicitly to `prepare_stage_a`, `prepare_stage_b`, `resolve_stage_a_context`, `resolve_stage_b_context`, and therefore to every `StageEvidenceRequest` and `StageContextRequest`; identity replacement during a run is `shared_fetch_scope_mismatch`. The ingress owns creation and the single close through the caller sequence in §9. Retry of one dependency call remains inside the same stage call and cache; a later assessment creates a new cache.

## 4. Applicability and ordering

At registration, LLD-02 persists direct declared evidence roots (for example `refund_record`, never `evidence.refund_record`), direct `context.<name>` roots, and one exact `GuardDependencyPlan` per compiled criterion inside `DefinitionOfDone.compilation`. Dynamic/unknown roots, context cycles, undeclared closure evidence, or compilation digest mismatch are registration/load errors. Assessment consumes those bytes and never recompiles.

Criteria run sequentially in `dod.criteria` order; there is no parallel criterion scheduler. The only concurrent work is the set of LLD-05 cache single-flight operations started inside one stage port call, and that call joins all of them before it returns or raises. "Workers joined" in §3 and §9 means exactly those operations.

Assessment applies the owner-resolved two-stage guard rule per criterion:

1. `prepare_stage_a` requires the persisted plan's exact Stage-A names (possibly empty), invokes `StageEvidencePort` once with `shared_fetch`, and performs source/integrity/time/state/content checks plus extraction. Any returned assessment fault aborts the assessment; criterion failures are retained and suppress dependent context calls.
2. `resolve_stage_a_context` invokes `StageContextPort` with the same `shared_fetch`, in the persisted topological order, with only successful Stage-A extraction and prior context. Usage faults are raised; service faults become assessment faults (§6); interpolation/content-path faults become criterion failures.
3. `evaluate_guard` decides from the persisted plan, never from tuple emptiness. A plan with no compiled guard yields `unguarded` without invoking CEL. A plan that contains a compiled guard runs it exactly once with Stage-A bindings, including when its Stage-A evidence and context tuples are empty; empty tuples only list the Stage-A names, they never skip the guard. If a Stage-A criterion failure touches any guard input, the result is `blocked`, CEL is not called, and Gate 0 carries the content/integrity reason from §5, never `evaluation_error`. CEL `true` → `true`; CEL `false` → `false` with `result = skipped_result(criterion, reason="condition_false", evidence=<Stage-A uses>)` and no Stage-B port call; CEL runtime type/missing-field error → `evaluation_error` with `fail/evaluation_error`; an assessment fault aborts.
4. Only for `true` or `unguarded`, `prepare_stage_b` integrity-checks/fetches/extracts the persisted remaining names with the same `shared_fetch`. `resolve_stage_b_context` receives both preparations and the same `shared_fetch`, calls `merge_extracted_evidence(stage_a.extracted, stage_b.extracted)`, and resolves the persisted remaining context order against that merged evidence while carrying Stage-A context forward.
5. `merge_extracted_evidence` requires each input's `values` and `uses` key sets to match, rejects any key present in both stages as non-retryable `compiled_contract_invalid` even when values are equal, and emits both maps in UTF-8 key order. `resolve_stage_b_context` passes that exact object in `StageContextRequest.evidence`; Stage-B interpolation may therefore use Stage-A evidence. Stage-A/Stage-B context maps are merged in persisted topological order and any repeated context key is the same fault. `assemble_criterion_context` reuses these merged objects rather than independently unioning them. Gates 1/2 receive only these contexts; `gate0_results` deterministically projects all stage failures before either gate runs.

Guard and deterministic execution call only LLD-02 `build_activation` followed by the selected runner's `execute`. Both use the same direct-root flattening: task/outcome/context reserved roots plus top-level evidence aliases, with readback roots excluded. A runner never receives the wrapper `AssertionEnv.evidence` as a CEL root. Artifact/activation validation happens before engine evaluation, and the executed artifact digest is appended to the assessment record in the exact order defined by LLD-02.

`deterministic_result` maps the runner result with no other source: outcome true → `pass/passed`; outcome false → `fail/assertion_failed`; runner evaluation error (CEL type/missing field, custom-runner non-infrastructure error) → `fail/evaluation_error`. It copies `observed` and `expected` verbatim from the runner result (`None` when the runner supplies none; decimal text unchanged). A sandbox infrastructure fault is not a result; it is the `sandbox_infrastructure` assessment fault.

One fetched item is shared through that explicit operation-owned cache across all Stage-A/Stage-B evidence and context consumers and across criteria, keyed and single-flighted exactly as LLD-05 specifies. Each port validates request names/order against the persisted plan and refuses caller-supplied alternatives. Gate 0 creates at most one result per criterion and aggregates every Stage-A and Stage-B evidence/context defect for that criterion without short-circuiting. State checks call only LLD-02 `compare_evidence_state`; `committed` in pre-acceptance data is never compared as a rank and yields `evidence_state` with failure detail `committed_before_acceptance`. Gate 1 runs every deterministic criterion whose guard status is `true` or `unguarded` and that Gate 0 did not fail. Gate 2:

- if any prior gating fail and `always_run=false`, every applicable rubric is `skipped/prior_gate_failed`;
- if true, run rubric criteria whose own inputs are usable, but prior failures remain terminal;
- provider/independence/budget dependency fault aborts assessment with no verdict.

Gate 3 runs only if no automated gating `fail`. It turns applicable human criteria, open rubric results, binding, budget breach, and signoff-required followups into escalation drafts. Reassessment emits `open` results but no escalation drafts.

Non-gating criterion final status is `informational` while retaining its pass/fail reason and observed/expected data in `AssessmentRecord`; it never affects decision. A skipped non-gating criterion stays `skipped`.

`derive_candidate` emits exactly one `CriterionResult` per entry of `dod.criteria`, in that order, with no duplicates. Each criterion's result comes from the first match: Gate-0 failure; guard `false` (its `skipped/condition_false` result); guard `evaluation_error`; Gate-1, Gate-2, or Gate-3 result; otherwise `skipped_result(criterion, reason="prior_gate_failed", evidence=())`, used when Gate 2 or Gate 3 does not run for that criterion. `skipped_result` sets `criterion_id=criterion.id`, `check=criterion.check`, `gating=criterion.gating`, `status="skipped"`, `reason=<argument>`, `evidence=<argument>`, and `observed`, `expected`, `rubric`, `escalation_id` all `None`.

Evidence time and drift ownership: the evidence preparation stage that prepares an item (`prepare_stage_a` or `prepare_stage_b`, through LLD-05) owns both its produced-time check and its mutable snapshot/drift check. Neither adds a clock or a comparison. This packet has no numeric window, so the time check uses the existing `evidence_time` reason and adds no new bound. The drift check runs the existing LLD-05 comparison against the intake snapshot. A drift fetch fault records `source_drift=unknown` (informational) and never replaces the intake snapshot bytes; extraction and rehash always use those intake bytes. The only time source is the injected clock already used for `issued_at`.

## 5. Gate-0 reason codes

Deterministic precedence for one evidence item when multiple faults exist:

1. `missing_evidence`
2. `source_mismatch`
3. `evidence_too_large`
4. `malformed_evidence`
5. `integrity`
6. `evidence_time`
7. `evidence_state`
8. `provenance_missing`
9. `provenance_invalid`

When one item has both provenance faults, `provenance_missing` wins the tie-break. All distinct faults are retained in `EvidenceUse.failures`; the criterion's top-level reason is the first by precedence across all of its items. Mutable drift true/unknown is informational. Budget breach is recorded but becomes Gate-3 policy trigger. First-fetch source/content faults represented in the persisted outcome are criterion failures; previously fetched then unavailable is assessment fault. Intake refusals such as `snapshot_too_large` produce neither outcome nor assessment and therefore never enter this precedence table.

Source-versus-transport split: an LLD-05 `not_fetched` item whose recorded cause is the reject policy for an undeclared source is the criterion reason `source_mismatch`. A timeout, DNS, TLS, auth, redirect, or service error on any fetch the pipeline performs is an assessment fault (§6); it is never recorded as `not_fetched` and never becomes a Gate-0 reason. A content or integrity failure on guard evidence is a Gate-0 reason from this table, never `evaluation_error`.

Content-code mapping is exact: `source_missing` → `missing_evidence`; item `source_match=mismatch`, or `not_fetched/undeclared` under reject policy, → `source_mismatch`; `evidence_too_large` → `evidence_too_large`; every `malformed_json|malformed_yaml|malformed_xml|malformed_sarif|malformed_csv|malformed_otlp`, `invalid_utf8`, and `unsupported_media_type` fault on content required by the criterion → `malformed_evidence`. Hash disagreement → `integrity`; produced-time violation → `evidence_time`; rank/ordinary-committed violation, including pre-acceptance `committed` (detail `committed_before_acceptance`), → `evidence_state`; retained/required provenance absence or malformed OTLP → the corresponding provenance code.

## 6. Fault attribution and retry

| Condition | Classification | Code / reason | Retried | Verdict/event |
|---|---|---|---|---|
| Unknown task, conflicting id, required caller context absent | Usage | raised | no | none |
| Registration-time unknown/dynamic guard root, context cycle, undeclared dependency | Usage | registration refused | no | none |
| Source mismatch, `not_fetched/undeclared` under reject policy, first-fetch missing, too large, malformed, invalid UTF-8, unsupported required media, immutable hash mismatch | Criterion Gate 0 | §5 reason | no | verdict |
| Guard evidence content/integrity failure, or guard context interpolation path missing because its evidence is malformed | Criterion Gate 0, guard `blocked` | §5 reason, never `evaluation_error` | no | verdict; dependent context not called |
| Pre-acceptance `committed` state | Criterion Gate 0 | `evidence_state` (`committed_before_acceptance`) | no | verdict |
| CEL runtime type/missing field in a guard or assertion | Criterion | `evaluation_error` | no | verdict |
| Custom-runner pinned bytes changed | Criterion | `integrity` | no | verdict |
| Current drift fetch fault for mutable item | Informational | `source_drift=unknown` | no | verdict |
| Evidence/context fetch timeout | Assessment | `dependency_timeout` | yes | `assessment.failed` after exhaustion |
| Evidence/context DNS failure | Assessment | `dependency_dns` | yes | `assessment.failed` after exhaustion |
| Evidence/context TLS failure | Assessment | `dependency_tls` | yes | `assessment.failed` after exhaustion |
| Evidence/context service error | Assessment | `dependency_service` | yes | `assessment.failed` after exhaustion |
| Redirect from declared endpoint | Assessment | `dependency_redirect` | no | `assessment.failed` |
| Evidence/context auth refused | Assessment | `dependency_auth` | no | `assessment.failed` |
| Context response parser error | Assessment | `context_parser` | no | `assessment.failed` |
| Evidence resolved in an earlier assessment, now definitively absent | Assessment | `evidence_unavailable`; a transport cause uses its transport code | no | `assessment.failed` |
| Judge unreachable | Assessment | `judge_unreachable` | yes | `assessment.failed` after exhaustion |
| Judge malformed / out-of-scale | Assessment | `judge_malformed` / `judge_out_of_scale` | no | `assessment.failed` |
| Judge budget exhausted | Assessment | `judge_budget_exhausted` | no | `assessment.failed` |
| Strict identical judge model | Assessment | `judge_independence` | no | `assessment.failed` |
| Sandbox infrastructure fault | Assessment | `sandbox_infrastructure` | yes | `assessment.failed` after exhaustion |
| Stored compilation mismatch, or Stage-A/Stage-B evidence or context key collision | Assessment | `compiled_contract_invalid` | no | `assessment.failed` |
| Unsupported artifact/profile/overload | Assessment | `compiled_artifact_unsupported` | no | `assessment.failed` |
| Explicit backend recompile divergence | Assessment | `compiled_recompile_mismatch` | no | `assessment.failed` |
| LLD-02 artifact corruption/digest/type-environment fault | Assessment | its LLD-02 code | no | `assessment.failed` |
| `SharedFetch` identity replaced during a run | Assessment | `shared_fetch_scope_mismatch` | no | `assessment.failed` |
| Kind predicate false at commit and no committed verdict for its key (§9) | Not assessable | `not_assessable` | no | nothing appended |

This table and `RETRYABLE_FAULT_CODES` are the one retryable set: `retryable` is true exactly when `code in RETRYABLE_FAULT_CODES`. Redirect and auth are never retried. Total calls for one dependency are at most `1 + input.assessment_policy.max_retries`. Backoff is `min(250ms * 2^(attempt-1), 2s)` with deterministic test clock and no jitter in tests; production jitter ±20%. Each retry reconstructs only the failed dependency call inside the same stage call and `SharedFetch`, not completed gates.

`commit_failure` runs one LLD-04 compare-and-append after `run_assessment` returns an `AssessmentFailure`:

1. Evaluate the §9 predicate for `input.kind`. If it is false, return what §9 step 2 defines and append nothing.
2. For `kind == "record"`, read and lock the `(task_id,outcome_id)` consecutive-failure projection inside the transaction and compute `new_count = stored + 1`, so the count rises once per failed assessment call, never per internal retry.
3. Append `assessment.failed` carrying fault code, gate, criterion id, dependency, attempts, and `new_count`.
4. If `stored < escalate_after <= new_count`, append exactly one trigger-based `escalation.opened` with `verdict_id=null`, `criterion_id=null`, `trigger=assessment_failed`; uniqueness is `(task_id,outcome_id,trigger)` while open. Later failed calls raise the count but never duplicate the open escalation.
5. Upsert the locked projection to `new_count`.
6. Return `AssessResult(kind="failed", failure=failure, consecutive_failures=new_count, escalation_id=<id or None>)`.

For `kind == "reassessment"`, the batch is `assessment.failed` only, with no projection change and no escalation (§10); the result carries `consecutive_failures=None`. The successful record-verdict batch (§9) resets the same projection to zero. That reset resolves no infrastructure escalation; a human resolves it or task cancellation closes it. No scorecard fact is written on failure.

## 7. Decision table

| Automated gating fail | Open escalation | Kind | Decision |
|---|---|---|---|
| yes | ignored/not opened | record/reassessment | rejected |
| no | yes | record | escalated |
| no | would be yes | reassessment | escalated result, no escalation event |
| no | no | either | accepted |

Human acceptance changes only an `open` result's effective resolution; it never rewrites it to rubric pass. Confident rubric fail is not human-overridable. Binding always opens a non-waivable human escalation in persistent mode; ephemeral registration prevents such DoDs.

## 8. Verdict assembly

Assembly copies:

- signed subject from task/outcome; imported attempt handling belongs LLD-09;
- submission-time DoD for record verdict; requested newer DoD for reassessment;
- standard, context values with live/reused source, complete criterion results;
- runner/provider/model/prompt/sampling/usage, trust tier, effective policy;
- `issued_at` from injected clock and `effective_at=issued_at`, except sweep reissue;
- followups only for accepted discovery outcome with allowed policy;
- `next` is unset on the pre-commit candidate and is assigned exactly once inside commit.

No float may enter. Observed non-integer values retain LLD-02 decimal text. `supersedes` is set only for same-version reissue after resolution/deadline; `reassessment_of` only for reassessment.

`next` under the transaction view: accepted→done; escalated→escalate; rejected and the attempt below the existing attempt maximum in `effective_policy`→rework; rejected with that maximum absent, or the attempt not below it→escalate. This slice has no reassign branch and no ranked alternatives.

Signed inclusion set: the signature covers exactly the fields this packet assembles: subject (`task_id`, `outcome_id`), the DoD reference (submission-time for record, requested version for reassessment), standard, context values with live/reused source, the complete ordered criterion results, runner/provider/model/prompt/sampling/usage, trust tier, effective policy, `decision`, `issued_at`, `effective_at`, followups, `supersedes`, `reassessment_of`, `next`, `chain_seq`, and `chain_head`. LLD-03 owns the canonical byte encoding and field order; this packet adds no field to, and changes no byte of, that form. Judge rationale text and evidence snapshot bodies cannot be signed because redaction must not break verification; they stay outside the signed set and are bound only through the hashes already in `AssessmentRecord`.

## 9. Commit batch and races

Caller sequence, the only path an ingress uses:

```python
def assess(load: Callable[[], AssessmentInput], *, intake: Callable[[SharedFetch], None] | None, ...) -> AssessResult:
    shared_fetch = SharedFetch()                   # one per ingress call
    try:
        if intake is not None:
            intake(shared_fetch)                   # submit --assess: installs manifest-keyed entries, commits intake
        input = load()                             # usage faults raise
        outcome = run_assessment(input, shared_fetch=shared_fetch, ...)
        if isinstance(outcome, AssessmentFailure):
            return commit_failure(input, outcome, store)
        return commit_candidate(input, outcome, store, signer)
    finally:
        shared_fetch.close()                       # exactly once on every path
```

`run_assessment` returns or raises only after every stage call has joined its single-flight work, so evidence resolution and Gates 0–3 (including the deterministic Gates 0–1) are finished before either commit starts. The verdict batch or the failure batch then commits, and only then does `finally` close the cache. An intake refusal raises from `intake`: no outcome, no assessment, no batch, cache closed, refusal returned to the caller. A raised usage fault (from `load` or a context port) appends nothing and closes the cache. A commit exception or rollback appends nothing and still closes the cache; a verdict-batch rollback never removes a committed intake. Reissue (§10) makes no resolver call and never creates a `SharedFetch`.

Before the transaction, the signer is unlocked and the candidate fully computed. Inside LLD-04 compare-and-append, `commit_candidate`:

1. Evaluates only the predicate for its operation kind, under the transaction view:
   - record: task assessable, outcome assessable, and no current record verdict for `(task_id,outcome_id)`;
   - reassessment: task and outcome exist and the reassessment tuple has no committed verdict;
   - reissue (§10): the escalation is still open and the `supersedes` verdict is still current.
   One kind's predicate never satisfies another's, so a second record assessment can never append a second record verdict.
2. If the predicate is false, appends nothing. When a committed verdict exists for that key (the current record verdict, the reassessment tuple's verdict, or the verdict that already superseded the reissue target), it returns `AssessResult(kind="existing", verdict=<that verdict>)`. Otherwise it returns `AssessResult(kind="not_assessable", failure=AssessmentFailure(fault=AssessmentFault(code="not_assessable", gate=None, criterion_id=None, dependency=None, retryable=False, safe_message=...), attempts=1))` and changes no projection.
3. Reads chain head/projections and derives `next` (§8).
4. Builds the verdict with `chain_seq/head` and signs the exact LLD-03 bytes over the §8 signed inclusion set.
5. Appends in order: `verdict.issued`; zero or more `escalation.opened` (record only); `scorecard.updated` only for a record verdict in persistent mode; `audit.requested` only when the audit predicate below is true. A record verdict batch also upserts the `(task_id,outcome_id)` consecutive-failure projection to zero.
6. Reducers mark the outcome assessed only for a record verdict.
7. Returns `AssessResult(kind="issued", verdict=<new verdict>)`.

Scorecard fact: one fact per record verdict, keyed `(worker_id, task_id, outcome_id)`, storing `verdict_id`, `decision`, `dod_version`, `attempt`, and `effective_at`. A reissue replaces the fact at that same key with the new `verdict_id`, `decision`, and `effective_at`; it never adds a second fact. No ranking or aggregate formula is defined here.

Audit predicate: `include_audit_requested = input.kind == "record" and persistent_mode and effective_policy requests an audit for candidate.decision`. This packet defines no audit-selection rule. In the thin slice the effective policy carries no audit request, so the predicate is false and the slice batch omits `audit.requested`.

During intake, the service converts each caller-owned `FollowupProposalInput` to a recorded `FollowupProposal` by assigning a fresh Assay ULID in input order; the pipeline consumes only those recorded proposals and never accepts caller-provided follow-up ids. Intake commits before assessment; a failed assessment leaves the outcome submitted and retryable.

## 10. Reassessment and resolution

Reassessment uses outcome submission DoD as record reference, requested newer version, mutable snapshots, immutable re-fetch, unchanged binding values reused unless context-live, own judge budget, latest outcome per worker for bulk mode, no executed binding outcomes, no scorecard/audit/escalation events.

Resolution/reissue consumes stored criterion results and escalation resolution only. It performs no resolver, context, CEL, or judge call. In the batch, the new `verdict.issued` reducer first marks the `supersedes` verdict non-current, then inserts the new current verdict; a following `verdict.superseded` event records that relationship explicitly. The scorecard projection replaces the prior fact at its `(worker_id, task_id, outcome_id)` key atomically rather than adding a second fact (§9).

## 11. Security and observability

Assessment records include hashes/refs and bounded safe parser errors, not credentials/raw provider bodies. Judge rationale/evidence snapshots are sensitive and follow sealed/redaction limits. Logs: assessment/task/outcome ids, gate, criterion id, status/reason, retries, decision, durations, token usage, commit conflict; no evidence/context/rationale.

## 12. Tests and fixtures

Fixtures:

- `gate0_reason_matrix.json`, `decision_table.json`, `assessment_fault_matrix.json`;
- `slice_s2/{task,outcome,context,evidence,verdict_golden}.json`;
- `reassessment_context_cases.json`, `concurrent_human_assessment.json`, `guard_stage_call_vectors.json`, `compiled_dod_digest_vectors.json`;
- provider/resolver/sandbox fault fakes with scripted retry outcomes.

Tests: all criteria per gate; portable artifact bytes/digest/type-environment/backend compatibility and fail-closed recompile spy; exact Stage-A evidence/context call order; criteria executed in `dod.criteria` order; false guard proves no Stage-B port call; true guard proves Stage-B context receives the deterministic Stage-A+Stage-B evidence merge; duplicate evidence/context collision vectors; unguarded plan runs no CEL then complete Stage B; a guarded plan with empty Stage-A tuples still runs its guard exactly once; guard context transitive dependency; direct-root activation equality for guards and assertions on the built-in cel-expr-python runner; a cel-expr-python assertion that reads one evidence value extracted in Stage A and one extracted in Stage B and passes; runner true/false/error map to `pass`, `fail`, and `fail/evaluation_error` with `observed`/`expected` copied byte-for-byte; one SharedFetch identity reaches every `StageEvidenceRequest`, every `StageContextRequest`, and both context functions; two stage requests (Stage A and Stage B, or two criteria) for one manifest key share one fetch, proven by a fetch-count spy of exactly one; submit+assess reuses intake immutable bytes/mutable snapshots; drift fetch fault records `source_drift=unknown` and extraction/rehash bytes equal the intake snapshot; standalone assessments use distinct caches; dependency retry stays request-local; the caller sequence closes the cache exactly once after workers join on new-verdict, existing-verdict, `not_assessable`, assessment-failure, intake-refusal, raised-usage-fault, and commit-rollback paths; criterion-versus-assessment fault vectors at each stage, including `not_fetched/undeclared` reject versus timeout/DNS/TLS/auth/service; guard content failure yields its Gate-0 reason, not `evaluation_error`; guard evaluation error; `committed_before_acceptance` → `evidence_state`; provenance missing+invalid tie-break; the four compiled/shared-fetch codes each produce `assessment.failed`; exactly one `CriterionResult` per criterion in `dod.criteria` order, including `condition_false` and `prior_gate_failed` skips with the explicit skip fields; always-run; full rejection list; first-vs-later missing evidence; retry boundary at `1 + assessment_policy.max_retries`, with redirect and auth never retried; failure-counter increment under the transaction lock, reset inside the record verdict batch, and singleton trigger escalation at `assessment_policy.escalate_after`; no verdict/fact on assessment failure; a second record assessment after a committed record verdict returns `existing` and appends nothing; record predicate false with no verdict returns `not_assessable`; `next` is rework below the attempt maximum and escalate when it is absent or reached; scorecard fact key/fields and reissue replacement at the same key; slice batch has no `audit.requested`; signature verification over the LLD-03 canonical bytes of the §8 signed set together with the verdict's `chain_seq` and `chain_head`, and failure when either chain position field is altered; Gate 0 and Gate 1 `GateResult` bytes are byte-equivalent to the committed golden under the injected clock; concurrent commit; rollback; resolution no-rerun spies; reassessment no scorecard/escalation/projection change.

Implementation sequence: result/fault types → Gate 0 slice → Gate 1 → candidate/decision → signed commit → Gate 2 integration → Gate 3/reissue → retries/failure lifecycle → reassessment.

## 13. Acceptance checklist

- [ ] Fresh-context reviewer walks every decision/fault row to an event/result.
- [ ] Automated failures cannot be overridden.
- [ ] Assessment faults issue no verdict/fact.
- [ ] All I/O finishes before write transaction.
- [ ] Concurrent commits produce one record verdict/batch.
- [ ] Reassessment and resolution preserve their no-side-effect rules.
- [ ] Acceptance metadata is completed before R1-19.

## 14. Open decisions

None. Retry jitter is operational and does not affect recorded semantic results; attempt counts and final causes are recorded.
