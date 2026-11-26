# LLD-08 — Identity, Escalation, and Readback

> **Status:** Accepted
> **Packet:** LLD-08
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-08 review r1 and r2, grok-4.7-xhigh, 2026-11-17 (r1 findings applied; r2 finding applied after the second review; no third review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§6.4, 6.9, 7.11–7.14, 9.6; TD-13, TD-23, TD-30, TD-33, TD-38, TD-42–TD-44; SA FR-A4, FR-G1–G5, FR-I1–I6, FR-L1, NFR-7. Consumers: R1-25–R1-26, R1-38–R1-41, R1-45–R1-46, R1-48–R1-49, R1-53, R1-58, R1-60–R1-61; R2-03–R2-05, R2-07; R3 uses the R1 engine.

Depends on LLD-01 actor/error conventions, LLD-02 contracts, LLD-04 transactions, LLD-05 readback evidence, and LLD-06 reissue semantics.

## 2. Scope and non-goals

In scope: actor resolution/authorization, trust diagnostics, SSH request signatures, escalation/deadline/cancellation states, binding execution/readback lifecycle, eligible sweep rules.

Non-goals: OS sandbox implementation, external identity provider, UI, daemon, or encryption. Trust tier is declared, not auto-certified.

## 3. Operation authorization and sweep matrix

| Public operation | Human | Orchestrator | Worker | Actorless | Eligible sweep before call |
|---|---:|---:|---:|---:|---:|
| initialize workspace | yes | yes | no | yes, bootstrap only | no |
| register task | yes | yes | no | no | yes |
| cancel task | yes | yes | no | no | yes |
| submit outcome | yes | yes | yes | no | human/orchestrator only |
| assess / reassess | yes | yes | no | no | yes |
| show verdict | yes | yes | yes | yes | human/orchestrator only |
| import verdict | yes | yes | no | no | yes |
| resolve escalation | yes | no | no | no | yes |
| list escalations | yes | yes | no | yes | human/orchestrator only |
| record signal/readback | yes | yes | no | no | yes, except the named expectation (§9) |
| list audits | yes | yes | no | yes | human/orchestrator only |
| review audit | yes | no | no | no | yes |
| acknowledge followup | yes | yes | no | no | yes |
| rank / show scorecard | yes | yes | no | yes | human/orchestrator only |
| checker / layer-mix report | yes | yes | no | yes | human/orchestrator only |
| calibration add / run | yes | yes | no | no | yes |
| rotate key | yes | yes | no | no | yes |
| rebuild projections | yes | yes | no | no | yes |
| export bundle | yes | yes | no | yes | no |
| verify bundle | yes | yes | yes | yes | no |
| backup store | yes | yes | no | yes | no |
| export schemas | yes | yes | yes | yes | no |

Strict mode enforces this matrix. `off` disables the remaining process-role limits but still refuses worker cancel task, worker assess/reassess, and worker resolve escalation, and still enforces FR-A4 author/worker separation, required human signatures, import trust, and binding rules.

The internal `assay` actor is the actor only for bootstrap events, deadline-default resolution batches (§7, including a hold's reopened gate and its reissue), and the sweep-generated missing batch (`readback.missing`, its `escalation.opened(kind=missing)`, and `readback.closed(reason=missing)`). Caller signal batches (§9) keep the calling human or orchestrator actor and that call's `signed` or `asserted` identity; `assay` never replaces a caller.

With `workspace.mode=ephemeral`, register task and assess reject any human or binding criterion with usage error `ephemeral_unsupported_criterion`, append nothing, and open no escalation. An ephemeral workspace writes no scorecard fact and never enters the deadline sweep (§7).

Registration rejects actor id equal to assigned worker id; submission rejects outcome worker id equal to any DoD author id. Comparison is exact case-sensitive id after actor parser normalization.

## 4. Trust tier setup and diagnostics

`init --tier co-located|separated` persists `trust.tier` as exactly `co-located` or `separated`; no tier is inferred or auto-certified. Separated setup output names required protections: store/key/config/allowed-signers/trusted DoD root outside worker write access; intake-only process boundary; protected workflow/base ref for CI. The separated worker process is started without the `.assay` directory or any protected path category (store, active private key, config, allowed signers, trusted root) visible in its filesystem view; Assay states this launch requirement and does not implement the sandbox (§2).

When init declares `separated` or `workspace.mode=ephemeral`, the guidance output also names the host's required-workflow ruleset as the CI protection, states its cost (it may require a paid hosting plan), and names the fallback: a `workflow_run` workflow triggered from a protected branch. Init only prints this guidance; it creates no ruleset, workflow, or remote resource.

On outcome submission with `trust.tier=separated`, the probe runs from the worker process view before the write transaction and uses non-mutating permission checks only; it never opens for write, creates, renames, or changes the mode of any path. It checks categories in fixed order: store, active private key, config, allowed signers, trusted root. For each category in that order it emits one `separation_writable_path` when the category is writable, one `separation_unverified` when the permission bit cannot be read, and nothing otherwise. Each warning names the category, never the path. Submission continues. The separated submit result carries the persisted `trust.tier` and `SubmitResult.trust_warnings` in probe order, and the assessment record copies both unchanged. `co-located` runs no probe and records an empty warning list with its persisted tier.

## 5. Human SSH-signed requests

Commands in `identity.require_signature` require an external signature file. `identity.require_signature` is a subset of `task.register`, `task.cancel`, `resolve`, and `audit.review`. Config load rejects any other name as a configuration usage error, and the command that loaded that config appends nothing. Canonical request:

```python
class TaskRegisterSigningBody(BaseModel):
    document_sha256: Sha256Hex
    task_id: str | None
    sample_evidence_sha256: Sha256Hex | None
    reassess: bool

class TaskCancelSigningBody(BaseModel):
    task_id: str
    reason: str

class ResolveSigningBody(BaseModel):
    escalation_id: Ulid
    decision: Literal["accept","reject"]
    reason: str

class AuditReviewSigningBody(BaseModel):
    audit_id: Ulid
    result: Literal["agree","disagree"]
    reason: str
    criterion_id: str | None
    gap: bool

SigningBody = (
    TaskRegisterSigningBody | TaskCancelSigningBody |
    ResolveSigningBody | AuditReviewSigningBody
)

class SignedHumanRequest(BaseModel):
    schema: Literal["assay/v0.1"] = "assay/v0.1"
    command: Literal["task.register","task.cancel","resolve","audit.review"]
    actor: Actor                    # kind must be human
    issued_at: UtcTimestamp
    nonce: Ulid
    body_sha256: Sha256Hex
    workspace_id: Sha256Hex         # hash of canonical workspace root

class SignedRequestEnvelope(BaseModel):
    request: SignedHumanRequest
    openssh_signature: str
```

Semantic projection excludes local `signature_file` and all filesystem path spelling. The body hash covers exactly the fields of the selected signing-body model above, including fields whose value is JSON null. It never includes `signature_file`, `actor`, `nonce`, `issued_at`, or workspace data; those live only in `SignedHumanRequest`. `task.register` hashes exact document bytes and, when sample evidence is present, hashes JCS of `[{path:<workspace-relative-posix>,sha256:<raw-file-hash>}, ...]` sorted by UTF-8 path; it never signs the local directory path. The other three bodies copy only their model's fields from the request. For the selected command, `rfc8785.dumps` yields UTF-8 bytes, one LF is appended, and those bytes are hashed:

```python
body_bytes = rfc8785.dumps(signing_body.model_dump(mode="json", exclude_none=False)) + b"\n"
body_sha256 = sha256(body_bytes).hexdigest()
workspace_id = sha256(os.fsencode(realpath(workspace_root))).hexdigest()
signing_bytes = rfc8785.dumps(signed_request.model_dump(mode="json")) + b"\n"
```

`signature_file` is UTF-8 JSON for `SignedRequestEnvelope`; the request inside supplies `issued_at` and nonce, while `openssh_signature` is the exact armored output of `ssh-keygen -Y sign -n assay` over `signing_bytes`. Verification runs in this order, before the write transaction, and each failure is a usage error that appends nothing (§11):

1. A required command without a signature file fails `signature_missing`.
2. A file that is not exactly one UTF-8 JSON `SignedRequestEnvelope`, or whose envelope actor is not `kind=human`, fails `signature_malformed` before any signature text is stored on an event.
3. The namespace read from the armored SSHSIG blob must equal `assay` exactly, or the request fails `signature_namespace_mismatch`.
4. The live operation recomputes command and body hash (`signature_body_mismatch` on difference) and workspace id (`signature_workspace_mismatch` on difference).
5. `abs(clock - issued_at) <= 300 seconds` is required, or the request fails `signature_expired`.
6. Only then is `ssh-keygen` invoked with an argument vector and no shell. The `-I` principal is the envelope's human actor id passed as one argument:

```python
subprocess.run(
    ["ssh-keygen", "-Y", "verify", "-n", "assay", "-f", allowed_signers_path,
     "-I", envelope.request.actor.id, "-s", signature_tmp_path],
    input=signing_bytes, shell=False, capture_output=True, check=False,
)
```

A non-zero exit fails `signature_invalid`. Inside the command transaction the precondition requires no row for `(workspace_id, nonce)`, and the resulting event payload records the signed-request metadata while a unique nonce projection is inserted. Reuse returns `signature_nonce_reused` and appends nothing, including under races. The envelope actor is the event actor.

Events record actor identity `signed` and public-key fingerprint/signature text in payload metadata; signature is bounded and redacted from logs. Without a required signature, identity is `asserted`.

## 6. Escalation state machine

```python
GateKind = Literal["human", "policy", "binding", "open-rubric"]
LeakKind = Literal["mismatch", "duplicate", "missing"]

class Escalation(BaseModel):
    id: Ulid
    kind: GateKind | LeakKind | Literal["infrastructure"]
    verdict_id: Ulid | None                              # null only for infrastructure
    criterion_id: str | None                             # null only for infrastructure
    state: Literal["open", "resolved", "expired", "cancelled"]
    deadline: UtcTimestamp | None                        # persisted; non-null iff kind is a GateKind
    deadline_default: Literal["reject", "hold"] | None   # non-null iff kind is a GateKind
    reopens: Ulid | None                                 # set only on a hold reopening
```

A verdict batch opens one row for every applicable gate, in fixed kind order human, policy, binding, open-rubric, and by criterion id within a kind. Each row has `id`, `kind`, `verdict_id`, `criterion_id`, `state=open`, `deadline = verdict.effective_at + <criterion deadline duration>`, and `deadline_default` copied from the criterion contract. `deadline_default` is `reject` or `hold`; binding allows only those two, and there is no accept default.

Only the four gate kinds reissue through §10. Mismatch, duplicate, and missing rows (§9) and infrastructure rows (§11) store `deadline=null` and `deadline_default=null`, are never swept, and stay out of the §10 re-derive. Resolving one of them records accept or reject on that escalation alone. The current verdict and scorecard facts stay in place.

States and legal transitions:

| From | Trigger | To | Atomic side effects |
|---|---|---|---|
| none | verdict batch with applicable gates | open | one gate row per applicable gate, in the order above |
| none | readback leak (§9) | open | leak row with null deadline; no reissue |
| none | `assessment.max_retries` reached (§11) | open | `assessment.failed` + `escalation.opened(kind=infrastructure)`, null deadline, no verdict |
| open gate | human accept/reject | resolved | resolution of that gate, any kind including binding + reissued verdict at command clock |
| open gate | deadline, stored default reject | expired | assay resolution + rejected reissue (§7) |
| open gate | deadline, stored default hold | expired | assay resolution + one new open gate row + escalated reissue (§7) |
| open leak | human accept/reject | resolved | resolution only; verdict and scorecard facts unchanged |
| open infrastructure | human accept/reject | resolved | resolution only; no verdict |
| open infrastructure | later successful assess | resolved | normal verdict batch + resolution of that infrastructure row |
| open, any kind | task cancelled | cancelled | no default/reissue (§8) |

Resolved/expired/cancelled are terminal. A hold reopening has a new id, the same kind, criterion and `deadline_default`, `verdict_id` set to the escalated reissue, `reopens` set to the old id, and the deadline from §7. Binding escalation options are accept/reject. Resolution validates option, requires reason, and consumes stored criterion results only.

An audit review appends one attributed review event with `signed` or `asserted` identity (§5). Disagreement leaves the verdict and its criterion results unchanged and is countable against the checker by LLD-09.

## 7. Eligible sweeps

Sweep before operation only when all are true:

- operation class is eligible read/write, not export/verify/backup;
- effective actor is human or orchestrator;
- `workspace.mode` is persistent; an ephemeral workspace never sweeps.

Worker, actorless, MCP-worker, and passive operations never sweep. The sweep captures one clock `now` and uses it for every comparison: gate rows with `state=open` and persisted `Escalation.deadline <= now`, and expectations with `state=pending` and persisted `ReadbackExpectation.due_at <= now`. Leak and infrastructure rows have a null deadline and are never selected. Selected rows are ordered by stored instant, then id. A record-signal command excludes the expectation it names (§9); other due rows still sweep.

If the active signer is locked, the sweep still selects eligible rows, appends nothing, and returns warning `signer_locked`. The operation continues, and a later eligible operation with an unlocked signer selects the same rows and applies each default once.

For each selected row, compare-and-append on the still-open or still-pending precondition; lost races return existing state. Process all eligible rows; one conflict does not abort others. Defaults apply the row's stored `deadline_default` and never re-read the criterion:

- `reject`: the row moves `open → expired`, with assay resolution and a rejected reissue.
- `hold`: the old row moves `open → expired`, with assay resolution and an escalated reissue, and one new row opens with the same kind, `criterion_id`, and `deadline_default`, `reopens` set to the old id, and `deadline = now + <criterion's original deadline duration>`.
- A pending expectation that is due gets the §9 sweep row.

`effective_at` for a deadline-default resolution, its reissued verdict, and the missing batch is the row's stored instant (`deadline` or `due_at`). Append `at` is `now`. A human gate resolution outside the sweep reissues at the command clock. Return sweep warnings in the operation result.

## 8. Task cancellation

`CancelTaskRequest(task_id, reason, signature)` precondition is task open. Inside one transaction, with every row precondition evaluated in that transaction, append:

1. `task.cancelled`;
2. `escalation.cancelled` for each escalation of any kind still `open`, ordered by id (`open → cancelled`);
3. `readback.closed(reason=task_cancelled, signal_id=null)` for each expectation still `pending`, ordered by verdict id (`pending → cancelled`);
4. `outcome.withdrawn` for each outcome still submitted or unassessed, ordered by submission id.

Rows that lost the race, such as an escalation already resolved or expired, or an expectation already closed by a signal or by the missing sweep, are omitted, and no second closure is emitted. If the task is no longer open, cancellation appends nothing and returns the existing result when the stored reason matches; a different reason is a state conflict. Cancellation appends no `readback.mismatch`, `readback.duplicate`, `readback.missing`, or leak escalation, and no verdict or reissue; no scorecard fact changes. Future submit/assess is usage error `task_cancelled`.

## 9. Binding and readback contracts

Hosts receive a verdict but Assay never executes. Adapter conformance requires an execution callback spy proving no call before accepted.

After accepted binding record verdict, projection creates one readback expectation:

```python
class ReadbackExpectation(BaseModel):
    verdict_id: Ulid
    task_id: str
    outcome_id: str
    due_at: UtcTimestamp
    state: Literal["pending","committed","not_executed","cancelled","leaked"]
    first_signal_id: Ulid | None
    closed_reason: Literal["committed","mismatch","duplicate","not_executed","missing","task_cancelled"] | None
    closed_signal_id: Ulid | None
    closed_at: UtcTimestamp | None
```

`due_at = verdict.effective_at + expected_within`, where `expected_within` is the binding criterion's existing duration. `due_at` is persisted and compared with the sweep's single captured clock (§7). The projection's state and closure fields come from the latest `readback.closed` for the verdict. When a later `readback.closed` exists, such as a duplicate after `committed` or `not_executed`, that later event is the projection's closure reason, signal id, time, and state. Pending requires all closure fields null. Every non-pending state has a closure reason/time; `closed_signal_id` is required for `committed`, `mismatch`, `duplicate`, and `not_executed`, and null for `missing`/`task_cancelled`. `closed_at` is the closure event's `effective_at`: the stored `due_at` for missing, and the command clock for caller signal batches and cancellation. `first_signal_id` is set by the first committed or not-executed signal and never changes.

The signal effective time is `signal.recorded.effective_at`. For a committed signal it is the committed evidence timestamp already carried on the LLD-05 readback manifest; no manifest field is added. For `not_executed` it is the command clock. Other events in a caller signal batch carry the command clock. Every caller signal batch keeps the calling human or orchestrator actor and that call's identity (§3).

Every `escalation.opened(kind=mismatch|duplicate|missing)` stores `verdict_id` as the binding verdict, `criterion_id` as the binding criterion, and `deadline=null`, `deadline_default=null`. These rows are never swept and stay out of the §10 re-derive. Resolving one records accept or reject on that escalation alone; the current verdict and scorecard facts stay in place.

Committed signal processing:

1. Actor must be human/orchestrator; verdict accepted and binding. The pre-call sweep (§7) excludes the expectation named by this signal command, so this command selects the signal row before the missing sweep considers that expectation; other due rows still sweep. A cancelled expectation is rejected before signal allocation or resolver/CEL work. A `not_executed` request likewise requires `pending` before allocating its signal id.
2. Allocate `signal_id`, then call LLD-05 `resolve_readback` once against the recorded `ReadbackSourceDecl` map. Dependency fault appends nothing; a returned manifest is immutable input to all remaining steps.
3. Bind CEL `proposal` to the accepted outcome's recorded snapshot/extracted values and `committed` only to `ReadbackResolveResult.extracted`, which is reconstructible from the manifest. Validate and execute `dod.compilation.readback` through LLD-02's portable artifact and direct-root activation; never re-fetch, source-only execute, or silently recompile. Record its artifact digest in mismatch diagnostics.
4. Evaluate the assertion once even when the timestamp is early or the expectation is already non-pending. After a valid portable artifact starts evaluation, evaluation failure, a non-bool result, and unusable evidence/content are captured as diagnostics and never raised. Derive diagnostic flags/result without appending.
5. Choose at most one mismatch reason for this signal: `early` when the manifest's committed evidence timestamp is before `verdict.effective_at`; otherwise `evaluation_error` when step 4 captured any diagnostic; otherwise `assertion_false` when evaluation is false; otherwise no mismatch. The chosen reason is applied in the same transaction as the signal batch. The mismatch diagnostics retain the early flag, assertion status/reason, observed/expected values, manifest hash, and all evidence failure codes.
6. Select exactly one row from the transition table below using the expectation state at the compare-and-append precondition. If the expectation is already leaked by missing, the late-after-missing row applies. Allocate escalation ids before building the batch. Return `SignalResult.readback_manifest` equal to the event manifest and `escalations` in event order.

A `not_executed` `signal.recorded` records the policy context the assessment already resolved for the verdict, copied and not re-resolved. It closes with `readback.closed(reason=not_executed, signal_id)` set to its signal id and appends no leak event or escalation.

| Input/pre-state | Atomic event batch, exact order | Expectation transition | Returned escalation order |
|---|---|---|---|
| committed, pending, assertion pass | `signal.recorded`; `readback.closed(reason=committed, signal_id)` | `pending → committed` | empty |
| committed, pending, mismatch | `signal.recorded`; `readback.mismatch`; `escalation.opened(mismatch)`; `readback.closed(reason=mismatch, signal_id)` | `pending → leaked` | mismatch |
| committed, committed/not_executed, assertion pass | `signal.recorded`; `readback.duplicate`; `escalation.opened(duplicate)`; `readback.closed(reason=duplicate, signal_id)` | prior state `→ leaked` | duplicate |
| committed, committed/not_executed, mismatch | `signal.recorded`; `readback.duplicate`; `escalation.opened(duplicate)`; `readback.mismatch`; `escalation.opened(mismatch)`; `readback.closed(reason=mismatch, signal_id)` | prior state `→ leaked` | duplicate, mismatch |
| committed, already leaked with `first_signal_id` | same duplicate/mismatch leak events as applicable, but no `readback.closed` | state unchanged | duplicate, then mismatch when present |
| committed, leaked by missing with null `first_signal_id` | `signal.recorded`; optional `readback.mismatch`; optional `escalation.opened(mismatch)`; no duplicate/closure | state unchanged; set first signal id | empty or mismatch |
| committed, cancelled | no events; `StateConflict(readback_cancelled)` | unchanged | n/a |
| not_executed, pending | `signal.recorded` with null manifest; `readback.closed(reason=not_executed, signal_id)` | `pending → not_executed` | empty |
| not_executed, non-pending | no events; `StateConflict(readback_already_closed)` | unchanged | n/a |
| sweep, pending and due, not named by the current signal command | `readback.missing`; `escalation.opened(missing)`; `readback.closed(reason=missing, signal_id=null)`, actor `assay`, `effective_at=due_at` | `pending → leaked` | not returned by signal API |
| task cancellation, pending | cancellation batch in §8 with `readback.closed(reason=task_cancelled, signal_id=null)` | `pending → cancelled` | n/a |

The closing event is the sole reducer authority for expectation state. Mismatch and duplicate events record leaks but do not mutate the expectation independently. Consequently a pending mismatch is closed as leaked in the same transaction and can never later satisfy the pending-only missing sweep. A duplicate requires a non-null earlier `first_signal_id`; it transitions an earlier successful/not-executed expectation to leaked or adds facts to an already leaked expectation without a second terminal transition. A first late signal after missing is not mislabeled duplicate. `readback.mismatch` is unique by `signal_id`; precedence is exactly `early > evaluation_error > assertion_false`. Duplicate+mismatch creates two distinct escalations and returns them in duplicate-then-mismatch order. No readback event changes the original verdict.

## 10. Deadline/reissue decision rules

Only the gate kinds human, policy, binding, and open-rubric reissue. A human accept or reject resolves that gate row, for any of the four kinds including binding. Re-derive from stored criterion results and the current gate rows; a hold-expired row is replaced by the row that reopens it:

- any automated gating fail → rejected;
- any gate human-rejected or default-rejected → rejected;
- any gate still open → escalated;
- accepted only when every gate of those four kinds is human-accepted and no automated gating fail remains.

Mismatch, duplicate, missing, and infrastructure escalations are never re-derive inputs and never trigger a reissue.

Reissue uses same DoD/context/assessment criterion data, new signature/chain position/issued time, and `supersedes`. Its `effective_at` is the command clock for a human resolution and the stored `deadline` for a deadline default (§7). A deadline-default rejection is tagged in assessment/resolution so LLD-09 excludes it from agent rates by default.

## 11. Errors, observability, security

Error classes:

- **Usage error** (authorization, signature, state, configuration, ephemeral criterion): appends nothing and is not retried.
- **Outcome fault**: a completed assessment with stored criterion results; it follows the §6/§10 gate rules.
- **Dependency fault**: appends nothing, issues no verdict or scorecard fact, and stays retryable. One assess call retries a dependency fault up to the existing `assessment.max_retries` leaf, and each failed attempt appends nothing. When `assessment.max_retries` is reached, one batch appends `assessment.failed` and `escalation.opened(kind=infrastructure)` with a null deadline and no verdict. A later successful assess appends the normal verdict batch and, in that batch, resolves the open infrastructure escalation.

Signature usage failures, each of which appends nothing: `signature_missing`, `signature_malformed`, `signature_expired`, `signature_body_mismatch`, `signature_workspace_mismatch`, `signature_namespace_mismatch`, `signature_invalid`, and `signature_nonce_reused`. A signature file that is not exactly one UTF-8 JSON `SignedRequestEnvelope` is rejected as `signature_malformed` before any signature text is stored on an event.

An audit review appends one attributed review event with `signed` or `asserted` identity. Disagreement leaves the verdict and its criterion results unchanged and is countable against the checker by LLD-09.

Readback resolver dependency errors are assessment-like runtime failures for signal intake and do not close expectation. Portable-artifact corruption/unsupported compatibility/recompile mismatch is an integrity or configuration runtime failure under LLD-02 and likewise appends nothing; `evaluation_error` mismatch applies only after a valid artifact begins evaluation. Malformed committed content is a readback mismatch leak because it is host-supplied effect evidence.

Logs: operation, actor kind/id hash/identity, role decision, signature required/valid/fingerprint, tier/warning categories, escalation transition/deadline/default, sweep count/conflicts/`signer_locked`, retry count, readback state/leak reason. Never log canonical request body, evidence, allowed-signers contents, signatures, or reasons containing sensitive text.

## 12. Tests and sequence

Fixtures: `role_matrix.json`, `ssh_requests/{task_register,task_cancel,resolve,audit_review,expired,replay,wrong_body,wrong_workspace,wrong_namespace,missing,malformed,null_fields}.json`, `escalation_transitions.json`, `sweep_races.json`, `readback/{match,mismatch,early,duplicate,duplicate_mismatch,missing,late_after_missing,not_executed,cancelled,closed_replay}`. Every SSH golden carries semantic-body JCS hex including the final LF and its hash, signed-request JCS hex including the final LF, nonce/workspace, armored signature, signer public key and independent `ssh-keygen -Y verify` result.

The existing fixtures carry the new cases in this suite:

- `role_matrix.json`: tier probe order. It covers `trust.tier` persisted as `co-located` or `separated`, the five categories probed in fixed order with writable and unreadable mixes, the submit result carrying `trust.tier` and `SubmitResult.trust_warnings`, the assessment-record copy of both, `off` refusing worker cancel/assess/resolve, and ephemeral rejection of human and binding criteria.
- `escalation_transitions.json`: gate open order and row fields; hold reopen (stored default, same kind/criterion/default, `reopens`, `deadline = now + original duration`); leak and infrastructure resolution on the escalation alone; dependency retry up to `assessment.max_retries`, then `assessment.failed` + infrastructure escalation, then a later successful assess resolving it.
- `sweep_races.json`: cancellation versus missing in both commit orders; an accepted binding verdict plus a leak resolution and a deadline sweep; `signer_locked` followed by a later eligible read applying each default once; a hold-reopen race.
- `readback/early`: early timestamp source from the manifest's committed evidence timestamp, including early combined with a captured evaluation diagnostic or a non-bool result. `readback/late_after_missing` includes the named expectation being selected before the pre-call sweep.

Tests: every role/operation pair; constructor/per-call actor; signed request replay/window/body binding with null fields hashed; every signature usage failure appends nothing; `identity.require_signature` outside the four commands is a configuration usage error; ssh-keygen argument vector and single `-I` argument; tier initialization persists `trust.tier`; the submit result and the assessment record both carry the tier and warnings; separated permission probe order, one warning per category, and non-mutating checks only; resolution/sweep race including an accepted verdict plus a leak resolution and a deadline sweep; hold reopen; locked-signer sweep appends nothing and later applies each default once; one captured clock for `deadline` and `due_at`; worker/actorless/ephemeral no sweep; cancellation batch order, lost-race omission, and rollback; cancellation versus missing; leak and infrastructure escalations never reissue; dependency retry and infrastructure escalation resolved by a later assess; adapter withholding spy; every exact readback batch and reducer transition; portable readback artifact/activation and fail-closed compatibility; manifest replay reproduces exact committed assertion bindings; altered manifest hash/extracted value fails; precedence vectors for early+evaluation error, early+false, and evaluation error+false; uniqueness race proves one mismatch per signal; duplicate+mismatch returns two escalations in fixed order; mismatch closure cannot later emit missing; every closure reason/signal-id invariant; replay reconstructs the same final expectation from each event batch; no readback transition invents an `OutcomeSignal` kind; frozen-clock effective time.

Implementation sequence: authorization → trust diagnostics → SSH verification → escalation open/resolve → sweep → cancellation → readback.

## 13. Acceptance checklist

- [ ] Fresh-context review verifies role and state matrices.
- [ ] Signed requests bind command/body/workspace/actor, enforce the inclusive ±300-second window, and atomically reject nonce replay.
- [ ] Only eligible actors/operations sweep.
- [ ] Binding execution is withheld until accepted.
- [ ] Missing/duplicate/different/early readbacks leak; not-executed/cancel do not.
- [ ] Every expectation transition has one exact `readback.closed` event, signal-id rule and replay-equivalent atomic batch; duplicate+mismatch returns two ordered escalations.
- [ ] Cancellation leaves verdicts/facts unchanged.
- [ ] Acceptance metadata is completed before R1-25.

## 14. Resolved owner decision

Workspace binding, the ±5-minute timestamp and one-use ULID nonce are resolved by AD v0.12 TD-42. TD-43 resolves readback-only committed state and direct readback-event metric attribution. TD-44 resolves recorded readback manifests, event-complete closure, ordered multi-escalation results, and single-mismatch precedence. This does not constitute packet acceptance.
