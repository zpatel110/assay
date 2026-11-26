# LLD-04 — Store, Projections, and Transactions

> **Status:** Accepted
> **Packet:** LLD-04
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-04 review r1 and r2, grok-4.7-xhigh, 2026-11-15 (r1 findings applied; r2 findings applied after the second review; no third review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§6.2, 6.4, 6.5, 6.9, 7.1, 7.9, 7.10, 7.11; TD-09, TD-15–TD-18, TD-23, TD-31, TD-38, TD-42–TD-44; SA FR-F2, NFR-1, NFR-2, NFR-6, NFR-9, NFR-11, NFR-12. Consumers: R1-14, R1-16–R1-17, R1-21–R1-23, R1-27–R1-28, R1-38–R1-45, R1-47–R1-53, R1-55–R1-56; R2-01, R2-09; R3-07.

Depends on LLD-01 `StateStore`, LLD-02 models, and LLD-03 event bytes. This packet is the only owner of SQLite DDL, append transactions, reducers, rebuild, and backup.

## 2. Scope and non-goals

In scope: database layout, migrations, transaction/concurrency boundaries, append and compare-and-append, projection reducers/upcasters, rebuild, and backup.

Non-goals: gate I/O, signature algorithm, query metric formulas, or bundle format. Gates and provider calls never execute under a database transaction.

## 3. SQLite connection contract

Every connection applies and verifies:

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = <StoreOpenRequest.busy_timeout_ms>;
PRAGMA temp_store = MEMORY;
```

Paths are resolved before connect; URI filenames and shared in-memory mode are test-only. Reads use ordinary deferred transactions when a consistent multi-query view is needed. Every append uses `BEGIN IMMEDIATE`; one process/thread owns a connection at a time (`check_same_thread=True`). The store opens one short-lived connection per facade operation.

## 4. Migration-001 DDL

```sql
CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY CHECK(version > 0),
  name TEXT NOT NULL UNIQUE,
  sha256 TEXT NOT NULL CHECK(length(sha256)=64),
  applied_at TEXT NOT NULL
) STRICT;

CREATE TABLE events (
  seq INTEGER PRIMARY KEY CHECK(seq > 0),
  event_id TEXT NOT NULL UNIQUE,
  schema_id TEXT NOT NULL,
  type TEXT NOT NULL,
  type_version INTEGER NOT NULL CHECK(type_version > 0),
  at TEXT NOT NULL,
  effective_at TEXT NOT NULL,
  actor_kind TEXT NOT NULL CHECK(actor_kind IN ('human','orchestrator','worker','assay')),
  actor_id TEXT NOT NULL,
  actor_identity TEXT NOT NULL CHECK(actor_identity IN ('asserted','signed')),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
  sealed_json TEXT CHECK(sealed_json IS NULL OR json_valid(sealed_json)),
  prev_hash TEXT NOT NULL CHECK(length(prev_hash)=64),
  hash TEXT NOT NULL UNIQUE CHECK(length(hash)=64)
) STRICT;
CREATE INDEX events_type_seq_idx ON events(type, seq);
CREATE INDEX events_effective_seq_idx ON events(effective_at, seq);

CREATE TABLE tasks (
  task_id TEXT PRIMARY KEY,
  task_json TEXT NOT NULL CHECK(json_valid(task_json)),
  task_type TEXT NOT NULL,
  work_type TEXT NOT NULL CHECK(work_type IN ('delivery','discovery')),
  assigned_to TEXT,
  current_dod_version INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('open','cancelled')),
  registered_at TEXT NOT NULL,
  updated_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;
CREATE INDEX tasks_type_work_idx ON tasks(task_type, work_type, state);

CREATE TABLE dod_versions (
  task_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  body_json TEXT NOT NULL CHECK(json_valid(body_json)),
  body_hash TEXT NOT NULL CHECK(length(body_hash)=64),
  standard_hash TEXT NOT NULL CHECK(length(standard_hash)=64),
  standard_ref TEXT,
  standard_version TEXT,
  author_json TEXT NOT NULL CHECK(json_valid(author_json)),
  reason TEXT NOT NULL,
  recorded_at TEXT NOT NULL,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  PRIMARY KEY(task_id, version)
) STRICT;
CREATE INDEX dod_standard_idx ON dod_versions(standard_hash, task_id, version);

CREATE TABLE standards (
  standard_ref TEXT NOT NULL,
  standard_version TEXT NOT NULL,
  standard_hash TEXT NOT NULL CHECK(length(standard_hash)=64),
  body_json TEXT NOT NULL CHECK(json_valid(body_json)),
  body_hash TEXT NOT NULL CHECK(length(body_hash)=64),
  first_event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  PRIMARY KEY(standard_ref, standard_version)
) STRICT;
CREATE INDEX standards_hash_idx ON standards(standard_hash, first_event_seq);

CREATE TABLE outcomes (
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  outcome_json TEXT NOT NULL CHECK(json_valid(outcome_json)),
  manifest_hash TEXT NOT NULL CHECK(length(manifest_hash)=64),
  submission_request_hash TEXT NOT NULL CHECK(length(submission_request_hash)=64),
  submission_dod_version INTEGER NOT NULL,
  worker_agent_id TEXT NOT NULL,
  attempt INTEGER NOT NULL CHECK(attempt > 0),
  state TEXT NOT NULL CHECK(state IN ('submitted','assessed','withdrawn')),
  submitted_at TEXT NOT NULL,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq),
  PRIMARY KEY(task_id, outcome_id),
  FOREIGN KEY(task_id) REFERENCES tasks(task_id)
) STRICT;
CREATE INDEX outcomes_assessable_idx ON outcomes(task_id, state, submitted_at);

CREATE TABLE evidence_items (
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  name TEXT NOT NULL,
  item_json TEXT NOT NULL CHECK(json_valid(item_json)),
  sha256 TEXT CHECK(sha256 IS NULL OR length(sha256)=64),
  size_bytes INTEGER CHECK(size_bytes IS NULL OR size_bytes >= 0),
  producer_json TEXT CHECK(producer_json IS NULL OR json_valid(producer_json)),
  fetch_state TEXT NOT NULL CHECK(fetch_state IN ('not_fetched','failed','resolved')),
  source_match TEXT NOT NULL CHECK(source_match IN ('declared','mismatch','undeclared')),
  fetch_error_json TEXT CHECK(fetch_error_json IS NULL OR json_valid(fetch_error_json)),
  extract_error_json TEXT CHECK(extract_error_json IS NULL OR json_valid(extract_error_json)),
  mutable INTEGER NOT NULL CHECK(mutable IN (0,1)),
  CHECK(
    (fetch_state='resolved' AND sha256 IS NOT NULL AND size_bytes IS NOT NULL
      AND producer_json IS NOT NULL AND fetch_error_json IS NULL AND extract_error_json IS NULL) OR
    (fetch_state='failed' AND fetch_error_json IS NOT NULL AND extract_error_json IS NULL
      AND sha256 IS NULL) OR
    (fetch_state='failed' AND fetch_error_json IS NULL AND extract_error_json IS NOT NULL
      AND sha256 IS NOT NULL AND size_bytes IS NOT NULL AND producer_json IS NOT NULL) OR
    (fetch_state='not_fetched' AND sha256 IS NULL AND size_bytes IS NULL
      AND producer_json IS NULL AND fetch_error_json IS NULL AND extract_error_json IS NULL)
  ),
  CHECK(source_match!='mismatch' OR fetch_state='not_fetched'),
  PRIMARY KEY(task_id, outcome_id, name),
  FOREIGN KEY(task_id, outcome_id) REFERENCES outcomes(task_id, outcome_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE verdicts (
  verdict_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  dod_version INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('record','reassessment')),
  decision TEXT NOT NULL CHECK(decision IN ('accepted','rejected','escalated')),
  origin TEXT NOT NULL CHECK(origin IN ('local','imported')),
  verdict_json TEXT NOT NULL CHECK(json_valid(verdict_json)),
  supersedes TEXT,
  superseded_by TEXT,
  reassessment_of TEXT,
  effective_at TEXT NOT NULL,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;
CREATE UNIQUE INDEX one_record_verdict_idx
  ON verdicts(task_id, outcome_id) WHERE kind='record' AND superseded_by IS NULL;
CREATE UNIQUE INDEX one_reassessment_idx
  ON verdicts(task_id, outcome_id, dod_version)
  WHERE kind='reassessment';
CREATE INDEX verdicts_subject_idx ON verdicts(task_id, outcome_id, effective_at);

CREATE TABLE imported_subjects (
  verdict_id TEXT PRIMARY KEY REFERENCES verdicts(verdict_id),
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  subject_json TEXT NOT NULL CHECK(json_valid(subject_json)),
  signed_attempt INTEGER NOT NULL CHECK(signed_attempt > 0),
  effective_attempt INTEGER NOT NULL CHECK(effective_attempt > 0),
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  UNIQUE(task_id, outcome_id)
) STRICT;
CREATE INDEX imported_subject_task_idx ON imported_subjects(task_id, effective_attempt);

CREATE TABLE escalations (
  escalation_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  verdict_id TEXT,
  criterion_id TEXT,
  trigger TEXT,
  escalation_json TEXT NOT NULL CHECK(json_valid(escalation_json)),
  state TEXT NOT NULL CHECK(state IN ('open','resolved','expired','cancelled')),
  deadline TEXT NOT NULL,
  reopens TEXT,
  opened_seq INTEGER NOT NULL REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;
CREATE INDEX escalations_pending_idx ON escalations(state, deadline);
CREATE UNIQUE INDEX one_open_trigger_escalation_idx
  ON escalations(task_id, outcome_id, trigger)
  WHERE state='open' AND trigger IS NOT NULL;

CREATE TABLE scorecard_facts (
  verdict_id TEXT PRIMARY KEY REFERENCES verdicts(verdict_id),
  agent_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  task_type TEXT NOT NULL,
  work_type TEXT NOT NULL,
  standard_hash TEXT NOT NULL,
  effective_at TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('local','imported')),
  fact_json TEXT NOT NULL CHECK(json_valid(fact_json)),
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;
CREATE INDEX scorecard_window_idx
  ON scorecard_facts(task_type, work_type, agent_id, effective_at, event_seq);
CREATE INDEX scorecard_standard_idx ON scorecard_facts(standard_hash, effective_at);

CREATE TABLE keys (
  key_id TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  backend TEXT NOT NULL,
  created_at TEXT NOT NULL,
  retired_at TEXT,
  created_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  retired_seq INTEGER REFERENCES events(seq)
) STRICT;

CREATE TABLE outcome_signals (
  signal_id TEXT PRIMARY KEY,
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  kind TEXT NOT NULL,
  signal_json TEXT NOT NULL CHECK(json_valid(signal_json)),
  at TEXT NOT NULL,
  withdraws TEXT,
  withdrawn_by TEXT,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;
CREATE INDEX signals_verdict_at_idx ON outcome_signals(verdict_id, at);

CREATE TABLE readback_evidence_manifests (
  signal_id TEXT PRIMARY KEY REFERENCES outcome_signals(signal_id),
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  manifest_hash TEXT NOT NULL CHECK(length(manifest_hash)=64),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)),
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;
CREATE INDEX readback_manifest_verdict_idx
  ON readback_evidence_manifests(verdict_id, event_seq);

CREATE TABLE readback_mismatches (
  signal_id TEXT PRIMARY KEY REFERENCES readback_evidence_manifests(signal_id),
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  reason TEXT NOT NULL CHECK(reason IN ('early','evaluation_error','assertion_false')),
  diagnostics_json TEXT NOT NULL CHECK(json_valid(diagnostics_json)),
  escalation_id TEXT NOT NULL UNIQUE,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;

CREATE TABLE readback_duplicates (
  signal_id TEXT PRIMARY KEY REFERENCES readback_evidence_manifests(signal_id),
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  first_signal_id TEXT NOT NULL REFERENCES outcome_signals(signal_id),
  escalation_id TEXT NOT NULL UNIQUE,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;

CREATE TABLE readback_missing (
  verdict_id TEXT PRIMARY KEY REFERENCES verdicts(verdict_id),
  due_at TEXT NOT NULL,
  escalation_id TEXT NOT NULL UNIQUE,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;

CREATE TABLE audit_reviews (
  audit_id TEXT PRIMARY KEY,
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  review_json TEXT NOT NULL CHECK(json_valid(review_json)),
  state TEXT NOT NULL CHECK(state IN ('pending','resolved')),
  requested_at TEXT NOT NULL,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;
CREATE INDEX audit_pending_idx ON audit_reviews(state, requested_at);

CREATE TABLE followups (
  followup_id TEXT PRIMARY KEY,
  verdict_id TEXT NOT NULL REFERENCES verdicts(verdict_id),
  followup_json TEXT NOT NULL CHECK(json_valid(followup_json)),
  acked_task_id TEXT,
  event_seq INTEGER NOT NULL REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;

CREATE TABLE calibration_examples (
  example_id TEXT PRIMARY KEY,
  rubric_id TEXT NOT NULL,
  example_json TEXT NOT NULL CHECK(json_valid(example_json)),
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;

CREATE TABLE calibration_runs (
  run_id TEXT PRIMARY KEY,
  rubric_id TEXT NOT NULL,
  run_json TEXT NOT NULL CHECK(json_valid(run_json)),
  state TEXT NOT NULL CHECK(state IN ('started','completed','failed')),
  started_at TEXT NOT NULL,
  completed_at TEXT,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;
CREATE INDEX calibration_runs_rubric_idx ON calibration_runs(rubric_id, started_at);

CREATE TABLE readback_expectations (
  verdict_id TEXT PRIMARY KEY REFERENCES verdicts(verdict_id),
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  due_at TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','committed','not_executed','cancelled','leaked')),
  first_signal_id TEXT,
  closed_reason TEXT CHECK(closed_reason IN ('committed','mismatch','duplicate','not_executed','missing','task_cancelled')),
  closed_signal_id TEXT,
  closed_at TEXT,
  closed_seq INTEGER REFERENCES events(seq),
  opened_seq INTEGER NOT NULL REFERENCES events(seq),
  updated_seq INTEGER NOT NULL REFERENCES events(seq),
  CHECK(
    (state='pending' AND closed_reason IS NULL AND closed_signal_id IS NULL AND closed_at IS NULL AND closed_seq IS NULL)
    OR
    (state<>'pending' AND closed_reason IS NOT NULL AND closed_at IS NOT NULL AND closed_seq IS NOT NULL
      AND (
        (state='committed' AND closed_reason='committed')
        OR (state='not_executed' AND closed_reason='not_executed')
        OR (state='cancelled' AND closed_reason='task_cancelled')
        OR (state='leaked' AND closed_reason IN ('mismatch','duplicate','missing'))
      )
      AND (
        (closed_reason IN ('committed','mismatch','duplicate','not_executed') AND closed_signal_id IS NOT NULL)
        OR
        (closed_reason IN ('missing','task_cancelled') AND closed_signal_id IS NULL)
      )
    )
  ),
  FOREIGN KEY(first_signal_id) REFERENCES outcome_signals(signal_id),
  FOREIGN KEY(closed_signal_id) REFERENCES outcome_signals(signal_id)
) STRICT;
CREATE INDEX readback_due_idx ON readback_expectations(state, due_at);

CREATE TABLE assessment_failure_counters (
  task_id TEXT NOT NULL,
  outcome_id TEXT NOT NULL,
  consecutive_count INTEGER NOT NULL CHECK(consecutive_count >= 0),
  last_failed_seq INTEGER REFERENCES events(seq),
  reset_seq INTEGER REFERENCES events(seq),
  PRIMARY KEY(task_id, outcome_id),
  FOREIGN KEY(task_id, outcome_id) REFERENCES outcomes(task_id, outcome_id)
) STRICT;

CREATE TABLE workspace_metadata (
  singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
  mode TEXT NOT NULL CHECK(mode IN ('persistent','ephemeral')),
  trust_tier TEXT NOT NULL CHECK(trust_tier IN ('co-located','separated')),
  metadata_json TEXT NOT NULL CHECK(json_valid(metadata_json)),
  opened_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq)
) STRICT;

CREATE TABLE signed_request_nonces (
  workspace_id TEXT NOT NULL CHECK(length(workspace_id)=64),
  nonce TEXT NOT NULL,
  command TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),
  PRIMARY KEY(workspace_id, nonce)
) STRICT;
```

Projection JSON is compact deterministic model JSON, not necessarily JCS. No projection is a source of truth. Explicit event sequence assignment and the hash chain prevent sequence reuse during normal writes; chain verification detects deletion or reuse.

`workspace_metadata` is reduced from `workspace.opened@1` in both modes; it is never synthesized from mutable config during rebuild. The reducer accepts exactly the LLD-03 §4.1 `WorkspaceOpenedV1` forms: in persistent mode all eight CI fields (`repository`, `workflow_ref`, `workflow_sha`, `run_id`, `run_attempt`, `base_ref`, `base_commit`, `event_name`) are present as JSON `null`, and in ephemeral mode all eight are non-null. It does not require persistent payloads to omit those members and does not strip nulls; `metadata_json` is the compact alias-mode dump of the complete payload, including the eight null members, so rebuild reproduces it byte-identically. Partial CI metadata is already `event_invalid` under LLD-03 and never reaches the reducer.

`one_record_verdict_idx` admits a legal re-issue only because the `verdicts` reducer marks the superseded verdict before inserting its replacement (§6); `scorecard_facts` keeps one row per current record verdict because the `scorecards` reducer replaces the prior fact (§6). `outcomes.submission_request_hash` is the TD-18 idempotency key (§7), copied from `OutcomeSubmittedV1.submission_request_hash`. `standards.body_hash` is `StandardRecordedV1.body_hash`, the LLD-02 `ASSAY-TEMPLATE-BODY-V1` template body hash that keys template immutability for one `(standard_ref, standard_version)`; it is not `standard_hash` (`DefinitionOfDone.standard.hash`, the expanded-criteria hash). The `standards` row identity is `(standard_ref, standard_version)`. `standard_hash` is not unique: two template versions whose expanded criteria are equal each keep their own row under the same `standard_hash`, so a query by `standard_hash` may return more than one row. A hand-written standard with null ref/version has no `standards` row. `readback_expectations` rows are opened by the `verdicts` reducer and closed only by `readback.closed@1` (§6). `outcomes.state` and `assessment_failure_counters` follow the §6 verdict, withdrawal, and failure rules.

`dod_versions.body_json` contains the exact persisted DoD including `DodCompilation`; registration and rebuild verify every portable CEL artifact and the domain-separated aggregate digest and never compile source. `evidence_items` deliberately permits null hashes only for the exact failed/unfetched states defined by LLD-02; a mismatched declaration cannot have been fetched. A committed `signal.recorded@1` inserts the signal and exact readback manifest in one reducer transaction and recomputes its JCS hash; committed or not-executed `signal.recorded@1` sets `first_signal_id` only when that field is null without changing expectation state. `readback.mismatch|duplicate|missing` insert their immutable leak rows but never mutate expectations. Only `readback.closed@1` transitions expectation state and writes closure fields.

The reducer implements LLD-08's matrix, not a generic pending-only terminal rule:

| Pre-state | Closure reason | Required contiguous earlier companions in the same append | Transition |
|---|---|---|---|
| `pending` | `committed` | matching committed `signal.recorded`, no leak/escalation | `pending → committed` |
| `pending` | `mismatch` | matching committed `signal.recorded`, one `readback.mismatch`, its matching `escalation.opened` | `pending → leaked` |
| `committed` or `not_executed` | `duplicate` | matching committed `signal.recorded`, one `readback.duplicate` naming the non-null original `first_signal_id`, its matching escalation; no mismatch | prior state `→ leaked` |
| `committed` or `not_executed` | `mismatch` | matching committed `signal.recorded`, duplicate+escalation followed by mismatch+escalation | prior state `→ leaked` |
| `pending` | `not_executed` | matching `signal.recorded(kind=not_executed)` with null manifest, no leak/escalation | `pending → not_executed` |
| `pending` | `missing` | matching `readback.missing` and its escalation; no signal | `pending → leaked` |
| `pending` | `task_cancelled` | earlier `task.cancelled` for the task in the cancellation append, followed by every `escalation.cancelled` for the task in that append (none when it had no open escalation), in LLD-03 §4.2 order; no `signal.recorded`, `readback.mismatch`, `readback.duplicate`, or `readback.missing`, and no `escalation.opened` carried by such a leak | `pending → cancelled` |

For a committed signal whose pre-state is already `leaked`, `signal.recorded` and the applicable duplicate/mismatch facts and escalations append exactly as LLD-08 specifies, but no `readback.closed` is permitted because state does not transition. A missing-origin leaked row has null `first_signal_id`, so its first late signal is not a duplicate; it may append one mismatch fact/escalation and sets `first_signal_id` without closure. A leaked row with non-null `first_signal_id` may append duplicate and optional mismatch facts/escalations without closure. Cancelled expectations and non-pending `not_executed` reject before event allocation. A missing sweep selects only `state=pending`; every closure to `leaked` occurs in the same append as its leak companions and removes the row from `readback_due_idx`, so no subsequent `readback.missing` can be emitted. The cancellation append is exactly the LLD-03 §4.2 order: `task.cancelled`, then every `escalation.cancelled`, then every cancellation `readback.closed`, then every `outcome.withdrawn`. AD §6.9 closes the task's open escalations and pending readbacks in that one transaction, so an accepted binding outcome with both an open `assessment_failed` escalation and a pending expectation cancels in one batch: its `escalation.cancelled` is a legal earlier companion of the `task_cancelled` closure, and the reducer commits that batch.

Reducers reject a second mismatch for one signal, a second missing event for one verdict, a closure on an already-leaked/cancelled row, a transition not listed above, a reason/signal-id mismatch, a companion in the wrong order, or a closure whose exact companion signal/leak/escalation set is absent from the contiguous sequence. Reducers additionally enforce: local verdicts name an existing local outcome; imported verdicts have an `imported_subjects` row with the same signed subject; an imported subject may name no local task/outcome, and when it names an existing local outcome that outcome has no current record verdict before the import (AD §7.9, §9.2: import and local assessment of one outcome are exclusive and the first commit wins), after which the import is that outcome's current record verdict under `one_record_verdict_idx`; no synthetic local task or outcome row is ever created; every scorecard fact names the current record verdict; assessment-failure counters name local outcomes; and every readback leak escalation id resolves within its completed sequence. These cross-row constraints are append/reducer invariants validated before commit and during rebuild because SQLite cannot express their event-order-dependent form as static foreign keys.

## 5. Migration rules

Migration files are ordered `NNN_name.sql`, immutable after release, and SHA-256 recorded. Startup runs migrations under `BEGIN EXCLUSIVE` before normal operations and refuses a checksum mismatch or database schema newer than code. Migrations may add/rebuild projections but never rewrite `events`. A migration affecting event interpretation adds an upcaster first.

## 6. Reducers and upcasters

```python
# assay/store/upcasters.py
class Upcaster(Protocol):
    event_type: str
    from_version: int
    to_version: int          # always from_version + 1
    def upcast(self, payload: JsonValue) -> JsonValue: ...

def upcast_to_current(event: Event) -> BaseModel: ...   # the single chain entry point

# assay/store/sqlite/_projectors.py (private; never exported)
class Projector(Protocol):
    name: str
    version: int
    def handles(self, event_type: str) -> bool: ...
    def apply(self, tx: "_ProjectionTx", event: Event, payload: BaseModel) -> None: ...
```

`_ProjectionTx` is a private class of `assay.store.sqlite` that wraps the current transaction's connection. It is not a protocol-support type: no public protocol, model, precondition, or build callback receives it or a `sqlite3` object (LLD-01 §6.1). `payload` is the `upcast_to_current(event)` result.

The current registry is exact; `RebuildReport.projector_versions` is this name→version mapping sorted by name:

| Projector | Version | Event families |
|---|---:|---|
| `workspace` | 1 | `workspace.opened` |
| `keys` | 1 | `key.*` |
| `tasks` | 1 | `standard.recorded`, `task.*`, `dod.*` |
| `outcomes` | 1 | `outcome.*` |
| `assessment_failures` | 1 | `assessment.failed` |
| `verdicts` | 1 | `verdict.*` |
| `escalations` | 1 | `escalation.*` |
| `scorecards` | 1 | `scorecard.updated` |
| `audits` | 1 | `audit.*` |
| `signals` | 2 | `signal.*`; v2 persists committed `ReadbackEvidenceManifest` |
| `followups` | 1 | `followup.*` |
| `readback` | 3 | `readback.*`; v3 projects every leak/closure and makes `readback.closed` the only expectation transition |
| `calibration` | 1 | `calibration.*` |
| `signed_requests` | 1 | every payload carrying `signed_request` |

An event may feed its family projector and `signed_requests`; all other family assignments are disjoint. Adding or semantically changing a reducer increments only its projector version and updates the golden mapping; payload versions remain independently governed by LLD-03.

**Upcaster chain.** `upcast_to_current(event)` is the one entry point LLD-03 §§4, 5 and 9 call. Its caller has already completed LLD-03 verification steps 1–5 for the stored bytes, so the stored envelope, stored payload, and stored `type_version` were hashed and the stored-version payload model validated before any upcast. The registry `UPCASTERS` is keyed by `(event_type, from_version)`; import-time construction rejects a duplicate key or a step whose `to_version != from_version + 1`. `CURRENT_VERSIONS[type]` is the highest `type_version` LLD-03 registers for that type. The walk is:

1. If `event.type` has no `CURRENT_VERSIONS` entry, or `(event.type, event.type_version)` is not an LLD-03 registered pair, or `event.type_version > CURRENT_VERSIONS[event.type]`, fail with `unsupported_event_version`.
2. Set `v = event.type_version` and `payload` to a deep copy of the stored payload; the event and its envelope are never mutated.
3. While `v < CURRENT_VERSIONS[event.type]`: look up `UPCASTERS[(event.type, v)]`; a missing step is a gap and fails with `unsupported_event_version`; otherwise `payload = step.upcast(payload)` and `v = step.to_version`.
4. Strictly validate `payload` with the LLD-03 model registered for `(event.type, v)` and require exact alias-mode dump equality; a failure is `event_invalid`. Return the model.

A current-version event walks zero steps. A failure raises `IntegrityFailure("integrity_failure", context={"check": <code>, "seq": event.seq})`, where `<code>` is the LLD-03 located code `unsupported_event_version` or `event_invalid`; an offline verifier records the same code as its `LocatedReportError`. The event type and version are logged (§10), not placed in error context. The same entry point serves every reducer call during append (§7), every rebuild replay (§9), and every ordinary read that interprets a stored payload: key-timeline construction, domain services, report/export readers, and verification consumers. No reader parses a stored payload with a version-specific model directly. Raw `events()` and LLD-03 `verify_chain` do not upcast and retain unknown pairs as LLD-03 §4 requires.

Upcasters do not read clock/config/store/network and do not alter envelope bytes. Reducers use only upcast payload plus event metadata; they are deterministic and idempotent by `event_seq` uniqueness. An upcaster failure stops rebuild with the error above and preserves old projections.

**Projector rules.** Reducers for the families below apply these rules in addition to the §4 readback matrix and cross-row invariants:

- `tasks` / `standard.recorded@1`: inserts one `standards` row with `standard_hash`, `standard_ref`, and `standard_version` from `standard`, `body_json` from `body`, `body_hash` from `body_hash`, and `first_event_seq` equal to this event's sequence, keyed by `(standard_ref, standard_version)`. A second row for the same pair is a projection defect. The §7 registration precondition reads this row as `RecordedStandard`.
- `outcomes` / `outcome.submitted@1`: inserts the outcome with `state='submitted'` and `submission_request_hash` copied from `OutcomeSubmittedV1.submission_request_hash`, so rebuild reproduces the TD-18 key from events alone (AD §7.9) and never computes or invents it.
- `outcomes` / `outcome.withdrawn@1`: requires the outcome's current state to be `submitted` and sets it to `withdrawn`. An `assessed` or already `withdrawn` outcome is a reducer invariant failure. AD §6.9 cancellation withdraws only outcomes still `submitted`; issued verdicts stand and their outcomes stay `assessed`.
- `verdicts` / `verdict.issued@1` with `kind='record'`: when `verdict.supersedes` is non-null, the reducer first updates the row named by `supersedes` to `superseded_by = verdict.verdict_id`. That row must be a current record verdict (`superseded_by IS NULL`) with the same `task_id`, `outcome_id`, and `dod_version`; exactly one row must change. Only then does the reducer insert the new row, so `one_record_verdict_idx` admits the re-issue (AD §6.4, §6.5). The reducer then sets the local outcome's `state='assessed'` and `updated_seq`. The outcome must be `submitted` for a first record verdict or already `assessed` for a re-issue. AD §6.9 leaves an outcome `submitted` only when no verdict is written.
- `verdicts` / `verdict.superseded@1`: confirms that `previous_verdict_id` already has `superseded_by = replacement_verdict_id` and that the replacement is this batch's `verdict.issued` whose `supersedes` names the previous verdict. It writes nothing new; any mismatch is a reducer invariant failure.
- `verdicts` / `verdict.issued@1` with `kind='reassessment'`: inserts the row only. It never sets `superseded_by` and never changes outcome state (AD §6.5).
- `verdicts` / `verdict.imported@1`: inserts the `verdicts` row with `origin='imported'` and the `imported_subjects` row in the same reducer transaction; the batch's `scorecard.updated` then writes its fact. The §7 import precondition has already established that the signed `(task_id, outcome_id)` has no current record verdict, local or imported, so the import occupies the `one_record_verdict_idx` slot and the first commit wins (AD §7.9, §9.2). When the local outcome `(task_id, outcome_id)` exists, the reducer treats the import as that outcome's record verdict exactly as a local record verdict: a `submitted` outcome becomes `assessed` with this event's `updated_seq`, and the failure-counter reset below applies; a `withdrawn` outcome of a cancelled task stays `withdrawn`, because withdrawal is terminal. An imported outcome is never left `submitted`. When the local task or outcome is absent, the reducer writes only `verdicts`, `imported_subjects`, and, through `scorecard.updated`, the scorecard fact; it creates no synthetic task or outcome row.
- `verdicts` / follow-ups: for every committed `verdict.issued@1` and `verdict.imported@1`, after inserting the verdict row, the `verdicts` projector inserts one `followups` row per `FollowupProposal` in `verdict.followups`, in tuple order, when no row with that `followup_id` exists. The row has `verdict_id` equal to this verdict, `followup_json` equal to the LLD-02 `Followup` built from the proposal with null `acked_task_id`, and `event_seq = updated_seq` equal to this event's sequence. A repeated `followup_id`, including a re-issue that copies the same proposals, keeps the existing row unchanged, including its `verdict_id` and any `acked_task_id`. `followup.acknowledged@1` then finds that row and sets `acked_task_id` and `updated_seq` (AD §6.6, §7.8). No other event creates a follow-up row, and no new event type is introduced. The `verdicts` projector applies this in the same reducer transaction because the family assignments are disjoint.
- `verdicts` / readback expectation: when a local record `verdict.issued@1`, or a `verdict.imported@1` whose local `dod_versions` row `(task_id, dod_version)` exists, has `kind='record'` and `decision='accepted'`, and that DoD has a criterion with `binding: true`, the reducer inserts one `readback_expectations` row. The row has `state='pending'`, null `first_signal_id` and closure fields, and `opened_seq = updated_seq` equal to this event's sequence. `due_at` is `verdict.effective_at` plus that DoD's recorded `readback.expected_within`, converted to exact milliseconds and serialized as `UtcTimestamp` (LLD-08 §9). LLD-02 requires such a DoD to declare `readback`, whose `expected_within` is the recorded effective value, so the reducer reads no config. No other event opens an expectation; LLD-03 has no `readback.opened` event. A `verdict.imported@1` with no local DoD row for its `(task_id, dod_version)` opens none, because no recorded `readback.expected_within` exists to compute `due_at`. The row is then closed only by `readback.closed@1`: `committed`, `not_executed`, `duplicate`, and `mismatch` close it through the signal path, `missing` through the sweep, and `task_cancelled` through cancellation, all per the §4 matrix.
- `scorecards` / `scorecard.updated@1`: when `replaces_verdict_id` is non-null, it must equal the same batch's `verdict.issued.supersedes`. The reducer deletes the `scorecard_facts` row for `replaces_verdict_id`, which must exist, before inserting the new fact. A null `replaces_verdict_id` is valid only when the fact's verdict has null `supersedes`. Append and rebuild therefore keep one fact, for the re-issued record verdict, never both the escalated and re-issued verdicts (AD §7.10, TD-31; LLD-06 §10).
- `assessment_failures` / `assessment.failed@1`: upserts `(task_id, outcome_id)`, sets `consecutive_count = previous + 1` (`previous = 0` when absent) and `last_failed_seq`, and requires the new count to equal `AssessmentFailedV1.consecutive_failures`.
- `verdicts` / failure-counter reset: every committed local `verdict.issued@1` (record, re-issue, or reassessment), and every committed `verdict.imported@1` whose subject names an existing local outcome, for an outcome with an `assessment_failure_counters` row sets `consecutive_count = 0` and `reset_seq` to that event's sequence, leaving `last_failed_seq` unchanged (AD §6.9 counts consecutive failures; LLD-06 §6). The `verdicts` projector applies it in the same reducer transaction because the family assignments are disjoint. It resolves no escalation.

Minimal R1-14 projectors: keys, tasks/DoDs/standards, outcomes/evidence, verdicts, minimal scorecard. R1-27 adds all remaining reducers; this is staging, not a second contract.

## 7. Append APIs

```python
class ChainHead(BaseModel):
    seq: int = Field(ge=0)
    hash: Sha256Hex

class AppendBatch(BaseModel):
    events: tuple[EventDraft, ...] = Field(min_length=1)

AppendConflictCode = Literal[
    "outcome_replay", "record_verdict_current", "reassessment_exists",
    "escalation_not_open", "import_replay", "cancellation_replay",
    "readback_not_pending", "active_key_changed", "bootstrap_key_exists",
]
StateConflictCode = Literal[
    "dod_version_stale", "standard_version_conflict", "no_record_verdict",
    "dod_version_not_newer", "binding_executed", "cancel_reason_changed",
    "target_closed", "task_metadata_changed", "template_body_mismatch",
]

class AppendOutcome(BaseModel):
    committed: bool
    events: tuple[Event, ...] = ()
    conflict: AppendConflictCode | None = None
    existing: JsonValue | None = None

class PreconditionResult(BaseModel):
    satisfied: bool
    conflict_code: AppendConflictCode | None = None
    existing: JsonValue | None = None

# assay/store/models.py: store read models with no LLD-02 entity
class AssessmentFailureCounter(BaseModel):
    task_id: TaskId
    outcome_id: OutcomeId
    consecutive_count: int = Field(ge=0)
    last_failed_seq: int | None = Field(default=None, ge=1)
    reset_seq: int | None = Field(default=None, ge=1)

class SignedRequestNonce(BaseModel):
    workspace_id: Sha256Hex
    nonce: Ulid
    command: str
    actor_id: ActorId
    issued_at: UtcTimestamp
    event_seq: int = Field(ge=1)
```

`RecordedStandard` is the `assay.store` read-model name for LLD-03 `StandardRecordedV1`, rebuilt from a `standards` row: `standard` from `standard_hash`, `standard_ref`, and `standard_version`; `template_ref` and `template_version` equal `standard_ref` and `standard_version`; `body` from `body_json`; and `body_hash` from `body_hash`.

`AppendPrecondition` and `CommitView` are the LLD-01 §6.1 protocols, used unchanged. `CommitView` exposes only `head`, `get`, and `query`. It has no connection, cursor, SQL text, or backend handle; the SQLite store's view reads through its private transaction and is invalid after the callback returns. `AppendConflictCode` and `StateConflictCode` are `Literal` aliases in `assay.store`, not new models.

`PreconditionResult.satisfied=true` requires both other fields null. `satisfied=false` requires a `conflict_code` and a non-null `existing`, the alias-mode dump of the already-committed result that the caller returns as success. `AppendOutcome.committed=true` requires non-empty events and null `conflict`/`existing`; `committed=false` requires empty events, `conflict` equal to the precondition's `conflict_code`, and its `existing`. A precondition never encodes a refusal in its result: it raises the typed LLD-01 error, which `compare_and_append` re-raises unchanged after rollback. `StateConflictCode` is the closed value set of the LLD-01 §4.4 `state_conflict` context field `conflict`.

Returned conflicts (`AppendOutcome.conflict`, no error, facade returns `existing`):

| `conflict` | Returned when | `existing` model |
|---|---|---|
| `outcome_replay` | intake, same ids and same `submission_request_hash` | stored `Outcome` |
| `record_verdict_current` | record assessment or failure append for a stored local outcome when a current local/imported record verdict exists | that `Verdict` |
| `reassessment_exists` | reassessment with the same `(task_id, outcome_id, dod_version)` already present | that `Verdict` |
| `escalation_not_open` | resolve, re-issue, or expiry sweep whose target escalation is no longer open | current `Escalation` |
| `import_replay` | import of a present `verdict_id` with byte-identical verdict | stored `Verdict` |
| `cancellation_replay` | cancellation of an already cancelled task with an identical reason | committed `TaskCancelledV1` payload |
| `readback_not_pending` | missing sweep whose expectation is no longer pending | current `ReadbackExpectation` |
| `active_key_changed` | rotation whose expected key is no longer the sole active key | the active `Key` |
| `bootstrap_key_exists` | bootstrap second transaction when a key already exists (§8) | the active `Key` |

Raised refusals (LLD-01 §4.4 codes, never collapsed into `state_conflict`): `task_cancelled` (`task_id`) for registration, intake, record assessment, reassessment, or failure append on a cancelled task; `idempotency_conflict` (`task_id`, `outcome_id`) for intake under the same ids with a different `submission_request_hash`, and (`verdict_id`) for import of a present id with different bytes; `record_verdict_exists` (`task_id`, `outcome_id`) for import whose signed subject already has a current local/imported record verdict under another id; `signature_nonce_reused` (`command`) for a present `(workspace_id, nonce)`; `readback_cancelled` (`verdict_id`) for a committed signal on a cancelled expectation; `readback_already_closed` (`verdict_id`, `state`) for a `not_executed` signal on a non-pending expectation; `not_found` (`entity`, `id`) for an absent target; and `state_conflict` with `context.conflict` set to a `StateConflictCode` only where no dedicated code exists.

**SQLite store construction.** The built-in store satisfies the LLD-01 §6.3 factory signature:

```python
# assay/store/sqlite/__init__.py
class SqliteStateStore:            # implements LLD-01 StateStore
    def __init__(self, request: StoreOpenRequest) -> None: ...

def open_sqlite_store(request: StoreOpenRequest) -> SqliteStateStore: ...   # assay.stores factory form
```

Construction requires absolute `workspace_root` and `path`, `busy_timeout_ms >= 0`, and `inline_max_bytes >= 1`; a violation raises `ValueError`, a caller defect normalized to `internal_error`. It creates the parent directory if absent under LLD-08 trust-tier permissions, opens one connection to `path`, applies and verifies §3 with `busy_timeout = busy_timeout_ms`, runs §5 migrations, and closes the connection. The instance retains only the four request values. Every later method opens its own short-lived connection, so concurrent calls from different threads are safe (LLD-01 §6.4). `inline_max_bytes` is accepted for the factory signature and is read by no reducer, precondition, or rebuild, because projections must not depend on mutable configuration; LLD-05 intake enforces TD-19 before building a draft.

**`append(draft) -> Event`.** `append` is `compare_and_append(ALWAYS, lambda view: AppendBatch(events=(draft,)))` and returns that outcome's only event. `ALWAYS` is a module constant whose `check` returns `PreconditionResult(satisfied=True)`. `append` commits exactly one event; every multi-event batch uses `compare_and_append`. Because `ALWAYS` never conflicts, an uncommitted outcome is an internal defect (`internal_error`). Domain services never use `append` for a family with a normative precondition below. Reducers still validate the event, so a draft whose LLD-03 §4.2 or §4 companion rule is unmet rolls back with `internal_error`.

**`compare_and_append(precondition, build) -> AppendOutcome`.** Algorithm:

1. Open a connection (§3) and `BEGIN IMMEDIATE`.
2. Construct the `CommitView` over this transaction.
3. Call `precondition.check(view)`. If satisfied, continue. If it returns a conflict, roll back and return `AppendOutcome(committed=False, conflict=..., existing=...)`. If it raises, roll back and apply the failure mapping below.
4. Read head (`seq=0/hash=zeros` for empty).
5. Invoke build callback once; it may derive `next`, construct/sign verdict, and return event drafts. It must perform no external I/O or prompting.
6. For each draft set `seq = current_head.seq + 1`, set `prev_hash = current_head.hash`, construct the complete event-without-hash, calculate the LLD-03 hash, and execute exactly one `INSERT INTO events(seq,...,hash) VALUES (...)` with the explicit sequence and non-null final hash. Never insert a provisional row and never use `lastrowid`. Then pass `upcast_to_current(event)` to each handling projector in registry order (§6).
7. Validate expected batch invariants, commit. Any exception rolls back every event/projection.
8. After `COMMIT` returns, call `assay._internal.oplog.add_events(len(events))` once (LLD-01 §4.2) and return `AppendOutcome(committed=True, events=...)`. A rolled-back or conflicting call records no events.

The build callback must be deterministic over `CommitView`; no retry occurs inside the store. Failure mapping for every exception raised in steps 1–7, by the store itself, the precondition, the build callback, an upcaster, or a reducer, applied after rollback:

- an `AssayError` passes through unchanged;
- a `sqlite3.Error` whose primary result code (`sqlite_errorcode & 0xFF`) is `SQLITE_BUSY` or `SQLITE_LOCKED` becomes `StoreFailure("store_busy", context={"busy_timeout_ms": busy_timeout_ms})`: exit `1`, always retryable;
- a `sqlite3.Error` with primary code `SQLITE_CANTOPEN`, `SQLITE_PERM`, or `SQLITE_AUTH` becomes `StoreFailure("store_failure", context={"reason": "open"})`; `SQLITE_IOERR` becomes reason `io`; `SQLITE_FULL` becomes `full`; `SQLITE_READONLY` becomes `readonly`; `SQLITE_CORRUPT` or `SQLITE_NOTADB` becomes `corrupt`;
- any other `sqlite3.Error` (constraint, misuse, mismatch, or a generic error) and any other exception become `InternalError("internal_error", context={"exception_type": type(x).__qualname__})`.

The original exception is kept only as `__cause__`. Its message, SQL text, parameters, and paths never reach `ErrorDetail`, so a library caller never sees SQL. The same mapping applies to `events`, `get`, `query`, `rebuild`, `backup`, and construction. Migration refusals (§5) are `store_failure` with reason `migration_checksum` or `schema_newer`, and a §3 pragma that cannot be applied or verified is reason `pragma`. The closed `store_failure` reason set is exactly `open`, `io`, `full`, `readonly`, `corrupt`, `migration_checksum`, `schema_newer`, and `pragma`.

**Reads.** `events(*, after_seq=0)` yields stored `Event` models with `seq > after_seq` in sequence order. It reads in pages of at most 1,000 rows, each in its own short deferred read transaction, so no transaction is held while the consumer runs; append-only rows make paging consistent. A negative `after_seq` raises `ValueError`. It returns stored payloads and `type_version` unchanged and never upcasts. `get(model, key)` and `query(model, **filters)` on the store and on `CommitView` support exactly these read models:

| Model (owner) | `get` key | `query` filters (optional, ANDed equality) | `query` order | Source |
|---|---|---|---|---|
| `Task` (LLD-02) | `task_id` | `task_type`, `work_type`, `state` | `task_id` | `tasks.task_json` |
| `DefinitionOfDone` (LLD-02) | `(task_id, version)` | `task_id`, `standard_hash` | `task_id`, `version` | `dod_versions.body_json` |
| `RecordedStandard` (LLD-03 `StandardRecordedV1`) | `(standard_ref, standard_version)` | `standard_ref`, `standard_version`, `standard_hash` | `first_event_seq` | `standards` columns |
| `Outcome` (LLD-02) | `(task_id, outcome_id)` | `task_id`, `state`, `worker_agent_id` | `task_id`, `submitted_at`, `outcome_id` | `outcomes.outcome_json` with `state` from its column |
| `EvidenceItem` (LLD-02) | `(task_id, outcome_id, name)` | `task_id`, `outcome_id` | `task_id`, `outcome_id`, `name` | `evidence_items.item_json` |
| `Verdict` (LLD-02) | `verdict_id` | `task_id`, `outcome_id`, `kind`, `dod_version`, `origin`, `current: bool` (`superseded_by IS NULL`) | `event_seq` | `verdicts.verdict_json` |
| `Key` (LLD-02) | `key_id` | `active: bool` (`retired_seq IS NULL`) | `created_seq` | `keys` columns |
| `ScorecardFact` (LLD-03 `ScorecardFactV1`) | `verdict_id` | `agent_id`, `task_type`, `work_type`, `standard_hash` | `effective_at`, `event_seq` | `scorecard_facts.fact_json` |
| `Escalation` (LLD-02) | `escalation_id` | `task_id`, `outcome_id`, `state`, `trigger` | `deadline`, `escalation_id` | `escalations.escalation_json` |
| `ReadbackExpectation` (LLD-08 §9) | `verdict_id` | `task_id`, `state` | `due_at`, `verdict_id` | `readback_expectations` columns |
| `AssessmentFailureCounter` (this packet) | `(task_id, outcome_id)` | none | n/a | `assessment_failure_counters` |
| `SignedRequestNonce` (this packet) | `(workspace_id, nonce)` | none | n/a | `signed_request_nonces` |
| `OutcomeSignal` (LLD-02) | `signal_id` | `verdict_id` | `at`, `signal_id` | `outcome_signals.signal_json` |
| `ReadbackEvidenceManifest` (LLD-02) | `signal_id` | `verdict_id` | `event_seq` | `readback_evidence_manifests.manifest_json` |
| `AuditReview` (LLD-02) | `audit_id` | `verdict_id`, `state` | `requested_at`, `audit_id` | `audit_reviews.review_json` |
| `Followup` (LLD-02) | `followup_id` | `verdict_id` | `followup_id` | `followups.followup_json` |
| `CalibrationExample` (LLD-02) | `example_id` | `rubric_id` | `example_id` | `calibration_examples.example_json` |

A single-column key is its `str` value; a composite key is a tuple in the listed order. An unlisted model, a wrong key shape, or an unlisted filter raises `TypeError`, which maps to `internal_error`. Rows are strictly validated into the model. A stored row that fails validation raises `IntegrityFailure("integrity_failure", context={"check": "projection_invalid", "seq": <row event seq>})`. R1-14 implements the rows for its minimal projectors; R1-27 adds the rest under the same rule.

Normative preconditions. Each reads only through `view.head`, `view.get`, and `view.query`:

- registration: task absent for the first version; otherwise `view.get(Task, task_id)` is open (else raise `task_cancelled`), `next_version = current + 1` (else `state_conflict` `dod_version_stale`), and the proposed `Task` equals the stored `Task` in every field except `current_dod_version`, `assigned_to`, and `state` (else `state_conflict` `task_metadata_changed`; AD §5.1, LLD-02 §6). For an extended standard (non-null ref and version), `view.query(RecordedStandard, standard_ref=, standard_version=)` (at most one row, because the pair is the row key) is empty, or its row's `body_hash` equals the registration's LLD-02 template body hash (`ResolvedTemplate.body_sha256`, else `state_conflict` `template_body_mismatch`) and its `standard.hash` equals the proposed `DefinitionOfDone.standard.hash` (else `state_conflict` `standard_version_conflict`). The two hashes are distinct and never compared with each other; a hand-written standard with null ref/version has no `standards` row and skips both checks. All of these run in the registration transaction, before any event is allocated;
- outcome intake: task exists (else `not_found`) and is open (else raise `task_cancelled`). `(task_id, outcome_id)` absent is satisfied. Present with equal `submission_request_hash` returns `outcome_replay`. Present with a different hash raises `idempotency_conflict`. The key is `submission_request_hash = sha256(b"ASSAY-SUBMIT-OUTCOME-REQUEST-V1\x00" || JCS(the alias-mode SubmitOutcomeRequest with the assess member removed))`, computed before side effects under LLD-02's canonical-hash rules. Every other request member, including declared nulls and defaults, stays in the preimage; these members are the request's manifest-determining content. `assess` is outside `EvidenceManifest`, so it is not manifest-determining content and is not part of the key (AD §6.2, TD-18: an identical manifest replays the stored result). The key is never `manifest_hash`, which also covers service-assigned follow-up ids and resolver-attested fields. Two submits whose manifest-determining content is equal therefore return `outcome_replay`, including when only `assess` differs or when referenced file bytes change between calls; a submit that changes any manifest-determining content raises `idempotency_conflict`, never `state_conflict` (LLD-01 §4.4, R1-17). The store neither records nor compares `assess`. This packet does not amend TD-18;
- record assessment: task open (else raise `task_cancelled`); local outcome exists (else `not_found`) and `view.query(Verdict, task_id=, outcome_id=, kind="record", current=True)` is empty (else return `record_verdict_current`);
- reassessment: task open (else raise `task_cancelled`); a current record verdict exists (else `state_conflict` `no_record_verdict`); target version newer (else `state_conflict` `dod_version_not_newer`); no same-target reassessment (else return `reassessment_exists`); no committed binding signal (else `state_conflict` `binding_executed`);
- reissue: the target escalation is still `open` (else return `escalation_not_open`). That is the only store check. Two open escalations can share the verdict that opened them; resolving the first supersedes that verdict and leaves the second open, so the second resolve is satisfied while its escalation is open and never returns `escalation_not_open` for it. Inside the transaction the build callback reads the current record verdict for the escalation's `(task_id, outcome_id)` through `view.query(Verdict, task_id=, outcome_id=, kind="record", current=True)` and names that verdict in the re-issued `verdict.supersedes`, which may differ from `escalation.verdict_id`. `escalations.verdict_id` stays the verdict that opened the escalation and is never rewritten. One resolve or sweep of one open escalation therefore produces exactly one re-issue (AD §7.9). The domain packet owns the re-derived verdict content;
- import: verdict id absent; present and byte-identical returns `import_replay`; present with different bytes raises `idempotency_conflict`; and the signed `(task_id, outcome_id)` has no current local/imported record verdict (else raise `record_verdict_exists`);
- failure append: task open (else raise `task_cancelled`); the local outcome `(task_id, outcome_id)` exists (else raise `not_found` with `entity="outcome"` and `id` the outcome id); and it has no current local/imported record verdict (else return `record_verdict_current` with that verdict). `record_verdict_current` is returned only when a stored outcome has a present current record verdict; no verdict replay is reported for an outcome that was never stored, including one named only by an imported subject. A satisfied check leaves an outcome in `submitted`, and `assessment.failed` is recorded against it without changing that state (AD §6.9). `AssessmentFailedV1.consecutive_failures` equals `view.get(AssessmentFailureCounter, (task_id, outcome_id))` count plus one (zero when absent). The batch's trigger escalation is present only when `view.query(Escalation, task_id=, outcome_id=, trigger="assessment_failed", state="open")` is empty;
- resolve/escalation sweep: target escalation still open (else return `escalation_not_open`);
- task cancellation: task exists (else `not_found`). An open task is satisfied. An already cancelled task with an identical reason returns `cancellation_replay`; a changed reason raises `state_conflict` `cancel_reason_changed`. Companions come from `view.query(Escalation, task_id=, state="open")`, `view.query(ReadbackExpectation, task_id=, state="pending")`, and `view.query(Outcome, task_id=, state="submitted")`, so only pending readbacks close and only submitted outcomes withdraw;
- readback signal: pre-state from `view.get(ReadbackExpectation, verdict_id)` and exact batch shape match LLD-08—`pending` accepts first committed/not-executed, `committed|not_executed` accepts a later committed duplicate and transitions to `leaked`, `leaked` accepts fact-only later committed paths without closure, `cancelled` raises `readback_cancelled`, and a `not_executed` signal on any non-pending state raises `readback_already_closed`;
- readback missing sweep: expectation is still `pending`, due, and has no first signal (else return `readback_not_pending`); every `leaked` or otherwise closed row is ineligible;
- signal withdrawal/review/followup: target exists (else `not_found`) and is not already withdrawn/resolved/acked (else `state_conflict` `target_closed`);
- SSH command: `view.get(SignedRequestNonce, (workspace_id, nonce))` is absent (else raise `signature_nonce_reused`);
- rotation: `view.query(Key, active=True)` is exactly the expected key (else return `active_key_changed`);
- bootstrap: §8.

Domain packets define the result payload, not transaction semantics.

## 8. Concurrency boundaries

Evidence fetch, extraction, context, CEL, judge, signer unlock, and new key generation occur before `BEGIN IMMEDIATE`. Signing the final verdict occurs inside because it includes current chain head; in-memory Ed25519 signing is permitted. All events for verdict/escalations/scorecard/audit are one batch. Concurrent assessment/import/resolve/sweep races produce one winner and return the winner's persisted result to losers through the §7 returned conflicts, or raise the §7 refusal where the architecture refuses (AD §9.2 import exclusivity).

**Bootstrap primitive (LLD-03 §8).** Bootstrap uses two transactions and holds none across signer work:

1. `SqliteStateStore.observe_bootstrap() -> Key | None` (internal to `assay.store.sqlite`, not on `StateStore`) opens a connection and runs `BEGIN IMMEDIATE`. It reads the active key, the `keys` row with `retired_seq IS NULL`, then runs `ROLLBACK` and closes the connection. This first transaction is empty: it appends nothing and returns before any signer load, key generation, keyring prompt, `unlock()`, or self-check. No transaction or connection survives it.
2. Outside every transaction, LLD-03 §8 step 3 loads the observed key or creates and self-checks a candidate, then constructs the `key.created` and `workspace.opened` drafts.
3. The second transaction is `compare_and_append(NO_ACTIVE_KEY, build)`. `NO_ACTIVE_KEY.check(view)` is satisfied only when `view.head.seq == 0`. When `view.head.seq > 0` and `view.query(Key, active=True)` has one key, it returns `bootstrap_key_exists` with that key. When `view.head.seq > 0` and no active key exists, it raises `IntegrityFailure("integrity_failure", context={"check": "genesis_invalid", "seq": 1})`. `build` returns exactly the two prepared drafts; §7 step 6 assigns sequence 1 to the genesis `key.created` (`actor=assay:bootstrap`, `identity=asserted`) and sequence 2 to `workspace.opened`. Batch validation rejects any other shape.

A lost race returns `AppendOutcome(committed=False, conflict="bootstrap_key_exists", existing=<winning Key>)` and appends nothing. It is not `state_conflict` and not an error: the bootstrap service loads the winning key outside a transaction, removes only material this attempt created and proved unreferenced (LLD-03 §8 step 4), and completes. When step 1 already observes a key, bootstrap skips the second transaction. Repeated initialization therefore leaves the original sequence-1 `key.created` and sequence-2 `workspace.opened` in place and never replaces or appends a key (R1-14).

## 9. Rebuild and backup

`rebuild()`:

1. Acquire `BEGIN EXCLUSIVE`; verify complete chain first.
2. Create `_rebuild_<table>` shadow projection tables.
3. Replay all events in seq order through `upcast_to_current` (§6) and the reducers.
4. Validate foreign keys, row counts/invariants, and projection digest.
5. Swap projection tables atomically, recreate indexes, commit.

Events and schema migrations are never dropped. A failed replay rolls back and preserves old projections. `RebuildReport` includes event count/head/projector versions/table counts.

`backup(destination)` resolves destination outside workspace DB, refuses same inode and existing directory, opens a dedicated source connection, begins a read transaction, and records `source_snapshot_head=(seq,hash)`. While that read snapshot remains open it calls `sqlite3.Connection.backup` with bounded pages/progress, then closes the snapshot. It runs destination `PRAGMA integrity_check`, verifies the complete destination event chain, and requires `destination_head == source_snapshot_head`. It then records `source_head_after` from a new source read; `source_head_after.seq` may be greater because concurrent writes continued. `BackupReport` carries all three heads and destination event count. Backup never sweeps and needs no actor/signing.

## 10. Security, errors, observability

SQL values are parameterized; dynamic identifiers come only from static migration/projector registries. Event payload JSON is never interpolated. Database/WAL/key paths follow trust-tier permissions from LLD-08.

Observability: `store.operation`, `db.path_hash`, `transaction.kind`, `busy_wait_ms`, `precondition`, `conflict`, `first_seq`, `last_seq`, `event_count`, `head`, `rebuild.events`, `backup.pages`, and on an upcaster failure `event.seq`, `event.type`, `event.type_version`; never payload JSON or SQL text. The operation-context event count comes only from §7 step 8 `add_events`.

## 11. Tests and sequence

Fixtures: `store/minimal_history.jsonl`, `store/full_history.jsonl`, `store/old_payloads.jsonl`, `store/tampered_*.db`, `store/projection_digest.json`, `store/projector_versions_v3.json`, `store/evidence_source_match_states.json`, `store/readback_manifest_history.jsonl`, `store/readback_terminal_batches.jsonl`.

Tests: migration fresh/upgrade/checksum; explicit-sequence single-insert append chain; rollback at every insert/reducer/signing fault; imported verdict/fact without local task or outcome; exact `declared|mismatch|undeclared` source-match projection and rejection of `matched`; failed evidence with complete-byte extract error versus no-hash fetch error; persisted DoD portable-artifact corruption/digest rejection without compilation; committed readback manifest persists/rebuilds byte-identically and altered hash/extracted data fails; pending success/mismatch/not-executed/missing/cancellation companions; `committed|not_executed → leaked` duplicate and duplicate+mismatch companions; already-leaked fact-only paths reject an extra closure; nullable-first-signal late-after-missing is not duplicate; companion-less/wrong-order/reason-mismatched/double closure rolls back; every leaked transition is removed from due sweep and cannot later emit missing; `readback_duplicates.first_signal_id` rejects null/nonexistent signals; concurrent assess/import/resolve/sweep/nonce replay with barriers; trigger-escalation singleton and failure-counter reset (every committed verdict kind sets `consecutive_count=0` and `reset_seq`, keeps `last_failed_seq`, and rebuild reproduces it; the next failure counts from one); calibration transitions; replay equivalence including exact projector-version mapping; `upcast_to_current` walks a multi-step chain, rejects an unknown type, an unregistered or newer version, and a missing step as `unsupported_event_version` with `seq`, never rewrites stored bytes, and is the path used by append reducers, rebuild, and an ordinary key-timeline read (spy); online backup during writes with exact snapshot/destination head and later source head; foreign-key and projection invariant checks.

The same integration suite also covers these cases:

- A legal re-issue (`verdict.issued` with `supersedes`, then `verdict.superseded`, then `scorecard.updated` with `replaces_verdict_id`) commits under `one_record_verdict_idx`. Append and rebuild leave one current record verdict and one scorecard fact. A wrong or already-superseded `supersedes`, or a `replaces_verdict_id` that differs from `supersedes`, rolls back.
- An accepted binding record verdict opens one pending expectation with `due_at = effective_at + expected_within`. An accepted binding record import with a local DoD row opens one under the same rule. A non-binding, reassessment, or rejected verdict, or an import with no local DoD row, opens none. Committed, mismatch, duplicate, missing, and cancellation closures each close that row.
- A record verdict moves its outcome to `assessed` and a re-issue keeps it there. Cancellation withdraws only `submitted` outcomes, and `outcome.withdrawn` on an `assessed` outcome rolls back. A failed assessment leaves the outcome `submitted`.
- Intake idempotency uses `submission_request_hash`: an identical request, or one that flips only `assess`, returns `outcome_replay` even if referenced mutable file bytes changed after the first submit, while changing manifest-determining content raises `idempotency_conflict`. Every raised refusal keeps its LLD-01 code (`task_cancelled`, `record_verdict_exists`, `signature_nonce_reused`, `readback_cancelled`, `readback_already_closed`), and every returned conflict carries its typed code and `existing` model.
- `CommitView` exposes only `head`, `get`, and `query`, with no `sqlite3` attribute; `state_store_conformance` passes on `open_sqlite_store(StoreOpenRequest)`. Every listed `get` key and `query` filter works, and an unlisted model, key shape, or filter yields `internal_error`.
- `append` commits exactly one event, and `add_events` receives the batch length after commit and nothing on rollback or conflict.
- An `AssayError` from a build callback passes through unchanged; a `ValueError` or a `sqlite3.IntegrityError` from a callback or reducer yields `internal_error` with only `exception_type`; injected `SQLITE_IOERR`/`SQLITE_FULL` yield `store_failure` with their reasons; no `ErrorDetail` contains SQL text. A held write lock past `busy_timeout_ms` yields `store_busy`, exit `1`, retryable, with `busy_timeout_ms`.
- Persistent `workspace.opened` with all eight CI fields `null` and ephemeral with all eight set both reduce, and rebuild reproduces `metadata_json` byte-identically.
- Bootstrap: a transaction spy proves the first transaction is empty and released before key generation and `unlock()`; two racing bootstraps append sequence 1 and 2 once, and the loser gets `bootstrap_key_exists` with the winning key and no error; repeated initialization leaves the genesis events unchanged.

Implementation order: connection/migrations → raw event append → minimal reducers → preconditions/batches → full reducers → rebuild → backup. R1-14 implements only minimal reducers needed by the thin S2 slice.

## 12. Acceptance checklist

- [ ] Fresh-context review executes DDL and validates all indexes/constraints.
- [ ] Events remain the only source of truth.
- [ ] Gates/providers run outside transactions.
- [ ] Verdict batch is all-or-nothing under injected faults and races.
- [ ] Imported verdicts project without synthetic local task/outcome rows.
- [ ] Infrastructure escalations, failure counters, nonces and readback expectations enforce atomic uniqueness.
- [ ] Upcasters never rewrite event bytes.
- [ ] `CommitView` and every precondition stay store-neutral; no public surface exposes `sqlite3` or SQL text.
- [ ] Rebuild and backup preserve a verifiable chain.
- [ ] Acceptance metadata is completed before R1-14.

## 13. Open decisions

None. WAL with `synchronous=FULL` is owner-resolved in AD v0.12 TD-42; changing it requires a new owner decision.

Downstream impact, recorded here and applied by its owner at that packet's own review:

- **LLD-03 §4.1 (`OutcomeSubmittedV1`)**: applied. The payload carries `submission_request_hash: Sha256Hex`, the §7 TD-18 key for the request that produced the event, whose preimage excludes `assess`. The §6 `outcome.submitted` reducer copies it into the `NOT NULL` `outcomes.submission_request_hash`, so rebuild reads it from events alone (AD §7.9) and never invents it. LLD-03's vectors and payload tests pick up the field at its own review.
- **LLD-02 §5 (canonical content hashes)**: still defines `submission_request_hash` over the complete alias-mode `SubmitOutcomeRequest` "including `assess`", and says TD-18 compares the whole request content. That contradicts AD §6.2, TD-18 (an identical manifest replays the stored result), and this packet's §7 key, which removes `assess` because it is outside `EvidenceManifest`. LLD-02 must drop `assess` from that preimage and regenerate `submission_idempotency_hash_vectors.json` at its owner review. This packet does not change LLD-02.
- **LLD-03 §4.1 (readback closure table, `task_cancelled` row)**: "no signal/leak/escalation" must be read as no `signal.recorded`, no leak event, and no leak-carried `escalation.opened`. LLD-03 §4.2 itself places every `escalation.cancelled` before the cancellation `readback.closed` events, and the §4 matrix here accepts them as earlier companions. LLD-03 should state that wording at its own review.
