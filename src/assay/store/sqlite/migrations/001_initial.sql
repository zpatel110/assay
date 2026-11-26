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
