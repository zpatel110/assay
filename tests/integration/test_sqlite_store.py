import copy
import hashlib
import itertools
import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

import assay
import assay.store.sqlite as sqlite_store
from assay import (
    AppendBatch,
    AppendOutcome,
    AssayError,
    ChainHead,
    CommitView,
    Event,
    EventDraft,
    IntegrityFailure,
    InternalError,
    NotFound,
    PreconditionResult,
    StoreFailure,
    StoreOpenRequest,
)
from assay._internal import oplog
from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.assertions import (
    AssertionTypeEnv,
    CelTypeRef,
    CelVariableDecl,
    domain_digest,
)
from assay.contract.entities import (
    Actuals,
    AssessmentRecord,
    AuditReview,
    Budget,
    CalibrationExample,
    CompiledCriterion,
    ContextValueRecord,
    Criterion,
    CriterionResultRecord,
    DefinitionOfDone,
    DodCompilation,
    Escalation,
    EscalationResolution,
    EvidenceAlias,
    EvidenceItem,
    EvidenceManifest,
    Followup,
    GuardDependencyPlan,
    Key,
    Outcome,
    OutcomeSignal,
    ReadbackContract,
    ReadbackEvidenceItem,
    ReadbackEvidenceManifest,
    StandardIdentity,
    Task,
    TaskPolicySources,
    Verdict,
    VerdictBody,
    VerdictSubject,
    VerdictWorkerIdentity,
)
from assay.events.payloads import (
    AssessmentFailedV1,
    DodVersionRecordedV1,
    EscalationOpenedV1,
    EscalationResolvedV1,
    OutcomeSubmittedV1,
    OutcomeWithdrawnV1,
    ReadbackClosedV1,
    ReadbackDuplicateV1,
    ReadbackMismatchDiagnosticsV1,
    ReadbackMismatchV1,
    ReadbackMissingV1,
    ScorecardUpdatedV1,
    SignalRecordedV1,
    StandardRecordedV1,
    TaskRegisteredV1,
    VerdictIssuedV1,
    VerdictSupersededV1,
    WorkspaceOpenedV1,
)
from assay.signing import keyfile
from assay.signing.canonical import (
    GENESIS_HASH,
    canonical_event_object,
    event_hash,
    verdict_signing_bytes,
)
from assay.signing.ed25519 import encode_base64url_nopad
from assay.signing.verify import build_key_timeline, verify_chain, verify_verdict
from assay.store.bootstrap import (
    WorkspaceBootstrap,
    bootstrap_workspace,
    rotate_workspace_key,
)
from assay.store.models import (
    AssessmentFailureCounter,
    ReadbackExpectation,
    RecordedStandard,
    ScorecardFact,
    SignedRequestNonce,
)
from assay.store.preconditions import RecordAssessmentPrecondition
from assay.store.sqlite import SqliteStateStore, open_sqlite_store
from assay.stores import StateStore

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
BASE_HISTORY = FIXTURES / "store" / "minimal_history.jsonl"
TAMPER_EXPECTED = json.loads(
    (FIXTURES / "crypto" / "events" / "tamper" / "expected.json").read_text("utf-8")
)
MANIFEST_VALUE = json.loads(
    (FIXTURES / "contract" / "outcome_manifest_hash_vectors.json").read_text("utf-8")
)["vectors"][0]["value"]
MIGRATION = (
    REPO_ROOT / "src" / "assay" / "store" / "sqlite" / "migrations" / "001_initial.sql"
)
AT = "2026-11-15T08:00:00Z"
DUE = "2026-11-15T09:00:00Z"
SHA = "a" * 64
TABLES = {
    "schema_migrations",
    "events",
    "tasks",
    "dod_versions",
    "standards",
    "outcomes",
    "evidence_items",
    "verdicts",
    "imported_subjects",
    "escalations",
    "scorecard_facts",
    "keys",
    "outcome_signals",
    "readback_evidence_manifests",
    "readback_mismatches",
    "readback_duplicates",
    "readback_missing",
    "audit_reviews",
    "followups",
    "calibration_examples",
    "calibration_runs",
    "readback_expectations",
    "assessment_failure_counters",
    "workspace_metadata",
    "signed_request_nonces",
}
_ULIDS = itertools.count(1)


def _ulid() -> str:
    return f"01ARZ3NDEKTSV4RRFFQ69G{next(_ULIDS):04d}"


def _request(root: Path, *, busy_timeout_ms: int = 5_000) -> StoreOpenRequest:
    return StoreOpenRequest(
        workspace_root=root,
        path=root / ".assay" / "assay.db",
        busy_timeout_ms=busy_timeout_ms,
        inline_max_bytes=1_048_576,
    )


def _open(root: Path, *, busy_timeout_ms: int = 5_000) -> SqliteStateStore:
    return open_sqlite_store(_request(root, busy_timeout_ms=busy_timeout_ms))


def _bootstrap(store: SqliteStateStore, root: Path) -> WorkspaceBootstrap:
    return bootstrap_workspace(
        store,
        key_dir=root / ".assay" / "keys",
        trust_tier="co-located",
    )


def _raw(root: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(root / ".assay" / "assay.db", isolation_level=None)
    connection.execute("PRAGMA foreign_keys = OFF")
    return connection


def _line(event: Event) -> bytes:
    return json.dumps(
        event.model_dump(mode="json", by_alias=True),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _lines(store: StateStore) -> list[bytes]:
    return [_line(event) for event in store.events()]


class _Precondition:
    def __init__(self, result: PreconditionResult | None = None) -> None:
        self.result = result or PreconditionResult(satisfied=True)
        self.views: list[CommitView] = []

    def check(self, view: CommitView) -> PreconditionResult:
        self.views.append(view)
        return self.result


def _batch(*drafts: EventDraft) -> Callable[[CommitView], AppendBatch]:
    return lambda view: AppendBatch(events=drafts)


def _draft(event_type: str, payload: Any, **actor: str) -> EventDraft:
    effective_at = actor.pop("effective_at", AT)
    return EventDraft.model_validate(
        {
            "event_id": _ulid(),
            "type": event_type,
            "type_version": 1,
            "at": AT,
            "effective_at": effective_at,
            "actor": {"kind": "human", "id": "owner", "identity": "asserted"} | actor,
            "payload": payload,
        }
    )


def _dump(model: Any) -> Any:
    return model.model_dump(mode="json", by_alias=True)


def _task_and_dod(
    task_id: str, standard: StandardIdentity
) -> tuple[Task, DefinitionOfDone]:
    criterion = Criterion(id="approval", check="human")
    compiled = CompiledCriterion(
        criterion=criterion,
        guard_dependencies=GuardDependencyPlan(
            criterion_id="approval",
            guard_evidence_roots=(),
            guard_context_roots=(),
            stage_a_evidence=(),
            stage_a_context_order=(),
            stage_b_evidence=(),
            stage_b_context_order=(),
        ),
    )
    compilation = DodCompilation(
        evidence_aliases=(),
        criteria=(compiled,),
        compilation_digest=domain_digest(
            b"ASSAY-DOD-COMPILATION-V1\x00",
            {
                "schema": "assay/compilation-v1",
                "evidence_aliases": [],
                "criteria": [_dump(compiled)],
                "readback": None,
            },
        ),
    )
    task = Task(
        task_id=task_id,
        task_type="software",
        policy_sources=TaskPolicySources(
            budget_tokens="builtin",
            budget_wallclock_minutes="builtin",
            budget_cost="builtin",
            provenance="builtin",
            audit_sample_rate="builtin",
            followup_allowed="builtin",
            readback_expected_within="builtin",
        ),
        registered_at=AT,
        current_dod_version=1,
    )
    dod = DefinitionOfDone(
        task_id=task_id,
        version=1,
        author={"kind": "human", "id": "owner"},
        reason="Initial registration",
        recorded_at=AT,
        standard=standard,
        evidence={},
        context={},
        criteria=(criterion,),
        readback=None,
        compilation=compilation,
        body_hash=SHA,
    )
    return task, dod


HAND_WRITTEN = StandardIdentity(ref=None, version=None, hash=SHA)


def _registration(
    task_id: str = "task-1",
    *,
    standard: StandardIdentity = HAND_WRITTEN,
    standard_recorded: bool = False,
) -> EventDraft:
    task, dod = _task_and_dod(task_id, standard)
    payload = TaskRegisteredV1(task=task, dod=dod, standard_recorded=standard_recorded)
    return _draft("task.registered", _dump(payload))


def _cel_environment() -> AssertionTypeEnv:
    variables = (
        CelVariableDecl(name="context", type=CelTypeRef(kind="dyn")),
        CelVariableDecl(name="record", type=CelTypeRef(kind="dyn")),
    )
    payload = {
        "profile": "assay/cel-profile-v1",
        "schema": "assay/cel-type-env-v1",
        "variables": [
            {"name": variable.name, "type": variable.type.model_dump(mode="json")}
            for variable in variables
        ],
    }
    digest = hashlib.sha256(
        b"ASSAY-CEL-TYPE-ENV-V1\x00"
        + json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return AssertionTypeEnv(variables=variables, environment_digest=digest)


def _binding_registration(task_id: str = "task-1") -> EventDraft:
    artifact = CelExprCheckRunner().compile("true", _cel_environment())
    criterion = Criterion(id="approval", check="human", binding=True)
    compiled = CompiledCriterion(
        criterion=criterion,
        guard_dependencies=GuardDependencyPlan(
            criterion_id="approval",
            guard_evidence_roots=(),
            guard_context_roots=(),
            stage_a_evidence=(),
            stage_a_context_order=(),
            stage_b_evidence=(),
            stage_b_context_order=(),
        ),
    )
    alias = EvidenceAlias(original="report", alias="report")
    compilation = DodCompilation(
        evidence_aliases=(alias,),
        criteria=(compiled,),
        readback=artifact,
        compilation_digest=domain_digest(
            b"ASSAY-DOD-COMPILATION-V1\x00",
            {
                "schema": "assay/compilation-v1",
                "evidence_aliases": [_dump(alias)],
                "criteria": [_dump(compiled)],
                "readback": _dump(artifact),
            },
        ),
    )
    task, plain = _task_and_dod(task_id, HAND_WRITTEN)
    dod = plain.model_copy(
        update={
            "criteria": (criterion,),
            "readback": ReadbackContract.model_validate(
                {
                    "evidence": {"report": {"source": "report", "state": "committed"}},
                    "assert": "true",
                    "expected_within": "1h",
                }
            ),
            "compilation": compilation,
        }
    )
    return _draft(
        "task.registered",
        _dump(TaskRegisteredV1(task=task, dod=dod, standard_recorded=False)),
    )


def _outcome_payload(
    task_id: str = "task-1",
    outcome_id: str = "outcome-1",
    *,
    request_hash: str = "b" * 64,
) -> OutcomeSubmittedV1:
    value = copy.deepcopy(MANIFEST_VALUE) | {
        "task_id": task_id,
        "outcome_id": outcome_id,
    }
    manifest = EvidenceManifest.model_validate(
        value
        | {
            "manifest_hash": domain_digest(b"ASSAY-EVIDENCE-MANIFEST-V1\x00", value),
        }
    )
    outcome = Outcome.model_validate(
        _dump(manifest) | {"attempt": 1, "submitted_at": AT}
    )
    return OutcomeSubmittedV1(
        outcome=outcome,
        evidence_manifest=manifest,
        submission_request_hash=request_hash,
    )


def _verdict(
    signer: Any,
    head: ChainHead,
    *,
    verdict_id: str,
    outcome_id: str = "outcome-1",
) -> Verdict:
    criterion = CriterionResultRecord(
        criterion_id="approval",
        check="human",
        gating=True,
        status="pass",
        reason="Approved.",
    )
    context = ContextValueRecord(
        name="branch",
        value="main",
        resolver="static",
        source="task",
        response_sha256=SHA,
        mode="reused",
    )
    body = VerdictBody(
        verdict_id=verdict_id,
        task_id="task-1",
        outcome_id=outcome_id,
        dod_version=1,
        standard=HAND_WRITTEN,
        kind="record",
        subject=VerdictSubject(
            task_type="software",
            work_type="delivery",
            worker=VerdictWorkerIdentity(agent_id="worker-1"),
            attempt=1,
            actuals=Actuals(tokens=10),
            budget=Budget(tokens=100),
        ),
        decision="accepted",
        criteria=(criterion,),
        context_values=(context,),
        assessment=AssessmentRecord(
            criteria=(criterion,),
            context_values=(context,),
            check_runner="cel-expr-python",
            check_runner_version="0.1.4",
            executed_artifact_digests=(SHA,),
            trust_tier="co-located",
            effective_configuration=resolve_config(ConfigLayers()).effective_policy,
        ),
        next="done",
        assay_version="0.1.0",
        issued_at=AT,
        effective_at=AT,
        chain_seq=head.seq,
        chain_head=head.hash,
        key_id=signer.key_id,
    )
    signature = signer.sign(verdict_signing_bytes(body))
    return Verdict.model_validate(
        _dump(body) | {"signature": encode_base64url_nopad(signature)}
    )


def _scorecard(verdict_id: str) -> EventDraft:
    payload = ScorecardUpdatedV1.model_validate(
        {
            "fact": {
                "verdict_id": verdict_id,
                "agent_id": "worker-1",
                "task_id": "task-1",
                "task_type": "software",
                "work_type": "delivery",
                "standard": _dump(HAND_WRITTEN),
                "signed_attempt": 1,
                "effective_attempt": 1,
                "decision": "accepted",
                "effective_at": AT,
                "origin": "local",
                "deadline_default": False,
                "human_required": False,
                "actuals": {"tokens": 10},
                "budget": {"tokens": 100},
                "rubric_scores": [],
                "protocol_passed": 0,
                "protocol_total": 0,
            }
        }
    )
    return _draft("scorecard.updated", _dump(payload), kind="assay", id="assessment")


def _verdict_batch(
    signer: Any, verdict_id: str, *, outcome_id: str = "outcome-1"
) -> Callable[[CommitView], AppendBatch]:
    def build(view: CommitView) -> AppendBatch:
        verdict = _verdict(
            signer, view.head, verdict_id=verdict_id, outcome_id=outcome_id
        )
        return AppendBatch(
            events=(
                _draft(
                    "verdict.issued",
                    _dump(VerdictIssuedV1(verdict=verdict)),
                    kind="assay",
                    id="assessment",
                ),
                _scorecard(verdict_id),
            )
        )

    return build


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[tuple[SqliteStateStore, WorkspaceBootstrap]]:
    store = _open(tmp_path)
    yield store, _bootstrap(store, tmp_path)


def _base_drafts() -> list[EventDraft]:
    return [
        EventDraft.model_validate(
            {
                key: value
                for key, value in json.loads(line).items()
                if key not in {"seq", "prev_hash", "hash"}
            }
        )
        for line in BASE_HISTORY.read_bytes().splitlines()
    ]


def _load_base_history(store: SqliteStateStore) -> list[Event]:
    drafts = _base_drafts()
    first = store.compare_and_append(_Precondition(), _batch(*drafts[:2]))
    second = store.compare_and_append(_Precondition(), _batch(drafts[2]))
    return [*first.events, *second.events]


def test_open_applies_migration_001_once_with_wal(tmp_path: Path) -> None:
    store = _open(tmp_path)
    reopened = _open(tmp_path)

    assert isinstance(store, SqliteStateStore)
    assert isinstance(reopened, SqliteStateStore)
    with closing(_raw(tmp_path)) as raw:
        migrations = raw.execute(
            "SELECT version, name, sha256 FROM schema_migrations"
        ).fetchall()
        tables = {
            row[0]
            for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        journal_mode = raw.execute("PRAGMA journal_mode").fetchone()[0]
        indexes = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"
            )
        }
    assert migrations == [
        (1, "initial", hashlib.sha256(MIGRATION.read_bytes()).hexdigest())
    ]
    assert tables == TABLES
    assert journal_mode == "wal"
    assert {
        "one_record_verdict_idx",
        "one_reassessment_idx",
        "one_open_trigger_escalation_idx",
        "scorecard_window_idx",
        "readback_due_idx",
    } <= indexes
    assert list(store.events()) == []


def test_open_refuses_a_changed_migration_or_a_newer_schema(tmp_path: Path) -> None:
    _open(tmp_path)
    with closing(_raw(tmp_path)) as raw:
        raw.execute("UPDATE schema_migrations SET sha256 = ?", ("0" * 64,))
    with pytest.raises(StoreFailure) as changed:
        _open(tmp_path)
    assert changed.value.code == "store_failure"
    assert changed.value.detail.context == {"reason": "migration_checksum"}

    with closing(_raw(tmp_path)) as raw:
        raw.execute(
            "UPDATE schema_migrations SET sha256 = ?",
            (hashlib.sha256(MIGRATION.read_bytes()).hexdigest(),),
        )
        raw.execute(
            "INSERT INTO schema_migrations VALUES (2, 'future', ?, ?)", (SHA, AT)
        )
    with pytest.raises(StoreFailure) as newer:
        _open(tmp_path)
    assert newer.value.detail.context == {"reason": "schema_newer"}


@pytest.mark.parametrize(
    "change",
    [
        {"workspace_root": Path("relative")},
        {"path": Path("relative.db")},
        {"busy_timeout_ms": -1},
        {"inline_max_bytes": 0},
    ],
)
def test_open_rejects_invalid_requests_as_internal_error(
    tmp_path: Path, change: dict[str, object]
) -> None:
    values = {
        "workspace_root": tmp_path,
        "path": tmp_path / "assay.db",
        "busy_timeout_ms": 5_000,
        "inline_max_bytes": 1,
    } | change
    with pytest.raises(InternalError) as caught:
        open_sqlite_store(StoreOpenRequest(**values))  # type: ignore[arg-type]
    assert caught.value.code == "internal_error"
    assert caught.value.detail.context == {"exception_type": "ValueError"}
    assert not (tmp_path / "assay.db").exists()


def test_bootstrap_appends_genesis_once_and_reuses_the_key(tmp_path: Path) -> None:
    store = _open(tmp_path)
    first = _bootstrap(store, tmp_path)
    key_dir = tmp_path / ".assay" / "keys"
    key_files = {path.name: path.read_bytes() for path in key_dir.iterdir()}
    genesis = list(store.events())

    second = _bootstrap(_open(tmp_path), tmp_path)

    assert first.created is True
    assert second.created is False
    assert second.key == first.key
    assert second.signer.key_id == first.signer.key_id == first.key.key_id
    assert {path.name: path.read_bytes() for path in key_dir.iterdir()} == key_files
    assert sorted(key_files) == [
        f"ed25519-{first.key.key_id}.key",
        f"ed25519-{first.key.key_id}.pub",
    ]
    assert (key_dir / f"ed25519-{first.key.key_id}.key").stat().st_mode & 0o777 == (
        0o600
    )
    assert list(store.events()) == genesis
    created, opened = genesis
    assert (created.seq, created.type, created.prev_hash) == (
        1,
        "key.created",
        GENESIS_HASH,
    )
    assert created.actor.model_dump() == {
        "kind": "assay",
        "id": "bootstrap",
        "identity": "asserted",
    }
    assert created.payload == {
        "key_id": first.key.key_id,
        "public_key": first.key.public_key,
        "backend": "file",
        "created_at": created.payload["created_at"],  # type: ignore[index]
    }
    assert (opened.seq, opened.type, opened.prev_hash) == (
        2,
        "workspace.opened",
        created.hash,
    )
    assert opened.actor == created.actor
    for event in genesis:
        assert event.hash == event_hash(canonical_event_object(event))
    assert store.query(Key, active=True) == [first.key]
    assert store.get(Key, first.key.key_id) == first.key
    assert verify_chain(_lines(store)).valid


def test_bootstrap_observation_is_released_before_key_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _open(tmp_path)
    observed: list[tuple[str, int]] = []
    real_create = keyfile.create_file_signer
    real_unlock = keyfile.FileSigner.unlock

    def unlocked_event_count(step: str) -> None:
        with closing(_raw(tmp_path)) as raw:
            raw.execute("PRAGMA busy_timeout = 0")
            raw.execute("BEGIN IMMEDIATE")
            count = raw.execute("SELECT count(*) FROM events").fetchone()[0]
            raw.execute("ROLLBACK")
        observed.append((step, count))

    def create(key_dir: Path) -> Any:
        unlocked_event_count("create")
        return real_create(key_dir)

    def unlock(self: keyfile.FileSigner) -> None:
        unlocked_event_count("unlock")
        real_unlock(self)

    monkeypatch.setattr(keyfile, "create_file_signer", create)
    monkeypatch.setattr(keyfile.FileSigner, "unlock", unlock)

    result = _bootstrap(store, tmp_path)

    assert observed == [("create", 0), ("unlock", 0)]
    assert result.created is True
    assert [event.seq for event in store.events()] == [1, 2]


def test_racing_bootstraps_append_genesis_once(tmp_path: Path) -> None:
    _open(tmp_path)
    barrier = threading.Barrier(2)
    results: list[WorkspaceBootstrap] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            store = _open(tmp_path)
            barrier.wait()
            results.append(_bootstrap(store, tmp_path))
        except Exception as error:  # noqa: BLE001 - asserted empty below
            errors.append(error)

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(results) == 2
    assert results[0].key == results[1].key
    store = _open(tmp_path)
    assert [(event.seq, event.type) for event in store.events()] == [
        (1, "key.created"),
        (2, "workspace.opened"),
    ]
    assert store.query(Key, active=True) == [results[0].key]
    private_keys = list((tmp_path / ".assay" / "keys").glob("ed25519-*.key"))
    assert [path.name for path in private_keys] == [
        f"ed25519-{results[0].key.key_id}.key"
    ]


def test_lost_bootstrap_race_returns_the_winning_key_and_appends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _open(tmp_path)
    winner: list[WorkspaceBootstrap] = []
    real_create = keyfile.create_file_signer
    outcomes: list[AppendOutcome] = []
    real_compare = SqliteStateStore.compare_and_append

    def create_after_winner(key_dir: Path) -> Any:
        if not winner:
            monkeypatch.setattr(keyfile, "create_file_signer", real_create)
            winner.append(_bootstrap(_open(tmp_path), tmp_path))
        return real_create(key_dir)

    def compare_and_append(self: SqliteStateStore, *args: Any) -> AppendOutcome:
        outcome = real_compare(self, *args)
        outcomes.append(outcome)
        return outcome

    monkeypatch.setattr(keyfile, "create_file_signer", create_after_winner)
    monkeypatch.setattr(SqliteStateStore, "compare_and_append", compare_and_append)

    loser = _bootstrap(store, tmp_path)

    assert loser.created is False
    assert loser.key == winner[0].key
    assert loser.signer.key_id == winner[0].key.key_id
    assert outcomes[-1] == AppendOutcome(
        committed=False,
        conflict="bootstrap_key_exists",
        existing=_dump(winner[0].key),
    )
    assert [event.seq for event in store.events()] == [1, 2]
    assert sorted(
        path.name for path in (tmp_path / ".assay" / "keys").glob("ed25519-*")
    ) == [f"ed25519-{loser.key.key_id}.key", f"ed25519-{loser.key.key_id}.pub"]


def test_bootstrap_without_a_genesis_key_is_an_integrity_failure(
    tmp_path: Path,
) -> None:
    store = _open(tmp_path)
    _bootstrap(store, tmp_path)
    with closing(_raw(tmp_path)) as raw:
        raw.execute("DELETE FROM keys")

    with pytest.raises(IntegrityFailure) as caught:
        _bootstrap(store, tmp_path)

    assert caught.value.detail.context == {"check": "genesis_invalid", "seq": 1}
    assert [event.seq for event in store.events()] == [1, 2]


def test_append_assigns_explicit_sequence_prev_hash_and_head(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    genesis = list(store.events())

    third = store.append(_registration("task-1"))
    fourth = store.append(_registration("task-2"))

    assert (third.seq, third.prev_hash) == (3, genesis[-1].hash)
    assert (fourth.seq, fourth.prev_hash) == (4, third.hash)
    for event in (third, fourth):
        assert event.hash == event_hash(canonical_event_object(event))
    assert list(store.events()) == [*genesis, third, fourth]
    assert [event.seq for event in store.events(after_seq=2)] == [3, 4]
    heads: list[ChainHead] = []
    precondition = _Precondition()

    def build(view: CommitView) -> AppendBatch:
        heads.append(view.head)
        return AppendBatch(events=(_registration("task-3"),))

    outcome = store.compare_and_append(precondition, build)
    assert precondition.views[0] is not None
    assert heads == [ChainHead(seq=4, hash=fourth.hash)]
    assert outcome.committed is True
    assert [event.seq for event in outcome.events] == [5]
    report = verify_chain(_lines(store))
    assert report.valid
    assert report.head == ChainHead(seq=5, hash=outcome.events[0].hash)


def test_events_after_seq_must_not_be_negative(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    with pytest.raises(InternalError) as caught:
        store.events(after_seq=-1)
    assert caught.value.detail.context == {"exception_type": "ValueError"}
    assert [event.seq for event in store.events(after_seq=2)] == []


def test_events_page_through_more_than_one_thousand_rows(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    drafts = tuple(_registration(f"task-{index}") for index in range(1_001))
    store.compare_and_append(_Precondition(), lambda view: AppendBatch(events=drafts))

    seqs = [event.seq for event in store.events()]

    assert seqs == list(range(1, 1_004))
    assert verify_chain(_lines(store)).valid


@pytest.mark.parametrize(
    "shape",
    [
        lambda drafts: (_registration(),),
        lambda drafts: (drafts[0],),
        lambda drafts: (drafts[1], drafts[0]),
        lambda drafts: (drafts[0], drafts[1], drafts[2]),
        lambda drafts: (
            drafts[0].model_copy(
                update={"actor": drafts[0].actor.model_copy(update={"id": "rotation"})}
            ),
            drafts[1],
        ),
    ],
    ids=["registration", "key-only", "reversed", "extra-event", "wrong-actor"],
)
def test_empty_store_accepts_only_the_exact_genesis_batch(
    tmp_path: Path,
    shape: Callable[[list[EventDraft]], tuple[EventDraft, ...]],
) -> None:
    store = _open(tmp_path)
    with pytest.raises(InternalError):
        store.compare_and_append(_Precondition(), _batch(*shape(_base_drafts())))
    assert list(store.events()) == []
    assert store.query(Key) == []


@pytest.mark.parametrize("event_type", ["key.created", "workspace.opened"])
def test_genesis_events_cannot_be_appended_again(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    event_type: str,
) -> None:
    store, bootstrap = workspace
    genesis = {event.type: event for event in store.events()}

    with pytest.raises(InternalError):
        store.append(
            _draft(
                event_type,
                genesis[event_type].payload,
                kind="assay",
                id="bootstrap",
            )
        )

    assert [event.seq for event in store.events()] == [1, 2]
    assert store.query(Key, active=True) == [bootstrap.key]


def test_task_cancellation_marks_the_task_cancelled(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    store.append(_registration())
    store.append(
        _draft(
            "task.cancelled",
            {
                "task_id": "task-1",
                "reason": "Stop",
                "cancelled_escalation_ids": [],
                "withdrawn_outcome_ids": [],
                "closed_readback_verdict_ids": [],
                "signed_request": None,
            },
        )
    )
    task = store.get(Task, "task-1")
    assert task is not None
    assert task.state == "cancelled"


def test_stored_history_matches_the_minimal_history_fixture(tmp_path: Path) -> None:
    store = _open(tmp_path)

    appended = _load_base_history(store)

    assert _lines(store) == BASE_HISTORY.read_bytes().splitlines()
    assert [event.seq for event in appended] == [1, 2, 3]
    assert ChainHead(seq=appended[-1].seq, hash=appended[-1].hash) == (
        ChainHead.model_validate(TAMPER_EXPECTED["base_head"])
    )


def _mutate(raw: sqlite3.Connection) -> None:
    raw.execute(
        "UPDATE events SET payload_json = json_set(payload_json, '$.trust_tier', "
        "'co-located') WHERE seq = 2"
    )


def _remove(raw: sqlite3.Connection) -> None:
    raw.execute("DELETE FROM events WHERE seq = 2")


def _reorder(raw: sqlite3.Connection) -> None:
    raw.execute("UPDATE events SET seq = 1000 WHERE seq = 2")
    raw.execute("UPDATE events SET seq = 2 WHERE seq = 3")
    raw.execute("UPDATE events SET seq = 3 WHERE seq = 1000")


@pytest.mark.parametrize(
    ("tamper", "expected"),
    [
        (_mutate, [("chain_hash", 2)]),
        (_remove, [("chain_gap", 3), ("chain_prev_hash", 3)]),
        (
            _reorder,
            [
                ("chain_prev_hash", 2),
                ("chain_hash", 2),
                ("chain_prev_hash", 3),
                ("chain_hash", 3),
            ],
        ),
    ],
    ids=["mutation", "removal", "reorder"],
)
def test_store_tampering_is_detected_by_chain_verification(
    tmp_path: Path,
    tamper: Callable[[sqlite3.Connection], None],
    expected: list[tuple[str, int]],
) -> None:
    store = _open(tmp_path)
    _load_base_history(store)
    with closing(_raw(tmp_path)) as raw:
        tamper(raw)

    report = verify_chain(_lines(store))

    assert not report.valid
    assert sorted((error.code, error.seq) for error in report.errors) == sorted(
        expected
    )


def test_store_truncation_keeps_a_valid_prefix_with_an_older_head(
    tmp_path: Path,
) -> None:
    store = _open(tmp_path)
    _load_base_history(store)
    with closing(_raw(tmp_path)) as raw:
        raw.execute("DELETE FROM events WHERE seq = 3")

    report = verify_chain(_lines(store))

    assert report.valid
    assert report.head == ChainHead.model_validate(
        TAMPER_EXPECTED["cases"]["truncate"]["head"]
    )
    assert report.head != ChainHead.model_validate(TAMPER_EXPECTED["base_head"])


def test_workspace_metadata_keeps_the_eight_null_ci_fields(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    opened = next(event for event in store.events() if event.seq == 2)
    with closing(_raw(tmp_path)) as raw:
        row = raw.execute(
            "SELECT mode, trust_tier, metadata_json, opened_seq FROM workspace_metadata"
        ).fetchone()
    expected = json.dumps(
        _dump(WorkspaceOpenedV1(mode="persistent", trust_tier="co-located")),
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert row == ("persistent", "co-located", expected, 2)
    assert opened.payload == json.loads(expected)
    assert json.loads(expected)["repository"] is None
    assert len([value for value in json.loads(expected).values() if value is None]) == 8


def test_projections_follow_registration_intake_verdict_and_scorecard(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    registered = store.append(_registration())
    intake = _outcome_payload()
    submitted = store.append(_draft("outcome.submitted", _dump(intake)))
    verdict_id = _ulid()

    outcome = store.compare_and_append(
        _Precondition(), _verdict_batch(bootstrap.signer, verdict_id)
    )

    assert outcome.committed is True
    issued, scored = outcome.events
    task = store.get(Task, "task-1")
    assert task == TaskRegisteredV1.model_validate(registered.payload).task
    assert store.query(Task, task_type="software", work_type="delivery") == [task]
    assert store.query(Task, state="cancelled") == []
    dod = store.get(DefinitionOfDone, ("task-1", 1))
    assert dod == TaskRegisteredV1.model_validate(registered.payload).dod
    assert store.query(DefinitionOfDone, task_id="task-1", standard_hash=SHA) == [dod]
    assert store.query(RecordedStandard) == []

    stored_outcome = store.get(Outcome, ("task-1", "outcome-1"))
    assert stored_outcome is not None
    assert stored_outcome.state == "assessed"
    assert stored_outcome.model_copy(update={"state": "submitted"}) == intake.outcome
    assert store.query(Outcome, task_id="task-1", state="assessed") == [stored_outcome]
    assert store.query(Outcome, worker_agent_id="worker-1") == [stored_outcome]
    assert store.query(Outcome, state="submitted") == []
    assert store.query(EvidenceItem, task_id="task-1", outcome_id="outcome-1") == list(
        intake.outcome.evidence
    )
    assert (
        store.get(EvidenceItem, ("task-1", "outcome-1", "inline-report"))
        == (intake.outcome.evidence[0])
    )

    verdict = store.get(Verdict, verdict_id)
    assert verdict == VerdictIssuedV1.model_validate(issued.payload).verdict
    assert verdict is not None and verdict.chain_seq == submitted.seq
    assert store.query(
        Verdict, task_id="task-1", outcome_id="outcome-1", kind="record", current=True
    ) == [verdict]
    assert store.query(Verdict, origin="imported") == []
    fact = store.get(ScorecardFact, verdict_id)
    assert fact == ScorecardUpdatedV1.model_validate(scored.payload).fact
    assert store.query(
        ScorecardFact,
        agent_id="worker-1",
        task_type="software",
        work_type="delivery",
        standard_hash=SHA,
    ) == [fact]
    with closing(_raw(tmp_path)) as raw:
        assert raw.execute(
            "SELECT submission_request_hash, event_seq, updated_seq FROM outcomes"
        ).fetchone() == ("b" * 64, submitted.seq, issued.seq)
    assert verify_chain(_lines(store)).valid


def test_registration_with_a_recorded_standard_projects_it(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    body = {"criteria": [{"id": "approval", "check": "human"}]}
    standard = StandardIdentity(ref="packs/software/delivery", version="1", hash=SHA)
    recorded = StandardRecordedV1(
        standard=standard,
        template_ref="packs/software/delivery",
        template_version="1",
        body=body,
        body_hash=domain_digest(b"ASSAY-TEMPLATE-BODY-V1\x00", body),
    )

    outcome = store.compare_and_append(
        _Precondition(),
        _batch(
            _draft("standard.recorded", _dump(recorded)),
            _registration(standard=standard, standard_recorded=True),
        ),
    )

    assert [event.type for event in outcome.events] == [
        "standard.recorded",
        "task.registered",
    ]
    assert store.get(RecordedStandard, ("packs/software/delivery", "1")) == recorded
    assert store.get(RecordedStandard, ("packs/software/delivery", "2")) is None
    with pytest.raises(InternalError):
        store.get(RecordedStandard, SHA)
    assert store.query(
        RecordedStandard, standard_ref="packs/software/delivery", standard_version="1"
    ) == [recorded]
    assert store.query(RecordedStandard, standard_hash=SHA) == [recorded]


def test_a_recorded_standard_needs_its_registration_companion(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    body = {"criteria": []}
    recorded = StandardRecordedV1(
        standard=StandardIdentity(ref="packs/software/delivery", version="1", hash=SHA),
        template_ref="packs/software/delivery",
        template_version="1",
        body=body,
        body_hash=domain_digest(b"ASSAY-TEMPLATE-BODY-V1\x00", body),
    )

    with pytest.raises(InternalError):
        store.append(_draft("standard.recorded", _dump(recorded)))
    with pytest.raises(InternalError):
        store.append(_registration(standard_recorded=True))

    assert [event.seq for event in store.events()] == [1, 2]


def test_a_dod_version_advances_its_open_task(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    store.append(_registration())
    task, dod = _task_and_dod("task-1", HAND_WRITTEN)

    def version(
        task_id: str, previous: int, *, standard_recorded: bool = False
    ) -> EventDraft:
        payload = DodVersionRecordedV1(
            task_id=task_id,
            dod=dod.model_copy(update={"task_id": task_id, "version": previous + 1}),
            previous_version=previous,
            assigned_to="agent-2",
            standard_recorded=standard_recorded,
        )
        return _draft("dod.version_recorded", _dump(payload))

    for refused in (
        version("task-1", 1, standard_recorded=True),
        version("task-1", 2),
        version("task-9", 1),
    ):
        with pytest.raises(InternalError):
            store.append(refused)
    assert [event.seq for event in store.events()] == [1, 2, 3]

    appended = store.append(version("task-1", 1))

    assert store.get(Task, "task-1") == task.model_copy(
        update={"current_dod_version": 2, "assigned_to": "agent-2"}
    )
    assert store.get(DefinitionOfDone, ("task-1", 1)) == dod
    assert store.get(DefinitionOfDone, ("task-1", 2)) == dod.model_copy(
        update={"version": 2}
    )
    with closing(_raw(tmp_path)) as raw:
        assert raw.execute("SELECT updated_seq FROM tasks").fetchone() == (
            appended.seq,
        )
    assert verify_chain(_lines(store)).valid


def test_a_second_record_verdict_rolls_back_the_whole_batch(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    store.append(_registration())
    store.append(_draft("outcome.submitted", _dump(_outcome_payload())))
    first = _ulid()
    store.compare_and_append(_Precondition(), _verdict_batch(bootstrap.signer, first))
    before = _lines(store)

    with pytest.raises(InternalError):
        store.compare_and_append(
            _Precondition(), _verdict_batch(bootstrap.signer, _ulid())
        )

    assert _lines(store) == before
    assert [verdict.verdict_id for verdict in store.query(Verdict)] == [first]


def test_a_verdict_for_an_unknown_outcome_rolls_back(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    store.append(_registration())

    with pytest.raises(InternalError):
        store.compare_and_append(
            _Precondition(), _verdict_batch(bootstrap.signer, _ulid())
        )

    assert [event.seq for event in store.events()] == [1, 2, 3]
    assert store.query(Verdict) == []
    assert store.query(ScorecardFact) == []


def test_commit_view_exposes_only_head_get_and_query(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    precondition = _Precondition()
    seen: list[CommitView] = []

    def build(view: CommitView) -> AppendBatch:
        seen.append(view)
        assert view.query(Key, active=True) == [bootstrap.key]
        assert view.get(Task, "task-1") is None
        for name in dir(view):
            value = getattr(view, name, None)
            assert not isinstance(value, sqlite3.Connection | sqlite3.Cursor), name
        return AppendBatch(events=(_registration(),))

    store.compare_and_append(precondition, build)

    (view,) = seen
    assert precondition.views == [view]
    public = {name for name in dir(view) if not name.startswith("_")}
    assert public == {"head", "get", "query"}
    assert not hasattr(view, "__dict__")
    with pytest.raises(InternalError):
        view.get(Task, "task-1")
    with pytest.raises(InternalError):
        _ = view.head


def test_precondition_conflict_returns_existing_and_appends_nothing(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, bootstrap = workspace
    recorded: list[int] = []
    monkeypatch.setattr(oplog, "add_events", recorded.append)
    built: list[CommitView] = []
    existing = _dump(bootstrap.key)

    outcome = store.compare_and_append(
        _Precondition(
            PreconditionResult(
                satisfied=False, conflict_code="active_key_changed", existing=existing
            )
        ),
        lambda view: built.append(view) or AppendBatch(events=(_registration(),)),
    )

    assert outcome == AppendOutcome(
        committed=False, conflict="active_key_changed", existing=existing
    )
    assert built == []
    assert recorded == []
    assert [event.seq for event in store.events()] == [1, 2]


def test_add_events_receives_the_batch_length_after_commit_only(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store, _ = workspace
    recorded: list[int] = []
    committed_before_record: list[int] = []

    def add_events(count: int) -> None:
        committed_before_record.append(len(list(_open(tmp_path).events())))
        recorded.append(count)

    monkeypatch.setattr(oplog, "add_events", add_events)

    store.append(_registration("task-1"))
    store.compare_and_append(
        _Precondition(), _batch(_registration("task-2"), _registration("task-3"))
    )
    with pytest.raises(InternalError):
        store.append(_registration("task-1"))

    assert recorded == [1, 2]
    assert committed_before_record == [3, 5]


def _io_error() -> sqlite3.Error:
    error = sqlite3.OperationalError("disk I/O error near INSERT INTO events")
    error.sqlite_errorcode = 10 | (3 << 8)  # type: ignore[attr-defined]
    return error


def _full_error() -> sqlite3.Error:
    error = sqlite3.OperationalError("database or disk is full: INSERT")
    error.sqlite_errorcode = 13  # type: ignore[attr-defined]
    return error


@pytest.mark.parametrize(
    ("raised", "code", "context"),
    [
        (
            lambda: NotFound("not_found", context={"entity": "task", "id": "task-1"}),
            "not_found",
            {"entity": "task", "id": "task-1"},
        ),
        (lambda: ValueError("SELECT secret"), "internal_error", None),
        (
            lambda: sqlite3.IntegrityError("UNIQUE constraint failed: tasks.task_id"),
            "internal_error",
            {"exception_type": "IntegrityError"},
        ),
        (_io_error, "store_failure", {"reason": "io"}),
        (_full_error, "store_failure", {"reason": "full"}),
    ],
    ids=["assay-error", "value-error", "integrity-error", "ioerr", "full"],
)
@pytest.mark.parametrize("stage", ["precondition", "build"])
def test_callback_failures_map_to_typed_errors_without_sql(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    raised: Callable[[], BaseException],
    code: str,
    context: dict[str, object] | None,
    stage: str,
) -> None:
    store, _ = workspace
    error = raised()

    class Failing:
        def check(self, view: CommitView) -> PreconditionResult:
            if stage == "precondition":
                raise error
            return PreconditionResult(satisfied=True)

    def build(view: CommitView) -> AppendBatch:
        raise error

    with pytest.raises(AssayError) as caught:
        store.compare_and_append(Failing(), build)

    assert caught.value.code == code
    if isinstance(error, AssayError):
        assert caught.value is error
    else:
        assert caught.value.__cause__ is error
        expected = context or {"exception_type": type(error).__qualname__}
        assert caught.value.detail.context == expected
    serialized = json.dumps(caught.value.detail.model_dump(mode="json"))
    assert "INSERT" not in serialized and "SELECT" not in serialized
    assert "UNIQUE" not in serialized
    assert [event.seq for event in store.events()] == [1, 2]


def test_reducer_constraint_failures_are_internal_errors(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace
    store.append(_registration())

    with pytest.raises(InternalError) as caught:
        store.append(_registration())

    assert caught.value.detail.context == {"exception_type": "IntegrityError"}
    assert isinstance(caught.value.__cause__, sqlite3.IntegrityError)
    assert [event.seq for event in store.events()] == [1, 2, 3]


def test_a_held_write_lock_yields_retryable_store_busy(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store = _open(tmp_path, busy_timeout_ms=50)
    with closing(_raw(tmp_path)) as raw:
        raw.execute("BEGIN IMMEDIATE")
        with pytest.raises(StoreFailure) as caught:
            store.append(_registration())
        raw.execute("ROLLBACK")

    assert caught.value.code == "store_busy"
    assert caught.value.detail.retryable is True
    assert caught.value.detail.context == {"busy_timeout_ms": 50}
    assert assay.ERROR_REGISTRY["store_busy"].exit_code == 1
    assert [event.seq for event in store.events()] == [1, 2]


@pytest.mark.parametrize(
    ("call", "args", "kwargs"),
    [
        ("get", (Event, 1), {}),
        ("get", (Task, ("task-1",)), {}),
        ("get", (DefinitionOfDone, "task-1"), {}),
        ("get", (Outcome, ("task-1", 1)), {}),
        ("query", (Task,), {"assigned_to": "worker-1"}),
        ("query", (Key,), {"active": "yes"}),
        ("query", (dict,), {}),
    ],
)
def test_reads_reject_unlisted_models_keys_and_filters(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    call: str,
    args: tuple[object, ...],
    kwargs: dict[str, object],
) -> None:
    store, _ = workspace
    with pytest.raises(InternalError) as caught:
        getattr(store, call)(*args, **kwargs)
    assert caught.value.detail.context == {"exception_type": "TypeError"}


def test_invalid_stored_rows_are_integrity_failures(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    registered = store.append(_registration())
    with closing(_raw(tmp_path)) as raw:
        raw.execute("UPDATE tasks SET task_json = '{\"task_id\": 1}'")
        raw.execute("UPDATE events SET schema_id = 'other/v9' WHERE seq = 2")

    with pytest.raises(IntegrityFailure) as projection:
        store.get(Task, "task-1")
    with pytest.raises(IntegrityFailure) as event:
        list(store.events())

    assert projection.value.detail.context == {
        "check": "projection_invalid",
        "seq": registered.seq,
    }
    assert event.value.detail.context == {"check": "event_invalid", "seq": 2}


def test_sqlite_store_satisfies_the_public_protocol(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, _ = workspace

    def check(candidate: StateStore) -> None:
        assert [event.seq for event in candidate.events()] == [1, 2]

    check(store)
    assert assay.StateStore is StateStore


def test_rebuild_restores_a_deleted_projection(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    store.append(_registration())
    with closing(_raw(tmp_path)) as raw:
        raw.execute("PRAGMA foreign_keys = OFF")
        raw.execute("DELETE FROM tasks")

    assert store.get(Task, "task-1") is None
    report = store.rebuild()

    assert store.get(Task, "task-1") is not None
    assert report.event_count == report.head_seq == 3
    assert report.table_counts["tasks"] == 1
    assert report.table_counts["keys"] == 1


def test_rebuild_of_a_broken_chain_preserves_projections(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    store.append(_registration())
    with closing(_raw(tmp_path)) as raw:
        raw.execute("UPDATE events SET hash = ? WHERE seq = 3", ("ab" * 32,))

    with pytest.raises(IntegrityFailure) as caught:
        store.rebuild()

    assert caught.value.detail.context == {"check": "chain_hash", "seq": 3}
    assert store.get(Task, "task-1") is not None


def test_backup_opens_at_the_snapshot_head(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    store.append(_registration())
    destination = tmp_path / "backup.db"

    report = store.backup(destination)

    copied = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=tmp_path / "backup-root",
            path=destination,
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )
    assert [event.hash for event in copied.events()] == [
        event.hash for event in store.events()
    ]
    assert report.destination_seq == report.source_snapshot_seq == 3
    assert report.destination_hash == report.source_snapshot_hash
    assert report.source_after_seq == report.source_snapshot_seq
    assert report.event_count == 3


def test_rotation_keeps_the_retired_public_key(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    result = rotate_workspace_key(
        store,
        key_dir=tmp_path / ".assay" / "keys",
        actor=Actor(kind="human", id="owner"),
    )

    keys = store.query(Key)
    assert result.created.key_id != bootstrap.key.key_id
    assert {key.key_id for key in keys} == {
        bootstrap.key.key_id,
        result.created.key_id,
    }
    retired = store.get(Key, bootstrap.key.key_id)
    assert retired is not None
    assert retired.public_key == bootstrap.key.public_key
    assert retired.retired_at is not None
    assert store.query(Key, active=True)[0].key_id == result.created.key_id
    assert [event.type for event in store.events()][-2:] == [
        "key.created",
        "key.retired",
    ]
    for name in ("append", "compare_and_append", "events", "get", "query"):
        assert callable(getattr(store, name))
    assert not any(
        isinstance(value, sqlite3.Connection | sqlite3.Cursor)
        for value in vars(store).values()
    )


def _accept(
    store: SqliteStateStore,
    bootstrap: WorkspaceBootstrap,
    *,
    binding: bool,
) -> str:
    store.append(_binding_registration() if binding else _registration())
    store.append(_draft("outcome.submitted", _dump(_outcome_payload())))
    verdict_id = _ulid()
    store.compare_and_append(
        _Precondition(), _verdict_batch(bootstrap.signer, verdict_id)
    )
    return verdict_id


def _expectation(root: Path) -> tuple[object, ...] | None:
    with closing(_raw(root)) as raw:
        row = raw.execute(
            "SELECT verdict_id, state, due_at, closed_reason, "
            "(SELECT count(*) FROM readback_missing) "
            "FROM readback_expectations"
        ).fetchone()
    return None if row is None else tuple(row)


def test_binding_verdict_opens_one_readback_expectation(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)

    assert _expectation(tmp_path) == (
        verdict_id,
        "pending",
        "2026-11-15T09:00:00Z",
        None,
        0,
    )


def _sweep(verdict_id: str) -> tuple[EventDraft, EventDraft, EventDraft]:
    escalation_id = _ulid()
    return (
        _draft(
            "readback.missing",
            _dump(
                ReadbackMissingV1(
                    verdict_id=verdict_id,
                    due_at=DUE,
                    escalation_id=escalation_id,
                )
            ),
            kind="assay",
            id="sweep",
            effective_at=DUE,
        ),
        _draft(
            "escalation.opened",
            _dump(
                EscalationOpenedV1(
                    escalation=Escalation(
                        escalation_id=escalation_id,
                        task_id="task-1",
                        outcome_id="outcome-1",
                        verdict_id=verdict_id,
                        criterion_id="approval",
                        trigger=None,
                        options=("reject",),
                        deadline=DUE,
                        default="reject",
                        opened_at=DUE,
                        state="open",
                    )
                )
            ),
            kind="assay",
            id="sweep",
            effective_at=DUE,
        ),
        _draft(
            "readback.closed",
            _dump(ReadbackClosedV1(verdict_id=verdict_id, reason="missing")),
            kind="assay",
            id="sweep",
            effective_at=DUE,
        ),
    )


def test_readback_closure_is_the_only_state_change(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    missing, opened, closed = _sweep(verdict_id)

    with pytest.raises(InternalError) as caught:
        store.append(closed)
    assert caught.value.detail.context == {"exception_type": "ValueError"}
    assert _expectation(tmp_path)[1] == "pending"

    store.compare_and_append(_Precondition(), _batch(missing, opened))
    assert _expectation(tmp_path)[1:] == ("pending", DUE, None, 1)

    with pytest.raises(InternalError):
        store.append(closed)
    assert _expectation(tmp_path)[1] == "pending"


def test_a_leaked_expectation_cannot_later_go_missing(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    store.compare_and_append(_Precondition(), _batch(*_sweep(verdict_id)))
    before = _lines(store)

    with pytest.raises(InternalError):
        store.append(
            _draft(
                "readback.missing",
                _dump(
                    ReadbackMissingV1(
                        verdict_id=verdict_id,
                        due_at="2026-11-15T09:00:00Z",
                        escalation_id=_ulid(),
                    )
                ),
                kind="assay",
                id="sweep",
            )
        )

    assert _lines(store) == before
    assert _expectation(tmp_path)[1] == "leaked"
    assert _expectation(tmp_path)[4] == 1


def test_rebuild_reproduces_readback_state(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    store.compare_and_append(_Precondition(), _batch(*_sweep(verdict_id)))
    with closing(_raw(tmp_path)) as raw:
        raw.execute("DELETE FROM readback_expectations")
        raw.execute("DELETE FROM readback_missing")

    assert _expectation(tmp_path) is None
    store.rebuild()

    assert _expectation(tmp_path) == (
        verdict_id,
        "leaked",
        "2026-11-15T09:00:00Z",
        "missing",
        1,
    )


def _signal(verdict_id: str, *, kind: str, signal_id: str | None = None) -> EventDraft:
    chosen = signal_id or _ulid()
    signal = OutcomeSignal(
        signal_id=chosen,
        verdict_id=verdict_id,
        kind=kind,  # type: ignore[arg-type]
        source="host",
        at=AT,
        reason=kind,
    )
    manifest = _readback_manifest(verdict_id, chosen) if kind == "committed" else None
    return _draft(
        "signal.recorded",
        _dump(SignalRecordedV1(signal=signal, readback_manifest=manifest)),
    )


def _readback_manifest(verdict_id: str, signal_id: str) -> ReadbackEvidenceManifest:
    item = ReadbackEvidenceItem(
        name="report",
        media_type="text/plain",
        ref="report",
        fetch_state="not_fetched",
        source_match="mismatch",
    )
    draft = ReadbackEvidenceManifest.model_construct(
        schema_="assay/v0.1",
        verdict_id=verdict_id,
        signal_id=signal_id,
        evidence=(item,),
        manifest_hash=SHA,
    )
    payload = draft.model_dump(mode="json", by_alias=True, exclude={"manifest_hash"})
    return ReadbackEvidenceManifest.model_validate(
        payload
        | {"manifest_hash": domain_digest(b"ASSAY-READBACK-MANIFEST-V1\x00", payload)}
    )


def _readback_row(root: Path) -> tuple[object, ...]:
    with closing(_raw(root)) as raw:
        row = raw.execute(
            "SELECT state, first_signal_id, closed_reason, "
            "(SELECT count(*) FROM readback_mismatches), "
            "(SELECT count(*) FROM readback_duplicates) "
            "FROM readback_expectations"
        ).fetchone()
    assert row is not None
    return tuple(row)


def test_not_executed_closes_without_a_leak(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    signal = _signal(verdict_id, kind="not_executed")
    signal_id = signal.payload["signal"]["signal_id"]

    store.compare_and_append(
        _Precondition(),
        _batch(
            signal,
            _draft(
                "readback.closed",
                _dump(
                    ReadbackClosedV1(
                        verdict_id=verdict_id,
                        reason="not_executed",
                        signal_id=signal_id,
                    )
                ),
            ),
        ),
    )

    assert _readback_row(tmp_path) == ("not_executed", signal_id, "not_executed", 0, 0)
    store.rebuild()
    assert _readback_row(tmp_path) == ("not_executed", signal_id, "not_executed", 0, 0)


def test_duplicate_after_not_executed_leaks_and_keeps_the_first_signal(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    first = _signal(verdict_id, kind="not_executed")
    first_id = first.payload["signal"]["signal_id"]
    store.compare_and_append(
        _Precondition(),
        _batch(
            first,
            _draft(
                "readback.closed",
                _dump(
                    ReadbackClosedV1(
                        verdict_id=verdict_id,
                        reason="not_executed",
                        signal_id=first_id,
                    )
                ),
            ),
        ),
    )
    later = _signal(verdict_id, kind="committed")
    later_id = later.payload["signal"]["signal_id"]
    escalation_id = _ulid()
    store.compare_and_append(
        _Precondition(),
        _batch(
            later,
            _draft(
                "readback.duplicate",
                _dump(
                    ReadbackDuplicateV1(
                        verdict_id=verdict_id,
                        signal_id=later_id,
                        first_signal_id=first_id,
                        escalation_id=escalation_id,
                    )
                ),
            ),
            _draft(
                "escalation.opened",
                _dump(
                    EscalationOpenedV1(
                        escalation=Escalation(
                            escalation_id=escalation_id,
                            task_id="task-1",
                            outcome_id="outcome-1",
                            verdict_id=verdict_id,
                            criterion_id="approval",
                            trigger=None,
                            options=("reject",),
                            deadline=DUE,
                            default="reject",
                            opened_at=AT,
                            state="open",
                        )
                    )
                ),
            ),
            _draft(
                "readback.closed",
                _dump(
                    ReadbackClosedV1(
                        verdict_id=verdict_id,
                        reason="duplicate",
                        signal_id=later_id,
                    )
                ),
            ),
        ),
    )
    assert _readback_row(tmp_path) == ("leaked", first_id, "duplicate", 0, 1)
    before = _lines(store)
    with pytest.raises(InternalError):
        store.append(
            _draft(
                "readback.closed",
                _dump(
                    ReadbackClosedV1(
                        verdict_id=verdict_id,
                        reason="duplicate",
                        signal_id=later_id,
                    )
                ),
            )
        )
    assert _lines(store) == before


def test_a_late_signal_after_missing_is_not_a_duplicate(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    store.compare_and_append(_Precondition(), _batch(*_sweep(verdict_id)))
    signal = _signal(verdict_id, kind="committed")
    signal_id = signal.payload["signal"]["signal_id"]

    store.append(signal)

    assert _readback_row(tmp_path) == ("leaked", signal_id, "missing", 0, 0)


def test_mismatch_does_not_change_state_until_closure(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    signal = _signal(verdict_id, kind="committed")
    payload = signal.payload
    signal_id = payload["signal"]["signal_id"]  # type: ignore[index]
    manifest_hash = payload["readback_manifest"]["manifest_hash"]  # type: ignore[index]
    store.compare_and_append(
        _Precondition(),
        _batch(
            signal,
            _draft(
                "readback.mismatch",
                _dump(
                    ReadbackMismatchV1(
                        verdict_id=verdict_id,
                        signal_id=signal_id,
                        reason="assertion_false",
                        diagnostics=ReadbackMismatchDiagnosticsV1(
                            manifest_hash=manifest_hash,
                            artifact_digest=SHA,
                            early=False,
                            assertion_status="assertion_false",
                            assertion_reason="false",
                        ),
                        escalation_id=_ulid(),
                    )
                ),
            ),
        ),
    )

    row = _readback_row(tmp_path)
    assert row[0] == "pending"
    assert row[1] == signal_id
    assert row[2] is None
    assert row[3] == 1

    with pytest.raises(InternalError):
        store.append(
            _draft(
                "readback.closed",
                _dump(
                    ReadbackClosedV1(
                        verdict_id=verdict_id,
                        reason="mismatch",
                        signal_id=signal_id,
                    )
                ),
            )
        )

    assert _readback_row(tmp_path)[:3] == ("pending", signal_id, None)


def test_pre_and_post_rotation_verdicts_verify_against_the_key_then_active(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, bootstrap = workspace
    first_id = _accept(store, bootstrap, binding=False)
    rotated = rotate_workspace_key(
        store,
        key_dir=tmp_path / ".assay" / "keys",
        actor=Actor(kind="human", id="owner"),
    )
    signer = keyfile.load_file_signer(
        tmp_path / ".assay" / "keys", key_id=rotated.created.key_id
    )
    store.append(
        _draft(
            "outcome.submitted",
            _dump(_outcome_payload(outcome_id="outcome-2")),
        )
    )
    second_id = _ulid()
    store.compare_and_append(
        _Precondition(),
        _verdict_batch(signer, second_id, outcome_id="outcome-2"),
    )
    chain = verify_chain(_lines(store))
    timeline = build_key_timeline(store.events(), chain)
    verdicts = {item.verdict_id: item for item in store.query(Verdict)}
    checked: dict[str, str] = {}
    for event in store.events():
        if event.type != "verdict.issued":
            continue
        payload = event.payload
        verdict = verdicts[payload["verdict"]["verdict_id"]]  # type: ignore[index]
        report = verify_verdict(verdict, event, timeline)
        assert report.valid
        checked[verdict.verdict_id] = report.key_id

    assert checked == {
        first_id: bootstrap.key.key_id,
        second_id: rotated.created.key_id,
    }
    assert rotated.retired.key_id == bootstrap.key.key_id


def test_withdrawal_requires_a_submitted_outcome(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    store.append(_registration())
    store.append(_draft("outcome.submitted", _dump(_outcome_payload())))
    store.append(
        _draft(
            "outcome.withdrawn",
            _dump(
                OutcomeWithdrawnV1(
                    task_id="task-1", outcome_id="outcome-1", reason="task_cancelled"
                )
            ),
        )
    )
    withdrawn = store.query(Outcome)
    assert [item.state for item in withdrawn] == ["withdrawn"]

    store.append(
        _draft("outcome.submitted", _dump(_outcome_payload(outcome_id="outcome-2")))
    )
    store.compare_and_append(
        _Precondition(),
        _verdict_batch(bootstrap.signer, _ulid(), outcome_id="outcome-2"),
    )
    before = _lines(store)
    with pytest.raises(InternalError):
        store.append(
            _draft(
                "outcome.withdrawn",
                _dump(
                    OutcomeWithdrawnV1(
                        task_id="task-1",
                        outcome_id="outcome-2",
                        reason="task_cancelled",
                    )
                ),
            )
        )
    assert _lines(store) == before
    assert {item.outcome_id: item.state for item in store.query(Outcome)}[
        "outcome-2"
    ] == "assessed"


def test_assessment_failure_counter_matches_the_event(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap], tmp_path: Path
) -> None:
    store, _ = workspace
    store.append(_registration())
    store.append(_draft("outcome.submitted", _dump(_outcome_payload())))

    def failed(count: int) -> EventDraft:
        return _draft(
            "assessment.failed",
            _dump(
                AssessmentFailedV1(
                    failure_id=_ulid(),
                    task_id="task-1",
                    outcome_id="outcome-1",
                    cause={
                        "code": "dependency",
                        "retryable": True,
                        "safe_message": "again",
                    },
                    internal_attempts=count,
                    consecutive_failures=count,
                )
            ),
        )

    store.append(failed(1))
    store.append(failed(2))
    with closing(_raw(tmp_path)) as raw:
        row = raw.execute(
            "SELECT consecutive_count, last_failed_seq FROM assessment_failure_counters"
        ).fetchone()
    assert tuple(row) == (2, 6)

    before = _lines(store)
    with pytest.raises(InternalError):
        store.append(failed(2))
    assert _lines(store) == before


def test_backup_during_a_write_stays_at_the_snapshot(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, _ = workspace
    store.append(_registration())
    writer = _open(tmp_path)
    real = sqlite_store._copy_snapshot
    wrote = {"done": False}

    def copy(source: sqlite3.Connection, destination: Path) -> None:
        if not wrote["done"]:
            wrote["done"] = True
            writer.append(_draft("outcome.submitted", _dump(_outcome_payload())))
        real(source, destination)

    monkeypatch.setattr(sqlite_store, "_copy_snapshot", copy)
    report = store.backup(tmp_path / "during-write.db")

    assert report.destination_seq == report.source_snapshot_seq
    assert report.destination_hash == report.source_snapshot_hash
    assert report.source_after_seq == report.source_snapshot_seq + 1


def test_a_lost_rotation_returns_the_active_key(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, bootstrap = workspace
    key_dir = tmp_path / ".assay" / "keys"
    rotated = rotate_workspace_key(
        store, key_dir=key_dir, actor=Actor(kind="human", id="owner")
    )
    assert hasattr(rotated, "created")
    names = {path.name for path in key_dir.iterdir()}
    original = store.query

    def query(model: type[object], **filters: object) -> list[object]:
        if model is Key and filters.get("active") is True:
            return [bootstrap.key]
        return original(model, **filters)

    monkeypatch.setattr(store, "query", query)
    lost = rotate_workspace_key(
        store, key_dir=key_dir, actor=Actor(kind="human", id="owner")
    )

    assert lost.key_id == rotated.created.key_id
    assert {path.name for path in key_dir.iterdir()} == names


def _opened(verdict_id: str, escalation_id: str) -> EventDraft:
    return _draft(
        "escalation.opened",
        _dump(
            EscalationOpenedV1(
                escalation=Escalation(
                    escalation_id=escalation_id,
                    task_id="task-1",
                    outcome_id="outcome-1",
                    verdict_id=verdict_id,
                    criterion_id="approval",
                    trigger=None,
                    options=("reject",),
                    deadline=DUE,
                    default="reject",
                    opened_at=AT,
                    state="open",
                )
            )
        ),
    )


def _mismatch(
    verdict_id: str, signal_id: str, escalation_id: str, manifest_hash: str
) -> EventDraft:
    return _draft(
        "readback.mismatch",
        _dump(
            ReadbackMismatchV1(
                verdict_id=verdict_id,
                signal_id=signal_id,
                reason="assertion_false",
                diagnostics=ReadbackMismatchDiagnosticsV1(
                    manifest_hash=manifest_hash,
                    artifact_digest=SHA,
                    early=False,
                    assertion_status="assertion_false",
                    assertion_reason="false",
                ),
                escalation_id=escalation_id,
            )
        ),
    )


def _closed(verdict_id: str, reason: str, signal_id: str | None) -> EventDraft:
    return _draft(
        "readback.closed",
        _dump(
            ReadbackClosedV1(
                verdict_id=verdict_id,
                reason=reason,  # type: ignore[arg-type]
                signal_id=signal_id,
            )
        ),
    )


def test_pending_mismatch_closure_requires_the_matching_escalation(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    signal = _signal(verdict_id, kind="committed")
    signal_id = signal.payload["signal"]["signal_id"]  # type: ignore[index]
    manifest_hash = signal.payload["readback_manifest"]["manifest_hash"]  # type: ignore[index]
    mismatch_id = _ulid()
    before = _lines(store)
    with pytest.raises(InternalError):
        store.compare_and_append(
            _Precondition(),
            _batch(
                signal,
                _mismatch(verdict_id, signal_id, mismatch_id, manifest_hash),
                _opened(verdict_id, _ulid()),
                _closed(verdict_id, "mismatch", signal_id),
            ),
        )
    assert _lines(store) == before

    store.compare_and_append(
        _Precondition(),
        _batch(
            signal,
            _mismatch(verdict_id, signal_id, mismatch_id, manifest_hash),
            _opened(verdict_id, mismatch_id),
            _closed(verdict_id, "mismatch", signal_id),
        ),
    )
    stored = store.get(ReadbackExpectation, verdict_id)
    assert stored is not None
    assert stored.state == "leaked"
    store.rebuild()
    stored = store.get(ReadbackExpectation, verdict_id)
    assert stored is not None
    assert stored.state == "leaked"


def test_closed_mismatch_requires_duplicate_then_mismatch(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    first = _signal(verdict_id, kind="committed")
    first_id = first.payload["signal"]["signal_id"]  # type: ignore[index]
    store.compare_and_append(
        _Precondition(),
        _batch(first, _closed(verdict_id, "committed", first_id)),
    )
    later = _signal(verdict_id, kind="committed")
    later_id = later.payload["signal"]["signal_id"]  # type: ignore[index]
    manifest_hash = later.payload["readback_manifest"]["manifest_hash"]  # type: ignore[index]
    before = _lines(store)
    with pytest.raises(InternalError):
        store.compare_and_append(
            _Precondition(),
            _batch(
                later,
                _mismatch(verdict_id, later_id, _ulid(), manifest_hash),
                _opened(verdict_id, _ulid()),
                _closed(verdict_id, "mismatch", later_id),
            ),
        )
    assert _lines(store) == before
    stored = store.get(ReadbackExpectation, verdict_id)
    assert stored is not None
    assert stored.state == "committed"


def test_scorecard_replacement_must_name_this_batch_supersedes(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=False)
    payload = ScorecardUpdatedV1.model_validate(
        dict(_scorecard(verdict_id).payload) | {"replaces_verdict_id": verdict_id}
    )
    before = _lines(store)
    with pytest.raises(InternalError):
        store.append(
            _draft(
                "scorecard.updated",
                _dump(payload),
                kind="assay",
                id="assessment",
            )
        )
    assert _lines(store) == before
    assert store.get(ScorecardFact, verdict_id) is not None


def test_a_later_superseded_event_is_not_this_batch(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=False)
    before = _lines(store)
    with pytest.raises(InternalError):
        store.append(
            _draft(
                "verdict.superseded",
                _dump(
                    VerdictSupersededV1(
                        previous_verdict_id=verdict_id,
                        replacement_verdict_id=_ulid(),
                    )
                ),
            )
        )
    assert _lines(store) == before


def test_added_read_models_round_trip(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=True)
    expectation = store.get(ReadbackExpectation, verdict_id)
    assert expectation is not None
    assert expectation.state == "pending"
    assert store.query(ReadbackExpectation, task_id="task-1", state="pending") == [
        expectation
    ]
    store.append(
        _draft(
            "assessment.failed",
            _dump(
                AssessmentFailedV1(
                    failure_id=_ulid(),
                    task_id="task-1",
                    outcome_id="outcome-1",
                    cause={
                        "code": "dependency",
                        "retryable": True,
                        "safe_message": "again",
                    },
                    internal_attempts=1,
                    consecutive_failures=1,
                )
            ),
        )
    )
    counter = store.get(AssessmentFailureCounter, ("task-1", "outcome-1"))
    assert counter is not None
    assert counter.consecutive_count == 1
    missing, opened, closed = _sweep(verdict_id)
    store.compare_and_append(_Precondition(), _batch(missing, opened, closed))
    escalation_id = opened.payload["escalation"]["escalation_id"]  # type: ignore[index]
    found = store.get(Escalation, escalation_id)
    assert found is not None
    assert found.state == "open"
    assert store.query(Escalation, task_id="task-1", state="open") == [found]
    store.append(
        _draft(
            "escalation.resolved",
            _dump(
                EscalationResolvedV1(
                    escalation_id=escalation_id,
                    resolution=EscalationResolution(
                        actor=Actor(kind="human", id="owner"),
                        decision="reject",
                        reason="closed",
                        at=AT,
                    ),
                    reissued_verdict_id=None,
                )
            ),
        )
    )
    resolved = store.get(Escalation, escalation_id)
    assert resolved is not None
    assert resolved.state == "resolved"
    assert resolved.resolution is not None
    assert resolved.resolution.reason == "closed"
    assert store.query(Escalation, state="open") == []
    signal = _signal(verdict_id, kind="committed")
    store.append(signal)
    signal_id = signal.payload["signal"]["signal_id"]  # type: ignore[index]
    recorded = store.get(OutcomeSignal, signal_id)
    assert recorded is not None
    assert recorded.kind == "committed"
    assert store.get(ReadbackEvidenceManifest, signal_id) is not None
    assert store.query(OutcomeSignal, verdict_id=verdict_id) == [recorded]
    assert store.query(AuditReview) == []
    assert store.query(Followup) == []
    assert store.query(CalibrationExample) == []
    assert store.query(SignedRequestNonce) == []


def test_a_failed_precondition_appends_nothing_and_returns_the_verdict(
    workspace: tuple[SqliteStateStore, WorkspaceBootstrap],
) -> None:
    store, bootstrap = workspace
    verdict_id = _accept(store, bootstrap, binding=False)
    before = _lines(store)

    def build(view: CommitView) -> AppendBatch:
        del view
        raise AssertionError("a conflict does not build a batch")

    outcome = store.compare_and_append(
        RecordAssessmentPrecondition("task-1", "outcome-1"), build
    )

    assert outcome.committed is False
    assert outcome.conflict == "record_verdict_current"
    assert outcome.existing["verdict_id"] == verdict_id  # type: ignore[index]
    assert _lines(store) == before
    with pytest.raises(NotFound):
        store.compare_and_append(
            RecordAssessmentPrecondition("missing", "outcome-1"), build
        )
    assert _lines(store) == before
