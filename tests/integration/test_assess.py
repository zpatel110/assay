from __future__ import annotations

import inspect
import json
import sqlite3
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.main import get_command

import assay.pipeline.assess as assess_module
from assay import (
    WARNING_REGISTRY,
    Assessor,
    InitializeWorkspaceRequest,
    RegisterTaskRequest,
    StoreOpenRequest,
    initialize_workspace,
)
from assay.cli import create_app
from assay.config import load_config_layers
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import ContextValueRecord, WorkerIdentity
from assay.contract.primitives import new_ulid
from assay.contract.schema import EvidenceSubmission, SubmitOutcomeRequest
from assay.pipeline.assess import assess, derive_candidate
from assay.signing.keyfile import create_file_signer
from assay.store.sqlite import open_sqlite_store


def _workspace(root: Path) -> Path:
    initialize_workspace(root, InitializeWorkspaceRequest(), actor="human:owner")
    return root


def _store(root: Path) -> Any:
    return open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=root / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )


def _local_file_task_document() -> str:
    return """\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  evidence:
    mutable_file:
      source: file:reports/*.json
      state: computed
      mutable: true
  criteria:
    - id: completed
      check: deterministic
      assert: mutable_file.done == true
      evidence: [mutable_file]
"""


def _local_file_submit_request(
    *, outcome_id: str, assess: bool = False
) -> SubmitOutcomeRequest:
    return SubmitOutcomeRequest(
        task_id="task-1",
        outcome_id=outcome_id,
        worker=WorkerIdentity(agent_id="worker-1"),
        evidence=(
            EvidenceSubmission(
                name="mutable_file",
                media_type="application/json",
                ref="reports/result.json",
            ),
        ),
        assess=assess,
    )


def _invoke_assess(
    *,
    load: Any,
    intake: Any = None,
    store: Any = None,
    signer: Any = None,
    evidence_port: Any = None,
    context_port: Any = None,
    rubric: Any = None,
    human: Any = None,
) -> Any:
    signature = inspect.signature(assess)
    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    mapping: dict[str, Any] = {
        "load": load,
        "intake": intake,
        "store": store,
        "signer": signer,
        "evidence_port": evidence_port,
        "context_port": context_port,
        "stage_evidence_port": evidence_port,
        "stage_context_port": context_port,
        "rubric": rubric,
        "human": human,
    }
    for name, parameter in signature.parameters.items():
        if name in mapping:
            value = mapping[name]
        elif name in {"now", "clock"} and parameter.default is inspect._empty:
            value = lambda: None
        elif parameter.default is inspect._empty and parameter.kind not in {
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        }:
            raise AssertionError(f"unsupported assess parameter {name!r}")
        else:
            continue
        if parameter.kind is inspect.Parameter.POSITIONAL_ONLY:
            args.append(value)
        else:
            kwargs[name] = value
    return assess(*args, **kwargs)


def test_assess_module_exports_expected_entrypoints() -> None:
    assert callable(assess)
    assert callable(derive_candidate)


def test_assess_shared_fetch_identity_and_single_close_on_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []

    class SharedFetchSpy:
        def __init__(self) -> None:
            self.close_calls = 0
            created.append(self)

        def close(self) -> None:
            self.close_calls += 1

    seen: dict[str, Any] = {}
    expected = SimpleNamespace(kind="issued", verdict=SimpleNamespace(verdict_id="v-1"))

    def run_assessment_stub(*args: Any, **kwargs: Any) -> Any:
        del args
        seen["run_shared_fetch"] = kwargs["shared_fetch"]
        return SimpleNamespace(decision="accepted", next=None)

    def commit_candidate_stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        return expected

    monkeypatch.setattr(assess_module, "SharedFetch", SharedFetchSpy, raising=False)
    monkeypatch.setattr(
        assess_module, "run_assessment", run_assessment_stub, raising=False
    )
    monkeypatch.setattr(
        assess_module, "commit_candidate", commit_candidate_stub, raising=False
    )
    intake_seen: list[Any] = []
    result = _invoke_assess(
        load=lambda: SimpleNamespace(),
        intake=lambda shared_fetch: intake_seen.append(shared_fetch),
        store=SimpleNamespace(),
        signer=SimpleNamespace(),
    )

    assert result is expected
    assert len(created) == 1
    assert intake_seen == [created[0]]
    assert seen["run_shared_fetch"] is created[0]
    assert created[0].close_calls == 1


def test_assess_closes_shared_fetch_once_on_assessment_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []

    class SharedFetchSpy:
        def __init__(self) -> None:
            self.close_calls = 0
            created.append(self)

        def close(self) -> None:
            self.close_calls += 1

    class FailureToken:
        pass

    failure = FailureToken()
    expected = SimpleNamespace(kind="failed", failure=failure)
    monkeypatch.setattr(assess_module, "SharedFetch", SharedFetchSpy, raising=False)
    monkeypatch.setattr(assess_module, "AssessmentFailure", FailureToken, raising=False)
    monkeypatch.setattr(
        assess_module, "run_assessment", lambda *args, **kwargs: failure, raising=False
    )
    monkeypatch.setattr(
        assess_module,
        "commit_failure",
        lambda *args, **kwargs: expected,
        raising=False,
    )

    result = _invoke_assess(
        load=lambda: SimpleNamespace(),
        intake=None,
        store=SimpleNamespace(),
        signer=SimpleNamespace(),
    )

    assert result is expected
    assert len(created) == 1
    assert created[0].close_calls == 1


def test_assess_closes_shared_fetch_once_when_intake_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []

    class SharedFetchSpy:
        def __init__(self) -> None:
            self.close_calls = 0
            created.append(self)

        def close(self) -> None:
            self.close_calls += 1

    monkeypatch.setattr(assess_module, "SharedFetch", SharedFetchSpy, raising=False)
    monkeypatch.setattr(
        assess_module,
        "run_assessment",
        lambda *args, **kwargs: pytest.fail("run_assessment must not run"),
        raising=False,
    )

    with pytest.raises(RuntimeError, match="intake boom"):
        _invoke_assess(
            load=lambda: SimpleNamespace(),
            intake=lambda _: (_ for _ in ()).throw(RuntimeError("intake boom")),
            store=SimpleNamespace(),
            signer=SimpleNamespace(),
        )

    assert len(created) == 1
    assert created[0].close_calls == 1


def test_second_assess_call_uses_distinct_shared_fetch_instances(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []
    seen: list[Any] = []

    class SharedFetchSpy:
        def __init__(self) -> None:
            self.close_calls = 0
            created.append(self)

        def close(self) -> None:
            self.close_calls += 1

    def run_assessment_stub(*args: Any, **kwargs: Any) -> Any:
        del args
        seen.append(kwargs["shared_fetch"])
        return SimpleNamespace(decision="accepted", next=None)

    monkeypatch.setattr(assess_module, "SharedFetch", SharedFetchSpy, raising=False)
    monkeypatch.setattr(
        assess_module, "run_assessment", run_assessment_stub, raising=False
    )
    monkeypatch.setattr(
        assess_module,
        "commit_candidate",
        lambda *args, **kwargs: SimpleNamespace(
            kind="issued", verdict=SimpleNamespace(verdict_id="v-1")
        ),
        raising=False,
    )

    _invoke_assess(
        load=lambda: SimpleNamespace(),
        intake=None,
        store=SimpleNamespace(),
        signer=SimpleNamespace(),
    )
    _invoke_assess(
        load=lambda: SimpleNamespace(),
        intake=None,
        store=SimpleNamespace(),
        signer=SimpleNamespace(),
    )

    assert len(created) == 2
    assert len(seen) == 2
    assert seen[0] is created[0]
    assert seen[1] is created[1]
    assert seen[0] is not seen[1]
    assert [entry.close_calls for entry in created] == [1, 1]


def test_overlapping_record_assessments_commit_one_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _workspace(tmp_path)

    class RecordingStore:
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._verdict: Any = None

        def commit_once(self) -> Any:
            with self._lock:
                if self._verdict is None:
                    self._verdict = SimpleNamespace(verdict_id="v-1", next="rework")
                    return SimpleNamespace(kind="issued", verdict=self._verdict)
                return SimpleNamespace(kind="existing", verdict=self._verdict)

    store = RecordingStore()
    barrier = threading.Barrier(2)
    monkeypatch.setattr(
        assess_module,
        "run_assessment",
        lambda *args, **kwargs: (
            barrier.wait(timeout=2),
            SimpleNamespace(decision="rejected", next=None),
        )[1],
        raising=False,
    )
    monkeypatch.setattr(
        assess_module,
        "commit_candidate",
        lambda *args, **kwargs: store.commit_once(),
        raising=False,
    )

    def invoke() -> Any:
        return _invoke_assess(
            load=lambda: SimpleNamespace(),
            intake=None,
            store=store,
            signer=SimpleNamespace(),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        left = pool.submit(invoke)
        right = pool.submit(invoke)
        results = [left.result(timeout=5), right.result(timeout=5)]

    issued = [item for item in results if item.kind == "issued"]
    existing = [item for item in results if item.kind == "existing"]
    assert len(issued) == 1
    assert len(existing) == 1
    assert existing[0].verdict.verdict_id == issued[0].verdict.verdict_id


def test_store_append_happens_after_stage_ports_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class RecordingStore:
        def __init__(self) -> None:
            self.append_called = False

        def append(self) -> None:
            self.append_called = True

    class RecordingEvidencePort:
        def __init__(self) -> None:
            self.returned = False

        def prepare(self, request: Any) -> Any:
            del request
            self.returned = True
            return SimpleNamespace()

    class RecordingContextPort:
        def __init__(self) -> None:
            self.returned = False

        def resolve(self, request: Any) -> Any:
            del request
            self.returned = True
            return SimpleNamespace()

    store = RecordingStore()
    evidence_port = RecordingEvidencePort()
    context_port = RecordingContextPort()

    def run_assessment_stub(*args: Any, **kwargs: Any) -> Any:
        del args
        kwargs["evidence_port"].prepare(SimpleNamespace())
        kwargs["context_port"].resolve(SimpleNamespace())
        assert store.append_called is False
        return SimpleNamespace(decision="accepted", next=None)

    def commit_candidate_stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        store.append()
        return SimpleNamespace(
            kind="issued",
            verdict=SimpleNamespace(verdict_id="v-order", next="done"),
        )

    monkeypatch.setattr(
        assess_module, "run_assessment", run_assessment_stub, raising=False
    )
    monkeypatch.setattr(
        assess_module, "commit_candidate", commit_candidate_stub, raising=False
    )

    _invoke_assess(
        load=lambda: SimpleNamespace(),
        intake=None,
        store=store,
        signer=SimpleNamespace(),
        evidence_port=evidence_port,
        context_port=context_port,
    )

    assert evidence_port.returned is True
    assert context_port.returned is True
    assert store.append_called is True


def test_cli_outcome_submit_accepts_assess_flag() -> None:
    root = get_command(create_app(environment={}))
    outcome = root.commands.get("outcome")
    assert outcome is not None
    submit = outcome.commands.get("submit")
    assert submit is not None

    assess_param = next(
        (
            parameter
            for parameter in submit.params
            if getattr(parameter, "name", None) == "assess"
        ),
        None,
    )
    assert assess_param is not None
    assert "--assess" in assess_param.opts


def test_cli_outcome_submit_without_assess_defaults_to_non_assessing_path() -> None:
    root = get_command(create_app(environment={}))
    outcome = root.commands.get("outcome")
    assert outcome is not None
    submit = outcome.commands.get("submit")
    assert submit is not None

    assess_param = next(
        (
            parameter
            for parameter in submit.params
            if getattr(parameter, "name", None) == "assess"
        ),
        None,
    )
    assert assess_param is not None
    assert assess_param.default is False


def test_commit_candidate_signs_one_record_verdict(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    (root / "reports").mkdir(exist_ok=True)
    (root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    document = """\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  evidence:
    mutable_file:
      source: file:reports/*.json
      state: computed
      mutable: true
  criteria:
    - id: completed
      check: deterministic
      assert: mutable_file.done == true
      evidence: [mutable_file]
"""
    with Assessor(root, actor="human:owner") as assessor:
        assessor.register_task(RegisterTaskRequest(document=document))
        submission = assessor.submit_outcome(
            SubmitOutcomeRequest(
                task_id="task-1",
                outcome_id="outcome-1",
                worker=WorkerIdentity(agent_id="worker-1"),
                evidence=(
                    EvidenceSubmission(
                        name="mutable_file",
                        media_type="application/json",
                        ref="reports/result.json",
                    ),
                ),
                assess=False,
            )
        )

    store = _store(root)
    signer = create_file_signer(root / ".assay" / "keys")
    assessment_input = SimpleNamespace(
        kind="record",
        task=SimpleNamespace(task_id="task-1", task_type="software-change"),
        outcome=SimpleNamespace(
            task_id=submission.outcome.task_id,
            outcome_id=submission.outcome.outcome_id,
            attempt=2,
        ),
        effective_policy=resolve_config(ConfigLayers()).effective_policy,
    )
    fixed = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
    ulid_prefix = new_ulid(fixed)[:10]
    context_record = ContextValueRecord(
        name="repo",
        value=1,
        resolver="static",
        source="declared",
        response_sha256="c" * 64,
        mode="live",
    )
    candidate = assess_module.PipelineCandidate(
        results=(
            SimpleNamespace(
                criterion_id="completed",
                check="deterministic",
                gating=True,
                status="fail",
                reason="assertion_failed",
                evidence=(),
                observed=None,
                expected=None,
                rubric=None,
                escalation_id=None,
            ),
        ),
        decision="rejected",
        context_values={"repo": context_record},
        executed_artifact_digests=("a" * 64, "b" * 64),
    )

    first = assess_module.commit_candidate(
        assessment_input,
        candidate,
        store,
        signer,
        clock=lambda: fixed,
    )
    assert first.kind == "issued"
    assert first.verdict.next == "rework"
    assert first.verdict.subject.attempt == submission.outcome.attempt
    assert first.verdict.issued_at == fixed
    assert first.verdict.effective_at == fixed
    assert first.verdict.verdict_id[:10] == ulid_prefix
    assert first.verdict.assessment.executed_artifact_digests == ("a" * 64, "b" * 64)
    assert [
        (item.name, item.value, item.mode)
        for item in first.verdict.assessment.context_values
    ] == [("repo", 1, "live")]

    db_path = root / ".assay" / "assay.db"
    connection = sqlite3.connect(db_path)
    try:
        row = connection.execute(
            """
            SELECT consecutive_count
            FROM assessment_failure_counters
            WHERE task_id = 'task-1' AND outcome_id = 'outcome-1'
            """
        ).fetchone()
        assert row is None
    finally:
        connection.close()

    second = assess_module.commit_candidate(
        assessment_input,
        candidate,
        store,
        signer,
        clock=lambda: fixed,
    )
    assert second.kind == "existing"
    assert second.verdict.verdict_id == first.verdict.verdict_id

    events = tuple(_store(root).events())
    counts = Counter(event.type for event in events)
    assert counts["verdict.issued"] == 1
    assert counts["scorecard.updated"] == 1
    assert counts["audit.requested"] == 0
    verdict_event = next(event for event in events if event.type == "verdict.issued")
    scorecard_event = next(
        event for event in events if event.type == "scorecard.updated"
    )
    for event in (verdict_event, scorecard_event):
        assert event.at == fixed
        assert event.effective_at == fixed
        assert event.event_id[:10] == ulid_prefix


def test_verdict_snapshot_omits_secret_environment_values(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    (root / "reports").mkdir(exist_ok=True)
    (root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    document = """\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  evidence:
    mutable_file:
      source: file:reports/*.json
      state: computed
      mutable: true
  criteria:
    - id: completed
      check: deterministic
      assert: mutable_file.done == true
      evidence: [mutable_file]
"""
    with Assessor(root, actor="human:owner") as assessor:
        assessor.register_task(RegisterTaskRequest(document=document))
        submission = assessor.submit_outcome(
            SubmitOutcomeRequest(
                task_id="task-1",
                outcome_id="outcome-1",
                worker=WorkerIdentity(agent_id="worker-1"),
                evidence=(
                    EvidenceSubmission(
                        name="mutable_file",
                        media_type="application/json",
                        ref="reports/result.json",
                    ),
                ),
                assess=False,
            )
        )

    secret_signing = "super-secret-signing-value"
    secret_mcp = "super-secret-mcp-value"
    effective_policy = resolve_config(
        load_config_layers(
            file_bytes=None,
            environment={
                "ASSAY_SIGNING_KEY": secret_signing,
                "ASSAY_MCP_TOKEN_OWNER": secret_mcp,
                "ASSAY_AUDIT_SAMPLE_RATE": "0.10",
            },
            cli_overrides={},
        )
    ).effective_policy

    store = _store(root)
    signer = create_file_signer(root / ".assay" / "keys")
    assessment_input = SimpleNamespace(
        kind="record",
        task=SimpleNamespace(task_id="task-1", task_type="software-change"),
        outcome=SimpleNamespace(
            task_id=submission.outcome.task_id,
            outcome_id=submission.outcome.outcome_id,
            attempt=2,
        ),
        effective_policy=effective_policy,
    )
    fixed = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
    context_record = ContextValueRecord(
        name="repo",
        value=1,
        resolver="static",
        source="declared",
        response_sha256="c" * 64,
        mode="live",
    )
    candidate = assess_module.PipelineCandidate(
        results=(
            SimpleNamespace(
                criterion_id="completed",
                check="deterministic",
                gating=True,
                status="fail",
                reason="assertion_failed",
                evidence=(),
                observed=None,
                expected=None,
                rubric=None,
                escalation_id=None,
            ),
        ),
        decision="rejected",
        context_values={"repo": context_record},
        executed_artifact_digests=("a" * 64, "b" * 64),
    )

    first = assess_module.commit_candidate(
        assessment_input,
        candidate,
        store,
        signer,
        clock=lambda: fixed,
    )
    assert first.kind == "issued"
    assert first.verdict.assessment.effective_configuration.audit.sample_rate == 1000

    verdict_json = first.verdict.model_dump_json(by_alias=True)
    for secret in (secret_signing, secret_mcp):
        assert secret not in verdict_json

    for event in _store(root).events():
        payload_json = json.dumps(event.payload, sort_keys=True, default=str)
        for secret in (secret_signing, secret_mcp):
            assert secret not in payload_json


def test_separated_submit_warnings_follow_category_order(tmp_path: Path) -> None:
    document = _local_file_task_document()

    colocated_root = _workspace(tmp_path / "co-located")
    (colocated_root / "reports").mkdir(exist_ok=True)
    (colocated_root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    with Assessor(colocated_root, actor="human:owner") as assessor:
        assessor.register_task(RegisterTaskRequest(document=document))
        colocated_submit = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-co-located")
        )
    assert colocated_submit.trust_tier == "co-located"
    assert colocated_submit.trust_warnings == ()

    separated_root = tmp_path / "separated"
    initialize_workspace(
        separated_root,
        InitializeWorkspaceRequest(tier="separated"),
        actor="human:owner",
    )
    (separated_root / "reports").mkdir(exist_ok=True)
    (separated_root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    with Assessor(separated_root, actor="human:owner") as assessor:
        assessor.register_task(RegisterTaskRequest(document=document))
        separated_submit = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-separated-1")
        )
    assert separated_submit.trust_tier == "separated"
    separated_categories_and_codes = [
        (warning.context["path_category"], warning.code)
        for warning in separated_submit.trust_warnings
    ]
    assert separated_categories_and_codes == [
        ("store", "separation_writable_path"),
        ("active_private_key", "separation_writable_path"),
        ("config", "separation_writable_path"),
    ]
    for warning in separated_submit.trust_warnings:
        assert warning.message == WARNING_REGISTRY[warning.code].summary

    config_path = separated_root / ".assay" / "config.yaml"
    original_config_mode = config_path.stat().st_mode & 0o777
    try:
        config_path.chmod(0o444)
        with Assessor(separated_root, actor="human:owner") as assessor:
            readonly_submit = assessor.submit_outcome(
                _local_file_submit_request(outcome_id="outcome-separated-2")
            )
    finally:
        config_path.chmod(original_config_mode)
    readonly_categories = [
        warning.context["path_category"] for warning in readonly_submit.trust_warnings
    ]
    assert "config" not in readonly_categories

    blocked_dir = separated_root / "blocked"
    blocked_dir.mkdir()
    (blocked_dir / "signers.txt").write_text("placeholder\n", "utf-8")
    config_text = config_path.read_text("utf-8")
    assert "allowed_signers: null" in config_text
    config_path.write_text(
        config_text.replace(
            "allowed_signers: null", "allowed_signers: blocked/signers.txt", 1
        ),
        "utf-8",
    )
    config_text = config_path.read_text("utf-8")
    assert "trusted_root: null" in config_text
    config_path.write_text(
        config_text.replace("trusted_root: null", "trusted_root: reports", 1),
        "utf-8",
    )
    original_blocked_mode = blocked_dir.stat().st_mode & 0o777
    try:
        blocked_dir.chmod(0o000)
        with Assessor(separated_root, actor="human:owner") as assessor:
            blocked_submit = assessor.submit_outcome(
                _local_file_submit_request(outcome_id="outcome-separated-3")
            )
    finally:
        blocked_dir.chmod(original_blocked_mode)
    blocked_categories_and_codes = [
        (warning.context["path_category"], warning.code)
        for warning in blocked_submit.trust_warnings
    ]
    assert blocked_categories_and_codes == [
        ("store", "separation_writable_path"),
        ("active_private_key", "separation_writable_path"),
        ("config", "separation_writable_path"),
        ("allowed_signers", "separation_unverified"),
        ("trusted_root", "separation_writable_path"),
    ]
    for warning in blocked_submit.trust_warnings:
        assert warning.message == WARNING_REGISTRY[warning.code].summary


def test_separated_verdict_records_tier_and_warnings(tmp_path: Path) -> None:
    root = tmp_path / "separated"
    initialize_workspace(
        root,
        InitializeWorkspaceRequest(tier="separated"),
        actor="human:owner",
    )
    (root / "reports").mkdir(exist_ok=True)
    (root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    with Assessor(root, actor="human:owner") as assessor:
        assessor.register_task(
            RegisterTaskRequest(document=_local_file_task_document())
        )
        submission = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-1")
        )

    submit_warning_pairs = [
        (warning.context["path_category"], warning.code)
        for warning in submission.trust_warnings
    ]
    assert submit_warning_pairs == [
        ("store", "separation_writable_path"),
        ("active_private_key", "separation_writable_path"),
        ("config", "separation_writable_path"),
    ]

    store = _store(root)
    signer = create_file_signer(root / ".assay" / "keys")
    assessment_input = SimpleNamespace(
        kind="record",
        task=SimpleNamespace(task_id="task-1", task_type="software-change"),
        outcome=SimpleNamespace(
            task_id=submission.outcome.task_id,
            outcome_id=submission.outcome.outcome_id,
            attempt=submission.outcome.attempt,
        ),
        effective_policy=resolve_config(ConfigLayers()).effective_policy,
    )
    fixed = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
    context_record = ContextValueRecord(
        name="repo",
        value=1,
        resolver="static",
        source="declared",
        response_sha256="c" * 64,
        mode="live",
    )
    candidate = assess_module.PipelineCandidate(
        results=(
            SimpleNamespace(
                criterion_id="completed",
                check="deterministic",
                gating=True,
                status="fail",
                reason="assertion_failed",
                evidence=(),
                observed=None,
                expected=None,
                rubric=None,
                escalation_id=None,
            ),
        ),
        decision="rejected",
        context_values={"repo": context_record},
        executed_artifact_digests=("a" * 64, "b" * 64),
    )

    issued = assess_module.commit_candidate(
        assessment_input,
        candidate,
        store,
        signer,
        clock=lambda: fixed,
    )
    assert issued.kind == "issued"
    assert issued.verdict.assessment.trust_tier == "separated"
    assert [
        (warning.context["path_category"], warning.code)
        for warning in issued.verdict.assessment.warnings
    ] == submit_warning_pairs
