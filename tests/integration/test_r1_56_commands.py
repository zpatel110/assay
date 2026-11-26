"""R1-56 backup, key rotation, audit, scorecard, report, and calibration commands."""

from __future__ import annotations

import inspect
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import click
import pytest

import assay.pipeline.assess as assess_module
from assay import (
    Assessor,
    InitializeWorkspaceRequest,
    RegisterTaskRequest,
    SubmitOutcomeRequest,
    initialize_workspace,
)
from assay.cli import create_app, get_command
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import (
    ContextValueRecord,
    Key,
    OutcomeSignal,
    Verdict,
    WorkerIdentity,
)
from assay.contract.schema import (
    AuditQuery,
    AuditReviewRequest,
    BackupRequest,
    CalibrationAddRequest,
    CalibrationExample,
    CalibrationRunRequest,
    CheckerReportQuery,
    EvidenceSubmission,
    LayerMixQuery,
    RotateKeyRequest,
    ScorecardQuery,
    SignalRequest,
)
from assay.errors import NotFound, OperationForbidden, StateConflict
from assay.pipeline.signals import active_signals
from assay.signing.keyfile import load_file_signer
from tests.integration.test_assess import _store
from tests.integration.test_audit_verify import _build_workspace_with_record_verdict

ABSENT_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

REQUIRED_COMMANDS = (
    "backup",
    "key rotate",
)

REVIEW_COMMANDS = (
    "signal",
    "audit list",
    "audit review",
    "scorecard show",
    "report checker",
    "report layer-mix",
    "calibrate add",
    "calibrate run",
)


def resolve_command(root: click.Command, path: str) -> click.Command | None:
    command: click.Command | None = root
    for name in path.split():
        if command is None:
            return None
        get = getattr(command, "get_command", None)
        if get is None:
            return None
        command = get(click.Context(command), name)
    return command


def test_r1_56_commands_are_registered() -> None:
    root = get_command(create_app(environment={}))
    missing = [
        path for path in REQUIRED_COMMANDS if resolve_command(root, path) is None
    ]
    assert missing == []


def test_assessor_backup_and_rotate_key_accept_their_requests() -> None:
    backup = inspect.signature(Assessor.backup)
    request = BackupRequest(destination="backup.db")
    if "request" in backup.parameters:
        backup.bind(None, request=request)
    else:
        backup.bind(None, request)

    rotate_key = inspect.signature(Assessor.rotate_key)
    names = set(rotate_key.parameters) - {"self"}
    assert names <= {"request", "actor"}
    arguments: dict[str, object] = {}
    if "request" in names:
        arguments["request"] = RotateKeyRequest()
    actor = rotate_key.parameters.get("actor")
    if actor is not None and actor.default is inspect.Parameter.empty:
        arguments["actor"] = "human:owner"
    rotate_key.bind(None, **arguments)


@pytest.fixture
def assessor(tmp_path: Path) -> Iterator[Assessor]:
    initialize_workspace(tmp_path, InitializeWorkspaceRequest(), actor="human:owner")
    opened = Assessor(tmp_path, actor="human:owner")
    try:
        yield opened
    finally:
        opened.close()


def test_r1_56_review_commands_are_registered() -> None:
    root = get_command(create_app(environment={}))
    missing = [path for path in REVIEW_COMMANDS if resolve_command(root, path) is None]
    assert missing == []


def test_list_audits_on_fresh_workspace_returns_no_items(assessor: Assessor) -> None:
    result = assessor.list_audits(AuditQuery())
    assert result.items == ()


def test_scorecard_on_fresh_workspace_returns_no_cards(assessor: Assessor) -> None:
    result = assessor.scorecard(ScorecardQuery(agent_id="worker-1"))
    assert result.cards == ()


def test_report_checker_on_fresh_workspace_returns_no_groups(
    assessor: Assessor,
) -> None:
    result = assessor.report_checker(CheckerReportQuery())
    assert result.groups == ()


def test_report_layer_mix_on_fresh_workspace_returns_no_groups(
    assessor: Assessor,
) -> None:
    result = assessor.report_layer_mix(LayerMixQuery())
    assert result.groups == ()


def test_signal_missing_verdict_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.signal(
            SignalRequest(
                verdict_id=ABSENT_ID,
                kind="confirmed_good",
                source="review",
                at=datetime.now(UTC),
                reason="checked",
            )
        )
    assert raised.value.code == "not_found"


def test_review_audit_missing_audit_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.review_audit(
            AuditReviewRequest(audit_id=ABSENT_ID, result="agree", reason="matches")
        )
    assert raised.value.code == "not_found"


def test_run_calibration_missing_example_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.run_calibration(
            CalibrationRunRequest(rubric_id="rubric-1", example_ids=(ABSENT_ID,))
        )
    assert raised.value.code == "not_found"


def test_review_audit_worker_is_forbidden(tmp_path: Path) -> None:
    initialize_workspace(tmp_path, InitializeWorkspaceRequest(), actor="human:owner")
    assessor = Assessor(tmp_path, actor="worker:w")
    try:
        with pytest.raises(OperationForbidden) as raised:
            assessor.review_audit(
                AuditReviewRequest(audit_id=ABSENT_ID, result="agree", reason="matches")
            )
        assert raised.value.code == "operation_forbidden"
    finally:
        assessor.close()


def test_add_calibration_returns_example(assessor: Assessor) -> None:
    example = assessor.add_calibration(
        CalibrationAddRequest(
            rubric_id="rubric-1",
            evidence_hashes=("ab" * 32,),
            clause_grades={"clarity": 3},
            rationale="pinned example",
        )
    )
    assert isinstance(example, CalibrationExample)
    assert example.rubric_id == "rubric-1"
    assert isinstance(example.example_id, str)
    assert example.example_id != ""


def test_withdraw_signal_hides_it_and_rejects_cross_verdict(
    tmp_path: Path,
) -> None:
    root = _build_workspace_with_record_verdict(tmp_path)
    store = _store(root)
    verdicts = store.query(Verdict)
    assert len(verdicts) == 1
    verdict = verdicts[0]
    at = datetime.now(UTC)
    assessor = Assessor(root, actor="human:owner")
    try:
        assessor.signal(
            SignalRequest(
                verdict_id=verdict.verdict_id,
                kind="confirmed_good",
                source="review",
                at=at,
                reason="checked",
            )
        )
        stored = store.query(OutcomeSignal, verdict_id=verdict.verdict_id)
        assert len(stored) == 1
        signal = stored[0]

        assessor.signal(
            SignalRequest(
                verdict_id=verdict.verdict_id,
                kind="confirmed_good",
                source="review",
                at=at,
                reason="checked",
                withdraws=signal.signal_id,
            )
        )
        assert signal.signal_id not in {
            row.signal_id
            for row in active_signals(
                store.query(OutcomeSignal, verdict_id=verdict.verdict_id)
            )
        }

        with pytest.raises(StateConflict) as raised:
            assessor.signal(
                SignalRequest(
                    verdict_id=verdict.verdict_id,
                    kind="confirmed_good",
                    source="review",
                    at=at,
                    reason="checked",
                    withdraws=signal.signal_id,
                )
            )
        assert raised.value.code == "state_conflict"

        document = """\
task: task-2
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
        assessor.register_task(RegisterTaskRequest(document=document))
        submission = assessor.submit_outcome(
            SubmitOutcomeRequest(
                task_id="task-2",
                outcome_id="outcome-2",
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
        key_records = store.query(Key)
        active_key = next(
            (record for record in key_records if record.retired_at is None),
            None,
        )
        assert active_key is not None
        signer = load_file_signer(root / ".assay" / "keys", key_id=active_key.key_id)
        assessment_input = SimpleNamespace(
            kind="record",
            task=SimpleNamespace(task_id="task-2", task_type="software-change"),
            outcome=SimpleNamespace(
                task_id=submission.outcome.task_id,
                outcome_id=submission.outcome.outcome_id,
                attempt=2,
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
        second_verdict_id = issued.verdict.verdict_id

        with pytest.raises(NotFound) as missing:
            assessor.signal(
                SignalRequest(
                    verdict_id=second_verdict_id,
                    kind="confirmed_good",
                    source="review",
                    at=at,
                    reason="checked",
                    withdraws=signal.signal_id,
                )
            )
        assert missing.value.code == "not_found"
        assert signal.signal_id not in {
            row.signal_id
            for row in active_signals(
                store.query(OutcomeSignal, verdict_id=verdict.verdict_id)
            )
        }
        assert store.get(OutcomeSignal, signal.signal_id) == signal
    finally:
        assessor.close()
