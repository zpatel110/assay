"""R1-46 command inventory and facade behavior."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import click
import pytest

from assay import Assessor, InitializeWorkspaceRequest, initialize_workspace
from assay.actors import Actor
from assay.cli import create_app, get_command
from assay.contract.schema import (
    AssessRequest,
    CancelTaskRequest,
    CancelTaskResult,
    EscalationListResult,
    EscalationQuery,
    ExportRequest,
    ExportResult,
    FollowupAckRequest,
    GetVerdictRequest,
    RebuildReport,
    RegisterTaskRequest,
    ResolveRequest,
    VerifyRequest,
)
from assay.errors import InputError, NotFound, OperationForbidden, StateConflict

ABSENT_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
TASK_DOCUMENT = """\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  criteria:
    - id: completed
      check: deterministic
      assert: result.completed == true
      evidence: [result]
"""

# Paths shipped with R1-46, plus assess, export, verify, and scorecard rank.
# The existing root rank command stays; this inventory does not require it to be absent.
REQUIRED_COMMANDS = (
    "task cancel",
    "verdict show",
    "verdict import",
    "resolve",
    "escalation list",
    "followup ack",
    "rebuild",
    "schema export",
    "assess",
    "export",
    "verify",
    "scorecard rank",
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


def task_ids(workspace: Path) -> set[str]:
    database = workspace / ".assay" / "assay.db"
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        rows = connection.execute("SELECT task_id FROM tasks").fetchall()
    finally:
        connection.close()
    return {str(row[0]) for row in rows}


@pytest.fixture
def assessor(tmp_path: Path) -> Iterator[Assessor]:
    initialize_workspace(tmp_path, InitializeWorkspaceRequest(), actor="human:owner")
    opened = Assessor(tmp_path, actor="human:owner")
    opened.register_task(RegisterTaskRequest(document=TASK_DOCUMENT))
    try:
        yield opened
    finally:
        opened.close()


def test_r1_46_commands_are_registered() -> None:
    root = get_command(create_app(environment={}))
    missing = [
        path for path in REQUIRED_COMMANDS if resolve_command(root, path) is None
    ]
    assert missing == []


def test_cancel_task_same_reason_does_not_raise(assessor: Assessor) -> None:
    request = CancelTaskRequest(task_id="task-1", reason="stop")
    result = assessor.cancel_task(request)
    assert isinstance(result, CancelTaskResult)
    assert result.task_id == "task-1"
    repeated = assessor.cancel_task(request)
    assert isinstance(repeated, CancelTaskResult)
    assert repeated.task_id == "task-1"


def test_cancel_task_other_reason_conflicts(assessor: Assessor) -> None:
    assessor.cancel_task(CancelTaskRequest(task_id="task-1", reason="stop"))
    with pytest.raises(StateConflict) as raised:
        assessor.cancel_task(CancelTaskRequest(task_id="task-1", reason="other"))
    assert raised.value.code == "state_conflict"


def test_cancel_task_worker_is_forbidden(assessor: Assessor) -> None:
    with pytest.raises(OperationForbidden) as raised:
        assessor.cancel_task(
            CancelTaskRequest(task_id="task-1", reason="stop"),
            actor=Actor.parse("worker:agent-9"),
        )
    assert raised.value.code == "operation_forbidden"


def test_cancel_task_missing_task_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.cancel_task(CancelTaskRequest(task_id="missing", reason="stop"))
    assert raised.value.code == "not_found"


def test_get_verdict_missing_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.get_verdict(GetVerdictRequest(verdict_id=ABSENT_ID))
    assert raised.value.code == "not_found"


def test_list_escalations_returns_no_items(assessor: Assessor) -> None:
    result = assessor.list_escalations(EscalationQuery())
    assert isinstance(result, EscalationListResult)
    assert result.items == ()


def test_rebuild_event_count_is_positive(assessor: Assessor) -> None:
    report = assessor.rebuild()
    assert isinstance(report, RebuildReport)
    assert report.event_count > 0


def test_export_writes_bundle(tmp_path: Path, assessor: Assessor) -> None:
    destination = tmp_path / "bundle.tar"
    result = assessor.export(ExportRequest(destination=str(destination)))
    assert isinstance(result, ExportResult)
    assert destination.is_file()


def test_verify_missing_bundle_is_unreadable(
    tmp_path: Path, assessor: Assessor
) -> None:
    with pytest.raises(InputError) as raised:
        assessor.verify(VerifyRequest(bundle=str(tmp_path / "missing.tar")))
    assert raised.value.code == "input_unreadable"


def test_acknowledge_followup_missing_does_not_create_task(
    tmp_path: Path, assessor: Assessor
) -> None:
    before = task_ids(tmp_path)
    with pytest.raises(NotFound) as raised:
        assessor.acknowledge_followup(
            FollowupAckRequest(followup_id=ABSENT_ID, task_id="task-1")
        )
    assert raised.value.code == "not_found"
    assert task_ids(tmp_path) == before


def test_resolve_worker_is_forbidden(assessor: Assessor) -> None:
    with pytest.raises(OperationForbidden) as raised:
        assessor.resolve(
            ResolveRequest(escalation_id=ABSENT_ID, decision="accept", reason="done"),
            actor=Actor.parse("worker:agent-9"),
        )
    assert raised.value.code == "operation_forbidden"


def test_resolve_missing_escalation_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.resolve(
            ResolveRequest(escalation_id=ABSENT_ID, decision="accept", reason="done"),
            actor=Actor.parse("human:owner"),
        )
    assert raised.value.code == "not_found"


def test_import_verdict_is_available(assessor: Assessor) -> None:
    assert callable(getattr(assessor, "import_verdict", None))


def test_assess_missing_task_is_not_found(assessor: Assessor) -> None:
    with pytest.raises(NotFound) as raised:
        assessor.assess(AssessRequest(task_id="missing", outcome_id="missing"))
    assert raised.value.code == "not_found"
