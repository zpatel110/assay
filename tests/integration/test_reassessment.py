from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from assay import (
    Assessor,
    InitializeWorkspaceRequest,
    RegisterTaskRequest,
    StoreOpenRequest,
    initialize_workspace,
)
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.assertions import domain_digest
from assay.contract.entities import (
    _READBACK_MANIFEST_PREFIX,
    ContextValueRecord,
    OutcomeSignal,
    ReadbackEvidenceItem,
    ReadbackEvidenceManifest,
    WorkerIdentity,
)
from assay.contract.primitives import new_ulid
from assay.contract.schema import EvidenceSubmission, SubmitOutcomeRequest
from assay.errors import StateConflict
from assay.events.models import EventActor, EventDraft
from assay.events.payloads import SignalRecordedV1
from assay.pipeline import assess as assess_module
from assay.signing.keyfile import create_file_signer
from assay.store.sqlite import open_sqlite_store

_REPO = "c" * 64
_LANE = "d" * 64
_FIXED = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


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


def _version_two_task_document() -> str:
    return """\
task: task-1
task_type: software-change
assigned_to: agent-9
dod:
  reason: require tests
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
    - id: tested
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


def _context(name: str, value: object, digest: str) -> ContextValueRecord:
    return ContextValueRecord(
        name=name,
        value=value,
        resolver="static",
        source="declared",
        response_sha256=digest,
        mode="live",
    )


def _criterion(criterion_id: str) -> SimpleNamespace:
    return SimpleNamespace(
        criterion_id=criterion_id,
        check="deterministic",
        gating=True,
        status="fail",
        reason="assertion_failed",
        evidence=(),
        observed=None,
        expected=None,
        rubric=None,
        escalation_id=None,
    )


def _candidate(*criterion_ids: str, lane_value: str) -> Any:
    return assess_module.PipelineCandidate(
        results=tuple(_criterion(criterion_id) for criterion_id in criterion_ids),
        decision="rejected",
        context_values={
            "repo": _context("repo", 1, _REPO),
            "lane": _context("lane", lane_value, _LANE),
        },
        executed_artifact_digests=("a" * 64, "b" * 64),
    )


def _assessment_input(
    outcome: Any,
    policy: Any,
    *,
    kind: str,
    dod_version: int | None = None,
    context_live: bool | None = None,
) -> SimpleNamespace:
    values: dict[str, Any] = {
        "kind": kind,
        "task": SimpleNamespace(task_id="task-1", task_type="software-change"),
        "outcome": SimpleNamespace(
            task_id=outcome.task_id,
            outcome_id=outcome.outcome_id,
            attempt=outcome.attempt,
        ),
        "effective_policy": policy,
    }
    if dod_version is not None:
        values["dod"] = SimpleNamespace(version=dod_version)
    if context_live is not None:
        values["context_live"] = context_live
    return SimpleNamespace(**values)


def _event_types(store: Any) -> tuple[str, ...]:
    return tuple(event.type for event in store.events())


def _query(
    root: Path, sql: str, parameters: tuple[object, ...] = ()
) -> list[tuple[Any, ...]]:
    connection = sqlite3.connect(root / ".assay" / "assay.db")
    try:
        return list(connection.execute(sql, parameters))
    finally:
        connection.close()


def _committed_manifest(verdict_id: str, signal_id: str) -> ReadbackEvidenceManifest:
    item = ReadbackEvidenceItem(
        name="mutable_file",
        media_type="application/json",
        ref="reports/result.json",
        fetch_state="not_fetched",
        source_match="mismatch",
    )
    shell = ReadbackEvidenceManifest.model_construct(
        schema_="assay/v0.1",
        verdict_id=verdict_id,
        signal_id=signal_id,
        evidence=(item,),
        manifest_hash="0" * 64,
    )
    payload = shell.model_dump(mode="json", by_alias=True, exclude={"manifest_hash"})
    return ReadbackEvidenceManifest(
        verdict_id=verdict_id,
        signal_id=signal_id,
        evidence=(item,),
        manifest_hash=domain_digest(_READBACK_MANIFEST_PREFIX, payload),
    )


def _append_committed_signal(store: Any, verdict_id: str) -> None:
    at = datetime(2026, 11, 16, 13, 0, tzinfo=UTC)
    signal_id = new_ulid(at)
    signal = OutcomeSignal(
        signal_id=signal_id,
        verdict_id=verdict_id,
        kind="committed",
        source="orchestrator:planner",
        at=at,
        reason="shipped",
    )
    store.append(
        EventDraft(
            event_id=new_ulid(datetime(2026, 11, 16, 13, 1, tzinfo=UTC)),
            type="signal.recorded",
            type_version=1,
            at=at,
            effective_at=at,
            actor=EventActor(kind="human", id="owner", identity="asserted"),
            payload=SignalRecordedV1(
                signal=signal,
                readback_manifest=_committed_manifest(verdict_id, signal_id),
            ).model_dump(mode="json", by_alias=True),
        )
    )


def test_reassessment_commit_keeps_the_record_verdict(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    (root / "reports").mkdir(exist_ok=True)
    (root / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    with Assessor(root, actor="human:owner") as assessor:
        assessor.register_task(
            RegisterTaskRequest(document=_local_file_task_document())
        )
        first_submission = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-1")
        )
        second_submission = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-2")
        )

    store = _store(root)
    signer = create_file_signer(root / ".assay" / "keys")
    policy = resolve_config(ConfigLayers()).effective_policy
    record = assess_module.commit_candidate(
        _assessment_input(first_submission.outcome, policy, kind="record"),
        _candidate("completed", lane_value="main"),
        store,
        signer,
        clock=lambda: _FIXED,
    )
    assert record.kind == "issued"
    assert [(item.name, item.mode) for item in record.verdict.context_values] == [
        ("repo", "live"),
        ("lane", "live"),
    ]
    record_verdict_id = record.verdict.verdict_id

    with Assessor(root, actor="orchestrator:planner") as assessor:
        assessor.register_task(
            RegisterTaskRequest(document=_version_two_task_document())
        )

    reassessment_input = _assessment_input(
        first_submission.outcome,
        policy,
        kind="reassessment",
        dod_version=2,
        context_live=False,
    )
    reassessment_candidate = _candidate("completed", "tested", lane_value="side")
    before = _event_types(store)
    issued = assess_module.commit_candidate(
        reassessment_input,
        reassessment_candidate,
        store,
        signer,
        clock=lambda: _FIXED,
    )

    assert issued.kind == "issued"
    assert issued.verdict.kind == "reassessment"
    assert issued.verdict.reassessment_of == record_verdict_id
    assert issued.verdict.supersedes is None
    assert issued.verdict.dod_version == 2
    assert [
        (item.name, item.value, item.mode) for item in issued.verdict.context_values
    ] == [("repo", 1, "reused"), ("lane", "side", "live")]
    appended = _event_types(store)[len(before) :]
    assert appended == ("verdict.issued",)
    assert {
        "scorecard.updated",
        "escalation.opened",
        "audit.requested",
        "verdict.superseded",
    }.isdisjoint(appended)
    assert _query(
        root,
        """
        SELECT kind, dod_version, supersedes, reassessment_of, superseded_by
        FROM verdicts
        WHERE verdict_id = ?
        """,
        (record_verdict_id,),
    ) == [("record", 1, None, None, None)]
    assert _query(root, "SELECT verdict_id FROM scorecard_facts") == [
        (record_verdict_id,)
    ]
    assert _query(
        root,
        "SELECT state FROM outcomes WHERE task_id = ? AND outcome_id = ?",
        ("task-1", "outcome-1"),
    ) == [("assessed",)]

    before_existing = _event_types(store)
    existing = assess_module.commit_candidate(
        reassessment_input,
        reassessment_candidate,
        store,
        signer,
        clock=lambda: _FIXED,
    )
    assert existing.kind == "existing"
    assert existing.verdict.verdict_id == issued.verdict.verdict_id
    assert _event_types(store) == before_existing

    before_stale = _event_types(store)
    with pytest.raises(StateConflict) as stale:
        assess_module.commit_candidate(
            _assessment_input(
                first_submission.outcome,
                policy,
                kind="reassessment",
                dod_version=1,
                context_live=False,
            ),
            reassessment_candidate,
            store,
            signer,
            clock=lambda: _FIXED,
        )
    assert stale.value.detail.context["conflict"] == "dod_version_not_newer"
    assert _event_types(store) == before_stale

    second_record = assess_module.commit_candidate(
        _assessment_input(second_submission.outcome, policy, kind="record"),
        _candidate("completed", lane_value="main"),
        store,
        signer,
        clock=lambda: _FIXED,
    )
    assert second_record.kind == "issued"
    _append_committed_signal(store, second_record.verdict.verdict_id)
    before_binding = _event_types(store)
    verdict_ids = _query(root, "SELECT verdict_id FROM verdicts ORDER BY event_seq")
    with pytest.raises(StateConflict) as binding:
        assess_module.commit_candidate(
            _assessment_input(
                second_submission.outcome,
                policy,
                kind="reassessment",
                dod_version=2,
                context_live=False,
            ),
            _candidate("completed", "tested", lane_value="side"),
            store,
            signer,
            clock=lambda: _FIXED,
        )
    assert binding.value.detail.context["conflict"] == "binding_executed"
    assert _event_types(store) == before_binding
    assert (
        _query(root, "SELECT verdict_id FROM verdicts ORDER BY event_seq")
        == verdict_ids
    )
