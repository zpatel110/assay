from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

import assay
import assay.pipeline.assess as assess_module
from assay import Assessor, RegisterTaskRequest, StoreOpenRequest, SubmitOutcomeRequest
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import (
    ContextValueRecord,
    DefinitionOfDone,
    Key,
    WorkerIdentity,
)
from assay.contract.schema import EvidenceSubmission, SignalRequest
from assay.errors import InternalError, ValidationFailed
from assay.signing.keyfile import load_file_signer
from assay.store.sqlite import open_sqlite_store


def test_reference_host_launch_and_not_executed_signal(tmp_path: Path) -> None:
    worker_cwd = tmp_path / "worker"
    worker_cwd.mkdir()
    workspace = tmp_path / "persistent-separated"
    separated = assay.initialize_workspace(
        workspace,
        assay.InitializeWorkspaceRequest(mode="persistent", tier="separated"),
        actor="human:owner@example.com",
    )
    assert separated.trust_tier == "separated"

    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; print(Path('.assay').exists())",
        ],
        cwd=worker_cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == "False"

    (workspace / "refund.json").write_text('{"amount": 100}', encoding="utf-8")
    document = """\
task: task-1
task_type: refund
dod:
  reason: initial registration
  evidence:
    refund_record:
      source: file:refund.json
      state: computed
      mutable: true
  context:
    policy_limit:
      resolver: static
      value: 500
  criteria:
    - id: within-policy
      check: deterministic
      assert: refund_record.amount <= context.policy_limit
      evidence: [refund_record]
    - id: large-refund-signoff
      check: human
      binding: true
  readback:
    evidence:
      refund_record:
        source: file:refund.json
        state: committed
    assert: committed.refund_record.amount == proposal.refund_record.amount
    expected_within: 24h
"""
    with (
        Assessor(workspace, actor="human:owner") as assessor,
        pytest.raises(ValidationFailed),
    ):
        assessor.register_task(RegisterTaskRequest(document=document))

    store = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=workspace,
            path=workspace / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )
    assert all(event.type != "task.registered" for event in store.events())

    accepted_document = """\
task: task-1
task_type: refund
dod:
  reason: initial registration
  evidence:
    refund-record:
      source: file:refund.json
      state: computed
  context:
    policy_limit:
      resolver: static
      value: 500
  criteria:
    - id: within-policy
      check: deterministic
      assert: refund_record.amount <= context.policy_limit
      evidence: [refund-record]
"""
    with Assessor(workspace, actor="human:owner") as assessor:
        assessor.register_task(RegisterTaskRequest(document=accepted_document))
        submission = assessor.submit_outcome(
            SubmitOutcomeRequest(
                task_id="task-1",
                outcome_id="outcome-1",
                worker=WorkerIdentity(agent_id="support-agent-3"),
                evidence=(
                    EvidenceSubmission(
                        name="refund-record",
                        media_type="application/json",
                        ref="refund.json",
                    ),
                ),
                assess=False,
            )
        )
        assert submission.outcome.worker.agent_id == "support-agent-3"

    dod = store.get(DefinitionOfDone, ("task-1", 1))
    assert dod is not None
    assert dod.context["policy_limit"].resolver == "static"
    assert dod.context["policy_limit"].value == 500
    key_records = store.query(Key)
    active_key = next(
        (record for record in key_records if record.retired_at is None), None
    )
    assert active_key is not None
    signer = load_file_signer(workspace / ".assay" / "keys", key_id=active_key.key_id)
    assessment_input = SimpleNamespace(
        kind="record",
        task=SimpleNamespace(task_id="task-1", task_type="refund"),
        outcome=SimpleNamespace(
            task_id=submission.outcome.task_id,
            outcome_id=submission.outcome.outcome_id,
            attempt=submission.outcome.attempt,
        ),
        effective_policy=resolve_config(ConfigLayers()).effective_policy,
    )
    fixed = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
    context_record = ContextValueRecord(
        name="policy_limit",
        value=500,
        resolver="static",
        source="declared",
        response_sha256="c" * 64,
        mode="live",
    )
    candidate = assess_module.PipelineCandidate(
        results=(
            SimpleNamespace(
                criterion_id="within-policy",
                check="deterministic",
                gating=True,
                status="pass",
                reason="assertion_true",
                evidence=(),
                observed=None,
                expected=None,
                rubric=None,
                escalation_id=None,
            ),
        ),
        decision="accepted",
        context_values={"policy_limit": context_record},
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
    assert issued.verdict.decision == "accepted"
    within_policy = next(
        item for item in issued.verdict.criteria if item.criterion_id == "within-policy"
    )
    assert within_policy.check == "deterministic"
    opened = next(event for event in store.events() if event.type == "workspace.opened")
    assert opened.payload["trust_tier"] == "separated"

    with (
        Assessor(workspace, actor="human:owner") as assessor,
        pytest.raises(InternalError) as caught,
    ):
        assessor.signal(
            SignalRequest(
                verdict_id=issued.verdict.verdict_id,
                kind="not_executed",
                source="human:owner",
                at=datetime(2026, 11, 25, 17, 0, tzinfo=UTC),
                reason="not executed",
            )
        )
    assert caught.value.code == "internal_error"
    recorded = {event.type for event in store.events()}
    assert "readback.mismatch" not in recorded
    assert "readback.closed" not in recorded
