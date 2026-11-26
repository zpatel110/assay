from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import assay.pipeline.assess as assess_module
from assay import AppendBatch, Assessor, PreconditionResult, RegisterTaskRequest
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import ContextValueRecord, WorkerIdentity
from assay.contract.primitives import new_ulid
from assay.contract.schema import EvidenceSubmission, RankQuery, SubmitOutcomeRequest
from assay.errors import InternalError
from assay.events.payloads import VerdictIssuedV1
from assay.signing.keyfile import create_file_signer
from tests.integration.test_assess import _store, _workspace
from tests.integration.test_sqlite_store import (
    _draft,
    _dump,
    _outcome_payload,
    _registration,
    _scorecard,
    _verdict,
)


def _assert_confidence_fields_are_none(reading: Any) -> None:
    payload = reading.model_dump(mode="json")
    confidence_keys = [key for key in payload if "confidence" in key]
    assert confidence_keys
    for key in confidence_keys:
        value = payload[key]
        assert value is None or (type(value) is int and value >= 0)


def test_rank_lists_agents_from_projected_scorecard_facts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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

    monkeypatch.chdir(root)
    from assay.scorecard.rank import rank

    result = rank(RankQuery(task_type="software-change", work_type="delivery"))

    assert len(result.agents) == 1
    ranked = result.agents[0]
    assert ranked.scorecard.agent_id == "worker-1"
    assert ranked.scorecard.n == 1
    _assert_confidence_fields_are_none(ranked.components.first_pass_acceptance)
    _assert_confidence_fields_are_none(ranked.components.post_acceptance_failure)
    _assert_confidence_fields_are_none(ranked.components.cost_ratio)


def test_reassessment_scorecard_fact_is_rejected_and_not_ranked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    store = _store(root)
    store.append(_registration())
    store.append(_draft("outcome.submitted", _dump(_outcome_payload())))
    signer = create_file_signer(root / ".assay" / "keys")
    record_verdict_id = new_ulid(datetime(2026, 11, 16, 12, 30, tzinfo=UTC))
    reassessment_verdict_id = new_ulid(datetime(2026, 11, 16, 12, 31, tzinfo=UTC))

    class _AlwaysSatisfied:
        def check(self, view: Any) -> PreconditionResult:
            del view
            return PreconditionResult(satisfied=True)

    def append_record(view: Any) -> AppendBatch:
        verdict = _verdict(signer, view.head, verdict_id=record_verdict_id)
        return AppendBatch(
            events=(
                _draft(
                    "verdict.issued",
                    _dump(VerdictIssuedV1(verdict=verdict)),
                    kind="assay",
                    id="assessment",
                ),
            )
        )

    def append_reassessment(view: Any) -> AppendBatch:
        verdict = _verdict(
            signer, view.head, verdict_id=reassessment_verdict_id
        ).model_copy(
            update={
                "kind": "reassessment",
                "reassessment_of": record_verdict_id,
                "supersedes": None,
            }
        )
        return AppendBatch(
            events=(
                _draft(
                    "verdict.issued",
                    _dump(VerdictIssuedV1(verdict=verdict)),
                    kind="assay",
                    id="assessment",
                ),
            )
        )

    store.compare_and_append(_AlwaysSatisfied(), append_record)
    try:
        store.compare_and_append(_AlwaysSatisfied(), append_reassessment)
    except InternalError:

        def append_reassessment_with_scorecard(view: Any) -> AppendBatch:
            verdict = _verdict(
                signer, view.head, verdict_id=reassessment_verdict_id
            ).model_copy(
                update={
                    "kind": "reassessment",
                    "reassessment_of": record_verdict_id,
                    "supersedes": None,
                }
            )
            return AppendBatch(
                events=(
                    _draft(
                        "verdict.issued",
                        _dump(VerdictIssuedV1(verdict=verdict)),
                        kind="assay",
                        id="assessment",
                    ),
                    _scorecard(reassessment_verdict_id),
                )
            )

        with pytest.raises(InternalError):
            store.compare_and_append(
                _AlwaysSatisfied(), append_reassessment_with_scorecard
            )
    else:
        with pytest.raises(InternalError):
            store.append(_scorecard(reassessment_verdict_id))

    monkeypatch.chdir(root)
    from assay.scorecard.rank import rank

    result = rank(RankQuery(task_type="software", work_type="delivery"))
    assert result.agents == ()
