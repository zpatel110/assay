from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

import assay.pipeline.assess as assess_module
from assay import Assessor, RegisterTaskRequest, SubmitOutcomeRequest
from assay.audit import export, verify
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import ContextValueRecord, Key, WorkerIdentity
from assay.contract.schema import EvidenceSubmission, ExportRequest
from assay.errors import UsageError
from assay.signing.keyfile import load_file_signer
from tests.integration.test_assess import _store, _workspace


def _build_workspace_with_record_verdict(tmp_path: Path) -> Path:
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
    key_records = store.query(Key)
    active_key = next(
        (record for record in key_records if record.retired_at is None), None
    )
    assert active_key is not None
    signer = load_file_signer(root / ".assay" / "keys", key_id=active_key.key_id)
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
    return root


def _build_bundle(tmp_path: Path) -> tuple[Path, object]:
    workspace = _build_workspace_with_record_verdict(tmp_path)
    bundle_path = tmp_path / "bundle.tar"
    result = export(
        workspace=workspace,
        request=ExportRequest(destination=str(bundle_path)),
    )
    return bundle_path, result


def test_verify_accepts_clean_export_without_pins(tmp_path: Path) -> None:
    bundle_path, result = _build_bundle(tmp_path)

    report = verify(bundle=bundle_path, trusted_keys=None, preceding=None)

    assert report.valid is True
    assert report.integrity is True
    assert report.authenticity is True
    assert report.continuity is True
    assert report.trust_source == "bundle-only"
    assert report.trusted_keys is None
    assert report.chain.valid is True
    assert report.key_timeline.valid is True
    assert report.signatures
    assert all(signature.valid is True for signature in report.signatures)
    assert result.sha256 == sha256(bundle_path.read_bytes()).hexdigest()


def test_verify_marks_tampered_bundle_as_invalid(tmp_path: Path) -> None:
    bundle_path, _ = _build_bundle(tmp_path)
    tampered_path = tmp_path / "bundle-tampered.tar"
    tampered_bytes = bytearray(bundle_path.read_bytes())
    tampered_bytes[len(tampered_bytes) // 2] ^= 0x01
    tampered_path.write_bytes(tampered_bytes)

    report = verify(bundle=tampered_path, trusted_keys=None, preceding=None)

    assert report.valid is False
    assert report.integrity is False
    assert report.chain is not None
    assert report.key_timeline is not None
    assert report.signatures is not None


def test_verify_rejects_invalid_trusted_keys_pin(tmp_path: Path) -> None:
    bundle_path, _ = _build_bundle(tmp_path)

    with pytest.raises(UsageError):
        verify(
            bundle=bundle_path,
            trusted_keys="not-base64url",
            preceding=None,
        )
