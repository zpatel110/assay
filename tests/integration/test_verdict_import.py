from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from assay import Assessor, RegisterTaskRequest
from assay.audit.export import export
from assay.audit.imports import import_verdict
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import Key, Verdict
from assay.contract.primitives import new_ulid
from assay.contract.schema import ExportRequest, ImportVerdictRequest, TrustedKeySet
from assay.errors import IdempotencyConflict, InputError, StateConflict, TrustFailure
from assay.pipeline import assess as assess_module
from assay.signing.canonical import verdict_body_from_signed, verdict_signing_bytes
from assay.signing.ed25519 import (
    decode_base64url_nopad,
    derive_key_id,
    encode_base64url_nopad,
    serialize_openssh_public_key,
)
from assay.signing.keyfile import create_file_signer, load_file_signer
from assay.signing.verify import parse_trusted_keys
from tests.integration.test_reassessment import (
    _FIXED,
    _assessment_input,
    _candidate,
    _event_types,
    _local_file_submit_request,
    _local_file_task_document,
    _query,
    _store,
    _workspace,
)


def _submitted_outcome(root: Path) -> Any:
    workspace = _workspace(root)
    (workspace / "reports").mkdir(exist_ok=True)
    (workspace / "reports" / "result.json").write_text('{"done": false}', "utf-8")
    with Assessor(workspace, actor="human:owner") as assessor:
        assessor.register_task(
            RegisterTaskRequest(document=_local_file_task_document())
        )
        submission = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-1")
        )
    return submission.outcome


def _commit_record(root: Path, outcome: Any) -> tuple[Any, Any, Verdict]:
    store = _store(root)
    signer = create_file_signer(root / ".assay" / "keys")
    policy = resolve_config(ConfigLayers()).effective_policy
    issued = assess_module.commit_candidate(
        _assessment_input(outcome, policy, kind="record"),
        _candidate("completed", lane_value="main"),
        store,
        signer,
        clock=lambda: _FIXED,
    )
    assert issued.kind == "issued"
    return store, signer, issued.verdict


def _trusted_keys(signer: Any, path: Path) -> TrustedKeySet:
    public_key = signer.public_key()
    path.write_bytes(
        f"{derive_key_id(public_key)} {serialize_openssh_public_key(public_key)}\n".encode(
            "ascii"
        )
    )
    return parse_trusted_keys(path.read_bytes())


def _resign(verdict: Verdict, signer: Any, decision: str) -> Verdict:
    changed = verdict.model_copy(update={"decision": decision})
    body = verdict_body_from_signed(changed, seq=changed.chain_seq + 1)
    signature = encode_base64url_nopad(signer.sign(verdict_signing_bytes(body)))
    return changed.model_copy(update={"signature": signature})


def _with_replaced_signature(verdict: Verdict) -> Verdict:
    raw = bytearray(decode_base64url_nopad(verdict.signature, expected_length=64))
    raw[-1] ^= 0x01
    return verdict.model_copy(update={"signature": encode_base64url_nopad(bytes(raw))})


def test_import_verdict_records_signed_attempt_and_refuses_conflicts(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    local_root = tmp_path / "local"
    source_outcome = _submitted_outcome(source_root)
    local_outcome = _submitted_outcome(local_root)
    _source_store, source_signer, source_verdict = _commit_record(
        source_root, source_outcome
    )
    trusted_keys = _trusted_keys(source_signer, tmp_path / "trusted-keys")

    destination = _workspace(tmp_path / "destination")
    destination_store = _store(destination)
    request = ImportVerdictRequest(verdict=source_verdict, chain_segment=None)
    before = _event_types(destination_store)
    result = import_verdict(
        request,
        store=destination_store,
        trusted_keys=trusted_keys,
    )

    assert result.idempotent is False
    assert result.fact_written is True
    assert result.segment_verified is False
    assert (
        result.signed_attempt
        == result.effective_attempt
        == source_verdict.subject.attempt
    )
    assert result.verdict == source_verdict
    after = _event_types(destination_store)
    assert after[: len(before)] == before
    assert after[len(before) :] == ("verdict.imported", "scorecard.updated")
    assert _query(
        destination,
        "SELECT verdict_id, origin FROM scorecard_facts",
    ) == [(source_verdict.verdict_id, "imported")]

    stored_events = _event_types(destination_store)
    replay = import_verdict(
        request,
        store=destination_store,
        trusted_keys=trusted_keys,
    )
    assert replay.idempotent is True
    assert replay.effective_attempt == result.effective_attempt
    assert _event_types(destination_store) == stored_events

    before_refusal = _event_types(destination_store)
    with pytest.raises(TrustFailure) as missing_keys:
        import_verdict(request, store=destination_store, trusted_keys=None)
    assert missing_keys.value.code == "trusted_keys_missing"
    assert _event_types(destination_store) == before_refusal

    other_keys = _trusted_keys(
        create_file_signer(tmp_path / "other-keys"),
        tmp_path / "other-trusted-keys",
    )
    before_refusal = _event_types(destination_store)
    with pytest.raises(TrustFailure) as unknown_key:
        import_verdict(
            request,
            store=destination_store,
            trusted_keys=other_keys,
        )
    assert unknown_key.value.code == "untrusted_verdict"
    assert unknown_key.value.detail.context["reason"] == "key_unknown"
    assert _event_types(destination_store) == before_refusal

    tampered = _with_replaced_signature(source_verdict)
    assert len(tampered.signature) == len(source_verdict.signature)
    assert tampered.signature != source_verdict.signature
    before_refusal = _event_types(destination_store)
    with pytest.raises(TrustFailure) as bad_signature:
        import_verdict(
            ImportVerdictRequest(verdict=tampered, chain_segment=None),
            store=destination_store,
            trusted_keys=trusted_keys,
        )
    assert bad_signature.value.code == "untrusted_verdict"
    assert bad_signature.value.detail.context["reason"] == "signature_invalid"
    assert _event_types(destination_store) == before_refusal

    missing_segment = tmp_path / "missing-chain-segment.tar"
    before_refusal = _event_types(destination_store)
    with pytest.raises(InputError):
        import_verdict(
            ImportVerdictRequest(
                verdict=source_verdict,
                chain_segment=str(missing_segment),
            ),
            store=destination_store,
            trusted_keys=trusted_keys,
        )
    assert _event_types(destination_store) == before_refusal

    other_decision = "accepted" if source_verdict.decision != "accepted" else "rejected"
    resigned = _resign(source_verdict, source_signer, other_decision)
    assert resigned.verdict_id == source_verdict.verdict_id
    assert resigned.decision != source_verdict.decision
    before_refusal = _event_types(destination_store)
    with pytest.raises(IdempotencyConflict) as duplicate:
        import_verdict(
            ImportVerdictRequest(verdict=resigned, chain_segment=None),
            store=destination_store,
            trusted_keys=trusted_keys,
        )
    assert duplicate.value.code == "idempotency_conflict"
    assert _event_types(destination_store) == before_refusal

    local_store, _local_signer, local_verdict = _commit_record(
        local_root, local_outcome
    )
    assert local_verdict.verdict_id != source_verdict.verdict_id
    assert (local_verdict.task_id, local_verdict.outcome_id) == ("task-1", "outcome-1")
    assert (source_verdict.task_id, source_verdict.outcome_id) == (
        "task-1",
        "outcome-1",
    )
    before_events = _event_types(local_store)
    before_facts = _query(local_root, "SELECT verdict_id FROM scorecard_facts")
    with pytest.raises(StateConflict) as existing:
        import_verdict(
            ImportVerdictRequest(verdict=source_verdict, chain_segment=None),
            store=local_store,
            trusted_keys=trusted_keys,
        )
    assert existing.value.code == "record_verdict_exists"
    assert _event_types(local_store) == before_events
    assert before_facts == [(local_verdict.verdict_id,)]
    assert _query(local_root, "SELECT verdict_id FROM scorecard_facts") == before_facts


def test_chain_segment_for_a_different_verdict_appends_nothing(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    source_outcome = _submitted_outcome(source_root)
    workspace = source_root
    source_store = _store(workspace)
    active = [record for record in source_store.query(Key) if record.retired_at is None]
    assert len(active) == 1
    source_signer = load_file_signer(
        workspace / ".assay" / "keys",
        key_id=active[0].key_id,
    )
    policy = resolve_config(ConfigLayers()).effective_policy
    issued = assess_module.commit_candidate(
        _assessment_input(source_outcome, policy, kind="record"),
        _candidate("completed", lane_value="main"),
        source_store,
        source_signer,
        clock=lambda: _FIXED,
    )
    assert issued.kind == "issued"
    trusted_keys = _trusted_keys(source_signer, tmp_path / "trusted-keys")
    bundle_path = workspace / "bundle.tar"
    export(workspace, ExportRequest(destination=str(bundle_path)))

    with Assessor(workspace, actor="human:owner") as assessor:
        second_submission = assessor.submit_outcome(
            _local_file_submit_request(outcome_id="outcome-2")
        )
    second_issued = assess_module.commit_candidate(
        _assessment_input(second_submission.outcome, policy, kind="record"),
        _candidate("completed", lane_value="main"),
        _store(workspace),
        source_signer,
        clock=lambda: _FIXED,
    )
    assert second_issued.kind == "issued"
    assert second_issued.verdict.key_id == source_signer.key_id
    assert second_issued.verdict.verdict_id != issued.verdict.verdict_id

    destination = _workspace(tmp_path / "destination")
    destination_store = _store(destination)
    before = _event_types(destination_store)
    with pytest.raises(TrustFailure) as refused:
        import_verdict(
            ImportVerdictRequest(
                verdict=second_issued.verdict,
                chain_segment=str(bundle_path),
            ),
            store=destination_store,
            trusted_keys=trusted_keys,
        )
    assert refused.value.code == "chain_segment_invalid"
    assert _event_types(destination_store) == before


def test_imported_superseding_record_writes_one_scorecard(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    source_outcome = _submitted_outcome(source_root)
    _source_store, source_signer, source_verdict = _commit_record(
        source_root, source_outcome
    )
    trusted_keys = _trusted_keys(source_signer, tmp_path / "trusted-keys")
    supersedes = new_ulid()
    changed = source_verdict.model_copy(update={"supersedes": supersedes})
    body = verdict_body_from_signed(changed, seq=changed.chain_seq + 1)
    signature = encode_base64url_nopad(source_signer.sign(verdict_signing_bytes(body)))
    copied = changed.model_copy(update={"signature": signature})

    destination = _workspace(tmp_path / "destination")
    destination_store = _store(destination)
    result = import_verdict(
        ImportVerdictRequest(verdict=copied, chain_segment=None),
        store=destination_store,
        trusted_keys=trusted_keys,
    )

    assert result.idempotent is False
    assert result.fact_written is True
    assert result.verdict.supersedes == supersedes
    assert _query(
        destination,
        "SELECT supersedes FROM verdicts WHERE verdict_id = ?",
        (copied.verdict_id,),
    ) == [(supersedes,)]
    assert _query(
        destination,
        "SELECT verdict_id, origin FROM scorecard_facts",
    ) == [(copied.verdict_id, "imported")]
