import base64
import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError

from assay.config.models import ConfigLayers, resolve_config
from assay.contract.assertions import domain_digest
from assay.contract.entities import (
    Actuals,
    Artifact,
    AssessmentRecord,
    AuditReview,
    Budget,
    CompiledCriterion,
    ContextValueRecord,
    Criterion,
    CriterionResultRecord,
    DefinitionOfDone,
    DodCompilation,
    Escalation,
    EvidenceItem,
    Followup,
    GuardDependencyPlan,
    Key,
    Outcome,
    OutcomeSignal,
    ReadbackEvidenceManifest,
    Scorecard,
    SignalResult,
    StandardIdentity,
    Task,
    TaskPolicySources,
    Verdict,
    VerdictBody,
    VerdictSubject,
    VerdictWorkerIdentity,
)
from assay.contract.schema import (
    ChainHead,
    ChainReport,
    KeyTimeline,
    KeyTimelineEntry,
    LocatedReportError,
    SignatureReportError,
)
from assay.errors import RuntimeConfigurationFailure, TrustFailure
from assay.events.models import Event, EventDraft
from assay.events.payloads import (
    AssessmentFailedV1,
    DodVersionRecordedV1,
    KeyCreatedV1,
    ReadbackClosedV1,
    ReadbackDuplicateV1,
    ReadbackMismatchDiagnosticsV1,
    ReadbackMismatchV1,
    ReadbackMissingV1,
    StandardRecordedV1,
    TaskRegisteredV1,
    WorkspaceOpenedV1,
)
from assay.events.registry import (
    EVENT_PAYLOAD_REGISTRY,
    EVENT_TYPES,
    payload_model_for,
    validate_event_payload,
)
from assay.signing import ed25519 as ed25519_module
from assay.signing.canonical import (
    GENESIS_HASH,
    assert_jcs_domain,
    canonical_event_object,
    canonicalize,
    event_hash,
    verdict_body_from_signed,
    verdict_signing_bytes,
)
from assay.signing.ed25519 import (
    derive_key_id,
    encode_base64url_nopad,
    parse_openssh_public_key,
    serialize_openssh_public_key,
    validate_ed25519_public_key,
    verify_ed25519,
)
from assay.signing.keyfile import create_file_signer, load_file_signer
from assay.signing.signer import self_check_signer
from assay.signing.verify import (
    build_key_timeline,
    parse_trusted_keys,
    verify_chain,
    verify_verdict,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contract" / "events"
CRYPTO_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "crypto"
CLOSURE_VECTORS = json.loads(
    (FIXTURES / "readback_closure_reason_vectors.json").read_text(encoding="utf-8")
)
RFC8785_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "rfc8785_vectors.json").read_text(encoding="utf-8")
)
JCS_DOMAIN_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "jcs_integer_domain_vectors.json").read_text(encoding="utf-8")
)
SIGNATURE_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "verdict_signature_vectors.json").read_text(encoding="utf-8")
)
ED25519_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "ed25519_strict_vectors.json").read_text(encoding="utf-8")
)
KEY_ENCODING_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "key_encoding_vectors.json").read_text(encoding="utf-8")
)
CHAIN_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "events" / "event_chain_vectors.json").read_text(
        encoding="utf-8"
    )
)
TAMPER_EXPECTED = json.loads(
    (CRYPTO_FIXTURES / "events" / "tamper" / "expected.json").read_text(
        encoding="utf-8"
    )
)
TIMELINE_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "key_timeline_vectors.json").read_text(encoding="utf-8")
)
REPORT_VECTORS = json.loads(
    (CRYPTO_FIXTURES / "verification_report_vectors.json").read_text(encoding="utf-8")
)
ULIDS = (
    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    "01ARZ3NDEKTSV4RRFFQ69G5FAW",
    "01ARZ3NDEKTSV4RRFFQ69G5FAX",
)
AT = "2026-11-15T08:00:00Z"
SHA = "a" * 64


def _draft(**updates: object) -> EventDraft:
    values: dict[str, object] = {
        "event_id": ULIDS[0],
        "type": "readback.closed",
        "type_version": 1,
        "at": AT,
        "effective_at": AT,
        "actor": {
            "kind": "assay",
            "id": "readback",
            "identity": "asserted",
        },
        "payload": {
            "verdict_id": ULIDS[1],
            "reason": "committed",
            "signal_id": ULIDS[2],
        },
        "sealed": None,
    }
    values.update(updates)
    return EventDraft.model_validate(values)


def _registered_task_and_dod() -> tuple[Task, DefinitionOfDone]:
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
    compilation_value = {
        "schema": "assay/compilation-v1",
        "evidence_aliases": [],
        "criteria": [compiled.model_dump(mode="json", by_alias=True)],
        "readback": None,
    }
    compilation = DodCompilation(
        evidence_aliases=(),
        criteria=(compiled,),
        compilation_digest=domain_digest(
            b"ASSAY-DOD-COMPILATION-V1\x00",
            compilation_value,
        ),
    )
    task = Task(
        task_id="task-1",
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
        task_id=task.task_id,
        version=1,
        author={"kind": "human", "id": "owner"},
        reason="Initial registration",
        recorded_at=AT,
        standard={"ref": None, "version": None, "hash": SHA},
        evidence={},
        context={},
        criteria=(criterion,),
        readback=None,
        compilation=compilation,
        body_hash=SHA,
    )
    return task, dod


def _verdict_body(*, key_id: str, task_id: str = "task-1") -> VerdictBody:
    criterion = CriterionResultRecord(
        criterion_id="tests",
        check="deterministic",
        gating=True,
        status="pass",
        reason="Expression passed.",
    )
    context = ContextValueRecord(
        name="branch",
        value="main",
        resolver="static",
        source="task",
        response_sha256=SHA,
        mode="reused",
    )
    assessment = AssessmentRecord(
        criteria=(criterion,),
        context_values=(context,),
        check_runner="cel-expr-python",
        check_runner_version="0.1.4",
        executed_artifact_digests=(SHA,),
        trust_tier="separated",
        effective_configuration=resolve_config(ConfigLayers()).effective_policy,
    )
    return VerdictBody(
        verdict_id=ULIDS[0],
        task_id=task_id,
        outcome_id="outcome-1",
        dod_version=1,
        standard=StandardIdentity(ref=None, version=None, hash=SHA),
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
        assessment=assessment,
        next="done",
        assay_version="0.1.0",
        issued_at=AT,
        effective_at=AT,
        chain_seq=2,
        chain_head=SHA,
        key_id=key_id,
    )


def _unchecked_openssh_public_key(raw_public_key: bytes) -> str:
    algorithm = b"ssh-ed25519"
    wire = (
        len(algorithm).to_bytes(4, "big")
        + algorithm
        + len(raw_public_key).to_bytes(4, "big")
        + raw_public_key
    )
    return f"ssh-ed25519 {base64.b64encode(wire).decode('ascii')}"


def _key_created_event(
    raw_public_key: bytes,
    *,
    seq: int,
    prev_hash: str,
) -> Event:
    key_id = hashlib.sha256(raw_public_key).hexdigest()[:16]
    event = Event(
        event_id=ULIDS[2],
        type="key.created",
        type_version=1,
        at=AT,
        effective_at=AT,
        actor={"kind": "assay", "id": "rotation", "identity": "asserted"},
        payload={
            "key_id": key_id,
            "public_key": _unchecked_openssh_public_key(raw_public_key),
            "backend": "file",
            "created_at": AT,
        },
        sealed=None,
        seq=seq,
        prev_hash=prev_hash,
        hash=SHA,
    )
    return event.model_copy(update={"hash": event_hash(canonical_event_object(event))})


def _continuation_chain(event: Event, prior: KeyTimeline) -> ChainReport:
    return ChainReport(
        valid=True,
        expected_start=prior.chain_head,
        first_seq=event.seq,
        last_seq=event.seq,
        event_count=1,
        head=ChainHead(seq=event.seq, hash=event.hash),
    )


def _signed_verdict_and_event(signer: Any) -> tuple[Verdict, Event]:
    body = _verdict_body(key_id=signer.key_id)
    signature = signer.sign(verdict_signing_bytes(body))
    verdict = Verdict.model_validate(
        body.model_dump(mode="json", by_alias=True)
        | {"signature": encode_base64url_nopad(signature)}
    )
    containing_event = Event(
        event_id=ULIDS[2],
        type="verdict.issued",
        type_version=1,
        at=AT,
        effective_at=AT,
        actor={"kind": "assay", "id": "assessment", "identity": "asserted"},
        payload={"verdict": verdict.model_dump(mode="json", by_alias=True)},
        seq=3,
        prev_hash=SHA,
        hash="c" * 64,
    )
    return verdict, containing_event


def _trusted_line(raw_public_key: bytes) -> bytes:
    key_id = hashlib.sha256(raw_public_key).hexdigest()[:16]
    openssh = _unchecked_openssh_public_key(raw_public_key)
    return f"{key_id} {openssh}\n".encode("ascii")


def _leaf_mutations(
    value: Any,
    path: tuple[str | int, ...] = (),
) -> list[tuple[tuple[str | int, ...], Any]]:
    mutations: list[tuple[tuple[str | int, ...], Any]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            mutations.extend(_leaf_mutations(item, (*path, key)))
        return mutations
    if isinstance(value, list):
        if not value:
            return [(path, [None])]
        for index, item in enumerate(value):
            mutations.extend(_leaf_mutations(item, (*path, index)))
        return mutations
    if value is None:
        replacement: Any = "mutated"
    elif isinstance(value, bool):
        replacement = not value
    elif isinstance(value, int):
        replacement = value + 1
    elif isinstance(value, str):
        replacement = f"{value}x"
    else:
        raise TypeError(f"unsupported signing leaf at {path!r}")
    return [(path, replacement)]


def _replace_path(
    document: dict[str, Any], path: tuple[str | int, ...], value: Any
) -> None:
    current: Any = document
    for part in path[:-1]:
        current = current[part]
    current[path[-1]] = value


def test_registry_contains_exact_v1_event_names() -> None:
    expected = {
        "workspace.opened",
        "key.created",
        "key.retired",
        "standard.recorded",
        "task.registered",
        "dod.version_recorded",
        "task.cancelled",
        "outcome.submitted",
        "outcome.withdrawn",
        "assessment.failed",
        "verdict.issued",
        "verdict.imported",
        "verdict.superseded",
        "escalation.opened",
        "escalation.resolved",
        "escalation.expired",
        "escalation.cancelled",
        "scorecard.updated",
        "audit.requested",
        "audit.reviewed",
        "signal.recorded",
        "followup.acknowledged",
        "readback.mismatch",
        "readback.duplicate",
        "readback.missing",
        "readback.closed",
        "calibration.example_added",
        "calibration.run_started",
        "calibration.run_completed",
        "calibration.run_failed",
    }

    assert set(EVENT_TYPES) == expected
    assert set(EVENT_PAYLOAD_REGISTRY) == {(name, 1) for name in expected}
    assert len(set(EVENT_PAYLOAD_REGISTRY.values())) == len(expected)


def test_raw_event_accepts_unknown_type_before_registry_lookup() -> None:
    unknown = _draft(type="future.event", type_version=7, payload={"future": True})

    assert unknown.type == "future.event"
    assert payload_model_for(unknown.type, unknown.type_version) is None
    with pytest.raises(ValueError, match="unsupported_event_version"):
        validate_event_payload(unknown)

    known_type_unknown_version = _draft(type_version=2)
    assert known_type_unknown_version.type in EVENT_TYPES
    with pytest.raises(ValueError, match="unsupported_event_version"):
        validate_event_payload(known_type_unknown_version)


def test_known_event_payload_is_validated_after_envelope() -> None:
    event = _draft()
    payload = validate_event_payload(event)

    assert isinstance(payload, ReadbackClosedV1)
    assert event.model_dump(mode="json", by_alias=True)["sealed"] is None

    invalid = _draft(payload={"reason": "committed", "signal_id": ULIDS[2]})
    with pytest.raises(ValueError, match="event_invalid"):
        validate_event_payload(invalid)


def test_event_payload_rejects_omitted_required_null() -> None:
    body = None
    payload = {
        "standard": {
            "ref": "packs/software",
            "version": "1",
            "hash": SHA,
        },
        "template_ref": "packs/software",
        "template_version": "1",
        "body": body,
        "body_hash": domain_digest(b"ASSAY-TEMPLATE-BODY-V1\x00", body),
    }
    assert isinstance(
        validate_event_payload(_draft(type="standard.recorded", payload=payload)),
        StandardRecordedV1,
    )

    payload_without_required_null = {
        key: value for key, value in payload.items() if key != "body"
    }
    with pytest.raises(ValueError, match="event_invalid"):
        validate_event_payload(
            _draft(type="standard.recorded", payload=payload_without_required_null)
        )


def test_standard_recorded_recomputes_body_hash() -> None:
    body = {"declared_null": None, "𐀀": None, "": "bmp"}
    value = {
        "standard": {
            "ref": "packs/software",
            "version": "1",
            "hash": SHA,
        },
        "template_ref": "packs/software",
        "template_version": "1",
        "body": body,
        "body_hash": domain_digest(b"ASSAY-TEMPLATE-BODY-V1\x00", body),
    }
    assert StandardRecordedV1.model_validate(value).body == body

    with pytest.raises(ValidationError, match="body_hash"):
        StandardRecordedV1.model_validate({**value, "body_hash": SHA})


def test_task_and_dod_events_recompute_compilation_digest() -> None:
    task, dod = _registered_task_and_dod()
    assert TaskRegisteredV1(
        task=task,
        dod=dod,
        standard_recorded=False,
    ).dod.compilation.compilation_digest
    assert DodVersionRecordedV1(
        task_id=task.task_id,
        dod=dod,
        previous_version=1,
        assigned_to=None,
        standard_recorded=False,
    ).dod.compilation.compilation_digest

    invalid_dod = dod.model_copy(
        update={
            "compilation": dod.compilation.model_copy(
                update={"compilation_digest": "b" * 64}
            )
        }
    )
    with pytest.raises(ValidationError, match="compilation_digest"):
        TaskRegisteredV1(
            task=task,
            dod=invalid_dod,
            standard_recorded=False,
        )
    with pytest.raises(ValidationError, match="compilation_digest"):
        DodVersionRecordedV1(
            task_id=task.task_id,
            dod=invalid_dod,
            previous_version=1,
            assigned_to=None,
            standard_recorded=False,
        )


@pytest.mark.parametrize(
    "vector",
    CLOSURE_VECTORS["vectors"],
    ids=lambda vector: f"{vector['reason']}-{vector['signal_id'] is not None}",
)
def test_every_readback_closure_reason_signal_id_invariant(
    vector: dict[str, Any],
) -> None:
    value = {
        "verdict_id": ULIDS[0],
        "reason": vector["reason"],
        "signal_id": vector["signal_id"],
    }
    if vector["valid"]:
        assert ReadbackClosedV1.model_validate(value).reason == vector["reason"]
    else:
        with pytest.raises(ValidationError):
            ReadbackClosedV1.model_validate(value)


def test_every_readback_leak_payload_enforces_its_local_invariants() -> None:
    diagnostics = ReadbackMismatchDiagnosticsV1(
        manifest_hash=SHA,
        artifact_digest=SHA,
        early=False,
        assertion_status="evaluation_error",
        assertion_reason="Expression could not be evaluated.",
    )
    mismatch = ReadbackMismatchV1(
        verdict_id=ULIDS[0],
        signal_id=ULIDS[1],
        reason="evaluation_error",
        diagnostics=diagnostics,
        escalation_id=ULIDS[2],
    )
    duplicate = ReadbackDuplicateV1(
        verdict_id=ULIDS[0],
        signal_id=ULIDS[1],
        first_signal_id=ULIDS[2],
        escalation_id="01ARZ3NDEKTSV4RRFFQ69G5FAY",
    )
    missing = ReadbackMissingV1(
        verdict_id=ULIDS[0],
        due_at=AT,
        escalation_id=ULIDS[2],
    )

    assert mismatch.reason == "evaluation_error"
    assert duplicate.first_signal_id != duplicate.signal_id
    assert missing.due_at.isoformat()

    with pytest.raises(ValidationError, match="precedence"):
        ReadbackMismatchV1(
            verdict_id=ULIDS[0],
            signal_id=ULIDS[1],
            reason="assertion_false",
            diagnostics=diagnostics,
            escalation_id=ULIDS[2],
        )
    with pytest.raises(ValidationError, match="first_signal_id"):
        ReadbackDuplicateV1(
            verdict_id=ULIDS[0],
            signal_id=ULIDS[1],
            first_signal_id=ULIDS[1],
            escalation_id=ULIDS[2],
        )


def test_workspace_metadata_is_all_or_none_by_mode() -> None:
    assert WorkspaceOpenedV1(mode="persistent", trust_tier="separated").mode
    ephemeral = WorkspaceOpenedV1(
        mode="ephemeral",
        trust_tier="separated",
        repository="acme/repo",
        workflow_ref="acme/repo/.github/workflows/assay.yml@refs/heads/main",
        workflow_sha="a" * 40,
        run_id="123",
        run_attempt=1,
        base_ref="refs/heads/main",
        base_commit="b" * 40,
        event_name="pull_request",
    )
    assert ephemeral.repository == "acme/repo"

    with pytest.raises(ValidationError, match="CI metadata"):
        WorkspaceOpenedV1(
            mode="persistent",
            trust_tier="separated",
            repository="acme/repo",
        )
    with pytest.raises(ValidationError, match="CI metadata"):
        WorkspaceOpenedV1(
            mode="ephemeral",
            trust_tier="separated",
            repository="acme/repo",
        )


def test_assessment_failure_duplicates_gate_and_criterion_exactly() -> None:
    valid = AssessmentFailedV1(
        failure_id=ULIDS[0],
        task_id="task-1",
        outcome_id="outcome-1",
        gate=1,
        criterion_id="tests",
        cause={
            "code": "dependency_unavailable",
            "gate": 1,
            "criterion_id": "tests",
            "dependency": "https",
            "retryable": True,
            "safe_message": "Dependency is unavailable.",
        },
        internal_attempts=1,
        consecutive_failures=1,
    )
    assert valid.gate == valid.cause.gate

    with pytest.raises(ValidationError, match="cause"):
        AssessmentFailedV1.model_validate(
            {
                **valid.model_dump(mode="json"),
                "gate": 2,
            }
        )


def test_entity_and_event_models_emit_json_schema_objects() -> None:
    models = {
        Task,
        DefinitionOfDone,
        Criterion,
        Outcome,
        Artifact,
        EvidenceItem,
        ReadbackEvidenceManifest,
        Verdict,
        AssessmentRecord,
        Escalation,
        OutcomeSignal,
        SignalResult,
        AuditReview,
        Followup,
        Key,
        Scorecard,
        Event,
        EventDraft,
        WorkspaceOpenedV1,
        ReadbackMismatchV1,
        ReadbackDuplicateV1,
        ReadbackMissingV1,
        ReadbackClosedV1,
        *EVENT_PAYLOAD_REGISTRY.values(),
    }
    for model in models:
        schema = model.model_json_schema(by_alias=True)
        assert schema["type"] == "object"
        assert "properties" in schema
        assert "schema_" not in schema["properties"]
        assert "schema" not in model.model_fields


@pytest.mark.parametrize(
    "vector",
    RFC8785_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_rfc8785_canonical_bytes_match_goldens(vector: dict[str, Any]) -> None:
    assert canonicalize(vector["value"]).hex() == vector["canonical_utf8_hex"]


@pytest.mark.parametrize(
    "vector",
    JCS_DOMAIN_VECTORS["valid"],
    ids=lambda vector: vector["id"],
)
def test_jcs_integer_domain_accepts_exact_boundaries(vector: dict[str, Any]) -> None:
    assert_jcs_domain(vector["value"])


@pytest.mark.parametrize(
    "vector",
    JCS_DOMAIN_VECTORS["invalid"],
    ids=lambda vector: vector["id"],
)
def test_jcs_integer_domain_rejects_floats_and_out_of_range_integers(
    vector: dict[str, Any],
) -> None:
    with pytest.raises((TypeError, ValueError)):
        assert_jcs_domain(vector["value"])


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_jcs_integer_domain_rejects_every_non_finite_float(value: float) -> None:
    with pytest.raises(TypeError):
        assert_jcs_domain({"nested": (value,)})


def test_rfc8032_signature_vector_verifies_in_this_and_a_clean_process() -> None:
    vector = SIGNATURE_VECTORS["vectors"][0]
    public_key = bytes.fromhex(vector["raw_public_key_hex"])
    message = bytes.fromhex(vector["message_hex"])
    signature = bytes.fromhex(vector["signature_hex"])

    assert derive_key_id(public_key) == vector["key_id"]
    assert encode_base64url_nopad(signature) == vector["signature_base64url"]
    assert verify_ed25519(public_key, message, signature)

    script = (
        "from assay.signing.ed25519 import verify_ed25519;"
        "import sys;"
        "raise SystemExit(0 if verify_ed25519("
        "bytes.fromhex(sys.argv[1]),bytes.fromhex(sys.argv[2]),"
        "bytes.fromhex(sys.argv[3])) else 1)"
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            vector["raw_public_key_hex"],
            vector["message_hex"],
            vector["signature_hex"],
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr

    verdict_golden = SIGNATURE_VECTORS["verdict_body_fixed_seed"]
    verdict_body = _verdict_body(key_id=verdict_golden["key_id"])
    verdict_bytes = verdict_signing_bytes(verdict_body)
    verdict_signature = bytes.fromhex(verdict_golden["signature_hex"])
    private_key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(verdict_golden["private_seed_hex"])
    )
    derived_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    assert verdict_bytes.hex() == verdict_golden["signing_bytes_hex"]
    assert derived_public.hex() == verdict_golden["raw_public_key_hex"]
    assert private_key.sign(verdict_bytes) == verdict_signature
    assert (
        encode_base64url_nopad(verdict_signature)
        == verdict_golden["signature_base64url"]
    )
    Ed25519PublicKey.from_public_bytes(derived_public).verify(
        verdict_signature,
        verdict_bytes,
    )


def test_ed25519_rejects_small_order_noncanonical_keys_and_bad_signatures() -> None:
    vector = SIGNATURE_VECTORS["vectors"][0]
    public_key = bytes.fromhex(vector["raw_public_key_hex"])
    message = bytes.fromhex(vector["message_hex"])
    signature = bytes.fromhex(vector["signature_hex"])

    for encoded in ED25519_VECTORS["small_order_public_keys_hex"]:
        with pytest.raises(ValueError):
            validate_ed25519_public_key(bytes.fromhex(encoded))
    for encoded in ED25519_VECTORS["noncanonical_public_keys_hex"]:
        with pytest.raises(ValueError):
            validate_ed25519_public_key(bytes.fromhex(encoded))

    assert not verify_ed25519(public_key, message + b"x", signature)
    assert not verify_ed25519(public_key, message, signature[:-1])
    order_l = bytes.fromhex(ED25519_VECTORS["subgroup_order_l_hex_le"])
    assert not verify_ed25519(public_key, message, signature[:32] + order_l)
    noncanonical_r = bytes.fromhex(ED25519_VECTORS["noncanonical_public_keys_hex"][2])
    assert not verify_ed25519(public_key, message, noncanonical_r + signature[32:])

    backend_forgery = ED25519_VECTORS["small_order_backend_forgery"]
    forged_public_key = bytes.fromhex(backend_forgery["raw_public_key_hex"])
    forged_message = bytes.fromhex(backend_forgery["message_hex"])
    forged_signature = bytes.fromhex(backend_forgery["signature_hex"])
    Ed25519PublicKey.from_public_bytes(forged_public_key).verify(
        forged_signature,
        forged_message,
    )
    assert backend_forgery["cryptography_accepts"]
    assert not backend_forgery["assay_accepts"]
    assert not verify_ed25519(forged_public_key, forged_message, forged_signature)

    mixed_order = ED25519_VECTORS["mixed_order_cofactored_only"]
    mixed_public_key = bytes.fromhex(mixed_order["raw_public_key_hex"])
    mixed_message = bytes.fromhex(mixed_order["message_hex"])
    mixed_signature = bytes.fromhex(mixed_order["signature_hex"])
    assert mixed_order["cofactored_equation"]
    assert not mixed_order["cofactorless_equation"]
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(mixed_public_key).verify(
            mixed_signature,
            mixed_message,
        )
    assert not mixed_order["assay_accepts"]
    assert not verify_ed25519(mixed_public_key, mixed_message, mixed_signature)


def test_ed25519_scalar_prechecks_run_before_cryptography(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vector = SIGNATURE_VECTORS["vectors"][0]
    public_key = bytes.fromhex(vector["raw_public_key_hex"])
    message = b"scalar-boundary"
    encoded_r = bytes.fromhex("58" + ("66" * 31))
    calls: list[tuple[bytes, bytes, bytes]] = []

    class AcceptingPublicKey:
        def __init__(self, raw_public_key: bytes) -> None:
            self.raw_public_key = raw_public_key

        @classmethod
        def from_public_bytes(cls, raw_public_key: bytes) -> "AcceptingPublicKey":
            return cls(raw_public_key)

        def verify(self, signature: bytes, signed_message: bytes) -> None:
            calls.append((self.raw_public_key, signature, signed_message))

    monkeypatch.setattr(
        ed25519_module,
        "Ed25519PublicKey",
        AcceptingPublicKey,
        raising=False,
    )
    scalar_l_minus_1 = bytes.fromhex(ED25519_VECTORS["subgroup_order_l_minus_1_hex_le"])
    scalar_l = bytes.fromhex(ED25519_VECTORS["subgroup_order_l_hex_le"])

    assert verify_ed25519(
        public_key,
        message,
        encoded_r + scalar_l_minus_1,
    )
    assert calls == [(public_key, encoded_r + scalar_l_minus_1, message)]
    assert not verify_ed25519(public_key, message, encoded_r + scalar_l)
    assert len(calls) == 1


def test_small_order_keys_fail_at_every_key_ingress() -> None:
    prior = KeyTimeline.model_validate(TIMELINE_VECTORS["full_chain"])
    forged_signature = bytes.fromhex(
        ED25519_VECTORS["small_order_backend_forgery"]["signature_hex"]
    )

    class SmallOrderSigner:
        def __init__(self, raw_public_key: bytes) -> None:
            self._raw_public_key = raw_public_key
            self._key_id = hashlib.sha256(raw_public_key).hexdigest()[:16]

        @property
        def key_id(self) -> str:
            return self._key_id

        def unlock(self) -> None:
            return None

        def public_key(self) -> bytes:
            return self._raw_public_key

        def sign(self, canonical: bytes) -> bytes:
            return forged_signature

    for encoded in ED25519_VECTORS["small_order_public_keys_hex"]:
        raw_public_key = bytes.fromhex(encoded)
        key_id = hashlib.sha256(raw_public_key).hexdigest()[:16]
        openssh = _unchecked_openssh_public_key(raw_public_key)
        with pytest.raises(ValidationError):
            KeyCreatedV1(
                key_id=key_id,
                public_key=openssh,
                backend="file",
                created_at=AT,
            )

        event = _key_created_event(
            raw_public_key,
            seq=prior.chain_head.seq + 1,
            prev_hash=prior.chain_head.hash,
        )
        timeline = build_key_timeline(
            (event,),
            _continuation_chain(event, prior),
            prior=prior,
        )
        assert not timeline.valid
        assert [error.code for error in timeline.errors] == ["key_encoding"]

        trusted_line = f"{key_id} {openssh}\n".encode("ascii")
        with pytest.raises(TrustFailure) as caught:
            parse_trusted_keys(trusted_line)
        assert caught.value.code == "trusted_keys_invalid"

        with pytest.raises(RuntimeConfigurationFailure) as caught:
            self_check_signer(SmallOrderSigner(raw_public_key))
        assert caught.value.code == "signer_unavailable"
        assert caught.value.detail.context["reason"] == "self_check_failed"


def test_openssh_key_encoding_uses_exact_grammar_and_raw_key_identity() -> None:
    valid = KEY_ENCODING_VECTORS["valid"]
    raw = bytes.fromhex(valid["raw_public_key_hex"])

    assert serialize_openssh_public_key(raw) == valid["openssh"]
    assert parse_openssh_public_key(valid["openssh"]) == raw
    assert derive_key_id(raw) == valid["key_id"]
    payload = KeyCreatedV1(
        key_id=valid["key_id"],
        public_key=valid["openssh"],
        backend="file",
        created_at=AT,
    )
    assert payload.public_key == valid["openssh"]

    for vector in KEY_ENCODING_VECTORS["invalid_openssh"]:
        with pytest.raises(ValueError):
            parse_openssh_public_key(vector["value"])
    with pytest.raises(ValidationError):
        KeyCreatedV1(
            key_id="0" * 16,
            public_key=valid["openssh"],
            backend="file",
            created_at=AT,
        )


def test_trusted_keys_use_exact_lines_and_compare_complete_raw_keys() -> None:
    fixture_dir = CRYPTO_FIXTURES / "trusted_keys_vectors"
    valid = (fixture_dir / "valid_lf.txt").read_bytes()
    trusted = parse_trusted_keys(valid)

    assert [key.key_id for key in trusted.keys] == ["21fe31dfa154a261"]
    assert trusted.keys[0].raw_public_key == KEY_ENCODING_VECTORS["valid"]["base64url"]
    assert parse_trusted_keys(valid.replace(b"\n", b"\r\n")) == trusted

    with pytest.raises(TrustFailure) as caught:
        parse_trusted_keys((fixture_dir / "invalid_inline_comment.txt").read_bytes())
    assert caught.value.code == "trusted_keys_invalid"
    assert caught.value.detail.context["line"] == 1


def test_verdict_signing_bytes_cover_every_signed_field(tmp_path: Path) -> None:
    signer = create_file_signer(tmp_path / "keys")
    body = _verdict_body(key_id=signer.key_id)
    signing_bytes = verdict_signing_bytes(body)
    signature = signer.sign(signing_bytes)
    verdict = Verdict.model_validate(
        body.model_dump(mode="json", by_alias=True)
        | {"signature": encode_base64url_nopad(signature)}
    )

    assert verdict_signing_bytes(verdict_body_from_signed(verdict, seq=3)) == (
        signing_bytes
    )
    assert verify_ed25519(signer.public_key(), signing_bytes, signature)

    document = body.model_dump(mode="json", by_alias=True)
    mutated_paths: set[tuple[str | int, ...]] = set()
    for path, replacement in _leaf_mutations(document):
        changed = copy.deepcopy(document)
        _replace_path(changed, path, replacement)
        changed_bytes = canonicalize(changed)
        assert changed_bytes != signing_bytes
        assert not verify_ed25519(signer.public_key(), changed_bytes, signature), path
        mutated_paths.add(path)
    assert {("schema",), ("key_id",), ("chain_seq",), ("chain_head",)} <= (
        mutated_paths
    )

    unsigned_genesis_body = body.model_copy(update={"chain_seq": 0})
    with pytest.raises(ValueError, match="chain_seq"):
        verdict_signing_bytes(unsigned_genesis_body)


def test_signature_report_rejects_wrong_length_and_accepts_strict_signature(
    tmp_path: Path,
) -> None:
    signer = create_file_signer(tmp_path / "keys")
    body = _verdict_body(key_id=signer.key_id)
    signature = signer.sign(verdict_signing_bytes(body))
    verdict = Verdict.model_validate(
        body.model_dump(mode="json", by_alias=True)
        | {"signature": encode_base64url_nopad(signature)}
    )
    timeline = KeyTimeline(
        entries=(
            KeyTimelineEntry(
                key_id=signer.key_id,
                raw_public_key=encode_base64url_nopad(signer.public_key()),
                backend="file",
                created_seq=1,
                created_at=AT,
            ),
        ),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=True,
    )
    containing_event = Event(
        event_id=ULIDS[2],
        type="verdict.issued",
        type_version=1,
        at=AT,
        effective_at=AT,
        actor={"kind": "assay", "id": "assessment", "identity": "asserted"},
        payload={"verdict": verdict.model_dump(mode="json", by_alias=True)},
        seq=3,
        prev_hash=SHA,
        hash="c" * 64,
    )

    report = verify_verdict(verdict, containing_event, timeline)
    assert report.valid
    assert report.key_valid
    assert report.signature_valid
    assert report.position == "proven"

    malformed = Verdict.model_validate(
        body.model_dump(mode="json", by_alias=True) | {"signature": "AQ"}
    )
    malformed_event = containing_event.model_copy(
        update={"payload": {"verdict": malformed.model_dump(mode="json")}}
    )
    malformed_report = verify_verdict(malformed, malformed_event, timeline)
    assert not malformed_report.valid
    assert not malformed_report.signature_valid
    assert [error.code for error in malformed_report.errors] == ["signature_encoding"]

    with pytest.raises(ValidationError):
        Verdict.model_validate(
            body.model_dump(mode="json", by_alias=True)
            | {"signature": encode_base64url_nopad(signature) + "=="}
        )


def test_file_signer_uses_fixed_names_and_restrictive_modes(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    signer = create_file_signer(key_dir)
    private_path = key_dir / f"ed25519-{signer.key_id}.key"
    public_path = key_dir / f"ed25519-{signer.key_id}.pub"

    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(public_path.stat().st_mode) == 0o644
    assert public_path.read_text("ascii") == serialize_openssh_public_key(
        signer.public_key()
    )
    loaded = load_file_signer(key_dir, key_id=signer.key_id)
    assert loaded.public_key() == signer.public_key()

    os.chmod(private_path, 0o644)
    with pytest.raises(RuntimeConfigurationFailure) as caught:
        load_file_signer(key_dir, key_id=signer.key_id)
    assert caught.value.code == "key_permissions"


def test_event_hash_chain_and_key_timeline_match_goldens() -> None:
    events = [Event.model_validate(value) for value in CHAIN_VECTORS["events"]]
    for event in events:
        canonical = canonical_event_object(event)
        assert event_hash(canonical) == event.hash

    raw_lines = tuple(
        json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        for value in CHAIN_VECTORS["events"]
    )
    chain = verify_chain(raw_lines)
    assert chain.model_dump(mode="json") == {
        "valid": True,
        "expected_start": None,
        **CHAIN_VECTORS["expected"],
        "errors": [],
    }
    timeline = build_key_timeline(events, chain)
    assert timeline.model_dump(mode="json") == TIMELINE_VECTORS["full_chain"]

    prior = timeline
    replacement_raw = bytes.fromhex(
        ED25519_VECTORS["mixed_order_cofactored_only"]["raw_public_key_hex"]
    )
    creation = _key_created_event(
        replacement_raw,
        seq=prior.chain_head.seq + 1,
        prev_hash=prior.chain_head.hash,
    )
    continuation = build_key_timeline(
        (creation,),
        _continuation_chain(creation, prior),
        prior=prior,
    )
    assert not continuation.valid
    assert [error.code for error in continuation.errors] == ["key_multiple_active"]

    tampered = json.loads(raw_lines[1])
    tampered["actor"]["id"] = "other"
    bad = verify_chain(
        (
            raw_lines[0],
            json.dumps(tampered, separators=(",", ":")).encode("utf-8"),
        )
    )
    assert not bad.valid
    assert "chain_hash" in {error.code for error in bad.errors}


@pytest.mark.parametrize("case", sorted(TAMPER_EXPECTED["cases"]))
def test_chain_tamper_fixtures_report_their_expected_errors(case: str) -> None:
    base_lines = (REPO_ROOT / TAMPER_EXPECTED["base"]).read_bytes().splitlines()
    base = verify_chain(base_lines)
    assert base.valid
    assert base.head.model_dump(mode="json") == TAMPER_EXPECTED["base_head"]
    expected = TAMPER_EXPECTED["cases"][case]

    report = verify_chain(
        (CRYPTO_FIXTURES / "events" / "tamper" / f"{case}.jsonl")
        .read_bytes()
        .splitlines()
    )

    assert report.valid is expected["valid"]
    assert [
        {"code": error.code, "seq": error.seq} for error in report.errors
    ] == expected["errors"]
    if "head" in expected:
        assert report.head.model_dump(mode="json") == expected["head"]
        assert report.head != base.head


def test_pinned_key_absent_from_complete_history_is_key_unknown(
    tmp_path: Path,
) -> None:
    recorded = create_file_signer(tmp_path / "recorded")
    pinned_only = create_file_signer(tmp_path / "pinned")
    verdict, containing_event = _signed_verdict_and_event(pinned_only)
    trusted = parse_trusted_keys(
        _trusted_line(recorded.public_key()) + _trusted_line(pinned_only.public_key())
    )
    recorded_entry = KeyTimelineEntry(
        key_id=recorded.key_id,
        raw_public_key=encode_base64url_nopad(recorded.public_key()),
        backend="file",
        created_seq=1,
        created_at=AT,
    )
    complete = KeyTimeline(
        entries=(recorded_entry,),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=True,
    )
    genesis_invalid = KeyTimeline(
        entries=(),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=False,
        errors=(
            LocatedReportError.model_validate(
                {
                    "code": "genesis_invalid",
                    "summary": "Genesis key and workspace events are invalid.",
                    "seq": 1,
                    "event_id": ULIDS[1],
                }
            ),
        ),
    )
    for timeline in (complete, genesis_invalid):
        report = verify_verdict(
            verdict,
            containing_event,
            timeline,
            trusted_keys=trusted,
        )
        assert not report.valid
        assert not report.key_valid
        assert report.key_source == "chain"
        assert [error.code for error in report.errors] == ["key_unknown"]

    head_only = KeyTimeline(
        entries=(),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=True,
    )
    pinned_report = verify_verdict(
        verdict,
        containing_event,
        head_only,
        trusted_keys=trusted,
    )
    assert pinned_report.valid
    assert pinned_report.key_source == "trusted_keys"

    swapped_bytes = KeyTimeline(
        entries=(
            KeyTimelineEntry(
                key_id=pinned_only.key_id,
                raw_public_key=encode_base64url_nopad(recorded.public_key()),
                backend="file",
                created_seq=1,
                created_at=AT,
            ),
        ),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=True,
    )
    mismatch_report = verify_verdict(
        verdict,
        containing_event,
        swapped_bytes,
        trusted_keys=parse_trusted_keys(_trusted_line(pinned_only.public_key())),
    )
    assert not mismatch_report.valid
    assert mismatch_report.key_source == "chain"
    assert not mismatch_report.key_valid
    assert "trusted_key_mismatch" in {error.code for error in mismatch_report.errors}


def test_verdict_payload_must_be_the_exact_verdict_dump(tmp_path: Path) -> None:
    signer = create_file_signer(tmp_path / "keys")
    verdict, containing_event = _signed_verdict_and_event(signer)
    timeline = KeyTimeline(
        entries=(
            KeyTimelineEntry(
                key_id=signer.key_id,
                raw_public_key=encode_base64url_nopad(signer.public_key()),
                backend="file",
                created_seq=1,
                created_at=AT,
            ),
        ),
        chain_head=ChainHead(seq=2, hash=SHA),
        valid=True,
    )
    assert verify_verdict(verdict, containing_event, timeline).valid

    for omitted in ("followups", "supersedes", "reassessment_of"):
        stored = verdict.model_dump(mode="json", by_alias=True)
        del stored[omitted]
        assert Verdict.model_validate(stored) == verdict
        event = containing_event.model_copy(update={"payload": {"verdict": stored}})
        report = verify_verdict(verdict, event, timeline)
        assert not report.valid, omitted
        assert report.signature_valid
        assert [error.code for error in report.errors] == ["verdict_event_mismatch"]


def test_envelope_invalid_object_keeps_its_position_and_links_the_next_event() -> None:
    first = copy.deepcopy(CHAIN_VECTORS["events"][0])
    first["actor"]["identity"] = "forged"
    raw_lines = (
        json.dumps(first, separators=(",", ":")).encode("utf-8"),
        json.dumps(CHAIN_VECTORS["events"][1], separators=(",", ":")).encode("utf-8"),
    )

    chain = verify_chain(raw_lines)

    assert [(error.code, error.seq, error.event_id) for error in chain.errors] == [
        ("event_invalid", 1, first["event_id"])
    ]
    assert chain.first_seq == 1
    assert chain.last_seq == 2
    assert chain.head.model_dump(mode="json") == CHAIN_VECTORS["expected"]["head"]

    not_an_object = verify_chain((b"[]",))
    assert [
        (error.code, error.seq, error.event_id) for error in not_an_object.errors
    ] == [("event_invalid", 0, None)]

    genesis_line = json.dumps(CHAIN_VECTORS["events"][0], separators=(",", ":")).encode(
        "utf-8"
    )
    for unpositioned in (
        {"event_id": ULIDS[0], "type": "key.created"},
        {"event_id": ULIDS[0], "type": "key.created", "seq": 0},
    ):
        positionless = verify_chain(
            (json.dumps(unpositioned).encode("utf-8"), genesis_line)
        )
        assert [
            (error.code, error.seq, error.event_id) for error in positionless.errors
        ] == [("event_invalid", 0, None)], unpositioned
        assert positionless.event_count == 2
        assert positionless.first_seq == 1
        assert positionless.last_seq == 1
        assert positionless.head == ChainHead(
            seq=1, hash=CHAIN_VECTORS["events"][0]["hash"]
        )


def test_key_multiple_active_requires_more_than_one_active_key() -> None:
    empty = build_key_timeline((), verify_chain(()))
    assert [(error.code, error.seq) for error in empty.errors] == [
        ("genesis_invalid", 0)
    ]

    workspace = Event.model_validate(CHAIN_VECTORS["events"][1])
    for encoded in ED25519_VECTORS["small_order_public_keys_hex"]:
        creation = _key_created_event(
            bytes.fromhex(encoded),
            seq=1,
            prev_hash=GENESIS_HASH,
        )
        chain = ChainReport(
            valid=True,
            first_seq=1,
            last_seq=2,
            event_count=2,
            head=ChainHead(seq=2, hash=workspace.hash),
        )
        timeline = build_key_timeline((creation, workspace), chain)
        assert not timeline.valid
        assert [(error.code, error.seq) for error in timeline.errors] == [
            ("key_encoding", 1)
        ]


def test_trusted_key_point_fault_reports_its_physical_line() -> None:
    valid = (CRYPTO_FIXTURES / "trusted_keys_vectors" / "valid_lf.txt").read_bytes()
    assert valid.count(b"\n") == 2
    for encoded in (
        *ED25519_VECTORS["small_order_public_keys_hex"],
        *ED25519_VECTORS["noncanonical_public_keys_hex"],
    ):
        data = valid + b"\n" + _trusted_line(bytes.fromhex(encoded))
        with pytest.raises(TrustFailure) as caught:
            parse_trusted_keys(data)
        assert caught.value.code == "trusted_keys_invalid"
        assert caught.value.detail.context["line"] == 4, encoded


def test_report_models_enforce_fixed_summaries_and_validity() -> None:
    chain_error = LocatedReportError.model_validate(REPORT_VECTORS["chain_hash_error"])
    signature_error = SignatureReportError.model_validate(
        REPORT_VECTORS["signature_invalid_error"]
    )
    assert chain_error.summary == "Event hash is invalid."
    assert signature_error.summary == "Verdict signature is invalid."

    with pytest.raises(ValidationError, match="summary"):
        LocatedReportError.model_validate(
            REPORT_VECTORS["chain_hash_error"] | {"summary": "Changed."}
        )
    with pytest.raises(ValidationError, match="valid"):
        ChainReport(
            valid=True,
            event_count=1,
            first_seq=1,
            last_seq=1,
            head=ChainHead(seq=1, hash=SHA),
            errors=(chain_error,),
        )
    with pytest.raises(ValidationError, match="valid"):
        KeyTimeline(
            entries=(),
            chain_head=ChainHead(seq=0, hash="0" * 64),
            valid=False,
            errors=(),
        )
