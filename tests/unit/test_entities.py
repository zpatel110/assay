import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.config.models import ConfigLayers, EffectivePolicy, resolve_config
from assay.contract.assertions import (
    AssertionTypeEnv,
    CelTypeRef,
    CelVariableDecl,
    canonical_json_bytes,
    domain_digest,
)
from assay.contract.entities import (
    Actuals,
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
    EvidenceAlias,
    EvidenceItem,
    EvidenceManifest,
    Followup,
    GuardDependencyPlan,
    Outcome,
    OutcomeSignal,
    RateReading,
    ReadbackContract,
    ReadbackEvidenceItem,
    ReadbackEvidenceManifest,
    ReadbackSourceDecl,
    SafeError,
    SignalResult,
    SourceDecl,
    StandardIdentity,
    Task,
    TaskPolicySources,
    Verdict,
    VerdictSubject,
    VerdictWorkerIdentity,
    WorkerIdentity,
    validate_outcome_manifest_pair,
)
from assay.contract.normalize import (
    MappingTemplateRegistry,
    normalize_task_file,
)
from assay.contract.primitives import DecimalLexeme
from assay.errors import InputError, ValidationFailed

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contract"
DOD_FIXTURES = FIXTURES / "dod"
CEL_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cel"
ENTITY_VECTORS = json.loads(
    (FIXTURES / "entity_model_vectors.json").read_text(encoding="utf-8")
)
OUTCOME_MANIFEST_HASH_VECTORS = json.loads(
    (FIXTURES / "outcome_manifest_hash_vectors.json").read_text(encoding="utf-8")
)
READBACK_MANIFEST_VECTORS = json.loads(
    (FIXTURES / "readback_manifest_vectors.json").read_text(encoding="utf-8")
)
ORDER_VECTOR = json.loads(
    (FIXTURES / "events" / "readback_duplicate_mismatch_order.json").read_text(
        encoding="utf-8"
    )
)
ULIDS = (
    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    "01ARZ3NDEKTSV4RRFFQ69G5FAW",
    "01ARZ3NDEKTSV4RRFFQ69G5FAX",
)
SHA = "a" * 64
AT = "2026-11-15T08:00:00Z"


def _artifact() -> Any:
    variables = (CelVariableDecl(name="report", type=CelTypeRef(kind="dyn")),)
    environment_payload = {
        "schema": "assay/cel-type-env-v1",
        "profile": "assay/cel-profile-v1",
        "variables": [
            variable.model_dump(mode="json", by_alias=True) for variable in variables
        ],
    }
    environment = AssertionTypeEnv(
        variables=variables,
        environment_digest=domain_digest(
            b"ASSAY-CEL-TYPE-ENV-V1\x00",
            environment_payload,
        ),
    )
    return CelExprCheckRunner().compile("report.ok", environment)


def _evidence_item(**updates: object) -> EvidenceItem:
    value: dict[str, object] = {
        "name": "report",
        "media_type": "application/json",
        "ref": "file:report.json",
        "inline": None,
        "fetch_state": "resolved",
        "sha256": SHA,
        "size": 2,
        "producer": {"kind": "worker", "id": "worker-1"},
        "produced_at": AT,
        "produced_at_source": "worker",
        "state": "computed",
        "source_match": "declared",
        "mutable": False,
        "snapshot": None,
        "extract_error": None,
        "fetch_error": None,
        "source_drift": "not_checked",
        "producer_unpinned": False,
    }
    value.update(updates)
    return EvidenceItem.model_validate(value)


def _manifest_hash(value: dict[str, object]) -> str:
    return domain_digest(b"ASSAY-EVIDENCE-MANIFEST-V1\x00", value)


def _manifest_and_outcome() -> tuple[EvidenceManifest, Outcome]:
    worker = WorkerIdentity(agent_id="worker-1")
    evidence = (_evidence_item(),)
    actuals = Actuals(tokens=10)
    body: dict[str, object] = {
        "task_id": "task-1",
        "outcome_id": "outcome-1",
        "submission_dod_version": 1,
        "worker": worker.model_dump(mode="json"),
        "artifacts": [],
        "evidence": [item.model_dump(mode="json") for item in evidence],
        "provenance": None,
        "actuals": actuals.model_dump(mode="json"),
        "followups": [],
    }
    digest = _manifest_hash(body)
    manifest = EvidenceManifest(
        task_id="task-1",
        outcome_id="outcome-1",
        submission_dod_version=1,
        worker=worker,
        evidence=evidence,
        actuals=actuals,
        manifest_hash=digest,
    )
    outcome = Outcome(
        task_id="task-1",
        outcome_id="outcome-1",
        attempt=1,
        worker=worker,
        evidence=evidence,
        actuals=actuals,
        manifest_hash=digest,
        submitted_at=AT,
        submission_dod_version=1,
    )
    return manifest, outcome


@pytest.mark.parametrize(
    "vector",
    ENTITY_VECTORS["criterion"],
    ids=lambda vector: vector["id"],
)
def test_criterion_state_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert Criterion.model_validate(vector["value"]).id
    else:
        with pytest.raises(ValidationError):
            Criterion.model_validate(vector["value"])


@pytest.mark.parametrize(
    "vector",
    ENTITY_VECTORS["escalation"],
    ids=lambda vector: vector["id"],
)
def test_escalation_state_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert Escalation.model_validate(vector["value"]).escalation_id
    else:
        with pytest.raises(ValidationError):
            Escalation.model_validate(vector["value"])


@pytest.mark.parametrize(
    "vector",
    ENTITY_VECTORS["evidence_item"],
    ids=lambda vector: vector["id"],
)
def test_evidence_item_state_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert EvidenceItem.model_validate(vector["value"]).name
    else:
        with pytest.raises(ValidationError):
            EvidenceItem.model_validate(vector["value"])


@pytest.mark.parametrize(
    "vector",
    ENTITY_VECTORS["audit_review"],
    ids=lambda vector: vector["id"],
)
def test_audit_review_state_vectors(vector: dict[str, Any]) -> None:
    if vector["valid"]:
        assert AuditReview.model_validate(vector["value"]).audit_id
    else:
        with pytest.raises(ValidationError):
            AuditReview.model_validate(vector["value"])


def test_evidence_item_enforces_resolution_and_source_combinations() -> None:
    assert _evidence_item().fetch_state == "resolved"
    assert (
        _evidence_item(
            fetch_state="not_fetched",
            source_match="mismatch",
            sha256=None,
            size=None,
            producer=None,
            produced_at=None,
            produced_at_source=None,
        ).source_match
        == "mismatch"
    )

    invalid_updates = (
        {"ref": None, "inline": None},
        {"inline": {"ok": True}},
        {"fetch_state": "resolved", "source_match": "mismatch"},
        {
            "fetch_state": "failed",
            "source_match": "mismatch",
            "snapshot": None,
            "extract_error": SafeError(
                code="malformed_evidence",
                message="Evidence content is malformed.",
                retryable=False,
            ),
        },
        {"fetch_state": "resolved", "sha256": None},
        {"fetch_state": "failed", "snapshot": {"ok": True}},
        {"mutable": False, "snapshot": {"ok": True}},
        {"mutable": False, "source_drift": "true"},
        {
            "fetch_state": "failed",
            "sha256": None,
            "size": None,
            "producer": None,
            "produced_at": None,
            "produced_at_source": None,
            "fetch_error": SafeError(
                code="source_missing",
                message="Evidence source is missing.",
                retryable=False,
            ),
            "extract_error": SafeError(
                code="malformed_evidence",
                message="Evidence content is malformed.",
                retryable=False,
            ),
        },
    )
    for updates in invalid_updates:
        with pytest.raises(ValidationError):
            _evidence_item(**updates)


@pytest.mark.parametrize(
    "vector",
    OUTCOME_MANIFEST_HASH_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_outcome_manifest_hash_vectors(vector: dict[str, Any]) -> None:
    preimage = bytes.fromhex(vector["preimage_hex"])
    assert (
        b"ASSAY-EVIDENCE-MANIFEST-V1\x00" + canonical_json_bytes(vector["value"])
        == preimage
    )
    assert hashlib.sha256(preimage).hexdigest() == vector["digest"]

    manifest = EvidenceManifest.model_validate(
        {**vector["value"], "manifest_hash": vector["digest"]}
    )
    assert manifest.manifest_hash == vector["digest"]


@pytest.mark.parametrize(
    "vector",
    READBACK_MANIFEST_VECTORS["vectors"],
    ids=lambda vector: vector["id"],
)
def test_readback_manifest_hash_vectors(vector: dict[str, Any]) -> None:
    preimage = bytes.fromhex(vector["preimage_hex"])
    assert (
        b"ASSAY-READBACK-MANIFEST-V1\x00" + canonical_json_bytes(vector["value"])
        == preimage
    )
    assert hashlib.sha256(preimage).hexdigest() == vector["digest"]

    manifest = ReadbackEvidenceManifest.model_validate(
        {**vector["value"], "manifest_hash": vector["digest"]}
    )
    assert manifest.manifest_hash == vector["digest"]


def test_readback_manifest_requires_at_least_one_evidence_item() -> None:
    value = {
        "schema": "assay/v0.1",
        "verdict_id": ULIDS[0],
        "signal_id": ULIDS[1],
        "evidence": [],
    }
    with pytest.raises(ValidationError):
        ReadbackEvidenceManifest.model_validate(
            {
                **value,
                "manifest_hash": domain_digest(
                    b"ASSAY-READBACK-MANIFEST-V1\x00",
                    value,
                ),
            }
        )


def test_readback_evidence_enforces_committed_record_shape() -> None:
    valid = {
        "name": "receipt",
        "media_type": "application/json",
        "ref": "https://example.test/receipt.json",
        "fetch_state": "resolved",
        "sha256": SHA,
        "size": 2,
        "producer": {"kind": "resolver", "id": "https"},
        "produced_at": AT,
        "produced_at_source": "resolver",
        "state": "committed",
        "source_match": "declared",
        "extracted": {"ok": True},
        "fetch_error": None,
        "extract_error": None,
    }
    assert ReadbackEvidenceItem.model_validate(valid).state == "committed"

    for updates in (
        {"source_match": "mismatch"},
        {"fetch_state": "resolved", "sha256": None},
        {"fetch_state": "failed", "extracted": {"ok": True}},
    ):
        with pytest.raises(ValidationError):
            ReadbackEvidenceItem.model_validate({**valid, **updates})


def test_outcome_and_manifest_pair_must_match_every_duplicated_field() -> None:
    manifest, outcome = _manifest_and_outcome()

    validate_outcome_manifest_pair(outcome, manifest)

    with pytest.raises(ValueError, match="outcome and evidence manifest"):
        validate_outcome_manifest_pair(
            outcome.model_copy(update={"worker": WorkerIdentity(agent_id="other")}),
            manifest,
        )
    with pytest.raises(ValidationError, match="manifest_hash"):
        EvidenceManifest.model_validate(
            {**manifest.model_dump(mode="json"), "manifest_hash": "b" * 64}
        )


def _compiled_dod() -> tuple[Criterion, DodCompilation]:
    criterion = Criterion(id="tests", check="deterministic", assert_="report.ok")
    artifact = _artifact()
    dependencies = GuardDependencyPlan(
        criterion_id="tests",
        guard_evidence_roots=(),
        guard_context_roots=(),
        stage_a_evidence=(),
        stage_a_context_order=(),
        stage_b_evidence=("report",),
        stage_b_context_order=(),
    )
    compiled = CompiledCriterion(
        criterion=criterion,
        assertion=artifact,
        guard=None,
        guard_dependencies=dependencies,
    )
    aliases = (EvidenceAlias(original="report", alias="report"),)
    payload = {
        "schema": "assay/compilation-v1",
        "evidence_aliases": [
            alias.model_dump(mode="json", by_alias=True) for alias in aliases
        ],
        "criteria": [compiled.model_dump(mode="json", by_alias=True)],
        "readback": None,
    }
    return criterion, DodCompilation(
        evidence_aliases=aliases,
        criteria=(compiled,),
        compilation_digest=domain_digest(
            b"ASSAY-DOD-COMPILATION-V1\x00",
            payload,
        ),
    )


def test_unguarded_compiled_criterion_has_empty_guard_and_stage_a_tuples() -> None:
    criterion, compilation = _compiled_dod()
    invalid_dependencies = compilation.criteria[0].guard_dependencies.model_copy(
        update={"guard_evidence_roots": ("report",)}
    )

    with pytest.raises(ValidationError, match="unguarded"):
        CompiledCriterion(
            criterion=criterion,
            assertion=compilation.criteria[0].assertion,
            guard=None,
            guard_dependencies=invalid_dependencies,
        )


def test_definition_of_done_binds_compilation_and_readback() -> None:
    criterion, compilation = _compiled_dod()
    values: dict[str, object] = {
        "task_id": "task-1",
        "version": 1,
        "author": {"kind": "human", "id": "owner"},
        "reason": "Initial registration",
        "recorded_at": AT,
        "standard": {"ref": None, "version": None, "hash": SHA},
        "evidence": {
            "report": {
                "source": "file:report.json",
                "state": "computed",
            }
        },
        "context": {},
        "criteria": [criterion],
        "readback": None,
        "compilation": compilation,
        "body_hash": SHA,
    }
    assert DefinitionOfDone.model_validate(values).schema == "assay/v0.1"

    mismatched = Criterion(id="different", check="human")
    with pytest.raises(ValidationError, match="compiled criteria"):
        DefinitionOfDone.model_validate({**values, "criteria": [mismatched]})

    binding = Criterion(id="tests", check="human", binding=True)
    with pytest.raises(ValidationError, match="binding"):
        DefinitionOfDone.model_validate(
            {
                **values,
                "criteria": [binding],
                "compilation": compilation.model_copy(
                    update={
                        "criteria": (
                            compilation.criteria[0].model_copy(
                                update={"criterion": binding}
                            ),
                        )
                    }
                ),
            }
        )


def _task() -> Task:
    return Task(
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


def _verdict() -> Verdict:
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
    return Verdict(
        verdict_id=ULIDS[0],
        task_id="task-1",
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
        key_id="b" * 16,
        signature="AQ",
    )


def test_task_outcome_verdict_signal_followup_identity_and_schema_fields() -> None:
    manifest, outcome = _manifest_and_outcome()
    task = _task()
    verdict = _verdict()
    signal = OutcomeSignal(
        signal_id=ULIDS[1],
        verdict_id=verdict.verdict_id,
        kind="confirmed_good",
        source="audit",
        at=AT,
        reason="Confirmed.",
    )
    followup = Followup(
        followup_id=ULIDS[2],
        verdict_id=verdict.verdict_id,
        title="Improve diagnostics",
        rationale="Reduce future investigation time.",
        template="packs/software/diagnostics@1",
    )

    assert task.schema == outcome.schema == verdict.schema == signal.schema
    assert manifest.task_id == task.task_id
    assert followup.schema == "assay/v0.1"
    assert verdict.chain_seq >= 1
    assert isinstance(verdict.assessment.effective_configuration, EffectivePolicy)

    with pytest.raises(ValidationError, match="criteria"):
        Verdict.model_validate(
            {
                **verdict.model_dump(mode="json"),
                "criteria": [],
            }
        )
    with pytest.raises(ValidationError, match="chain_seq"):
        Verdict.model_validate(
            {
                **verdict.model_dump(mode="json"),
                "chain_seq": 0,
            }
        )


def test_verdict_followups_are_discovery_only() -> None:
    verdict = _verdict().model_dump(mode="json", by_alias=True)
    followup = {
        "followup_id": ULIDS[2],
        "title": "Investigate a new approach",
        "rationale": "The assessment exposed an unresolved question.",
        "template": "packs/software/discovery@1",
    }
    with pytest.raises(ValidationError, match="discovery"):
        Verdict.model_validate({**verdict, "followups": [followup]})

    discovery_subject = {**verdict["subject"], "work_type": "discovery"}
    discovery = Verdict.model_validate(
        {
            **verdict,
            "subject": discovery_subject,
            "followups": [followup],
        }
    )
    assert discovery.followups[0].followup_id == ULIDS[2]


def _readback_manifest_for_signal(signal: dict[str, Any]) -> dict[str, Any]:
    value = {
        "schema": "assay/v0.1",
        "verdict_id": signal["verdict_id"],
        "signal_id": signal["signal_id"],
        "evidence": READBACK_MANIFEST_VECTORS["vectors"][0]["value"]["evidence"],
    }
    return {
        **value,
        "manifest_hash": domain_digest(
            b"ASSAY-READBACK-MANIFEST-V1\x00",
            value,
        ),
    }


def test_signal_result_preserves_duplicate_then_mismatch_order() -> None:
    readback_manifest = _readback_manifest_for_signal(ORDER_VECTOR["signal"])
    result = SignalResult.model_validate(
        {
            "signal": ORDER_VECTOR["signal"],
            "readback_state": "leaked",
            "readback_manifest": readback_manifest,
            "escalations": ORDER_VECTOR["ordered_escalations"],
        }
    )

    assert tuple(item.trigger for item in result.escalations) == (
        "readback_duplicate",
        "readback_mismatch",
    )

    with pytest.raises(ValidationError, match="duplicate.*mismatch"):
        SignalResult.model_validate(
            {
                **result.model_dump(mode="json"),
                "escalations": list(
                    reversed(result.model_dump(mode="json")["escalations"])
                ),
            }
        )


def test_signal_result_rejects_invalid_readback_state_and_escalation_links() -> None:
    escalation = ORDER_VECTOR["ordered_escalations"][0]
    complaint = {
        **ORDER_VECTOR["signal"],
        "kind": "complaint",
        "criterion_id": None,
        "gap": True,
    }
    readback_missing = {**escalation, "trigger": "readback_missing"}
    with pytest.raises(ValidationError):
        SignalResult.model_validate(
            {
                "signal": complaint,
                "readback_state": "not_applicable",
                "readback_manifest": None,
                "escalations": [readback_missing],
            }
        )
    with pytest.raises(ValidationError):
        SignalResult.model_validate(
            {
                "signal": complaint,
                "readback_state": "committed",
                "readback_manifest": None,
                "escalations": [],
            }
        )

    not_executed = {
        **ORDER_VECTOR["signal"],
        "kind": "not_executed",
        "criterion_id": None,
        "gap": False,
    }
    different_verdict = {**escalation, "verdict_id": ULIDS[2]}
    with pytest.raises(ValidationError):
        SignalResult.model_validate(
            {
                "signal": not_executed,
                "readback_state": "not_executed",
                "readback_manifest": None,
                "escalations": [different_verdict],
            }
        )

    committed = ORDER_VECTOR["signal"]
    with pytest.raises(ValidationError, match="verdict"):
        SignalResult.model_validate(
            {
                "signal": committed,
                "readback_state": "leaked",
                "readback_manifest": _readback_manifest_for_signal(committed),
                "escalations": [different_verdict],
            }
        )


def test_rate_reading_rejects_incomplete_and_inconsistent_states() -> None:
    assert (
        RateReading(
            value=None,
            n=0,
            confidence_half_width=None,
        ).n
        == 0
    )
    assert (
        RateReading(
            value=9000,
            n=10,
            confidence_half_width=500,
            statistical_half_width=500,
            disagreement_penalty=0,
        ).value
        == 9000
    )

    with pytest.raises(ValidationError):
        RateReading(value=9000, n=0, confidence_half_width=500)
    with pytest.raises(ValidationError):
        RateReading(
            value=9000,
            n=10,
            confidence_half_width=500,
            statistical_half_width=400,
            disagreement_penalty=0,
        )


def test_readback_contract_uses_committed_state_only() -> None:
    contract = ReadbackContract(
        evidence={
            "receipt": ReadbackSourceDecl(
                source="https://example.test/receipt.json",
                state="committed",
            )
        },
        assert_="proposal.amount == committed.amount",
        expected_within="24h",
    )
    source = SourceDecl(source="file:report.json", state="computed")

    assert contract.evidence["receipt"].state == "committed"
    assert source.state == "computed"


def _normalize(
    document: str,
    *,
    config_layers: ConfigLayers | None = None,
    template_registry: MappingTemplateRegistry | None = None,
) -> Any:
    return normalize_task_file(
        document,
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 11, 15, 8, tzinfo=UTC),
        template_registry=template_registry or MappingTemplateRegistry({}),
        config_layers=config_layers or ConfigLayers(),
        runner=CelExprCheckRunner(),
    )


def test_architecture_dod_examples_normalize_deterministically() -> None:
    template_text = (DOD_FIXTURES / "template_without_task.yaml").read_text("utf-8")
    registry = MappingTemplateRegistry(
        {"packs/business-ops/billing-dispute@1": template_text}
    )

    canonical_text = (DOD_FIXTURES / "ad-5.2-canonical.yaml").read_text("utf-8")
    first = _normalize(canonical_text, template_registry=registry)
    second = _normalize(canonical_text, template_registry=registry)

    assert first == second
    assert first.task.budget.tokens == 150_000
    assert first.task.budget.wallclock_minutes == "30"
    assert first.task.audit.sample_rate == 500
    assert first.task.policy_sources.audit_sample_rate == "task"
    assert first.dod.evidence["refund-record"].mutable is True
    assert first.standard.ref == "packs/business-ops/billing-dispute"
    assert first.standard.version == "1"
    assert tuple(
        (item.original, item.alias) for item in first.dod.compilation.evidence_aliases
    ) == (
        ("refund-record", "refund_record"),
        ("crm-record", "crm_record"),
        ("message-log", "message_log"),
    )

    shorthand_text = (DOD_FIXTURES / "ad-5.2-shorthand.yaml").read_text("utf-8")
    shorthand = _normalize(shorthand_text)
    assert shorthand.task.work_type == "delivery"
    assert shorthand.dod.reason == "initial registration"
    assert shorthand.dod.evidence == {}
    assert shorthand.dod.criteria[0].evidence == ("perf-trace",)
    assert tuple(
        (item.original, item.alias)
        for item in shorthand.dod.compilation.evidence_aliases
    ) == (("perf-trace", "perf_trace"),)
    assert shorthand.dod.compilation.criteria[0].assertion is not None
    assert shorthand.dod.compilation.criteria[0].assertion.source == "p95_auth_ms < 800"
    assert (
        shorthand.dod.compilation.criteria[0].assertion.rewritten
        == "perf_trace.p95_auth_ms < 800"
    )

    billing = _normalize(
        (DOD_FIXTURES / "sa-s2-billing-dispute.yaml").read_text("utf-8"),
        template_registry=registry,
    )
    science = _normalize(
        (DOD_FIXTURES / "sa-s3-applied-science.yaml").read_text("utf-8")
    )
    assert billing.task.task_type == "billing-dispute"
    assert billing.dod.readback is not None
    assert science.task.work_type == "discovery"
    assert science.dod.compilation.criteria[3].assertion is not None
    assert science.dod.compilation.criteria[3].assertion.source == (
        "metrics.lift >= 0.05"
    )


INVALID_REGISTRATION_ERRORS = {
    "author": {"pointer": "/document/author", "type": "extra_forbidden"},
    "version": {"pointer": "/document/version", "type": "extra_forbidden"},
    "float": {"pointer": "/document/dod/reason", "type": "float"},
    "reserved_name": {
        "pointer": "/document/dod/evidence",
        "type": "reserved_name",
    },
    "name_collision": {
        "pointer": "/document/dod/evidence",
        "type": "alias_collision",
    },
    "binding_no_readback": {
        "pointer": "/document/dod/readback",
        "type": "binding_without_readback",
    },
    "duplicate_key": {"pointer": "/document/dod", "type": "duplicate_key"},
    "yaml_alias": {"pointer": "/document", "type": "yaml_alias"},
    "merge_key": {"pointer": "/document", "type": "yaml_merge_key"},
    "tag": {"pointer": "/document", "type": "yaml_tag"},
    "implicit_timestamp": {
        "pointer": "/document/dod/reason",
        "type": "implicit_timestamp",
    },
    "sexagesimal": {"pointer": "/document/dod/reason", "type": "sexagesimal"},
    "octal_hex": {
        "pointer": "/document/dod/reason",
        "type": "non_decimal_integer",
    },
    "inf_nan": {"pointer": "/document/dod/reason", "type": "float"},
    "nested_extends": {
        "pointer": "/document/dod/extends",
        "type": "nested_extends",
    },
    "provenance_reference": {
        "pointer": "/document/dod/criteria",
        "type": "provenance_reference",
    },
    "explicit_policy_null": {
        "pointer": "/document",
        "type": "explicit_policy_null",
    },
    "config_map": {
        "pointer": "/document/config",
        "type": "config_map_forbidden",
    },
    "dotted_policy": {
        "pointer": "/document",
        "type": "dotted_policy_forbidden",
    },
    "duplicate_policy": {
        "pointer": "/document",
        "type": "duplicate_policy",
    },
    "task_id_xor": {"pointer": "/document/task", "type": "task_id_xor"},
    "cel_syntax": {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_syntax",
    },
    "cel_type": {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_type",
    },
    "cel_unknown_root": {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_unknown_root",
    },
    "matches_pattern": {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "matches_pattern",
    },
    "dynamic_dependency": {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "dynamic_dependency",
    },
    "context_cycle": {"pointer": "/document/dod/context", "type": "cycle"},
    "guard_stage_b_context": {
        "pointer": "/document/dod/criteria/0",
        "type": "guard_stage_b_dependency",
    },
    "unisolated_runner": {
        "pointer": "/document/dod/criteria",
        "type": "unisolated_runner",
    },
}


@pytest.mark.parametrize(
    ("name", "expected_error"),
    INVALID_REGISTRATION_ERRORS.items(),
    ids=INVALID_REGISTRATION_ERRORS,
)
def test_invalid_registration_fixtures_use_closed_error_mapping(
    name: str,
    expected_error: dict[str, str],
) -> None:
    document = (DOD_FIXTURES / "invalid" / f"{name}.yaml").read_text("utf-8")
    registry = MappingTemplateRegistry(
        {
            "packs/test/nested@1": (
                "task_type: test\n"
                "dod:\n"
                "  extends: packs/test/base@1\n"
                "  reason: nested template extension\n"
                "  criteria:\n"
                "    - id: review\n"
                "      check: human\n"
            )
        }
    )
    with pytest.raises(ValidationFailed) as caught:
        _normalize(document, template_registry=registry)

    errors = caught.value.detail.context["errors"]
    assert caught.value.code == "validation_failed"
    assert caught.value.detail.field == expected_error["pointer"]
    assert errors[0] == expected_error


@pytest.mark.parametrize(
    "expression",
    [
        "task.assigned_to == 'agent-1'",
        "context.undeclared == true",
        "task.task_id",
    ],
)
def test_cel_typed_parts_and_boolean_result_fail_at_registration(
    expression: str,
) -> None:
    document = (
        "task: typed-cel\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: typed CEL\n"
        "  evidence:\n"
        "    report:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  criteria:\n"
        "    - id: check\n"
        "      check: deterministic\n"
        "      evidence: [report]\n"
        f"      assert: {expression}\n"
    )

    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)

    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "cel_type",
    }


@pytest.mark.parametrize(
    "vector",
    json.loads((CEL_FIXTURES / "matches_intersection_vectors.json").read_text("utf-8"))[
        "vectors"
    ],
    ids=lambda vector: vector["id"],
)
def test_matches_patterns_use_the_pinned_intersection_grammar(
    vector: dict[str, Any],
) -> None:
    document = (
        "task: matches-pattern\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: matches grammar\n"
        "  evidence:\n"
        "    report:\n"
        "      source: file:report.json\n"
        "      state: computed\n"
        "  context:\n"
        "    pattern: literal\n"
        "  criteria:\n"
        "    - id: check\n"
        "      check: deterministic\n"
        "      evidence: [report]\n"
        "      assert: >-\n"
        f"        {vector['expression']}\n"
    )

    if vector["accepted"]:
        assert _normalize(document).dod.compilation.criteria[0].assertion is not None
        return
    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)
    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/criteria/0/assert",
        "type": "matches_pattern",
    }


def test_registration_error_pointer_hides_hyphenated_evidence_name() -> None:
    document = (
        "task: hyphenated-evidence\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: invalid evidence declaration\n"
        "  evidence:\n"
        "    pr-diff:\n"
        "      source: file:pr.diff\n"
        "  criteria:\n"
        "    - id: review\n"
        "      check: human\n"
    )

    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)

    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/evidence/*/state",
        "type": "missing",
    }


def test_registration_error_pointer_hides_non_string_yaml_key() -> None:
    document = (
        "task: non-string-key\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: invalid context key\n"
        "  context:\n"
        "    0.5: invalid\n"
        "  criteria:\n"
        "    - id: review\n"
        "      check: human\n"
    )

    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)

    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/context/*",
        "type": "value_error",
    }


def test_registration_reports_only_first_twenty_of_all_validation_errors() -> None:
    criteria = "".join(f"    - id: criterion-{index}\n" for index in range(25))
    document = (
        "task: many-errors\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: invalid criteria\n"
        "  criteria:\n"
        f"{criteria}"
    )

    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)

    errors = caught.value.detail.context["errors"]
    assert caught.value.code == "validation_failed"
    assert caught.value.detail.context["error_count"] == 25
    assert len(errors) == 20
    assert errors[0] == {
        "pointer": "/document/dod/criteria/0/check",
        "type": "missing",
    }
    assert errors[-1] == {
        "pointer": "/document/dod/criteria/19/check",
        "type": "missing",
    }


@pytest.mark.parametrize(
    ("scalar", "expected"),
    [("0.5", 5000), ("1", 10_000), ("0", 0)],
)
def test_registration_allows_decimal_threshold_forms(
    scalar: str,
    expected: int,
) -> None:
    normalized = _normalize(
        "task: decimal-threshold\n"
        "task_type: test\n"
        "dod:\n"
        "  reason: allowed decimal\n"
        "  criteria:\n"
        "    - id: scored\n"
        "      check: rubric\n"
        "      rubric: quality\n"
        f"      threshold: {scalar}\n"
    )

    assert normalized.dod.criteria[0].threshold == expected


@pytest.mark.parametrize("reference", ["foo/bar", "foo/bar@1@2"])
def test_malformed_extends_reports_template_reference_at_extends(
    reference: str,
) -> None:
    document = (
        "task: malformed-template-reference\n"
        "task_type: test\n"
        "dod:\n"
        f"  extends: {reference}\n"
        "  reason: malformed template reference\n"
        "  criteria:\n"
        "    - id: review\n"
        "      check: human\n"
    )
    with pytest.raises(ValidationFailed) as caught:
        _normalize(document)

    assert caught.value.detail.context["errors"][0] == {
        "pointer": "/document/dod/extends",
        "type": "template_reference",
    }


def test_yaml_syntax_remains_input_malformed() -> None:
    with pytest.raises(InputError) as caught:
        _normalize("task: [\n")

    assert caught.value.code == "input_malformed"
    assert caught.value.detail.context["parameter"] == "document"


@pytest.mark.parametrize(
    "vector",
    json.loads((DOD_FIXTURES / "provenance_reference_vectors.json").read_text("utf-8"))[
        "vectors"
    ],
    ids=lambda vector: vector["id"],
)
def test_provenance_is_forbidden_outside_its_retained_declaration(
    vector: dict[str, str],
) -> None:
    with pytest.raises(ValidationFailed) as caught:
        _normalize(vector["document"])

    error = caught.value.detail.context["errors"][0]
    assert error["type"] == "provenance_reference"
    assert error["pointer"].startswith("/document/")


@pytest.mark.parametrize(
    "vector",
    json.loads(
        (DOD_FIXTURES / "context_binding_vectors.json").read_text(encoding="utf-8")
    )["vectors"],
    ids=lambda vector: vector["id"],
)
def test_context_select_compiles_as_jmespath(vector: dict[str, Any]) -> None:
    document = (
        (DOD_FIXTURES / vector["fixture"]).read_text("utf-8")
        if "fixture" in vector
        else vector["document"]
    )
    if "expected_error" in vector:
        with pytest.raises(ValidationFailed) as caught:
            _normalize(document)
        assert caught.value.detail.context["errors"][0] == vector["expected_error"]
        return

    normalized = _normalize(document)
    binding = normalized.dod.context[vector["binding"]]
    assert binding.model_dump(mode="json") == vector["expected_binding"]


def test_task_policy_omitted_empty_and_explicit_precedence() -> None:
    prefix = "task: policy-task\ntask_type: policy\ndod:\n  reason: policy\n"
    criterion = "  criteria:\n    - id: approval\n      check: human\n"
    vectors = json.loads(
        (DOD_FIXTURES / "policy_precedence_cases.json").read_text("utf-8")
    )
    layers = ConfigLayers(
        file={
            "audit.sample_rate": DecimalLexeme(text=vectors["file_audit_sample_rate"])
        }
    )

    for case in vectors["cases"]:
        normalized = _normalize(
            case["prefix"] + prefix + criterion,
            config_layers=layers,
        )
        assert normalized.task.audit.sample_rate == case["expected_sample_rate"]
        assert (
            normalized.task.policy_sources.audit_sample_rate == case["expected_source"]
        )
        assert normalized.task_policy_overrides.model_fields_set == set(
            case["expected_override_fields"]
        )


def test_dod_body_and_standard_hash_goldens() -> None:
    body_vectors = json.loads(
        (DOD_FIXTURES / "dod_body_hash_vectors.json").read_text("utf-8")
    )
    standard_vectors = json.loads(
        (DOD_FIXTURES / "standard_hash_vectors.json").read_text("utf-8")
    )

    for vector in body_vectors["vectors"]:
        document = (
            (DOD_FIXTURES / vector["fixture"]).read_text("utf-8")
            if "fixture" in vector
            else vector["document"]
        )
        registry = MappingTemplateRegistry(
            {
                vector["template_reference"]: (
                    DOD_FIXTURES / vector["template_fixture"]
                ).read_text("utf-8")
            }
            if "template_reference" in vector
            else {}
        )
        normalized = _normalize(document, template_registry=registry)
        assert (
            normalized.dod.compilation.compilation_digest
            == vector["expected_compilation_digest"]
        ), vector["id"]
        assert normalized.dod.body_hash == vector["expected_body_hash"], vector["id"]

    for vector in standard_vectors["vectors"]:
        document = (
            (DOD_FIXTURES / vector["fixture"]).read_text("utf-8")
            if "fixture" in vector
            else vector["document"]
        )
        registry = MappingTemplateRegistry(
            {
                vector["template_reference"]: (
                    DOD_FIXTURES / vector["template_fixture"]
                ).read_text("utf-8")
            }
            if "template_reference" in vector
            else {}
        )
        normalized = _normalize(document, template_registry=registry)
        assert (
            normalized.standard.model_dump(mode="json") == vector["expected_standard"]
        ), vector["id"]
        assert canonical_json_bytes(normalized.standard_body) == canonical_json_bytes(
            vector["expected_standard_body"]
        ), vector["id"]
        assert (
            domain_digest(
                b"ASSAY-STANDARD-CRITERIA-V1\x00",
                normalized.standard_body,
            )
            == normalized.standard.hash
        ), vector["id"]

    template_vectors = json.loads(
        (DOD_FIXTURES / "template_hash_vectors.json").read_text("utf-8")
    )
    template_hashes: list[str] = []
    standard_hashes: list[str] = []
    for vector in template_vectors["vectors"]:
        template_text = (DOD_FIXTURES / vector["template_fixture"]).read_text("utf-8")
        registry = MappingTemplateRegistry({vector["reference"]: template_text})
        task_document = (
            (DOD_FIXTURES / vector["task_fixture"]).read_text("utf-8")
            if "task_fixture" in vector
            else vector["document"]
        )
        normalized = _normalize(
            task_document,
            template_registry=registry,
        )
        assert normalized.template is not None
        assert normalized.template.body_sha256 == vector["expected_template_hash"]
        assert normalized.standard.hash == vector["expected_standard_hash"]
        template_hashes.append(normalized.template.body_sha256)
        standard_hashes.append(normalized.standard.hash)
    assert len(set(template_hashes)) == 1
    assert len(set(standard_hashes)) == len(standard_hashes)
