import base64
import hashlib
import json
import os
import sqlite3
import subprocess
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
import rfc8785

from assay import (
    AssayError,
    AssertionTypeEnv,
    Assessor,
    CelActivation,
    CelCompatibility,
    CheckResult,
    ConfigurationError,
    InitializeWorkspaceRequest,
    OperationForbidden,
    PortableCelArtifact,
    PortableCelArtifactEnvelope,
    RegisterTaskRequest,
    RegisterTaskResult,
    RuntimeConfigurationFailure,
    SignatureError,
    StateConflict,
    StoreOpenRequest,
    ValidationFailed,
    initialize_workspace,
)
from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.cli import create_app, run
from assay.config.models import ConfigLayers
from assay.contract.dod import TemplateReference
from assay.contract.entities import DefinitionOfDone, Task
from assay.contract.normalize import (
    MappingTemplateRegistry,
    PackageTemplateRegistry,
    normalize_task_file,
)
from assay.contract.primitives import new_ulid
from assay.contract.standards import template_body
from assay.events.models import Event, EventActor
from assay.events.payloads import (
    DodVersionRecordedV1,
    SignedHumanRequest,
    StandardRecordedV1,
    TaskRegisteredV1,
)
from assay.signing.verify import verify_chain
from assay.store.models import RecordedStandard
from assay.store.sqlite import SqliteStateStore, open_sqlite_store

OWNER = "human:owner"
DELIVERY = TemplateReference.from_string("packs/software/delivery@1")
CRITERION = """\
    - id: completed
      check: deterministic
      assert: result.completed == true
      evidence: [result]
"""
HAND_WRITTEN = f"""\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  criteria:
{CRITERION}"""
EXTRA_CRITERION = """\
  criteria:
    - id: tests-pass
      check: deterministic
      assert: result.tests_passed == true
      evidence: [result]
"""


def _workspace(root: Path) -> Path:
    initialize_workspace(root, InitializeWorkspaceRequest(), actor=OWNER)
    return root


def _store(root: Path) -> SqliteStateStore:
    return open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=root / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )


def _events(root: Path) -> list[Event]:
    return list(_store(root).events())


def _lines(events: Sequence[Event]) -> list[bytes]:
    return [
        json.dumps(
            event.model_dump(mode="json", by_alias=True),
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        for event in events
    ]


def _scaffolded_task(root: Path) -> str:
    return (root / ".assay" / "task.yaml").read_text("utf-8")


def test_worker_cannot_register_and_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    before = len(_events(root))

    with pytest.raises(OperationForbidden) as caught:
        _register(root, HAND_WRITTEN, actor="worker:worker-1")

    assert caught.value.code == "operation_forbidden"
    assert len(_events(root)) == before

    _register(root, HAND_WRITTEN, actor=OWNER)
    registered = next(
        event for event in _events(root) if event.type == "task.registered"
    )
    assert registered.actor.identity == "asserted"


def test_required_signature_without_file_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    signers = root / "config"
    signers.mkdir()
    (signers / "allowed_signers.txt").write_text("placeholder\n", "utf-8")
    before = len(_events(root))

    with (
        pytest.raises(SignatureError) as caught,
        Assessor(
            root,
            actor=OWNER,
            config_overrides={
                "identity.require_signature": '["task.register"]',
                "identity.allowed_signers": "config/allowed_signers.txt",
            },
        ) as assessor,
    ):
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))

    assert caught.value.code == "signature_missing"
    assert len(_events(root)) == before


def test_malformed_signature_file_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _require_signature(root)
    (root / "request.sig").write_text("not-json", encoding="utf-8")
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, "request.sig")

    assert caught.value.code == "signature_malformed"
    assert len(_events(root)) == before


def test_wrong_signature_namespace_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _require_signature(root)
    request = _signed_request(root, HAND_WRITTEN, issued_at=datetime.now(UTC))
    relative = _write_signature(root, request, _armor(b"other"))
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_namespace_mismatch"
    assert len(_events(root)) == before


def test_signature_body_mismatch_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _require_signature(root)
    request = _signed_request(root, "other document\n", issued_at=datetime.now(UTC))
    relative = _write_signature(root, request, _armor(b"assay"))
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_body_mismatch"
    assert len(_events(root)) == before


def test_signature_workspace_mismatch_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _require_signature(root)
    request = _signed_request(
        root, HAND_WRITTEN, issued_at=datetime.now(UTC), workspace_id="0" * 64
    )
    relative = _write_signature(root, request, _armor(b"assay"))
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_workspace_mismatch"
    assert len(_events(root)) == before


def test_expired_signature_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _require_signature(root)
    request = _signed_request(
        root,
        HAND_WRITTEN,
        issued_at=datetime.now(UTC) - timedelta(seconds=301),
    )
    relative = _write_signature(root, request, _armor(b"assay"))
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_expired"
    assert len(_events(root)) == before


def test_signed_register_records_proof_and_rejects_nonce_reuse(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    key = _ssh_key(root, "owner")
    _allow(root, key.with_suffix(".pub"))
    request = _signed_request(root, HAND_WRITTEN, issued_at=datetime.now(UTC))
    signature = _ssh_sign(key, _signing_bytes(request))
    relative = _write_signature(root, request, signature)
    before = len(_events(root))

    _register_signed(root, HAND_WRITTEN, relative)

    events = _events(root)
    assert len(events) == before + 1
    registered = events[-1]
    assert registered.type == "task.registered"
    assert registered.actor.identity == "signed"
    assert registered.actor.id == "owner"
    payload = registered.payload
    assert isinstance(payload, Mapping)
    proof = payload["signed_request"]
    assert isinstance(proof, Mapping)
    assert proof["openssh_signature"] == signature
    assert proof["request"]["nonce"] == request.nonce
    connection = sqlite3.connect(root / ".assay" / "assay.db")
    try:
        row = connection.execute(
            "SELECT command, actor_id, nonce FROM signed_request_nonces"
        ).fetchone()
    finally:
        connection.close()
    assert row == ("task.register", "owner", request.nonce)

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_nonce_reused"
    assert len(_events(root)) == before + 1


def test_unaccepted_signer_writes_no_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    allowed = _ssh_key(root, "allowed")
    other = _ssh_key(root, "other")
    _allow(root, allowed.with_suffix(".pub"))
    request = _signed_request(root, HAND_WRITTEN, issued_at=datetime.now(UTC))
    relative = _write_signature(
        root, request, _ssh_sign(other, _signing_bytes(request))
    )
    before = len(_events(root))

    with pytest.raises(SignatureError) as caught:
        _register_signed(root, HAND_WRITTEN, relative)

    assert caught.value.code == "signature_invalid"
    assert _context(caught.value)["reason"] == "verify_failed"
    assert len(_events(root)) == before


def _require_signature(root: Path) -> None:
    directory = root / "config"
    directory.mkdir(exist_ok=True)
    path = directory / "allowed_signers.txt"
    if not path.exists():
        path.write_text("placeholder\n", encoding="utf-8")


def _allow(root: Path, public_key: Path) -> None:
    _require_signature(root)
    public = public_key.read_text(encoding="utf-8").strip()
    (root / "config" / "allowed_signers.txt").write_text(
        f'owner namespaces="assay" {public}\n', encoding="utf-8"
    )


def _ssh_key(root: Path, name: str) -> Path:
    path = root / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", str(path)],
        check=True,
        capture_output=True,
    )
    return path


def _ssh_sign(key: Path, payload: bytes) -> str:
    completed = subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-n", "assay", "-f", str(key)],
        input=payload,
        check=True,
        capture_output=True,
    )
    return completed.stdout.decode("utf-8")


def _signed_request(
    root: Path,
    document: str,
    *,
    issued_at: datetime,
    workspace_id: str | None = None,
) -> SignedHumanRequest:
    body = {
        "document_sha256": hashlib.sha256(document.encode("utf-8")).hexdigest(),
        "task_id": None,
        "sample_evidence_sha256": None,
        "reassess": False,
    }
    encoded = rfc8785.dumps(body)
    if isinstance(encoded, str):
        encoded = encoded.encode("utf-8")
    return SignedHumanRequest(
        command="task.register",
        actor=Actor(kind="human", id="owner"),
        issued_at=issued_at,
        nonce=new_ulid(issued_at),
        body_sha256=hashlib.sha256(encoded + b"\n").hexdigest(),
        workspace_id=workspace_id
        or hashlib.sha256(os.fsencode(os.path.realpath(root))).hexdigest(),
    )


def _signing_bytes(request: SignedHumanRequest) -> bytes:
    encoded = rfc8785.dumps(request.model_dump(mode="json", by_alias=True))
    if isinstance(encoded, str):
        encoded = encoded.encode("utf-8")
    return encoded + b"\n"


def _write_signature(root: Path, request: SignedHumanRequest, signature: str) -> str:
    relative = "request.sig"
    (root / relative).write_text(
        json.dumps(
            {
                "request": request.model_dump(mode="json", by_alias=True),
                "openssh_signature": signature,
            }
        ),
        encoding="utf-8",
    )
    return relative


def _armor(namespace: bytes) -> str:
    def ssh_string(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = b"".join(
        (
            b"SSHSIG",
            (1).to_bytes(4, "big"),
            ssh_string(b"key"),
            ssh_string(namespace),
            ssh_string(b""),
            ssh_string(b"sha512"),
            ssh_string(b"unused"),
        )
    )
    encoded = base64.b64encode(blob).decode("ascii")
    return f"-----BEGIN SSH SIGNATURE-----\n{encoded}\n-----END SSH SIGNATURE-----\n"


def _register_signed(root: Path, document: str, signature_file: str) -> None:
    with Assessor(
        root,
        actor=OWNER,
        config_overrides={
            "identity.require_signature": '["task.register"]',
            "identity.allowed_signers": "config/allowed_signers.txt",
        },
    ) as assessor:
        assessor.register_task(
            RegisterTaskRequest(document=document, signature_file=signature_file)
        )


def _register(
    root: Path,
    document: str,
    *,
    actor: str = OWNER,
    task_id: str | None = None,
    config_overrides: Mapping[str, Any] | None = None,
) -> RegisterTaskResult:
    if config_overrides is None:
        assessor = Assessor(root, actor=actor)
    else:
        assessor = Assessor(root, actor=actor, config_overrides=config_overrides)
    with assessor:
        return assessor.register_task(
            RegisterTaskRequest(document=document, task_id=task_id)
        )


def _context(error: AssayError) -> Any:
    return error.detail.model_dump(mode="json")["context"]


def _assert_refused_without_events(
    root: Path,
    document: str,
    error_type: type[AssayError],
    code: str,
    *,
    actor: str = OWNER,
    task_id: str | None = None,
    config_overrides: Mapping[str, Any] | None = None,
) -> AssayError:
    before = _events(root)
    with pytest.raises(error_type) as raised:
        _register(
            root,
            document,
            actor=actor,
            task_id=task_id,
            config_overrides=config_overrides,
        )
    assert raised.value.code == code
    assert _events(root) == before
    return raised.value


def test_template_task_records_its_standard_then_the_task(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    genesis = _events(root)

    result = _register(root, _scaffolded_task(root), task_id="task-1")

    events = _events(root)
    assert events[:2] == genesis
    standard_event, registered_event = events[2:]
    assert [standard_event.type, registered_event.type] == [
        "standard.recorded",
        "task.registered",
    ]
    assert [event.seq for event in events[2:]] == [3, 4]
    for event in events[2:]:
        assert event.type_version == 1
        assert event.actor == EventActor(kind="human", id="owner", identity="asserted")
        assert event.at == event.effective_at == registered_event.at
    template = PackageTemplateRegistry().resolve(DELIVERY)
    assert StandardRecordedV1.model_validate(
        standard_event.payload
    ) == StandardRecordedV1(
        standard=result.dod.standard,
        template_ref="packs/software/delivery",
        template_version="1",
        body=template_body(template.document),
        body_hash=template.body_sha256,
    )
    registered = TaskRegisteredV1.model_validate(registered_event.payload)
    assert registered.standard_recorded is True
    assert registered.signed_request is None
    assert (registered.task, registered.dod) == (result.task, result.dod)
    assert result.standard_created is True
    assert result.reassessments == () and result.reassessment_failures == ()

    expected = normalize_task_file(
        _scaffolded_task(root),
        task_id_override="task-1",
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=datetime(2026, 1, 1, tzinfo=UTC),
        template_registry=PackageTemplateRegistry(),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )
    assert result.dod.version == result.task.current_dod_version == 1
    assert result.dod.author == Actor(kind="human", id="owner")
    assert result.dod.reason == "initial registration"
    assert result.dod.recorded_at == result.task.registered_at == registered_event.at
    assert result.dod.body_hash == expected.dod.body_hash
    assert result.dod.standard == expected.standard

    store = _store(root)
    assert store.get(Task, "task-1") == result.task
    assert store.get(DefinitionOfDone, ("task-1", 1)) == result.dod
    assert verify_chain(_lines(events)).valid


def test_identical_template_use_records_one_immutable_standard(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)
    first = _register(root, _scaffolded_task(root), task_id="task-1")
    after_first = _events(root)

    second = _register(root, _scaffolded_task(root), task_id="task-2")

    events = _events(root)
    assert events[: len(after_first)] == after_first
    (registered_event,) = events[len(after_first) :]
    assert registered_event.type == "task.registered"
    registered = TaskRegisteredV1.model_validate(registered_event.payload)
    assert registered.standard_recorded is False
    assert second.standard_created is False
    assert second.dod.standard == first.dod.standard
    (recorded,) = _store(root).query(RecordedStandard)
    assert recorded == StandardRecordedV1.model_validate(after_first[2].payload)
    assert [event.type for event in events].count("standard.recorded") == 1
    assert verify_chain(_lines(events)).valid


def test_another_expansion_of_a_recorded_template_version_is_refused(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)
    _register(root, _scaffolded_task(root), task_id="task-1")

    error = _assert_refused_without_events(
        root,
        _scaffolded_task(root) + EXTRA_CRITERION,
        StateConflict,
        "state_conflict",
        task_id="task-2",
    )

    assert _context(error) == {"conflict": "standard_version_conflict"}
    assert _store(root).get(Task, "task-2") is None


ACME_V1 = (
    "schema: assay/v0.1\n"
    "task_type: software-change\n"
    "dod:\n"
    "  reason: acme delivery starter\n"
    "  criteria:\n" + CRITERION
)
ACME_V2 = ACME_V1.replace(
    "  criteria:\n",
    "  evidence:\n"
    "    result:\n"
    "      source: file:result.json\n"
    "      state: computed\n"
    "  criteria:\n",
)


def _extends_acme(task_id: str, version: str) -> str:
    return (
        f"task: {task_id}\n"
        "task_type: software-change\n"
        "dod:\n"
        f"  extends: acme/delivery@{version}\n"
        "  reason: initial registration\n"
    )


def test_template_versions_with_the_same_criteria_each_record_a_standard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = MappingTemplateRegistry(
        {"acme/delivery@1": ACME_V1, "acme/delivery@2": ACME_V2}
    )
    monkeypatch.setattr("assay.facades.PackageTemplateRegistry", lambda: registry)
    root = _workspace(tmp_path)

    first = _register(root, _extends_acme("task-1", "1"))
    second = _register(root, _extends_acme("task-2", "2"))

    assert first.standard_created is second.standard_created is True
    assert first.dod.standard.hash == second.dod.standard.hash
    assert (first.dod.standard.version, second.dod.standard.version) == ("1", "2")
    events = _events(root)
    assert [event.type for event in events[2:]] == [
        "standard.recorded",
        "task.registered",
    ] * 2
    store = _store(root)
    v1 = store.get(RecordedStandard, ("acme/delivery", "1"))
    v2 = store.get(RecordedStandard, ("acme/delivery", "2"))
    assert v1 == StandardRecordedV1.model_validate(events[2].payload)
    assert v2 == StandardRecordedV1.model_validate(events[4].payload)
    assert v1 is not None and v2 is not None
    assert v1.body_hash != v2.body_hash
    assert store.query(RecordedStandard, standard_hash=first.dod.standard.hash) == [
        v1,
        v2,
    ]
    assert verify_chain(_lines(events)).valid


@pytest.mark.parametrize(
    ("actor", "assignee"),
    [
        ("worker:agent-7", "agent-7"),
        ("human:agent-7", "agent-7"),
        ("worker:agent-7", "worker:agent-7"),
    ],
    ids=["worker-id", "human-id", "actor-token"],
)
def test_the_assignee_cannot_register_its_task(
    tmp_path: Path, actor: str, assignee: str
) -> None:
    root = _workspace(tmp_path)
    document = HAND_WRITTEN.replace(
        "task_type:", f"assigned_to: {assignee}\ntask_type:"
    )

    error = _assert_refused_without_events(
        root, document, OperationForbidden, "independence_violation", actor=actor
    )

    assert _context(error) == {"rule": "author_is_assignee"}
    assert _store(root).get(Task, "task-1") is None


@pytest.mark.parametrize(
    "assignment",
    ["", "assigned_to: agent-9\n"],
    ids=["assignment-removed", "reassigned"],
)
@pytest.mark.parametrize("stored_assignee", ["agent-7", "worker:agent-7"])
def test_the_stored_assignee_cannot_author_the_next_version(
    tmp_path: Path, assignment: str, stored_assignee: str
) -> None:
    root = _workspace(tmp_path)
    first = _register(
        root,
        HAND_WRITTEN.replace(
            "task_type:", f"assigned_to: {stored_assignee}\ntask_type:"
        ),
    )
    revised = HAND_WRITTEN.replace("task_type:", f"{assignment}task_type:").replace(
        "initial registration", "relax the check"
    )

    error = _assert_refused_without_events(
        root,
        revised,
        OperationForbidden,
        "independence_violation",
        actor="worker:agent-7",
    )

    assert _context(error) == {"rule": "author_is_assignee"}
    store = _store(root)
    assert store.get(Task, "task-1") == first.task
    assert store.get(DefinitionOfDone, ("task-1", 2)) is None


def test_another_actor_registers_the_assigned_task_as_its_author(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)
    document = HAND_WRITTEN.replace("task_type:", "assigned_to: agent-7\ntask_type:")

    with Assessor(root, actor="worker:agent-7") as assessor:
        result = assessor.register_task(
            RegisterTaskRequest(document=document), actor="orchestrator:planner"
        )

    assert result.task.assigned_to == "agent-7"
    assert result.dod.author == Actor(kind="orchestrator", id="planner")
    assert result.standard_created is False
    registered_event = _events(root)[-1]
    assert registered_event.type == "task.registered"
    assert registered_event.actor == EventActor(
        kind="orchestrator", id="planner", identity="asserted"
    )


def _criterion_document(criterion: str, tail: str = "") -> str:
    return (
        "task: task-1\n"
        "task_type: software-change\n"
        "dod:\n"
        "  reason: initial registration\n"
        "  criteria:\n" + criterion + tail
    )


RUBRIC = """\
    - id: quality
      check: rubric
      rubric: Is the change clear?
      threshold: 0.8
"""
HUMAN = """\
    - id: signoff
      check: human
"""
BINDING = """\
    - id: completed
      check: deterministic
      binding: true
      assert: result.completed == true
      evidence: [result]
"""
READBACK = """\
  readback:
    evidence:
      result:
        source: file:result.json
        state: committed
    assert: committed.result.completed == proposal.result.completed
"""
CUSTOM_RUNNER_SHA256 = "a" * 64
CUSTOM_RUNNER = (
    "    - id: custom\n"
    "      check: deterministic\n"
    "      runner: third-party\n"
    "      runner_sha256: " + CUSTOM_RUNNER_SHA256 + "\n"
)


@pytest.mark.parametrize(
    ("document", "error_type", "code", "pointer"),
    [
        ("task: [\n", AssayError, "input_malformed", None),
        (
            HAND_WRITTEN.replace("  reason: initial registration\n", ""),
            ValidationFailed,
            "validation_failed",
            None,
        ),
        (
            HAND_WRITTEN.replace("result.completed == true", "result.completed =="),
            ValidationFailed,
            "validation_failed",
            None,
        ),
        (
            _criterion_document(RUBRIC),
            ConfigurationError,
            "judge_not_configured",
            None,
        ),
        (
            _criterion_document(CRITERION + HUMAN),
            ValidationFailed,
            "validation_failed",
            "/document/dod/criteria/1/check",
        ),
        (
            _criterion_document(BINDING, READBACK),
            ValidationFailed,
            "validation_failed",
            "/document/dod/criteria/0/binding",
        ),
        (
            HAND_WRITTEN.replace(
                "  reason:", "  extends: packs/software/missing@1\n  reason:"
            ),
            AssayError,
            "pack_not_found",
            None,
        ),
    ],
    ids=[
        "malformed-yaml",
        "missing-reason",
        "invalid-cel",
        "rubric",
        "human",
        "binding-readback",
        "missing-pack",
    ],
)
def test_failed_registration_writes_no_event(
    tmp_path: Path,
    document: str,
    error_type: type[AssayError],
    code: str,
    pointer: str | None,
) -> None:
    root = _workspace(tmp_path)

    error = _assert_refused_without_events(root, document, error_type, code)

    if pointer is not None:
        assert [item["pointer"] for item in _context(error)["errors"]] == [pointer]
    assert _store(root).get(Task, "task-1") is None


def test_rubric_without_a_judge_names_the_criterion(tmp_path: Path) -> None:
    root = _workspace(tmp_path)

    error = _assert_refused_without_events(
        root,
        _criterion_document(RUBRIC),
        ConfigurationError,
        "judge_not_configured",
    )

    assert _context(error) == {"criterion_id": "quality"}


def test_rubric_over_the_judge_budget_is_refused(tmp_path: Path) -> None:
    root = _workspace(tmp_path)

    error = _assert_refused_without_events(
        root,
        _criterion_document(RUBRIC),
        ValidationFailed,
        "judge_budget_exceeded",
        config_overrides={
            "judge.provider": "fake",
            "judge.model": "fixture-model",
            "judge.token_budget": 1,
        },
    )

    context = _context(error)
    assert context["budget"] == 1
    assert context["criterion_count"] == 1
    assert context["variants"] == 2
    assert context["estimate"] > context["budget"]


def test_fake_judge_registers_the_rubric_criterion(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    before = _events(root)

    result = _register(
        root,
        _criterion_document(RUBRIC),
        config_overrides={
            "judge.provider": "fake",
            "judge.model": "fixture-model",
        },
    )

    criterion = result.dod.criteria[0]
    assert criterion.check == "rubric"
    assert criterion.rubric == "Is the change clear?"
    events = _events(root)
    assert events[: len(before)] == list(before)
    assert events[-1].type == "task.registered"
    assert len(events) > len(before)
    recorded = TaskRegisteredV1.model_validate(events[-1].payload)
    assert recorded.dod.criteria[0].check == "rubric"
    assert recorded.dod.criteria[0].rubric == "Is the change clear?"


def _assert_custom_runner_recorded(
    root: Path,
    result: RegisterTaskResult,
    before: Sequence[Event],
) -> None:
    criterion = result.dod.criteria[0]
    assert criterion.runner == "third-party"
    assert criterion.runner_sha256 == CUSTOM_RUNNER_SHA256
    events = _events(root)
    assert events[: len(before)] == list(before)
    appended = events[len(before) :]
    assert appended[-1].type == "task.registered"
    recorded = TaskRegisteredV1.model_validate(appended[-1].payload)
    assert recorded.dod == result.dod
    assert _store(root).get(DefinitionOfDone, ("task-1", 1)) == result.dod


def test_unisolated_custom_runner_is_refused_and_writes_no_event(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)

    error = _assert_refused_without_events(
        root,
        _criterion_document(CUSTOM_RUNNER),
        ValidationFailed,
        "validation_failed",
        config_overrides={
            "sandbox.runner": "subprocess",
            "sandbox.allow_unisolated": False,
        },
    )

    assert _context(error)["errors"][0]["type"] == "unisolated_runner"


def test_allowed_unisolated_custom_runner_is_recorded(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    before = _events(root)

    result = _register(
        root,
        _criterion_document(CUSTOM_RUNNER),
        config_overrides={
            "sandbox.runner": "subprocess",
            "sandbox.allow_unisolated": True,
        },
    )

    _assert_custom_runner_recorded(root, result, before)


def test_container_sandbox_records_the_custom_runner(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    before = _events(root)

    result = _register(
        root,
        _criterion_document(CUSTOM_RUNNER),
        config_overrides={"sandbox.runner": "container"},
    )

    _assert_custom_runner_recorded(root, result, before)


def test_next_version_appends_one_dod_version_event(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    first = _register(root, HAND_WRITTEN)
    after_first = _events(root)
    reassigned = HAND_WRITTEN.replace("task_type:", "assigned_to: agent-9\ntask_type:")
    revised = reassigned.replace(
        "initial registration", "require tests"
    ) + EXTRA_CRITERION.removeprefix("  criteria:\n")

    second = _register(root, revised, actor="orchestrator:planner")

    events = _events(root)
    (recorded_event,) = events[len(after_first) :]
    assert recorded_event.type == "dod.version_recorded"
    recorded = DodVersionRecordedV1.model_validate(recorded_event.payload)
    assert recorded.task_id == "task-1"
    assert recorded.previous_version == 1
    assert recorded.assigned_to == "agent-9"
    assert recorded.standard_recorded is False
    assert recorded.dod == second.dod
    assert second.dod.version == second.task.current_dod_version == 2
    assert second.dod.author == Actor(kind="orchestrator", id="planner")
    assert second.dod.reason == "require tests"
    assert second.task.registered_at == first.task.registered_at
    assert second.task == first.task.model_copy(
        update={"current_dod_version": 2, "assigned_to": "agent-9"}
    )
    store = _store(root)
    assert store.get(Task, "task-1") == second.task
    assert store.get(DefinitionOfDone, ("task-1", 1)) == first.dod
    assert store.get(DefinitionOfDone, ("task-1", 2)) == second.dod
    assert store.query(DefinitionOfDone, task_id="task-1") == [first.dod, second.dod]
    assert verify_chain(_lines(events)).valid


def test_next_version_that_changes_task_metadata_is_refused(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    _register(root, HAND_WRITTEN)

    error = _assert_refused_without_events(
        root,
        HAND_WRITTEN.replace("software-change", "software-review"),
        StateConflict,
        "state_conflict",
    )

    assert _context(error) == {"conflict": "task_metadata_changed"}


def test_explicit_store_is_used_and_left_open(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    store = _store(root)

    with Assessor(root, actor=OWNER, store=store) as assessor:
        result = assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))

    assert store.get(Task, "task-1") == result.task
    assert [event.type for event in store.events()][-1] == "task.registered"


class _UnsupportedRunner:
    """Compiles with the built-in runner but cannot execute any artifact."""

    def __init__(self) -> None:
        self._inner = CelExprCheckRunner()

    @property
    def name(self) -> str:
        return "unsupported-test"

    @property
    def version(self) -> str:
        return "1"

    @property
    def artifact_versions(self) -> tuple[Literal["assay/cel-artifact-v1"], ...]:
        return self._inner.artifact_versions

    def compile(
        self, source: str, environment: AssertionTypeEnv
    ) -> PortableCelArtifact:
        return self._inner.compile(source, environment)

    def check_compatibility(
        self,
        artifact: PortableCelArtifactEnvelope,
        *,
        task_id: str,
        dod_version: int,
    ) -> CelCompatibility:
        return CelCompatibility(
            task_id=task_id,
            dod_version=dod_version,
            artifact_digest=artifact.artifact_digest,
            compatible=False,
            runner=self.name,
            runner_version=self.version,
            artifact_schema=artifact.schema_,
            error_code="compiled_artifact_unsupported",
            error_context={
                "artifact_digest": artifact.artifact_digest,
                "runner": self.name,
            },
        )

    def execute(
        self,
        artifact: PortableCelArtifactEnvelope,
        activation: CelActivation,
        *,
        task_id: str,
        dod_version: int,
    ) -> CheckResult:
        raise AssertionError("registration never executes an artifact")


def test_candidate_artifact_the_runner_cannot_execute_is_refused(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)
    before = _events(root)

    with (
        Assessor(root, actor=OWNER, check_runners=(_UnsupportedRunner(),)) as assessor,
        pytest.raises(ValidationFailed),
    ):
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))

    assert _events(root) == before


def test_persisted_artifact_the_runner_cannot_execute_blocks_registration(
    tmp_path: Path,
) -> None:
    root = _workspace(tmp_path)
    _register(root, HAND_WRITTEN)
    before = _events(root)

    with (
        Assessor(root, actor=OWNER, check_runners=(_UnsupportedRunner(),)) as assessor,
        pytest.raises(RuntimeConfigurationFailure) as raised,
    ):
        assessor.register_task(
            RegisterTaskRequest(document=HAND_WRITTEN.replace("task-1", "task-2"))
        )

    assert raised.value.code == "compiled_artifact_unsupported"
    assert _events(root) == before


def _cli(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *args: str,
) -> tuple[int, dict[str, Any]]:
    monkeypatch.chdir(root)
    code = run(["task", "register", *args, "--json"], app=create_app(environment={}))
    captured = capsys.readouterr()
    assert captured.err == ""
    envelope = json.loads(captured.out)
    assert isinstance(envelope, dict)
    return code, envelope


def test_cli_registers_the_scaffolded_task_with_a_task_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _workspace(tmp_path)

    code, envelope = _cli(
        root,
        monkeypatch,
        capsys,
        ".assay/task.yaml",
        "--task-id",
        "task-1",
        "--as",
        OWNER,
    )

    assert code == 0
    assert envelope["operation"] == "task.register"
    assert envelope["status"] == "ok"
    data = envelope["data"]
    assert data["task"]["task_id"] == "task-1"
    assert data["dod"]["version"] == 1
    assert data["dod"]["author"] == {"kind": "human", "id": "owner"}
    assert data["standard_created"] is True
    events = _events(root)
    assert [event.type for event in events] == [
        "key.created",
        "workspace.opened",
        "standard.recorded",
        "task.registered",
    ]
    assert TaskRegisteredV1.model_validate(events[-1].payload).task == (
        Task.model_validate(data["task"])
    )
    assert verify_chain(_lines(events)).valid


def test_cli_refuses_the_assignee_without_writing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _workspace(tmp_path)
    task_file = root / "task.yaml"
    task_file.write_text(
        HAND_WRITTEN.replace("task_type:", "assigned_to: agent-7\ntask_type:"),
        "utf-8",
    )
    before = _events(root)

    code, envelope = _cli(
        root, monkeypatch, capsys, "task.yaml", "--as", "worker:agent-7"
    )

    assert code == 2
    assert envelope["status"] == "error"
    assert envelope["error"]["code"] == "independence_violation"
    assert envelope["error"]["context"] == {"rule": "author_is_assignee"}
    assert _events(root) == before


def test_sample_evidence_evaluates_without_recording(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _workspace(tmp_path)
    (root / "task.yaml").write_text(HAND_WRITTEN, "utf-8")
    samples = root / "samples"
    samples.mkdir()
    before = _events(root)

    missing, missing_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "task.yaml",
        "--sample-evidence",
        "samples",
        "--as",
        OWNER,
    )
    assert missing == 2
    assert missing_envelope["error"]["code"] == "validation_failed"
    assert _events(root) == before

    (samples / "result.json").write_text('{"done": true}\n', "utf-8")
    unevaluated, unevaluated_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "task.yaml",
        "--sample-evidence",
        "samples",
        "--as",
        OWNER,
    )
    assert unevaluated == 2
    assert unevaluated_envelope["error"]["code"] == "validation_failed"
    assert _events(root) == before

    (samples / "result.json").write_text('{"completed": false}\n', "utf-8")
    code, envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "task.yaml",
        "--sample-evidence",
        "samples",
        "--as",
        OWNER,
    )
    assert code == 0
    assert envelope["data"]["standard_created"] is False
    assert envelope["data"]["task"]["task_id"] == "task-1"
    assert _events(root) == before

    hyphen = root / "hyphen"
    hyphen.mkdir()
    (root / "hyphen-task.yaml").write_text(
        """\
task: task-2
task_type: software-change
dod:
  reason: sample names
  criteria:
    - id: tests-pass
      check: deterministic
      assert: completed == true
      evidence: [refund-record]
""",
        "utf-8",
    )
    hyphen_missing, hyphen_missing_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "hyphen-task.yaml",
        "--sample-evidence",
        "hyphen",
        "--as",
        OWNER,
    )
    assert hyphen_missing == 2
    assert hyphen_missing_envelope["error"]["code"] == "validation_failed"
    assert _events(root) == before

    (hyphen / "refund-record.json").write_text('{"completed": true}\n', "utf-8")
    (hyphen / "notes.md").write_text("note\n", "utf-8")
    unknown, unknown_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "hyphen-task.yaml",
        "--sample-evidence",
        "hyphen",
        "--as",
        OWNER,
    )
    assert unknown == 2
    assert unknown_envelope["error"]["code"] == "validation_failed"
    assert unknown_envelope["error"]["context"]["errors"][0]["pointer"] == (
        "/sample_evidence_dir/*"
    )
    assert _events(root) == before

    (hyphen / "notes.md").unlink()
    (hyphen / "refund-record.json").write_text('{"done": true}\n', "utf-8")
    hyphen_error, hyphen_error_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "hyphen-task.yaml",
        "--sample-evidence",
        "hyphen",
        "--as",
        OWNER,
    )
    assert hyphen_error == 2
    assert hyphen_error_envelope["error"]["code"] == "validation_failed"
    assert hyphen_error_envelope["error"]["context"]["errors"][0]["pointer"] == (
        "/document/dod/criteria/*"
    )
    assert _events(root) == before

    outside = tmp_path / "outside"
    outside.mkdir()
    escaped, escaped_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "task.yaml",
        "--sample-evidence",
        str(outside),
        "--as",
        OWNER,
    )
    assert escaped == 2
    assert escaped_envelope["error"]["code"] == "validation_failed"
    assert _events(root) == before

    linked = root / "linked"
    linked.mkdir()
    (linked / "result.json").symlink_to(outside / "secret.txt")
    (outside / "secret.txt").write_text("secret\n", "utf-8")
    symlink_code, symlink_envelope = _cli(
        root,
        monkeypatch,
        capsys,
        "task.yaml",
        "--sample-evidence",
        "linked",
        "--as",
        OWNER,
    )
    assert symlink_code == 2
    assert symlink_envelope["error"]["code"] == "validation_failed"
    assert _events(root) == before


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (("missing.yaml",), "input_unreadable"),
        ((".assay/task.yaml",), "validation_failed"),
        ((".assay/task.yaml", "--task-id", "x" * 300), "validation_failed"),
    ],
    ids=["missing-file", "missing-task-id", "invalid-task-id"],
)
def test_cli_input_failures_write_no_event(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
    code: str,
) -> None:
    root = _workspace(tmp_path)
    before = _events(root)

    exit_code, envelope = _cli(root, monkeypatch, capsys, *args, "--as", OWNER)

    assert exit_code == 2
    assert envelope["error"]["code"] == code
    assert _events(root) == before


def test_cli_without_an_actor_reports_actor_required(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _workspace(tmp_path)
    config = root / ".assay" / "config.yaml"
    lines = config.read_text("utf-8").splitlines(keepends=True)
    config.write_text(
        "".join(line for line in lines if not line.startswith("actor:")), "utf-8"
    )
    before = _events(root)

    exit_code, envelope = _cli(root, monkeypatch, capsys, ".assay/task.yaml")

    assert exit_code == 2
    assert envelope["error"]["code"] == "actor_required"
    assert envelope["error"]["context"] == {"operation": "task.register"}
    assert _events(root) == before
