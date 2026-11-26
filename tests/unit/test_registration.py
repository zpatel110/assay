from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from assay import (
    OPERATIONS,
    ActorRequired,
    AssayError,
    Assessor,
    ChainHead,
    InitializeWorkspaceRequest,
    OperationForbidden,
    OperationId,
    RegisterTaskRequest,
    RegisterTaskResult,
    SignatureError,
    StateConflict,
    ValidationFailed,
    initialize_workspace,
)
from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.config.models import ConfigLayers
from assay.contract.dod import NormalizedRegistration
from assay.contract.entities import StandardIdentity, Task
from assay.contract.normalize import MappingTemplateRegistry, normalize_task_file
from assay.contract.standards import template_body
from assay.store.models import RecordedStandard
from assay.store.preconditions import RegistrationPrecondition

AT = datetime(2026, 11, 16, 8, tzinfo=UTC)
OWNER = Actor(kind="human", id="owner")
TEMPLATE = """\
schema: assay/v0.1
task_type: software-change
dod:
  reason: starter
  criteria:
    - id: completed
      check: deterministic
      assert: result.completed == true
      evidence: [result]
"""
OTHER_TEMPLATE = TEMPLATE.replace("reason: starter", "reason: rewritten starter")
EXTENDED = """\
task: task-1
task_type: software-change
dod:
  extends: acme/delivery@1
  reason: initial registration
"""
HAND_WRITTEN = """\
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


def _normalized(
    document: str = EXTENDED,
    *,
    version: int = 1,
    template: str = TEMPLATE,
) -> NormalizedRegistration:
    return normalize_task_file(
        document,
        task_id_override=None,
        actor=OWNER,
        next_version=version,
        recorded_at=AT,
        template_registry=MappingTemplateRegistry({"acme/delivery@1": template}),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )


def _recorded(
    normalized: NormalizedRegistration, *, standard_hash: str | None = None
) -> RecordedStandard:
    template = normalized.template
    assert template is not None
    standard = normalized.standard
    return RecordedStandard(
        standard=StandardIdentity(
            ref=standard.ref,
            version=standard.version,
            hash=standard_hash or standard.hash,
        ),
        template_ref=template.reference.ref,
        template_version=template.reference.version,
        body=template_body(template.document),
        body_hash=template.body_sha256,
    )


class _View:
    def __init__(
        self,
        task: Task | None = None,
        standards: tuple[RecordedStandard, ...] = (),
    ) -> None:
        self._task = task
        self._standards = standards
        self.standard_queries: list[dict[str, object]] = []

    @property
    def head(self) -> ChainHead:
        return ChainHead(seq=2, hash="0" * 64)

    def get(self, model: type[Any], key: object) -> Any:
        assert model is Task
        return self._task if key == "task-1" else None

    def query(self, model: type[Any], **filters: object) -> list[Any]:
        assert model is RecordedStandard
        self.standard_queries.append(filters)
        return [
            row
            for row in self._standards
            if row.standard.ref == filters["standard_ref"]
            and row.standard.version == filters["standard_version"]
        ]


def _precondition(normalized: NormalizedRegistration) -> RegistrationPrecondition:
    return RegistrationPrecondition(
        task=normalized.task,
        dod=normalized.dod,
        template_body_hash=(
            None if normalized.template is None else normalized.template.body_sha256
        ),
    )


def _context(error: AssayError) -> Any:
    return error.detail.model_dump(mode="json")["context"]


def _conflict(raised: pytest.ExceptionInfo[StateConflict]) -> object:
    assert raised.value.code == "state_conflict"
    return _context(raised.value)["conflict"]


def test_task_register_spec_is_registered_with_the_reassess_decision_path() -> None:
    spec = OPERATIONS[OperationId.TASK_REGISTER]
    assert spec.id is OperationId.TASK_REGISTER
    assert spec.result_type is RegisterTaskResult
    assert spec.partial_on_assessment_failure is True
    normalized = _normalized()
    result = RegisterTaskResult(
        task=normalized.task, dod=normalized.dod, standard_created=True
    )
    assert spec.decision(result) is None


def test_first_version_of_an_absent_task_is_satisfied() -> None:
    view = _View()
    assert _precondition(_normalized()).check(view).satisfied is True
    assert view.standard_queries == [
        {"standard_ref": "acme/delivery", "standard_version": "1"}
    ]


def test_hand_written_standard_skips_both_standard_checks() -> None:
    view = _View()
    assert _precondition(_normalized(HAND_WRITTEN)).check(view).satisfied is True
    assert view.standard_queries == []


def test_matching_recorded_standard_is_satisfied() -> None:
    normalized = _normalized()
    view = _View(standards=(_recorded(normalized),))
    assert _precondition(normalized).check(view).satisfied is True


def test_recorded_standard_with_another_template_body_is_refused() -> None:
    recorded = _recorded(_normalized(template=OTHER_TEMPLATE))
    with pytest.raises(StateConflict) as raised:
        _precondition(_normalized()).check(_View(standards=(recorded,)))
    assert _conflict(raised) == "template_body_mismatch"


def test_recorded_standard_with_another_expansion_is_refused() -> None:
    normalized = _normalized()
    recorded = _recorded(normalized, standard_hash="b" * 64)
    with pytest.raises(StateConflict) as raised:
        _precondition(normalized).check(_View(standards=(recorded,)))
    assert _conflict(raised) == "standard_version_conflict"


def test_first_version_of_an_existing_task_is_stale() -> None:
    existing = _normalized().task
    with pytest.raises(StateConflict) as raised:
        _precondition(_normalized()).check(_View(task=existing))
    assert _conflict(raised) == "dod_version_stale"


def test_version_that_skips_the_next_one_is_stale() -> None:
    existing = _normalized().task
    with pytest.raises(StateConflict) as raised:
        _precondition(_normalized(version=3)).check(_View(task=existing))
    assert _conflict(raised) == "dod_version_stale"


def test_later_version_of_an_absent_task_is_stale() -> None:
    with pytest.raises(StateConflict) as raised:
        _precondition(_normalized(version=2)).check(_View())
    assert _conflict(raised) == "dod_version_stale"


def test_next_version_may_change_only_assignment() -> None:
    existing = _normalized().task
    proposed = _normalized(
        EXTENDED.replace("task_type:", "assigned_to: agent-9\ntask_type:"), version=2
    )
    assert _precondition(proposed).check(_View(task=existing)).satisfied is True


def test_next_version_that_changes_task_metadata_is_refused() -> None:
    existing = _normalized().task
    proposed = _normalized(EXTENDED.replace("software-change", "other"), version=2)
    with pytest.raises(StateConflict) as raised:
        _precondition(proposed).check(_View(task=existing))
    assert _conflict(raised) == "task_metadata_changed"


@pytest.mark.parametrize("stored_assignee", ["agent-7", "worker:agent-7"])
@pytest.mark.parametrize("proposed_assignee", [None, "agent-9"])
def test_the_stored_assignee_cannot_author_the_next_version(
    stored_assignee: str, proposed_assignee: str | None
) -> None:
    worker = Actor(kind="worker", id="agent-7")
    existing = _normalized().task.model_copy(update={"assigned_to": stored_assignee})
    proposed = _normalized(version=2)
    precondition = RegistrationPrecondition(
        task=proposed.task.model_copy(update={"assigned_to": proposed_assignee}),
        dod=proposed.dod.model_copy(update={"author": worker}),
        template_body_hash=_precondition(proposed).template_body_hash,
    )
    with pytest.raises(OperationForbidden) as raised:
        precondition.check(_View(task=existing))
    assert raised.value.code == "independence_violation"
    assert _context(raised.value) == {"rule": "author_is_assignee"}


@pytest.mark.parametrize("assignee", ["agent-7", "worker:agent-7"])
def test_the_proposed_assignee_cannot_author_the_first_version(assignee: str) -> None:
    worker = Actor(kind="worker", id="agent-7")
    proposed = _normalized()
    precondition = RegistrationPrecondition(
        task=proposed.task.model_copy(update={"assigned_to": assignee}),
        dod=proposed.dod.model_copy(update={"author": worker}),
        template_body_hash=_precondition(proposed).template_body_hash,
    )
    with pytest.raises(OperationForbidden) as raised:
        precondition.check(_View())
    assert raised.value.code == "independence_violation"


def test_another_kind_with_the_same_id_token_may_author() -> None:
    planner = Actor(kind="human", id="agent-7")
    existing = _normalized().task.model_copy(update={"assigned_to": "worker:agent-7"})
    proposed = _normalized(version=2)
    precondition = RegistrationPrecondition(
        task=proposed.task,
        dod=proposed.dod.model_copy(update={"author": planner}),
        template_body_hash=_precondition(proposed).template_body_hash,
    )
    assert precondition.check(_View(task=existing)).satisfied is True


def test_cancelled_task_is_refused_before_version_checks() -> None:
    existing = _normalized().task.model_copy(update={"state": "cancelled"})
    with pytest.raises(StateConflict) as raised:
        _precondition(_normalized(version=5)).check(_View(task=existing))
    assert raised.value.code == "task_cancelled"
    assert _context(raised.value) == {"task_id": "task-1"}


@pytest.mark.parametrize(
    ("request_fields", "pointer"),
    [
        ({"reassess": True}, "/reassess"),
        ({"signature_file": "request.sig"}, "/signature_file"),
        ({"document": None, "source": {"path": "task.yaml"}}, "/source"),
        ({"document": None}, "/document"),
    ],
)
def test_unsupported_request_fields_are_refused_before_the_store_opens(
    tmp_path: Path, request_fields: dict[str, object], pointer: str
) -> None:
    request = RegisterTaskRequest.model_validate(
        {"document": HAND_WRITTEN, **request_fields}
    )
    with (
        Assessor(tmp_path, actor="human:owner") as assessor,
        pytest.raises(ValidationFailed) as raised,
    ):
        assessor.register_task(request)
    assert raised.value.code == "validation_failed"
    assert [error["pointer"] for error in _context(raised.value)["errors"]] == [pointer]
    assert not (tmp_path / ".assay").exists()


def test_inline_document_under_a_trusted_root_is_refused(tmp_path: Path) -> None:
    with (
        Assessor(
            tmp_path,
            actor="human:owner",
            config_overrides={"dod.trusted_root": "tasks"},
        ) as assessor,
        pytest.raises(ValidationFailed) as raised,
    ):
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))
    assert [error["pointer"] for error in _context(raised.value)["errors"]] == [
        "/source"
    ]
    assert not (tmp_path / ".assay").exists()


def test_registration_without_an_actor_is_refused(tmp_path: Path) -> None:
    with Assessor(tmp_path) as assessor, pytest.raises(ActorRequired) as raised:
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))
    assert _context(raised.value) == {"operation": "task.register"}
    assert not (tmp_path / ".assay").exists()


def test_registration_on_a_closed_facade_is_refused(tmp_path: Path) -> None:
    assessor = Assessor(tmp_path, actor="human:owner")
    assessor.close()
    with pytest.raises(StateConflict) as raised:
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))
    assert raised.value.code == "facade_closed"
    assert _context(raised.value) == {"operation": "task.register"}


def test_signature_required_registration_without_a_file_writes_nothing(
    tmp_path: Path,
) -> None:
    with (
        Assessor(
            tmp_path,
            actor="human:owner",
            config_overrides={
                "identity.require_signature": ["task.register"],
                "identity.allowed_signers": "signers",
            },
        ) as assessor,
        pytest.raises(SignatureError) as raised,
    ):
        assessor.register_task(RegisterTaskRequest(document=HAND_WRITTEN))
    assert raised.value.code == "signature_missing"
    assert _context(raised.value) == {"command": "task.register"}
    assert not (tmp_path / ".assay").exists()


CUSTOM_RUNNER_SHA256 = "a" * 64
CUSTOM_RUNNER_DOCUMENT = (
    "task: task-1\n"
    "task_type: software-change\n"
    "dod:\n"
    "  reason: initial registration\n"
    "  criteria:\n"
    "    - id: custom\n"
    "      check: deterministic\n"
    "      runner: third-party\n"
    "      runner_sha256: " + CUSTOM_RUNNER_SHA256 + "\n"
)


def test_allowed_unisolated_custom_runner_registration_records_the_runner(
    tmp_path: Path,
) -> None:
    initialize_workspace(tmp_path, InitializeWorkspaceRequest(), actor="human:owner")
    with Assessor(
        tmp_path,
        actor="human:owner",
        config_overrides={
            "sandbox.runner": "subprocess",
            "sandbox.allow_unisolated": True,
        },
    ) as assessor:
        result = assessor.register_task(
            RegisterTaskRequest(document=CUSTOM_RUNNER_DOCUMENT)
        )

    criterion = result.dod.criteria[0]
    assert criterion.runner == "third-party"
    assert criterion.runner_sha256 == CUSTOM_RUNNER_SHA256


def test_container_sandbox_registration_records_the_custom_runner(
    tmp_path: Path,
) -> None:
    initialize_workspace(tmp_path, InitializeWorkspaceRequest(), actor="human:owner")
    with Assessor(
        tmp_path,
        actor="human:owner",
        config_overrides={"sandbox.runner": "container"},
    ) as assessor:
        result = assessor.register_task(
            RegisterTaskRequest(document=CUSTOM_RUNNER_DOCUMENT)
        )

    criterion = result.dod.criteria[0]
    assert criterion.runner == "third-party"
    assert criterion.runner_sha256 == CUSTOM_RUNNER_SHA256
