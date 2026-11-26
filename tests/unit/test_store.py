import copy
import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from assay import (
    AppendBatch,
    AppendOutcome,
    Event,
    IntegrityFailure,
    PreconditionResult,
    StoreOpenRequest,
)
from assay.events.payloads import WorkspaceOpenedV1
from assay.store.upcasters import (
    CURRENT_VERSIONS,
    UPCASTERS,
    Upcaster,
    build_upcaster_registry,
    upcast_to_current,
)

CHAIN_VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "crypto"
        / "events"
        / "event_chain_vectors.json"
    ).read_text("utf-8")
)


def _event(**updates: Any) -> Event:
    value = copy.deepcopy(CHAIN_VECTORS["events"][1]) | updates
    return Event.model_validate(value)


def test_current_version_event_walks_zero_steps_without_mutation() -> None:
    event = _event()
    before = event.model_dump(mode="json", by_alias=True)

    payload = upcast_to_current(event)

    assert isinstance(payload, WorkspaceOpenedV1)
    assert payload.model_dump(mode="json", by_alias=True) == event.payload
    assert event.model_dump(mode="json", by_alias=True) == before
    assert CURRENT_VERSIONS["workspace.opened"] == 1
    assert UPCASTERS == {}


@pytest.mark.parametrize(
    "updates",
    [{"type": "workspace.renamed"}, {"type_version": 2}],
    ids=["unknown-type", "newer-version"],
)
def test_unknown_type_or_version_is_unsupported_event_version(
    updates: dict[str, Any],
) -> None:
    with pytest.raises(IntegrityFailure) as caught:
        upcast_to_current(_event(**updates))
    assert caught.value.detail.context == {
        "check": "unsupported_event_version",
        "seq": 2,
    }


def test_invalid_stored_payload_is_event_invalid() -> None:
    payload = copy.deepcopy(CHAIN_VECTORS["events"][1]["payload"])
    payload["repository"] = "acme/assay"
    with pytest.raises(IntegrityFailure) as caught:
        upcast_to_current(_event(payload=payload))
    assert caught.value.detail.context == {"check": "event_invalid", "seq": 2}


class _Step:
    def __init__(self, event_type: str, from_version: int, to_version: int) -> None:
        self.event_type = event_type
        self.from_version = from_version
        self.to_version = to_version

    def upcast(self, payload: Any) -> Any:
        return payload


def test_upcaster_registry_rejects_duplicates_and_non_adjacent_steps() -> None:
    step: Upcaster = _Step("workspace.opened", 1, 2)
    assert build_upcaster_registry((step,)) == {("workspace.opened", 1): step}
    with pytest.raises(ValueError):
        build_upcaster_registry((step, _Step("workspace.opened", 1, 2)))
    with pytest.raises(ValueError):
        build_upcaster_registry((_Step("workspace.opened", 1, 3),))


def test_append_models_enforce_their_field_invariants() -> None:
    assert PreconditionResult(satisfied=True).conflict_code is None
    with pytest.raises(ValidationError):
        PreconditionResult(satisfied=True, conflict_code="outcome_replay")
    with pytest.raises(ValidationError):
        PreconditionResult(satisfied=False, conflict_code="outcome_replay")
    with pytest.raises(ValidationError):
        PreconditionResult(satisfied=False, existing={"id": 1})
    with pytest.raises(ValidationError):
        PreconditionResult(satisfied=False, conflict_code="unknown", existing={})

    with pytest.raises(ValidationError):
        AppendOutcome(committed=True)
    with pytest.raises(ValidationError):
        AppendOutcome(committed=False, events=(_event(),))
    with pytest.raises(ValidationError):
        AppendOutcome(committed=False, conflict="outcome_replay")
    assert AppendOutcome(committed=True, events=(_event(),)).conflict is None

    with pytest.raises(ValidationError):
        AppendBatch(events=())


def test_store_open_request_is_a_frozen_slotted_dataclass(tmp_path: Path) -> None:
    request = StoreOpenRequest(
        workspace_root=tmp_path,
        path=tmp_path / "assay.db",
        busy_timeout_ms=5_000,
        inline_max_bytes=1,
    )
    assert dataclasses.is_dataclass(request)
    assert not hasattr(request, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.busy_timeout_ms = 1  # type: ignore[misc]
    assert [field.name for field in dataclasses.fields(request)] == [
        "workspace_root",
        "path",
        "busy_timeout_ms",
        "inline_max_bytes",
    ]


class _Stored:
    def __init__(self, **fields: object) -> None:
        self.__dict__.update(fields)

    def model_dump(self, **_kwargs: object) -> dict[str, object]:
        from datetime import datetime

        from assay.contract.primitives import serialize_utc_timestamp

        return {
            key: serialize_utc_timestamp(value)
            if isinstance(value, datetime)
            else value
            for key, value in self.__dict__.items()
        }


class _View:
    def __init__(self) -> None:
        self.head = type("Head", (), {"seq": 4})()
        self._items: dict[type, list[tuple[object, _Stored]]] = {}

    def add(self, model: type, key: object, **fields: object) -> _Stored:
        item = _Stored(**fields)
        self._items.setdefault(model, []).append((key, item))
        return item

    def get(self, model: type, key: object) -> _Stored | None:
        for stored, item in self._items.get(model, []):
            if stored == key:
                return item
        return None

    def query(self, model: type, **filters: object) -> list[_Stored]:
        return [
            item
            for _, item in self._items.get(model, [])
            if all(
                getattr(item, name, None) == value for name, value in filters.items()
            )
        ]


def test_append_preconditions_return_the_existing_result_or_refuse() -> None:
    from datetime import UTC, datetime

    from assay.contract.entities import (
        AuditReview,
        Escalation,
        Followup,
        Key,
        Outcome,
        OutcomeSignal,
        Task,
        Verdict,
    )
    from assay.errors import (
        IdempotencyConflict,
        NotFound,
        SignatureError,
        StateConflict,
    )
    from assay.store.models import (
        AssessmentFailureCounter,
        ReadbackExpectation,
        SignedRequestNonce,
    )
    from assay.store.preconditions import (
        ActiveKeyPrecondition,
        AuditReviewPrecondition,
        CancellationPrecondition,
        FailureAppendPrecondition,
        FollowupAckPrecondition,
        ImportVerdictPrecondition,
        OpenEscalationPrecondition,
        ReadbackMissingPrecondition,
        ReadbackSignalPrecondition,
        ReassessmentPrecondition,
        RecordAssessmentPrecondition,
        ScorecardPrecondition,
        SignedNoncePrecondition,
    )

    view = _View()
    now = datetime(2026, 11, 15, 9, tzinfo=UTC)
    view.add(Task, "task-1", task_id="task-1", state="open")
    with pytest.raises(NotFound):
        RecordAssessmentPrecondition("task-1", "outcome-1").check(view)  # type: ignore[arg-type]
    view.add(
        Outcome,
        ("task-1", "outcome-1"),
        task_id="task-1",
        outcome_id="outcome-1",
        state="submitted",
    )
    assert RecordAssessmentPrecondition("task-1", "outcome-1").check(view).satisfied  # type: ignore[arg-type]
    current = view.add(
        Verdict,
        "verdict-1",
        verdict_id="verdict-1",
        task_id="task-1",
        outcome_id="outcome-1",
        kind="record",
        current=True,
        dod_version=1,
    )
    conflict = RecordAssessmentPrecondition("task-1", "outcome-1").check(view)  # type: ignore[arg-type]
    assert conflict.conflict_code == "record_verdict_current"
    assert conflict.existing == current.model_dump()
    with pytest.raises(StateConflict) as stale:
        ReassessmentPrecondition("task-1", "outcome-1", 1).check(view)  # type: ignore[arg-type]
    assert stale.value.detail.context == {"conflict": "dod_version_not_newer"}
    view.add(OutcomeSignal, "signal-1", verdict_id="verdict-1", kind="committed")
    with pytest.raises(StateConflict) as executed:
        ReassessmentPrecondition("task-1", "outcome-1", 2).check(view)  # type: ignore[arg-type]
    assert executed.value.detail.context == {"conflict": "binding_executed"}

    closed = view.add(Escalation, "esc-1", escalation_id="esc-1", state="resolved")
    replay = OpenEscalationPrecondition("esc-1").check(view)  # type: ignore[arg-type]
    assert replay.conflict_code == "escalation_not_open"
    assert replay.existing == closed.model_dump()

    proposed = view.add(
        Verdict,
        "other",
        verdict_id="verdict-1",
        task_id="task-1",
        outcome_id="outcome-1",
    )
    with pytest.raises(IdempotencyConflict):
        ImportVerdictPrecondition(proposed).check(view)  # type: ignore[arg-type]
    with pytest.raises(StateConflict) as exists:
        ImportVerdictPrecondition(
            _Stored(
                verdict_id="verdict-2",
                task_id="task-1",
                outcome_id="outcome-1",
            )  # type: ignore[arg-type]
        ).check(view)
    assert exists.value.code == "record_verdict_exists"

    failed = FailureAppendPrecondition("task-1", "outcome-1", 1)
    assert failed.check(view).conflict_code == "record_verdict_current"  # type: ignore[arg-type]
    assert failed.needs_failure_escalation(view)  # type: ignore[arg-type]
    view.add(
        AssessmentFailureCounter,
        ("task-1", "outcome-2"),
        consecutive_count=1,
    )
    view.add(
        Outcome,
        ("task-1", "outcome-2"),
        task_id="task-1",
        outcome_id="outcome-2",
        state="submitted",
    )
    with pytest.raises(ValueError):
        FailureAppendPrecondition("task-1", "outcome-2", 1).check(view)  # type: ignore[arg-type]
    assert FailureAppendPrecondition("task-1", "outcome-2", 2).check(view).satisfied  # type: ignore[arg-type]

    cancelled = view.add(Task, "task-2", task_id="task-2", state="cancelled")
    assert (
        CancellationPrecondition("task-2").check(view).existing
        == cancelled.model_dump()
    )  # type: ignore[arg-type]
    companions = CancellationPrecondition("task-1").companions(view)  # type: ignore[arg-type]
    assert companions.outcomes

    due = view.add(
        ReadbackExpectation,
        "verdict-1",
        state="pending",
        first_signal_id=None,
        due_at=now,
    )
    assert ReadbackSignalPrecondition("verdict-1", "committed").check(view).satisfied  # type: ignore[arg-type]
    assert ReadbackMissingPrecondition("verdict-1", now).check(view).existing is None  # type: ignore[arg-type]
    due.state = "leaked"
    assert ReadbackMissingPrecondition("verdict-1", now).check(view).conflict_code == (  # type: ignore[arg-type]
        "readback_not_pending"
    )
    with pytest.raises(StateConflict) as already:
        ReadbackSignalPrecondition("verdict-1", "not_executed").check(view)  # type: ignore[arg-type]
    assert already.value.code == "readback_already_closed"

    view.add(AuditReview, "audit-1", result="agree")
    with pytest.raises(StateConflict) as review:
        AuditReviewPrecondition("audit-1").check(view)  # type: ignore[arg-type]
    assert review.value.detail.context == {"conflict": "target_closed"}
    view.add(Followup, "follow-1", acked_task_id="task-9")
    with pytest.raises(StateConflict):
        FollowupAckPrecondition("follow-1").check(view)  # type: ignore[arg-type]
    view.add(SignedRequestNonce, ("workspace", "nonce-1"))
    with pytest.raises(SignatureError):
        SignedNoncePrecondition("workspace", "nonce-1", "task.register").check(view)  # type: ignore[arg-type]
    view.add(Key, "key-2", key_id="key-2", active=True)
    changed = ActiveKeyPrecondition("key-1").check(view)  # type: ignore[arg-type]
    assert changed.conflict_code == "active_key_changed"
    with pytest.raises(NotFound):
        ScorecardPrecondition("task-1", "outcome-1", "missing").check(view)  # type: ignore[arg-type]
