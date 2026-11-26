import json
from pathlib import Path
from typing import Any, get_args

import pytest
from probe import ProbeFacade, ProbeIntake, ProbeRequest
from pydantic import ValidationError

from assay import (
    Actor,
    ActorKind,
    ActorRequired,
    ActorSource,
    Assessor,
    CallerActorKind,
    InvalidActor,
    caller_actor,
    effective_actor,
    require_actor,
)
from assay._internal.composition import resolve_constructor_actor
from assay.config import load_config_layers

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
SOURCE_FIELDS = {
    "call": "actor",
    "intake": "actor",
    "assessor": "actor",
    "cli_flag": "--as",
    "environment": "env:ASSAY_ACTOR",
    "config": "config:actor",
    "mcp": "--actor",
}


def _load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text("utf-8"))


def test_actor_vocabulary() -> None:
    assert get_args(ActorKind) == ("human", "orchestrator", "worker", "assay")
    assert get_args(CallerActorKind) == ("human", "orchestrator", "worker")
    assert set(get_args(ActorSource)) == set(SOURCE_FIELDS)


@pytest.mark.parametrize(
    "case", _load("actor_valid_cases.json"), ids=lambda c: repr(c["token"])[:30]
)
def test_parse_valid_cases(case: dict[str, str]) -> None:
    actor = Actor.parse(case["token"])
    assert (actor.kind, actor.id) == (case["kind"], case["id"])
    assert str(actor) == f"{case['kind']}:{case['id']}"
    assert caller_actor(case["token"], source="cli_flag") == actor


@pytest.mark.parametrize(
    ("case", "source"),
    [
        (case, source)
        for case in _load("actor_invalid_cases.json")
        for source in case["sources"]
    ],
    ids=lambda value: repr(value)[:30] if not isinstance(value, str) else value,
)
def test_parse_invalid_cases(case: dict[str, Any], source: str) -> None:
    with pytest.raises(InvalidActor) as caught:
        Actor.parse(case["token"], source=source)  # type: ignore[arg-type]
    detail = caught.value.detail
    assert detail.code == case["code"]
    assert detail.field == SOURCE_FIELDS[source]
    expected_context = {"source": source}
    if case["reason"] is not None:
        expected_context["reason"] = case["reason"]
    assert detail.context == expected_context
    if case["token"].strip():
        assert case["token"].strip() not in detail.model_dump_json()
    with pytest.raises(InvalidActor):
        caller_actor(case["token"], source=source)  # type: ignore[arg-type]


def test_object_form_id_whitespace_fails_construction() -> None:
    with pytest.raises(ValidationError):
        Actor(kind="worker", id="a ")
    with pytest.raises(ValidationError):
        Actor(kind="worker", id="a:b")
    with pytest.raises(ValidationError):
        Actor(kind="worker", id="")
    with pytest.raises(ValidationError):
        Actor(kind="robot", id="a")  # type: ignore[arg-type]


def test_reserved_actor_rejected_for_strings() -> None:
    for source, field in SOURCE_FIELDS.items():
        with pytest.raises(InvalidActor) as caught:
            caller_actor("assay:bootstrap", source=source)  # type: ignore[arg-type]
        assert caught.value.code == "actor_reserved"
        assert caught.value.detail.field == field
    with pytest.raises(InvalidActor):
        ProbeFacade(actor="assay:sweeper")
    with pytest.raises(InvalidActor):
        ProbeIntake(ProbeFacade(), actor="assay:sweeper")
    with pytest.raises(InvalidActor):
        ProbeFacade().probe(ProbeRequest(outcome="ok"), actor="assay:sweeper")


@pytest.mark.parametrize(
    "case", _load("actor_reserved_object_cases.json"), ids=lambda c: c["via"]
)
def test_reserved_actor_rejected_for_objects(case: dict[str, Any]) -> None:
    reserved = Actor.model_validate(case["actor"])
    assert str(reserved) == "assay:sweeper"
    with pytest.raises(InvalidActor) as caught:
        if case["via"] == "assessor":
            ProbeFacade(actor=reserved)
        elif case["via"] == "intake":
            ProbeIntake(ProbeFacade(), actor=reserved)
        else:
            ProbeFacade(actor="orchestrator:host").probe(
                ProbeRequest(outcome="ok"), actor=reserved
            )
    detail = caught.value.detail
    assert detail.code == case["code"]
    assert detail.field == case["field"]
    assert detail.context == {"source": case["source"]}


def test_caller_actor_rejects_other_types() -> None:
    with pytest.raises(InvalidActor) as caught:
        caller_actor(42, source="call")  # type: ignore[arg-type]
    assert caught.value.detail.context == {"source": "call", "reason": "type"}
    assert caught.value.detail.field == "actor"
    actor = Actor(kind="worker", id="w1")
    assert caller_actor(actor, source="call") is actor


@pytest.mark.parametrize(
    "case", _load("actor_precedence_cases.json"), ids=lambda c: c["name"]
)
def test_effective_actor_precedence(case: dict[str, Any]) -> None:
    facade = ProbeFacade(actor=case["assessor_default"])
    target: ProbeFacade | ProbeIntake = facade
    if case["via"] == "intake":
        target = ProbeIntake(facade, actor=case["intake_default"])
    request = ProbeRequest(outcome="ok", write=case["write"])
    if "expected_error" in case:
        with pytest.raises(ActorRequired) as caught:
            target.probe(request, actor=case["call"])
        assert caught.value.code == case["expected_error"]
        assert caught.value.detail.context == {"operation": "test.probe"}
        return
    result = target.probe(request, actor=case["call"])
    assert (None if result.actor is None else str(result.actor)) == case["expected"]
    if "next_call_expected" in case:
        assert str(target.probe(request).actor) == case["next_call_expected"]

    resolved = effective_actor(
        call=case["call"],
        intake_default=None
        if case["intake_default"] is None
        else Actor.parse(case["intake_default"]),
        assessor_default=None
        if case["assessor_default"] is None
        else Actor.parse(case["assessor_default"]),
    )
    if case["via"] == "direct" and case["intake_default"] is None:
        assert (None if resolved is None else str(resolved)) == case["expected"]


def test_override_does_not_mutate_defaults() -> None:
    facade = ProbeFacade(actor="orchestrator:host")
    intake = ProbeIntake(facade, actor="worker:w1")
    request = ProbeRequest(outcome="ok")
    assert str(intake.probe(request, actor="human:h").actor) == "human:h"
    assert str(facade.probe(request, actor="worker:a7").actor) == "worker:a7"
    assert str(facade.default_actor) == "orchestrator:host"
    assert str(intake.default_actor) == "worker:w1"
    assert str(facade.probe(request).actor) == "orchestrator:host"
    assert str(intake.probe(request).actor) == "worker:w1"


def test_invalid_constructor_default_fails_construction() -> None:
    with pytest.raises(InvalidActor) as caught:
        ProbeFacade(actor="nope")
    assert caught.value.detail.context == {
        "source": "assessor",
        "reason": "missing_separator",
    }
    with pytest.raises(InvalidActor) as caught:
        ProbeIntake(ProbeFacade(actor="orchestrator:host"), actor="worker:")
    assert caught.value.detail.context == {"source": "intake", "reason": "id_empty"}


def test_invalid_call_override_never_falls_through() -> None:
    facade = ProbeFacade(actor="orchestrator:host")
    with pytest.raises(InvalidActor) as caught:
        facade.probe(ProbeRequest(outcome="ok"), actor="robot:x")
    assert caught.value.detail.context == {"source": "call", "reason": "unknown_kind"}


def test_write_without_actor_raises_actor_required() -> None:
    with pytest.raises(ActorRequired) as caught:
        require_actor(None, operation="test.probe")
    assert caught.value.code == "actor_required"
    assert caught.value.exit_code == 2
    assert caught.value.detail.context == {"operation": "test.probe"}
    actor = Actor.parse("worker:w1")
    assert require_actor(actor, operation="task.register") is actor
    assert effective_actor(call=None, assessor_default=None) is None


def test_runtime_constructor_and_per_call_actor_precedence(tmp_path: Path) -> None:
    layers = load_config_layers(
        file_bytes=b"actor: human:file-owner\n",
        environment={"ASSAY_ACTOR": "worker:environment"},
        cli_overrides={"actor": "orchestrator:override"},
    )
    assert str(resolve_constructor_actor(layers=layers)) == "orchestrator:override"

    malformed_environment = load_config_layers(
        file_bytes=b"actor: human:file-owner\n",
        environment={"ASSAY_ACTOR": "not-an-actor"},
        cli_overrides={},
    )
    with pytest.raises(InvalidActor) as caught:
        resolve_constructor_actor(
            layers=malformed_environment,
            actor="human:cli-owner",
            actor_source="cli_flag",
        )
    assert caught.value.code == "invalid_actor"
    assert caught.value.detail.field == "env:ASSAY_ACTOR"

    assessor = Assessor(
        tmp_path,
        actor="orchestrator:constructor",
        config_overrides={"actor": "human:configured"},
    )
    assert str(assessor.default_actor) == "orchestrator:constructor"
    assert (
        str(
            effective_actor(
                call="worker:a7",
                assessor_default=assessor.default_actor,
            )
        )
        == "worker:a7"
    )
    assert (
        str(effective_actor(call=None, assessor_default=assessor.default_actor))
        == "orchestrator:constructor"
    )

    actorless = Assessor(tmp_path)
    with pytest.raises(ActorRequired) as caught:
        require_actor(
            effective_actor(call=None, assessor_default=actorless.default_actor),
            operation="task.register",
        )
    assert caught.value.code == "actor_required"


def test_invalid_runtime_actor_reports_its_winning_source() -> None:
    environment = load_config_layers(
        file_bytes=b"actor: human:file-owner\n",
        environment={"ASSAY_ACTOR": "not-an-actor"},
        cli_overrides={},
    )
    with pytest.raises(InvalidActor) as caught:
        resolve_constructor_actor(layers=environment)
    assert caught.value.detail.field == "env:ASSAY_ACTOR"

    configured = load_config_layers(
        file_bytes=b"actor: not-an-actor\n",
        environment={},
        cli_overrides={},
    )
    with pytest.raises(InvalidActor) as caught:
        resolve_constructor_actor(layers=configured)
    assert caught.value.detail.field == "config:actor"


def test_assessor_context_manager_closes_idempotently(tmp_path: Path) -> None:
    assessor = Assessor(tmp_path, actor="orchestrator:host")

    with assessor as entered:
        assert entered is assessor
        assert assessor._closed is False

    assert assessor._closed is True
    assessor.close()
    assert assessor._closed is True
