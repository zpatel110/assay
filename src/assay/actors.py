"""Actor syntax, caller-actor conversion and effective-actor resolution (LLD-01 §5)."""

import unicodedata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, get_args

from pydantic import AfterValidator, BaseModel, ConfigDict

from assay.errors import (
    ActorKind,
    ActorRequired,
    ActorSource,
    CallerActorKind,
    InvalidActor,
    OperationName,
)

__all__ = [
    "Actor",
    "ActorKind",
    "ActorSource",
    "caller_actor",
    "effective_actor",
    "require_actor",
    "validate_actor_id",
]

_SOURCE_FIELDS: Mapping[str, str] = MappingProxyType(
    {
        "call": "actor",
        "intake": "actor",
        "assessor": "actor",
        "cli_flag": "--as",
        "environment": "env:ASSAY_ACTOR",
        "config": "config:actor",
        "mcp": "--actor",
    }
)
_CALLER_KINDS = frozenset(get_args(CallerActorKind))


def _actor_id_problem(value: str) -> str | None:
    if value == "":
        return "id_empty"
    if value != value.strip():
        return "id_whitespace"
    if len(value) > 256:
        return "id_too_long"
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        return "id_control_character"
    if ":" in value:
        return "extra_separator"
    return None


def validate_actor_id(value: str) -> str:
    """Return ``value`` when it is a valid actor id; raise ``ValueError`` otherwise."""
    if _actor_id_problem(value) is not None:
        raise ValueError("actor id is not valid")
    return value


ActorId = Annotated[str, AfterValidator(validate_actor_id)]


class Actor(BaseModel):
    """A recorded or caller-supplied actor, written ``KIND:ID``."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: ActorKind
    id: ActorId

    @classmethod
    def parse(cls, token: str, /, *, source: ActorSource = "call") -> "Actor":
        """Parse a caller-facing ``KIND:ID`` token; never echoes the token in errors."""
        if not isinstance(token, str):
            raise _invalid(source, "type")
        text = token.strip()
        if not text:
            raise _invalid(source, "empty")
        separators = text.count(":")
        if separators == 0:
            raise _invalid(source, "missing_separator")
        if separators > 1:
            raise _invalid(source, "extra_separator")
        kind, ident = text.split(":", 1)
        if kind == "assay":
            raise _reserved(source)
        if kind not in _CALLER_KINDS:
            raise _invalid(source, "unknown_kind")
        problem = _actor_id_problem(ident)
        if problem is not None:
            raise _invalid(source, problem)
        return cls(kind=kind, id=ident)  # type: ignore[arg-type]

    def __str__(self) -> str:
        return f"{self.kind}:{self.id}"


def _invalid(source: ActorSource, reason: str) -> InvalidActor:
    return InvalidActor(
        "invalid_actor",
        field=_SOURCE_FIELDS[source],
        context={"source": source, "reason": reason},
    )


def _reserved(source: ActorSource) -> InvalidActor:
    return InvalidActor(
        "actor_reserved", field=_SOURCE_FIELDS[source], context={"source": source}
    )


def caller_actor(value: Actor | str, /, *, source: ActorSource) -> Actor:
    """Convert a caller-supplied actor; the ``assay`` kind is never accepted from a caller."""
    if isinstance(value, Actor):
        if value.kind == "assay":
            raise _reserved(source)
        return value
    if isinstance(value, str):
        return Actor.parse(value, source=source)
    raise _invalid(source, "type")


def effective_actor(
    *,
    call: Actor | str | None,
    intake_default: Actor | None = None,
    assessor_default: Actor | None,
) -> Actor | None:
    """Resolve call override, then intake default, then assessor default, then none."""
    if call is not None:
        return caller_actor(call, source="call")
    if intake_default is not None:
        return intake_default
    return assessor_default


def require_actor(actor: Actor | None, /, *, operation: OperationName) -> Actor:
    """Return ``actor``; a write without one raises ``actor_required``."""
    if actor is None:
        raise ActorRequired("actor_required", context={"operation": str(operation)})
    return actor
