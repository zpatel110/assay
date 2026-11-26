"""Version-neutral event envelope models (LLD-03 §4)."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from assay.actors import ActorId
from assay.contract.primitives import (
    ContractModel,
    JsonValue,
    PositiveCount,
    SchemaAliasModel,
    SchemaId,
    Sha256Hex,
    Ulid,
    UtcTimestamp,
    assert_no_float,
)
from assay.errors import ActorKind


class EventActor(ContractModel):
    """Recorded event actor plus its asserted/signed identity strength."""

    kind: ActorKind
    id: ActorId
    identity: Literal["asserted", "signed"]


class EventDraft(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    event_id: Ulid
    type: str
    type_version: PositiveCount
    at: UtcTimestamp
    effective_at: UtcTimestamp
    actor: EventActor
    payload: JsonValue
    sealed: JsonValue | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_binary_floats(cls, value: object) -> object:
        return assert_no_float(value)


class Event(EventDraft):
    seq: PositiveCount
    prev_hash: Sha256Hex
    hash: Sha256Hex


__all__ = ["Event", "EventActor", "EventDraft"]
