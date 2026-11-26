"""Payload upcaster chain and its single entry point (LLD-04 §6)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Protocol

from assay.contract.primitives import ContractModel, JsonValue
from assay.errors import IntegrityFailure
from assay.events.models import Event
from assay.events.registry import EVENT_PAYLOAD_REGISTRY, validate_event_payload

_LOCATED_CODES = frozenset({"unsupported_event_version", "event_invalid"})


class Upcaster(Protocol):
    """One payload step from ``from_version`` to ``from_version + 1``."""

    event_type: str
    from_version: int
    to_version: int

    def upcast(self, payload: JsonValue) -> JsonValue: ...


def build_upcaster_registry(
    steps: Iterable[Upcaster],
) -> Mapping[tuple[str, int], Upcaster]:
    """Key steps by ``(event_type, from_version)``, rejecting duplicates and gaps."""
    registry: dict[tuple[str, int], Upcaster] = {}
    for step in steps:
        key = (step.event_type, step.from_version)
        if key in registry:
            raise ValueError("duplicate upcaster step")
        if step.to_version != step.from_version + 1:
            raise ValueError("an upcaster step advances exactly one version")
        registry[key] = step
    return MappingProxyType(registry)


def _current_versions() -> Mapping[str, int]:
    versions: dict[str, int] = {}
    for event_type, version in EVENT_PAYLOAD_REGISTRY:
        versions[event_type] = max(version, versions.get(event_type, 0))
    return MappingProxyType(versions)


UPCASTERS: Mapping[tuple[str, int], Upcaster] = build_upcaster_registry(())
CURRENT_VERSIONS: Mapping[str, int] = _current_versions()


def _located(check: str, event: Event) -> IntegrityFailure:
    return IntegrityFailure(
        "integrity_failure",
        context={"check": check, "seq": event.seq},
    )


def upcast_to_current(event: Event) -> ContractModel:
    """Return the current-version payload model of a stored event."""
    current = CURRENT_VERSIONS.get(event.type)
    if (
        current is None
        or (event.type, event.type_version) not in EVENT_PAYLOAD_REGISTRY
        or event.type_version > current
    ):
        raise _located("unsupported_event_version", event)
    version = event.type_version
    payload: JsonValue = event.model_dump(mode="json", by_alias=True)["payload"]
    while version < current:
        step = UPCASTERS.get((event.type, version))
        if step is None:
            raise _located("unsupported_event_version", event)
        payload = step.upcast(payload)
        version = step.to_version
    candidate = (
        event
        if version == event.type_version
        else event.model_copy(update={"type_version": version, "payload": payload})
    )
    try:
        return validate_event_payload(candidate)
    except ValueError as error:
        code = str(error)
        raise _located(
            code if code in _LOCATED_CODES else "event_invalid", event
        ) from error


__all__ = [
    "CURRENT_VERSIONS",
    "UPCASTERS",
    "Upcaster",
    "build_upcaster_registry",
    "upcast_to_current",
]
