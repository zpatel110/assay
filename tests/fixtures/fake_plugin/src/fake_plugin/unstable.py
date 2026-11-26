"""A context resolver whose name changes after a call."""

from __future__ import annotations


class UnstableContext:
    def __init__(self) -> None:
        self._name = "unstable"

    @property
    def name(self) -> str:
        return self._name

    def resolve(self, request: object) -> object:
        self._name = "changed"
        return request


def factory() -> UnstableContext:
    return UnstableContext()
