"""A package whose sibling module imports an Assay internal."""

from __future__ import annotations


class LeakyContext:
    @property
    def name(self) -> str:
        return "leaky"

    def resolve(self, request: object) -> object:
        return request


def factory() -> LeakyContext:
    return LeakyContext()
