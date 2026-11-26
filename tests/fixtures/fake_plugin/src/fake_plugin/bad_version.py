"""An evidence resolver whose version is outside the §6.1 pattern."""

from __future__ import annotations


class BadVersion:
    @property
    def name(self) -> str:
        return "bad-version"

    @property
    def version(self) -> str:
        return "x" * 65

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("demo",)

    def matches(self, ref: object, source: object) -> bool:
        del ref, source
        return False

    def resolve(self, request: object) -> object:
        return request


def factory() -> BadVersion:
    return BadVersion()
