"""Ephemeral (pull-request) workspace rules for registration and assessment."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from assay.contract.entities import TemplateRef
from assay.errors import ConfigurationError, ValidationFailed

_UNSUPPORTED_CHECKS = frozenset({"human", "binding"})


class _Criterion(Protocol):
    @property
    def check(self) -> str: ...

    @property
    def binding(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class EphemeralSubject:
    repository: str
    template_ref: TemplateRef


def _unsupported(pointer: str) -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field=pointer,
        context={
            "error_count": 1,
            "errors": (
                {"pointer": pointer, "type": "ephemeral_unsupported_criterion"},
            ),
        },
    )


def refuse_ephemeral_criteria(criteria: Iterable[_Criterion], *, mode: str) -> None:
    """Refuse the first human, binding-check, or binding-flagged criterion."""
    if mode != "ephemeral":
        return
    for index, criterion in enumerate(criteria):
        pointer = f"/document/dod/criteria/{index}"
        if criterion.check in _UNSUPPORTED_CHECKS:
            raise _unsupported(f"{pointer}/check")
        if criterion.binding:
            raise _unsupported(f"{pointer}/binding")


def ephemeral_task_id(owner: str, repo: str, number: int) -> str:
    """Return ``owner/repo#number`` for one pull request."""
    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise ValueError("pull request number must be an integer >= 1")
    for part in (owner, repo):
        if not isinstance(part, str) or not part or "/" in part:
            raise ValueError("owner and repo must be non-empty and contain no slash")
    return f"{owner}/{repo}#{number}"


def _run_git(command: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(command, capture_output=True, check=False)


def _author_unavailable(reason: str) -> ConfigurationError:
    return ConfigurationError("template_author_unavailable", context={"reason": reason})


def resolve_template_author(
    repository: str,
    base_commit: str,
    template_path: str,
    *,
    run: Callable[[list[str]], Any] = _run_git,
) -> str:
    """Return the author email of the template's last change at ``base_commit``."""
    command = [
        "git",
        "-C",
        repository,
        "log",
        "-1",
        "--format=%ae",
        base_commit,
        "--",
        template_path,
    ]
    try:
        completed = run(command)
    except OSError as exc:
        raise _author_unavailable("command_failure") from exc
    if completed.returncode != 0:
        raise _author_unavailable("command_failure")
    stdout = completed.stdout
    try:
        text = stdout.decode("utf-8") if isinstance(stdout, bytes) else stdout
    except UnicodeDecodeError as exc:
        raise _author_unavailable("command_failure") from exc
    if not isinstance(text, str):
        raise _author_unavailable("command_failure")
    author = text.removesuffix("\n")
    if not author or any(character.isspace() for character in author):
        raise _author_unavailable("empty")
    return author


def writes_scorecard(mode: str) -> bool:
    return mode == "persistent"


def ephemeral_attempt() -> int:
    return 1


def ephemeral_decision(decision: str) -> Literal["accepted", "rejected"]:
    if decision == "accepted":
        return "accepted"
    if decision == "rejected":
        return "rejected"
    raise ValueError(f"ephemeral workspaces cannot decide {decision!r}")


def ephemeral_subject(
    repository: str, template_path: str, template_commit: str
) -> EphemeralSubject:
    return EphemeralSubject(
        repository=repository,
        template_ref=TemplateRef(path=template_path, commit=template_commit),
    )


def require_ephemeral_subject(
    repository: str | None, template_path: str | None, template_commit: str | None
) -> EphemeralSubject:
    """Return the ephemeral subject, refusing a missing or empty part."""
    if not repository or not template_path or not template_commit:
        raise ConfigurationError(
            "configuration_error",
            context={"key": "template_ref", "reason": "missing"},
        )
    return ephemeral_subject(repository, template_path, template_commit)


__all__ = [
    "EphemeralSubject",
    "ephemeral_attempt",
    "ephemeral_decision",
    "ephemeral_subject",
    "ephemeral_task_id",
    "refuse_ephemeral_criteria",
    "require_ephemeral_subject",
    "resolve_template_author",
    "writes_scorecard",
]
