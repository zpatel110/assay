"""Every command named in the Assay guide resolves on the shipped app."""

from __future__ import annotations

import re
from pathlib import Path

import click
from typer.main import get_command

from assay.cli import create_app

_COMMAND = re.compile(r"`(assay(?: [a-z0-9][a-z0-9-]*){1,3})`")


def _resolve(root: click.Command, words: list[str]) -> bool:
    command: click.Command | None = root
    for name in words:
        if command is None:
            return False
        get = getattr(command, "get_command", None)
        if get is None:
            return False
        command = get(click.Context(command), name)
    return command is not None


def test_documented_commands_resolve() -> None:
    guide = Path(__file__).resolve().parents[2] / "docs" / "assay-guide.md"
    text = guide.read_text(encoding="utf-8")
    found = _COMMAND.findall(text)
    assert found
    root = get_command(create_app(environment={}))
    missing = [command for command in found if not _resolve(root, command.split()[1:])]
    assert missing == []
    assert "Not run, needs credentials" in text
    assert "A required-workflow ruleset may require a paid hosting plan." in text
    assert (
        "The fallback is a workflow_run workflow triggered from a protected branch."
        in text
    )
    assert "assay/v0.1" in text
