"""Test-only probe commands on a fresh app; never registered on ``assay.cli.app``."""

import sys
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from probe import PROBE_SPEC, ProbeFacade, ProbeInputRequest, ProbeRequest, ProbeResult

from assay import Actor
from assay.cli import create_app, run
from assay.cli._runtime import decode_input, operation_command, read_input


class InputFormat(StrEnum):
    yaml = "yaml"
    json = "json"


app = create_app()


@app.command("probe")
@operation_command(PROBE_SPEC)
def probe(
    outcome: Annotated[str, typer.Option("--outcome")] = "ok",
    note: Annotated[str, typer.Option("--note")] = "",
    write: Annotated[bool, typer.Option("--write/--no-write")] = True,
    partial: Annotated[bool, typer.Option("--partial")] = False,
) -> Callable[[Actor | None], ProbeResult]:
    request = ProbeRequest.model_validate(
        {"outcome": outcome, "note": note, "write": write, "partial": partial}
    )
    return lambda actor: ProbeFacade(actor=actor).probe(request)


@app.command("probe-input")
@operation_command(PROBE_SPEC)
def probe_input(
    request_file: Annotated[Path, typer.Argument(readable=False)],
    input_format: Annotated[InputFormat, typer.Option("--format")] = InputFormat.yaml,
) -> Callable[[Actor | None], ProbeResult]:
    text = read_input("REQUEST_FILE", request_file)
    decoded = decode_input("REQUEST_FILE", text, format=input_format.value)
    shaped = ProbeInputRequest.model_validate(decoded)
    request = ProbeRequest(outcome=shaped.outcome, note=shaped.note)
    return lambda actor: ProbeFacade(actor=actor).probe(request)


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:], app=app))
