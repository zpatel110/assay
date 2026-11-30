"""Run one public Assay command and, where the engine stops, say what a stand-in would show.

The stand-in is printed. It is not submitted, signed, or stored.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any


def show(
    run: Callable[..., dict[str, Any]],
    demo: Path,
    args: list[str],
    expect: int,
    assay_line: str,
    simulated: str | None = None,
) -> dict[str, Any]:
    """Run ``assay <args>`` and print the real result, then an optional stand-in."""

    envelope = run(demo, *args, expect=expect)
    print(f"  Command: assay {' '.join(args)}")
    status = envelope.get("status")
    if status in {"ok", "decision"}:
        print(f"  Assay: {status}. {assay_line}")
    else:
        print(f"  Assay: {envelope['error']['code']}. {assay_line}")
    if simulated is not None:
        print(f"  Simulated, not stored: {simulated}")
    print()
    return envelope


def impact(heading: str, rows: list[tuple[str, str]]) -> None:
    """Print the decision the saved numbers support. Nothing here is stored."""

    print(f"  {heading}")
    print("  Assay did not store this. The numbers above are the ones Assay saved.")
    for label, text in rows:
        print(f"  {label}: {text}")
    print()


def show_rank(assay: list[str], demo: Path, task_type: str, work_type: str) -> None:
    """Run the envelope-free ``assay rank`` command."""

    completed = subprocess.run(
        [
            *assay,
            "rank",
            "--task-type",
            task_type,
            "--work-type",
            work_type,
        ],
        cwd=demo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    print(f"  Command: assay rank --task-type {task_type} --work-type {work_type}")
    if completed.returncode != 0:
        print(completed.stdout, file=sys.stderr)
        print(completed.stderr, file=sys.stderr)
        raise SystemExit(1)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        print(completed.stdout, file=sys.stderr)
        raise SystemExit(1) from None
    agents = payload.get("agents", [])
    print(f"  Assay: ok. Ranked agents: {len(agents)}.")
    print()
