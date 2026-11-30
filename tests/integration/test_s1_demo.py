"""The local S1 walkthrough runs, and the guide keeps the release limits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "s1-demo-guide.md"
SCRIPT = REPO / "demos" / "s1-software-delivery" / "run_demo.py"


def test_s1_demo_guide_states_the_release_limits() -> None:
    text = GUIDE.read_text(encoding="utf-8")
    assert "assay/v0.1" in text
    assert "Not run, needs credentials" in text
    assert "A required-workflow ruleset may require a paid hosting plan." in text
    assert (
        "The fallback is a workflow_run workflow triggered from a protected branch."
        in text
    )
    assert "internal_error" in text
    assert "version 2" in text
    assert "chain_hash" in text
    assert "decision=rejected" in text
    assert "Simulated, not stored" in text
    script = SCRIPT.read_text(encoding="utf-8")
    assert "assay.pipeline" not in script
    assert "assay._internal" not in script
    assert "import assay" not in script
    assert SCRIPT.is_file()


def test_s1_demo_script_passes(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), str(workspace)],
        cwd=REPO,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "S1 demo passed" in completed.stdout
    assert "mismatch" in completed.stdout
    assert "operation_forbidden" in completed.stdout
    assert "internal_error" in completed.stdout
    assert "chain_hash" in completed.stdout
    assert "decision=rejected" in completed.stdout
    assert "version 2" in completed.stdout
    assert "failed 1" in completed.stdout
    assert "No agent is ranked" in completed.stdout
    assert "Simulated, not stored" in completed.stdout
    assert "Assay did not store this." in completed.stdout
    assert "What this changes for the next code change" in completed.stdout
    assert "Next assignment" in completed.stdout
    assert "record no merge" in completed.stdout
    assert "Command: assay schema export" in completed.stdout
    assert "Command: assay key rotate" in completed.stdout
    assert "Command: assay task cancel" in completed.stdout
    assert (
        "The tester cannot open the scorecards. The code is operation_forbidden."
        in (completed.stdout)
    )
    assert (workspace / ".assay" / "audit.tar").is_file()
    assert (workspace / "edited-audit.tar").is_file()
