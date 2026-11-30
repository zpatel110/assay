"""The local S3 experiment walkthrough runs, and the guide keeps the release limits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "s3-demo-guide.md"
SCRIPT = REPO / "demos" / "s3-applied-science" / "run_demo.py"


def test_s3_demo_guide_states_the_release_limits() -> None:
    text = GUIDE.read_text(encoding="utf-8")
    assert "assay/v0.1" in text
    assert "Not run, needs credentials" in text
    assert "internal_error" in text
    assert "chain_hash" in text
    assert "Simulated, not stored" in text
    assert "target is 5" in text
    assert "official result says 2" in text
    assert "lift was 8" in text
    assert SCRIPT.is_file()
    script = SCRIPT.read_text(encoding="utf-8")
    assert "assay.pipeline" not in script
    assert "assay._internal" not in script
    assert "import assay" not in script


def test_s3_demo_script_passes(tmp_path: Path) -> None:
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
    assert "S3 demo passed" in completed.stdout
    assert "mismatch" in completed.stdout
    assert "operation_forbidden" in completed.stdout
    assert "unsupported" in completed.stdout
    assert "internal_error" in completed.stdout
    assert "chain_hash" in completed.stdout
    assert "1 of them is recorded and does not decide" in completed.stdout
    assert "saved the official lift: 2" in completed.stdout
    assert (
        "It is not enforced on this laptop" in completed.stdout
        or "found no Assay file" in completed.stdout
    )
    assert "No agent has a discovery score yet" in completed.stdout
    assert "Simulated, not stored" in completed.stdout
    assert "Assay did not store this." in completed.stdout
    assert "What this changes for the next experiment" in completed.stdout
    assert "discovery score" in completed.stdout
    assert "would not change a score" in completed.stdout
    assert "Command: assay followup ack" in completed.stdout
    assert "Command: assay outcome submit" in completed.stdout
    assert (workspace / ".assay" / "audit.tar").is_file()
    assert (workspace / "edited-audit.tar").is_file()
    assert (workspace.parent / "workspace-agent" / ".assay").exists() is False
