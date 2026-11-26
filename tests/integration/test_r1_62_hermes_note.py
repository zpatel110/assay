from pathlib import Path


def test_hermes_note_blocks_r2_pending_access() -> None:
    note = Path(__file__).resolve().parents[2] / "docs" / "r2-hermes-note.md"
    text = note.read_text(encoding="utf-8")
    assert "R2 is blocked pending access." in text
    assert "adapter is not implemented" in text
