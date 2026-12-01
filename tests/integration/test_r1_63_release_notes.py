from pathlib import Path


def test_release_notes_mark_the_contract_unstable() -> None:
    notes = Path(__file__).resolve().parents[2] / "docs" / "assay-release-notes.md"
    text = notes.read_text(encoding="utf-8")
    assert "assay/v0.1" in text
    assert "unstable" in text
    assert "The reference runner was not used." in text
    assert "Not run, needs credentials" in text
    assert "v0.1.0" in text
