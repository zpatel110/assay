from __future__ import annotations

from pathlib import Path

import pytest

from assay import errors as assay_errors
from assay.audit import export, verify
from assay.errors import UsageError


def test_verify_rejects_malformed_trusted_keys() -> None:
    # Keep both public functions imported in this unit slice.
    assert callable(export)
    with pytest.raises(UsageError):
        verify(Path("bundle.tar"), trusted_keys="@@@")


def test_verify_returns_invalid_report_for_empty_file(tmp_path: Path) -> None:
    empty_bundle = tmp_path / "empty.tar"
    empty_bundle.write_bytes(b"")

    report = verify(bundle=empty_bundle, trusted_keys=None, preceding=None)

    assert report.valid is False
    assert report.integrity is False
    assert report.chain is not None
    assert report.key_timeline is not None
    assert report.signatures is not None


def test_verify_rejects_missing_bundle_path(tmp_path: Path) -> None:
    missing_bundle = tmp_path / "does-not-exist.tar"
    input_error = getattr(assay_errors, "InputError", None)
    expected_exceptions = (
        (UsageError,) if input_error is None else (input_error, UsageError)
    )

    with pytest.raises(expected_exceptions):
        verify(bundle=missing_bundle, trusted_keys=None, preceding=None)
