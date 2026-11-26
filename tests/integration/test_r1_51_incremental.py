from __future__ import annotations

import json
import tarfile
from pathlib import Path

import pytest

from assay.audit import export, verify
from assay.contract.schema import ExportRequest, ExportResult
from assay.errors import ValidationFailed
from tests.integration.test_audit_verify import _build_workspace_with_record_verdict


def _full_export(tmp_path: Path) -> tuple[Path, Path, ExportResult]:
    workspace = _build_workspace_with_record_verdict(tmp_path)
    bundle = tmp_path / "full.tar"
    result = export(
        workspace=workspace,
        request=ExportRequest(destination=str(bundle)),
    )
    return workspace, bundle, result


def _entry(archive: tarfile.TarFile, name: str) -> bytes:
    handle = archive.extractfile(archive.getmember(name))
    assert handle is not None
    data = handle.read()
    assert data.endswith(b"\n") and not data.endswith(b"\n\n")
    data.decode("utf-8")
    return data


def test_incremental_export_keeps_only_later_events(tmp_path: Path) -> None:
    workspace, full, result = _full_export(tmp_path)
    assert verify(bundle=full, trusted_keys=None, preceding=None).valid is True

    since_seq = result.last_seq - 1
    assert since_seq >= 1

    inc = tmp_path / "inc.tar"
    incremental = export(
        workspace=workspace,
        request=ExportRequest(destination=str(inc), since_seq=since_seq),
    )
    assert isinstance(incremental, ExportResult)

    with tarfile.open(inc, "r:") as archive:
        names = archive.getnames()
        assert "prev_head.json" in names
        assert "manifest.json" in names
        assert "events.jsonl" in names
        assert not any(member.isdir() for member in archive.getmembers())

        prev_head = json.loads(_entry(archive, "prev_head.json"))
        manifest = json.loads(_entry(archive, "manifest.json"))
        event_text = _entry(archive, "events.jsonl").decode("utf-8")
        events = [json.loads(line) for line in event_text.splitlines()]

    assert prev_head["seq"] == since_seq
    assert manifest["previous_head"]["seq"] == since_seq
    assert manifest["range"]["start_seq"] == since_seq + 1
    assert events
    assert all(event["seq"] > since_seq for event in events)

    assert verify(bundle=inc, trusted_keys=None, preceding=None).continuity is False
    assert verify(bundle=inc, trusted_keys=None, preceding=full).continuity is False


def test_since_at_head_is_rejected(tmp_path: Path) -> None:
    workspace, _full, result = _full_export(tmp_path)

    with pytest.raises(ValidationFailed):
        export(
            workspace=workspace,
            request=ExportRequest(
                destination=str(tmp_path / "at-head.tar"),
                since_seq=result.last_seq,
            ),
        )
