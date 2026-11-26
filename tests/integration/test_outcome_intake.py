from __future__ import annotations

import hashlib
import ipaddress
import ssl
import threading
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from assay import (
    DependencyFailure,
    IdempotencyConflict,
    InitializeWorkspaceRequest,
    OperationForbidden,
    RegisterTaskRequest,
    StoreOpenRequest,
    initialize_workspace,
)
from assay.contract.entities import EvidenceItem, WorkerIdentity
from assay.contract.schema import EvidenceSubmission, SubmitOutcomeRequest
from assay.events.models import Event
from assay.facades import Assessor
from assay.store.sqlite import SqliteStateStore, open_sqlite_store

OWNER = "human:owner"


class _Route:
    def __init__(
        self,
        *,
        status: int = 200,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self.body = body
        self.headers = headers or {}


class _Server:
    def __init__(self, cert: Path, key: Path) -> None:
        self.routes: dict[str, _Route] = {}
        self.hits: Counter[str] = Counter()
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                server.hits[self.path] += 1
                route = server.routes.get(self.path, _Route(status=404))
                self.send_response(route.status)
                for name, value in route.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(route.body)))
                self.end_headers()
                try:
                    self.wfile.write(route.body)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    pass

            def log_message(self, format: str, *args: object) -> None:
                del format, args

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str) -> str:
        return f"https://localhost:{self.port}{path}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _certificate(directory: Path) -> tuple[Path, Path, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(pem)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, pem


@pytest.fixture(scope="module")
def tls(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Server]:
    directory = tmp_path_factory.mktemp("outcome-intake-tls")
    cert, key, _ = _certificate(directory)
    previous = ssl._create_default_https_context
    ssl._create_default_https_context = ssl._create_unverified_context
    server = _Server(cert, key)
    try:
        yield server
    finally:
        server.close()
        ssl._create_default_https_context = previous


def _workspace(root: Path) -> Path:
    initialize_workspace(root, InitializeWorkspaceRequest(), actor=OWNER)
    (root / "reports").mkdir(exist_ok=True)
    return root


def _store(root: Path) -> SqliteStateStore:
    return open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=root / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )


def _events(root: Path) -> list[Event]:
    return list(_store(root).events())


def _task_document(server: _Server) -> str:
    return f"""\
task: task-1
task_type: software-change
dod:
  reason: initial registration
  evidence:
    mutable_file:
      source: file:reports/*.json
      state: computed
      mutable: true
    immutable_https:
      source: https://localhost:{server.port}/immutable/*
      state: observed
      mutable: false
    failing_https:
      source: https://localhost:{server.port}/failing/*
      state: observed
      mutable: false
  criteria:
    - id: completed
      check: deterministic
      assert: mutable_file != null
      evidence: [mutable_file]
"""


def _register_task(root: Path, server: _Server) -> None:
    with Assessor(root, actor=OWNER) as assessor:
        assessor.register_task(RegisterTaskRequest(document=_task_document(server)))


def _submit_request(
    *,
    worker_agent_id: str = "worker-1",
    outcome_id: str = "outcome-1",
    mutable_ref: str | None = None,
    immutable_ref: str | None = None,
    failing_ref: str | None = None,
    assess: bool = False,
) -> SubmitOutcomeRequest:
    evidence: list[EvidenceSubmission] = []
    if mutable_ref is not None:
        evidence.append(
            EvidenceSubmission(
                name="mutable_file",
                media_type="application/json",
                ref=mutable_ref,
            )
        )
    if immutable_ref is not None:
        evidence.append(
            EvidenceSubmission(
                name="immutable_https",
                media_type="application/json",
                ref=immutable_ref,
            )
        )
    if failing_ref is not None:
        evidence.append(
            EvidenceSubmission(
                name="failing_https",
                media_type="application/json",
                ref=failing_ref,
            )
        )
    return SubmitOutcomeRequest(
        task_id="task-1",
        outcome_id=outcome_id,
        worker=WorkerIdentity(agent_id=worker_agent_id),
        evidence=tuple(evidence),
        assess=assess,
    )


def _item(outcome: Any, name: str) -> EvidenceItem:
    for evidence in outcome.evidence:
        if evidence.name == name:
            return evidence
    raise AssertionError(f"missing evidence item {name}")


def test_identical_replay_returns_stored_result(tmp_path: Path, tls: _Server) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    mutable = root / "reports" / "result.json"
    mutable.write_text('{"token":"Bearer abcdefghijklmnopqrstuvwxyz0123"}', "utf-8")
    tls.routes["/immutable/one"] = _Route(body=b'{"ok": true}')
    request = _submit_request(
        mutable_ref="reports/result.json",
        immutable_ref=tls.url("/immutable/one"),
    )
    with Assessor(root, actor=OWNER) as assessor:
        first = assessor.submit_outcome(request)
        events_after_first = len(_events(root))
        second = assessor.submit_outcome(request)
    assert first.idempotent is False
    assert second.idempotent is True
    assert second.outcome == first.outcome
    assert len(_events(root)) == events_after_first


def test_assess_only_flip_replays_without_new_event(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    mutable = root / "reports" / "result.json"
    mutable.write_text('{"done": true}', "utf-8")
    tls.routes["/immutable/one"] = _Route(body=b'{"ok": true}')
    request = _submit_request(
        mutable_ref="reports/result.json",
        immutable_ref=tls.url("/immutable/one"),
    )
    with Assessor(root, actor=OWNER) as assessor:
        first = assessor.submit_outcome(request)
        events_after_first = len(_events(root))
        replay = assessor.submit_outcome(request.model_copy(update={"assess": True}))
    assert first.idempotent is False
    assert replay.idempotent is True
    assert replay.outcome == first.outcome
    assert len(_events(root)) == events_after_first


def test_changed_content_under_same_ids_conflicts_without_event(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    mutable = root / "reports" / "result.json"
    mutable.write_text('{"build": 1}', "utf-8")
    replay_request = _submit_request(mutable_ref="reports/result.json")
    tls.routes["/immutable/two"] = _Route(body=b'{"build": 2}')
    conflict_request = _submit_request(
        mutable_ref="reports/result.json",
        immutable_ref=tls.url("/immutable/two"),
    )
    with Assessor(root, actor=OWNER) as assessor:
        first = assessor.submit_outcome(replay_request)
        committed_events = len(_events(root))
        mutable.write_text('{"build": 2}', "utf-8")
        replay = assessor.submit_outcome(replay_request)
        assert replay.idempotent is True
        assert replay.outcome == first.outcome
        with pytest.raises(IdempotencyConflict) as raised:
            assessor.submit_outcome(conflict_request)
    assert raised.value.code == "idempotency_conflict"
    assert len(_events(root)) == committed_events


@pytest.mark.parametrize("worker", ["owner", "human:owner"])
def test_worker_cannot_match_dod_author(
    worker: str, tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    (root / "reports" / "result.json").write_text('{"ok": true}', "utf-8")
    request = _submit_request(
        worker_agent_id=worker,
        mutable_ref="reports/result.json",
    )
    before = len(_events(root))
    with (
        Assessor(root, actor=OWNER) as assessor,
        pytest.raises(OperationForbidden) as raised,
    ):
        assessor.submit_outcome(request)
    assert raised.value.code == "independence_violation"
    assert raised.value.detail.context == {"rule": "worker_is_author"}
    assert len(_events(root)) == before


def test_submit_stores_mutable_snapshot_with_redaction(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    (root / "reports" / "result.json").write_text(
        '{"token":"Bearer abcdefghijklmnopqrstuvwxyz0123","count":2}',
        "utf-8",
    )
    request = _submit_request(mutable_ref="reports/result.json")
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
    mutable = _item(result.outcome, "mutable_file")
    assert mutable.fetch_state == "resolved"
    assert mutable.snapshot == {"token": "[REDACTED]", "count": 2}


def test_submit_reads_declared_https_immutable_payload(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    body = b'{"remote": true}'
    tls.routes["/immutable/one"] = _Route(body=body)
    before_hits = tls.hits["/immutable/one"]
    request = _submit_request(immutable_ref=tls.url("/immutable/one"))
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
    item = _item(result.outcome, "immutable_https")
    assert item.fetch_state == "resolved"
    assert item.snapshot is None
    assert item.sha256 == hashlib.sha256(body).hexdigest()
    assert tls.hits["/immutable/one"] == before_hits + 1


def test_submit_marks_immutable_structured_content_failure(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    document = f"""\
task: task-1
task_type: software-change
dod:
  reason: immutable structured validation
  evidence:
    immutable_https:
      source: https://localhost:{tls.port}/immutable/*
      state: observed
      mutable: false
  criteria:
    - id: immutable-json
      check: deterministic
      assert: immutable_https.ok == true
      evidence: [immutable_https]
"""
    with Assessor(root, actor=OWNER) as assessor:
        assessor.register_task(RegisterTaskRequest(document=document))
    body = b"not-json"
    tls.routes["/immutable/not-json"] = _Route(body=body)
    request = _submit_request(immutable_ref=tls.url("/immutable/not-json"))
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
    item = _item(result.outcome, "immutable_https")
    assert item.fetch_state == "failed"
    assert item.snapshot is None
    assert item.sha256 == hashlib.sha256(body).hexdigest()
    assert item.extract_error is not None
    assert item.extract_error.code == "malformed_json"


def test_submit_persists_content_fault_as_failed_item(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    (root / "reports" / "result.json").write_text('{"big": 9007199254740992}', "utf-8")
    request = _submit_request(mutable_ref="reports/result.json")
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
    item = _item(result.outcome, "mutable_file")
    assert item.fetch_state == "failed"
    assert item.extract_error is not None
    assert item.extract_error.code == "malformed_json"
    assert item.sha256 is not None


def test_declared_https_dependency_failure_writes_no_event_and_no_cache(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    tls.routes["/failing/one"] = _Route(status=503)
    request = _submit_request(failing_ref=tls.url("/failing/one"))
    before = len(_events(root))
    with Assessor(root, actor=OWNER) as assessor:
        with pytest.raises(DependencyFailure) as raised:
            assessor.submit_outcome(request)
        assert not hasattr(assessor, "_shared_fetch")
    assert raised.value.detail.context["cause"] == "source_unavailable"
    assert len(_events(root)) == before


def test_submit_without_assess_does_not_leave_cache_on_facade(
    tmp_path: Path, tls: _Server
) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    (root / "reports" / "result.json").write_text('{"ok": true}', "utf-8")
    request = _submit_request(mutable_ref="reports/result.json", assess=False)
    with Assessor(root, actor=OWNER) as assessor:
        assessor.submit_outcome(request)
        assert not hasattr(assessor, "_shared_fetch")


def test_submit_with_assess_closes_request_scoped_cache(
    tmp_path: Path, tls: _Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    from assay._internal import submission as submission_module

    real_shared_fetch = submission_module.SharedFetch
    real_install_intake = submission_module.install_intake
    tracker = {"constructed": 0, "closed": 0, "install_calls": 0, "loads": 0}

    class SharedFetchSpy(real_shared_fetch):
        def __init__(self) -> None:
            tracker["constructed"] += 1
            super().__init__()

        def get_or_load(self, key: Any, loader: Any) -> Any:
            tracker["loads"] += 1
            return super().get_or_load(key, loader)

        def close(self) -> None:
            tracker["closed"] += 1
            super().close()

    def install_intake_spy(*args: Any, **kwargs: Any) -> None:
        tracker["install_calls"] += 1
        real_install_intake(*args, **kwargs)

    monkeypatch.setattr(submission_module, "SharedFetch", SharedFetchSpy)
    monkeypatch.setattr(submission_module, "install_intake", install_intake_spy)

    root = _workspace(tmp_path)
    _register_task(root, tls)
    (root / "reports" / "result.json").write_text('{"ok": true}', "utf-8")
    request = _submit_request(mutable_ref="reports/result.json", assess=True)
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
        assert tracker["constructed"] == 1
        assert tracker["install_calls"] == 1 or tracker["loads"] >= 1
        assert tracker["closed"] == 1
        assert result.verdict is None
        assert not hasattr(assessor, "_shared_fetch")


def test_missing_sources_persist_as_failed_items(tmp_path: Path, tls: _Server) -> None:
    root = _workspace(tmp_path)
    _register_task(root, tls)
    tls.routes["/immutable/missing"] = _Route(status=404)
    request = _submit_request(
        mutable_ref="reports/missing.json",
        immutable_ref=tls.url("/immutable/missing"),
    )
    before = len(_events(root))
    with Assessor(root, actor=OWNER) as assessor:
        result = assessor.submit_outcome(request)
    assert result.idempotent is False
    mutable_item = _item(result.outcome, "mutable_file")
    immutable_item = _item(result.outcome, "immutable_https")
    for item in (mutable_item, immutable_item):
        assert item.fetch_state == "failed"
        assert item.fetch_error is not None
        assert item.fetch_error.code == "source_missing"
    assert len(_events(root)) == before + 1
