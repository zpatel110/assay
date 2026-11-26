import datetime as dt
import gzip
import hashlib
import io
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import threading
import time
import zipfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from assay import DependencyFailure
from assay.config.models import ConfigLayers, resolve_config
from assay.contract.entities import EvidenceItem, SourceDecl
from assay.contract.primitives import DecimalLexeme
from assay.contract.schema import EvidenceSubmission
from assay.extractors.json_yaml import JsonExtractor, YamlExtractor
from assay.intake.evidence import EvidenceIntake
from assay.resolvers.file import FileResolver
from assay.resolvers.git import GitResolver
from assay.resolvers.github import GhArtifactResolver
from assay.resolvers.https import HttpsResolver
from assay.resolvers.models import EvidencePolicy, EvidenceResolveRequest
from assay.resolvers.normalize import declared_host_keys, normalize_reference

SECRET = "Bearer abcdefghijklmnopqrstuvwxyz0123"
LAST_MODIFIED = "Wed, 21 Oct 2026 07:28:00 GMT"


@dataclass
class _Route:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    delay: float = 0.0


class _Server:
    def __init__(self, cert: Path, key: Path) -> None:
        self.routes: dict[str, _Route] = {}
        self.hits: Counter[str] = Counter()
        self.authorization: list[str | None] = []
        self.requests: list[tuple[str, str | None]] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                server.hits[self.path] += 1
                authorization = self.headers.get("Authorization")
                server.authorization.append(authorization)
                server.requests.append((self.path, authorization))
                route = server.routes.get(self.path, _Route(status=404))
                if route.delay:
                    time.sleep(route.delay)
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


def _certificate(
    directory: Path, names: tuple[str, ...] = ("localhost",)
) -> tuple[Path, Path, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(item) for item in names]
                + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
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
def tls(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[_Server, bytes]]:
    directory = tmp_path_factory.mktemp("tls")
    cert, key, pem = _certificate(directory)
    server = _Server(cert, key)
    yield server, pem
    server.close()


@pytest.fixture
def server(tls: tuple[_Server, bytes]) -> _Server:
    tls[0].routes.clear()
    tls[0].hits.clear()
    tls[0].authorization.clear()
    tls[0].requests.clear()
    return tls[0]


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    (root / "reports").mkdir(parents=True)
    return root.resolve()


def _policy(**leaves: object) -> EvidencePolicy:
    return EvidencePolicy.from_config(
        resolve_config(ConfigLayers(file=dict(leaves))).config  # type: ignore[arg-type]
    )


def _https(
    tls: tuple[_Server, bytes],
    *,
    allow_hosts: tuple[str, ...] = (),
    credentials: dict[str, str] | None = None,
    environ: dict[str, str] | None = None,
) -> HttpsResolver:
    return HttpsResolver(
        allow_hosts=allow_hosts,
        credentials=credentials or {},
        environ=environ or {},
        ssl_context=ssl.create_default_context(cadata=tls[1].decode("ascii")),
    )


def _intake(
    workspace: Path, tls: tuple[_Server, bytes], **https: object
) -> EvidenceIntake:
    return EvidenceIntake(
        workspace_root=workspace,
        resolvers={
            "file": FileResolver(),
            "https": _https(tls, **https),  # type: ignore[arg-type]
            "git": GitResolver(),
        },
        extractors=(JsonExtractor(), YamlExtractor()),
    )


def _submit(
    intake: EvidenceIntake,
    ref: str,
    declaration: SourceDecl | None,
    *,
    media_type: str = "application/json",
    declared_hosts: tuple[str, ...] | None = None,
    policy: EvidencePolicy | None = None,
) -> EvidenceItem:
    hosts = (
        declared_host_keys([declaration] if declaration else [])
        if declared_hosts is None
        else declared_hosts
    )
    result = intake.intake_evidence(
        EvidenceSubmission(name="evidence", media_type=media_type, ref=ref),
        declaration,
        hosts,
        policy or _policy(),
    )
    assert result.refusal is None, result.refusal
    assert result.item is not None
    return result.item


def _refusal(
    intake: EvidenceIntake,
    ref: str,
    declaration: SourceDecl | None,
    *,
    declared_hosts: tuple[str, ...] | None = None,
) -> str:
    hosts = (
        declared_host_keys([declaration] if declaration else [])
        if declared_hosts is None
        else declared_hosts
    )
    result = intake.intake_evidence(
        EvidenceSubmission(name="evidence", media_type="application/json", ref=ref),
        declaration,
        hosts,
        _policy(),
    )
    assert result.item is None and result.refusal is not None
    return result.refusal.code


# --- HTTPS -------------------------------------------------------------------


def test_declared_https_resolves_with_hash_snapshot_and_attested_time(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    body = b'{"amount": 12.50, "count": 3, "auth": "' + SECRET.encode() + b'"}'
    server.routes["/cards/42"] = _Route(
        body=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Last-Modified": LAST_MODIFIED,
        },
    )
    declaration = SourceDecl(
        source=server.url("/cards/*"), state="observed", mutable=True
    )
    item = _submit(_intake(workspace, tls), server.url("/cards/42"), declaration)

    assert (item.fetch_state, item.source_match, item.state) == (
        "resolved",
        "declared",
        "observed",
    )
    assert item.sha256 == hashlib.sha256(body).hexdigest()
    assert item.size == len(body)
    assert item.snapshot == {
        "amount": DecimalLexeme(text="12.50"),
        "count": 3,
        "auth": "[REDACTED]",
    }
    assert item.produced_at == dt.datetime(2026, 10, 21, 7, 28, tzinfo=dt.UTC)
    assert item.produced_at_source == "resolver"
    assert item.source_drift == "not_checked"
    assert SECRET not in item.model_dump_json()


def test_declared_redirect_refuses_intake_and_is_never_followed(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/cards/1"] = _Route(
        status=302, body=b"moved", headers={"Location": server.url("/target")}
    )
    server.routes["/target"] = _Route(body=b"{}")
    declaration = SourceDecl(source=server.url("/cards/*"), state="observed")
    cause = _refusal(_intake(workspace, tls), server.url("/cards/1"), declaration)
    assert cause == "source_redirect"
    assert server.hits["/target"] == 0


def test_undeclared_redirect_is_a_source_mismatch(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/loose"] = _Route(
        status=307, body=b"moved", headers={"Location": server.url("/target")}
    )
    host = f"localhost:{server.port}"
    item = _submit(
        _intake(workspace, tls, allow_hosts=(host,)),
        server.url("/loose"),
        None,
        declared_hosts=(host,),
    )
    assert (item.fetch_state, item.source_match, item.sha256) == (
        "not_fetched",
        "mismatch",
        None,
    )
    assert server.hits["/target"] == 0


def test_mismatched_https_reference_is_not_fetched(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/other/1"] = _Route(body=b"{}")
    declaration = SourceDecl(source=server.url("/cards/*"), state="observed")
    item = _submit(_intake(workspace, tls), server.url("/other/1"), declaration)
    assert (item.fetch_state, item.source_match) == ("not_fetched", "mismatch")
    assert sum(server.hits.values()) == 0


def test_undeclared_loopback_needs_a_declared_host_even_when_allowlisted(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/loose"] = _Route(body=b"{}")
    host = f"localhost:{server.port}"
    item = _submit(
        _intake(workspace, tls, allow_hosts=(host,)),
        server.url("/loose"),
        None,
        declared_hosts=(),
    )
    assert (item.fetch_state, item.source_match) == ("not_fetched", "undeclared")
    assert sum(server.hits.values()) == 0


def test_status_classification(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/s/auth"] = _Route(status=403)
    server.routes["/s/busy"] = _Route(status=503)
    declaration = SourceDecl(source=server.url("/s/*"), state="observed")
    intake = _intake(workspace, tls)

    missing = _submit(intake, server.url("/s/none"), declaration)
    assert missing.fetch_state == "failed"
    assert missing.fetch_error is not None
    assert missing.fetch_error.code == "source_missing"
    assert missing.sha256 is None

    assert _refusal(intake, server.url("/s/auth"), declaration) == "source_auth"
    assert _refusal(intake, server.url("/s/busy"), declaration) == (
        "source_unavailable"
    )


def test_decoded_body_is_capped(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/big/gzip"] = _Route(
        body=gzip.compress(b"0" * 4096), headers={"Content-Encoding": "gzip"}
    )
    server.routes["/big/plain"] = _Route(body=b"0" * 4096)
    declaration = SourceDecl(source=server.url("/big/*"), state="observed")
    policy = _policy(**{"evidence.max_extract_bytes": 1024})
    for path in ("/big/gzip", "/big/plain"):
        item = _submit(
            _intake(workspace, tls), server.url(path), declaration, policy=policy
        )
        assert item.fetch_state == "failed"
        assert item.fetch_error is not None
        assert item.fetch_error.code == "evidence_too_large"
        assert item.sha256 is None


def test_gzip_body_is_hashed_after_decoding(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    raw = b'{"ok": true}'
    server.routes["/z/1"] = _Route(
        body=gzip.compress(raw), headers={"Content-Encoding": "gzip"}
    )
    declaration = SourceDecl(source=server.url("/z/*"), state="observed")
    item = _submit(_intake(workspace, tls), server.url("/z/1"), declaration)
    assert item.sha256 == hashlib.sha256(raw).hexdigest()
    assert item.snapshot == {"ok": True}


def test_resolver_deadline_expiry_is_source_timeout(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/slow"] = _Route(body=b"{}", delay=1.0)
    url = server.url("/slow")
    request = EvidenceResolveRequest(
        ref=normalize_reference(url, workspace),
        source=SourceDecl(source=url, state="observed"),
        declared_hosts=(f"localhost:{server.port}",),
        workspace_root=workspace,
        max_bytes=1024,
        timeout_ms=200,
        workspace_mode="persistent",
    )
    with pytest.raises(DependencyFailure) as raised:
        _https(tls).resolve(request)
    assert raised.value.detail.context["cause"] == "source_timeout"
    assert raised.value.detail.retryable is True


def test_credentials_go_only_to_their_exact_host_key(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/c/1"] = _Route(body=b"{}")
    declaration = SourceDecl(source=server.url("/c/*"), state="observed")
    host = f"localhost:{server.port}"
    _submit(
        _intake(
            workspace,
            tls,
            credentials={host: "ASSAY_TEST_TOKEN"},
            environ={"ASSAY_TEST_TOKEN": "tok-123"},
        ),
        server.url("/c/1"),
        declaration,
    )
    _submit(
        _intake(
            workspace,
            tls,
            credentials={"localhost": "ASSAY_TEST_TOKEN"},
            environ={"ASSAY_TEST_TOKEN": "tok-123"},
        ),
        server.url("/c/1"),
        declaration,
    )
    assert server.authorization == ["Bearer tok-123", None]


def test_mutable_https_snapshot_is_preserved_and_drift_is_recorded(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    server.routes["/m/1"] = _Route(body=b'{"v": 1}')
    declaration = SourceDecl(source=server.url("/m/*"), state="observed")
    hosts = declared_host_keys([declaration])
    intake = _intake(workspace, tls)
    policy = _policy()
    item = _submit(intake, server.url("/m/1"), declaration)
    assert item.mutable is True
    assert item.snapshot == {"v": 1}

    assert intake.check_drift(item, declaration, hosts, policy) == "false"

    server.routes["/m/1"] = _Route(body=b'{"v": 2}')
    assert intake.check_drift(item, declaration, hosts, policy) == "true"
    assert item.snapshot == {"v": 1}

    server.routes["/m/1"] = _Route(
        status=302, headers={"Location": server.url("/elsewhere")}
    )
    assert intake.check_drift(item, declaration, hosts, policy) == "unknown"
    server.routes["/m/1"] = _Route(status=500)
    assert intake.check_drift(item, declaration, hosts, policy) == "unknown"
    server.routes["/m/1"] = _Route(body=b"x" * 64)
    small = _policy(**{"evidence.max_extract_bytes": 16})
    assert intake.check_drift(item, declaration, hosts, small) == "unknown"
    assert server.hits["/elsewhere"] == 0


def test_mutable_parse_failure_keeps_full_metadata(
    server: _Server, tls: tuple[_Server, bytes], workspace: Path
) -> None:
    body = b'{"big": 9007199254740992}'
    server.routes["/p/1"] = _Route(body=body)
    declaration = SourceDecl(source=server.url("/p/*"), state="observed")
    intake = _intake(workspace, tls)
    item = _submit(intake, server.url("/p/1"), declaration)
    assert item.fetch_state == "failed"
    assert item.extract_error is not None
    assert item.extract_error.code == "malformed_json"
    assert item.extract_error.message == "Evidence is not valid JSON."
    assert (item.sha256, item.size) == (hashlib.sha256(body).hexdigest(), len(body))
    assert item.producer is not None
    hosts = declared_host_keys([declaration])
    assert intake.check_drift(item, declaration, hosts, _policy()) == "not_checked"


# --- file --------------------------------------------------------------------


def test_declared_file_resolves(tls: tuple[_Server, bytes], workspace: Path) -> None:
    content = b'{"passed": 10}'
    (workspace / "reports" / "a.json").write_bytes(content)
    declaration = SourceDecl(source="file:reports/*.json", state="computed")
    intake = _intake(workspace, tls)
    for ref in (
        "reports/a.json",
        str(workspace / "reports" / "a.json"),
        f"file://{workspace}/reports/a.json",
    ):
        item = _submit(intake, ref, declaration)
        assert (item.fetch_state, item.source_match, item.mutable) == (
            "resolved",
            "declared",
            False,
        )
        assert item.sha256 == hashlib.sha256(content).hexdigest()
        assert item.snapshot is None


def test_file_traversal_and_hosts_fail_containment(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    outside = workspace.parent / "secret.json"
    outside.write_bytes(b'{"secret": true}')
    declaration = SourceDecl(source="file:**/*.json", state="computed")
    intake = _intake(workspace, tls)
    for ref in (
        "../secret.json",
        "reports/../../secret.json",
        str(outside),
        f"file://{outside}",
        f"file://localhost{workspace}/reports/a.json",
    ):
        item = _submit(intake, ref, declaration)
        assert (item.fetch_state, item.source_match, item.sha256) == (
            "not_fetched",
            "mismatch",
            None,
        ), ref


def test_symlink_escape_and_pattern_escape_fail_containment(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    outside = workspace.parent / "secret.json"
    outside.write_bytes(b'{"secret": true}')
    (workspace / "private").mkdir()
    (workspace / "private" / "key.json").write_bytes(b'{"key": 1}')
    os.symlink(outside, workspace / "reports" / "escape.json")
    os.symlink(
        workspace / "private" / "key.json", workspace / "reports" / "inside.json"
    )
    declaration = SourceDecl(source="file:reports/*.json", state="computed")
    intake = _intake(workspace, tls)
    for ref in ("reports/escape.json", "reports/inside.json"):
        item = _submit(intake, ref, declaration)
        assert (item.fetch_state, item.source_match) == ("not_fetched", "mismatch")


def test_missing_file_is_first_fetch_source_missing(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    declaration = SourceDecl(source="file:reports/*.json", state="computed")
    item = _submit(_intake(workspace, tls), "reports/none.json", declaration)
    assert item.fetch_state == "failed"
    assert item.fetch_error is not None
    assert item.fetch_error.code == "source_missing"


def test_mismatched_file_is_not_opened(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    (workspace / "other.json").write_bytes(b"{}")
    declaration = SourceDecl(source="file:reports/*.json", state="computed")
    item = _submit(_intake(workspace, tls), "other.json", declaration)
    assert (item.fetch_state, item.source_match) == ("not_fetched", "mismatch")


def test_mutable_yaml_file_snapshot_and_drift(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    path = workspace / "reports" / "metrics.yaml"
    path.write_bytes(b"accuracy: 0.931\nruns: 5\n")
    declaration = SourceDecl(
        source="file:reports/*.yaml", state="computed", mutable=True
    )
    intake = _intake(workspace, tls)
    policy = _policy()
    item = _submit(
        intake, "reports/metrics.yaml", declaration, media_type="application/yaml"
    )
    assert item.snapshot == {"accuracy": DecimalLexeme(text="0.931"), "runs": 5}
    assert intake.check_drift(item, declaration, (), policy) == "false"

    path.write_bytes(b"accuracy: 0.5\nruns: 6\n")
    assert intake.check_drift(item, declaration, (), policy) == "true"
    assert item.snapshot == {"accuracy": DecimalLexeme(text="0.931"), "runs": 5}

    path.unlink()
    assert intake.check_drift(item, declaration, (), policy) == "unknown"


def _commit(workspace: Path, body: bytes) -> str:
    (workspace / "reports" / "a.json").write_bytes(body)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Ada",
        "GIT_AUTHOR_EMAIL": "ada@example.com",
        "GIT_COMMITTER_NAME": "Ada",
        "GIT_COMMITTER_EMAIL": "ada@example.com",
        "GIT_AUTHOR_DATE": "1600000000 +0000",
        "GIT_COMMITTER_DATE": "1700000000 -0700",
    }
    subprocess.run(["git", "init", "--quiet"], cwd=workspace, check=True, env=env)
    subprocess.run(["git", "add", "reports/a.json"], cwd=workspace, check=True, env=env)
    subprocess.run(
        ["git", "commit", "--quiet", "-m", "add"], cwd=workspace, check=True, env=env
    )
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=workspace, text=True, env=env
    ).strip()


def test_git_blob_records_the_committer_instant(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    body = b'{"n": 1}'
    object_id = _commit(workspace, body)
    declaration = SourceDecl(source=f"git:{object_id}:reports/*.json", state="computed")
    item = _submit(
        _intake(workspace, tls), f"git:{object_id}:reports/a.json", declaration
    )
    assert item.fetch_state == "resolved"
    assert item.sha256 == hashlib.sha256(body).hexdigest()
    assert item.producer is not None
    assert (item.producer.kind, item.producer.id) == ("git", object_id)
    assert item.produced_at_source == "resolver"
    assert item.produced_at == dt.datetime.fromtimestamp(1_700_000_000, dt.UTC)


def test_missing_git_path_is_source_missing(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    object_id = _commit(workspace, b"{}")
    (workspace / "reports" / "worktree.json").write_bytes(b"{}")
    declaration = SourceDecl(source=f"git:{object_id}:reports/*.json", state="computed")
    for ref in (
        f"git:{object_id}:reports/missing.json",
        f"git:{object_id}:reports/worktree.json",
    ):
        item = _submit(_intake(workspace, tls), ref, declaration)
        assert item.fetch_state == "failed", ref
        assert item.fetch_error is not None
        assert item.fetch_error.code == "source_missing"


def test_a_tree_object_cannot_attest_committer_time(
    tls: tuple[_Server, bytes], workspace: Path
) -> None:
    object_id = _commit(workspace, b"{}")
    tree = subprocess.check_output(
        ["git", "rev-parse", f"{object_id}^{{tree}}"], cwd=workspace, text=True
    ).strip()
    declaration = SourceDecl(source=f"git:{tree}:reports/*.json", state="computed")
    assert (
        _refusal(_intake(workspace, tls), f"git:{tree}:reports/a.json", declaration)
        == "source_unavailable"
    )
    tree_line = f"tree {tree}\n"
    author = "author Ada <ada@example.com> 1600000000 +0000\n"
    for committer in (
        "committer Ada <ada@example.com> not-a-time\n",
        (
            "committer Ada <ada@example.com> 1700000000 +0000\n"
            "committer Ada <ada@example.com> 1800000000 +0000\n"
        ),
    ):
        stored = (
            subprocess.check_output(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
                input=(tree_line + author + committer + "\n").encode(),
                cwd=workspace,
            )
            .decode()
            .strip()
        )
        forged = SourceDecl(source=f"git:{stored}:reports/*.json", state="computed")
        assert (
            _refusal(_intake(workspace, tls), f"git:{stored}:reports/a.json", forged)
            == "source_unavailable"
        )


# --- GitHub artifact ---------------------------------------------------------

_SHA = "ab" * 20
_GITHUB_TOKEN = "github-token-value"


def _json_route(body: object, status: int = 200) -> _Route:
    return _Route(status=status, body=json.dumps(body).encode())


def _zip_bytes(
    entries: dict[str, bytes],
    mode: int | None = None,
    extra: bytes | None = None,
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as package:
        for name, body in entries.items():
            info = zipfile.ZipInfo(filename=name)
            if mode is not None:
                info.external_attr = mode << 16
            if extra is not None:
                info.extra = extra
            package.writestr(info, body)
    return buffer.getvalue()


def _github_routes(
    archive: bytes,
    *,
    event: str = "push",
    path: str = "acme/app/.github/workflows/ci.yml@refs/heads/main",
    head: str = _SHA,
    expired: bool = False,
    rulesets: object | None = None,
    redirect: bool = True,
    zip_status: int = 200,
) -> dict[str, _Route]:
    routes = {
        "/repos/acme/app/actions/runs/42/artifacts": _json_route(
            {
                "artifacts": [
                    {
                        "id": 7,
                        "name": "evidence",
                        "created_at": "2026-01-02T03:04:05Z",
                        "expired": expired,
                        "download_url": "https://evil.example/steal",
                    }
                ]
            }
        ),
        "/repos/acme/app/actions/runs/42": _json_route(
            {
                "head_sha": head,
                "path": path,
                "event": event,
                "head_branch": "not-the-pin",
                "repository": {"id": 9, "full_name": "acme/app"},
                "referenced_workflows": [
                    {"path": ".github/workflows/other.yml", "ref": "refs/heads/other"}
                ],
            }
        ),
        "/repos/acme/app/rulesets?includes_parents=true&per_page=100&page=1": _json_route(
            [{"id": 3}] if rulesets is None else rulesets
        ),
        "/repos/acme/app/rulesets/3": _json_route(
            {
                "enforcement": "active",
                "rules": [
                    {
                        "type": "workflows",
                        "parameters": {
                            "workflows": [
                                {
                                    "path": ".github/workflows/ci.yml",
                                    "repository_id": 9,
                                    "ref": "refs/heads/main",
                                }
                            ]
                        },
                    }
                ],
            }
        ),
        "/repos/acme/app/branches/main": _json_route({"protected": True}),
    }
    location = "https://api.github.com/objects/evidence.zip"
    if redirect:
        routes["/repos/acme/app/actions/artifacts/7/zip"] = _Route(
            status=302,
            headers={"Location": location},
            body=b"redirect-body",
        )
        routes["/objects/evidence.zip"] = _Route(status=zip_status, body=archive)
    else:
        routes["/repos/acme/app/actions/artifacts/7/zip"] = _Route(
            status=zip_status, body=archive
        )
    return routes


def _github(
    workspace: Path, routes: dict[str, _Route]
) -> tuple[_Server, EvidenceIntake]:
    directory = workspace.parent / "github-cert"
    directory.mkdir(exist_ok=True)
    cert, key, pem = _certificate(directory, ("api.github.com",))
    server = _Server(cert, key)
    server.routes.update(routes)

    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        del address
        return socket.create_connection(("127.0.0.1", server.port), timeout)

    transport = HttpsResolver(
        credentials={"api.github.com": "ASSAY_GITHUB_TOKEN"},
        environ={"ASSAY_GITHUB_TOKEN": _GITHUB_TOKEN},
        ssl_context=ssl.create_default_context(cadata=pem.decode()),
        resolve_addresses=lambda host, port: ["127.0.0.1"],
        connect=connect,
    )
    return server, EvidenceIntake(
        workspace_root=workspace,
        resolvers={"gh-artifact": GhArtifactResolver(transport)},
        extractors=(JsonExtractor(),),
    )


def _ephemeral() -> EvidencePolicy:
    return _policy(
        **{
            "workspace.mode": "ephemeral",
            "dod.trusted_ref": "refs/heads/main",
            "signing.backend": "ci-secret",
        }
    )


def _declaration(workflow: str, state: str = "computed") -> SourceDecl:
    return SourceDecl(
        source="gh-artifact:acme/app:42:*", state=state, workflow=workflow
    )


def test_pinned_required_workflow_artifact_keeps_computed(workspace: Path) -> None:
    evidence = b'{"ok": true}'
    server, intake = _github(
        workspace, _github_routes(_zip_bytes({"report.json": evidence}))
    )
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
        )
    finally:
        requests = list(server.requests)
        server.close()
    assert item.fetch_state == "resolved"
    assert item.state == "computed"
    assert item.producer_unpinned is False
    assert item.sha256 == hashlib.sha256(evidence).hexdigest()
    assert item.size == len(evidence)
    assert item.producer is not None
    assert item.producer.kind == "github-actions"
    assert item.producer.ruleset_sourced is True
    assert item.producer.workflow_sha == _SHA
    assert item.producer.run_id == "42"
    assert (
        item.producer.workflow_ref
        == "acme/app/.github/workflows/ci.yml@refs/heads/main"
    )
    assert item.produced_at == dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    assert item.produced_at_source == "resolver"
    authorization = dict(requests)
    assert authorization["/repos/acme/app/actions/runs/42"] == f"Bearer {_GITHUB_TOKEN}"
    assert (
        authorization["/repos/acme/app/actions/artifacts/7/zip"]
        == f"Bearer {_GITHUB_TOKEN}"
    )
    assert authorization["/objects/evidence.zip"] is None
    assert "https://evil.example/steal" not in {path for path, _header in requests}


def test_unpinned_pull_request_artifact_is_capped_in_ephemeral_mode(
    workspace: Path,
) -> None:
    path = "acme/app/.github/workflows/pr.yml@refs/pull/3/merge"
    server, intake = _github(
        workspace,
        _github_routes(
            _zip_bytes({"only.txt": b"pr"}),
            event="pull_request",
            path=path,
            rulesets=[],
        ),
    )
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/pr.yml@refs/pull/3/merge", "observed"),
            declared_hosts=("api.github.com",),
            policy=_ephemeral(),
        )
        assert item.state == "modeled"
        assert item.producer_unpinned is True
        assert item.producer is not None
        assert item.producer.ruleset_sourced is False
        assert item.fetch_state == "resolved"
    finally:
        server.close()


def test_pin_miss_does_not_download_the_artifact(workspace: Path) -> None:
    server, intake = _github(workspace, _github_routes(_zip_bytes({"a": b"x"})))
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/other.yml@refs/heads/other"),
            declared_hosts=("api.github.com",),
        )
        assert item.fetch_state == "not_fetched"
        assert item.source_match == "mismatch"
        assert item.sha256 is None
        assert server.hits["/repos/acme/app/actions/artifacts/7/zip"] == 0
        assert server.hits["/objects/evidence.zip"] == 0
    finally:
        server.close()


def test_non_object_head_sha_makes_no_byte_request(workspace: Path) -> None:
    server, intake = _github(
        workspace, _github_routes(_zip_bytes({"a": b"x"}), head="not-a-sha")
    )
    try:
        result = intake.intake_evidence(
            EvidenceSubmission(
                name="evidence",
                media_type="application/json",
                ref="gh-artifact:acme/app:42:evidence",
            ),
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            ("api.github.com",),
            _policy(),
        )
        assert result.item is None
        assert result.refusal is not None
        assert result.refusal.code == "source_unavailable"
        assert server.hits["/repos/acme/app/actions/artifacts/7/zip"] == 0
    finally:
        server.close()


def test_expired_artifact_is_source_missing(workspace: Path) -> None:
    server, intake = _github(
        workspace, _github_routes(_zip_bytes({"a": b"x"}), expired=True)
    )
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
        )
        assert item.fetch_state == "failed"
        assert item.fetch_error is not None
        assert item.fetch_error.code == "source_missing"
        assert server.hits["/repos/acme/app/actions/runs/42"] == 0
    finally:
        server.close()


def test_malformed_archive_records_no_hash(workspace: Path) -> None:
    server, intake = _github(workspace, _github_routes(b"not a zip"))
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
        )
        assert item.fetch_state == "failed"
        assert item.fetch_error is not None
        assert item.fetch_error.code == "malformed_archive"
        assert item.sha256 is None
        assert item.size is None
    finally:
        server.close()


def test_a_second_download_redirect_is_not_followed(workspace: Path) -> None:
    routes = _github_routes(_zip_bytes({"a": b"x"}))
    routes["/objects/evidence.zip"] = _Route(
        status=302,
        headers={"Location": "https://api.github.com/objects/again"},
        body=b"second",
    )
    server, intake = _github(workspace, routes)
    try:
        result = intake.intake_evidence(
            EvidenceSubmission(
                name="evidence",
                media_type="application/octet-stream",
                ref="gh-artifact:acme/app:42:evidence",
            ),
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            ("api.github.com",),
            _policy(),
        )
        assert result.item is None
        assert result.refusal is not None
        assert result.refusal.code == "source_redirect"
        assert server.hits["/objects/again"] == 0
    finally:
        server.close()


def test_named_entry_is_the_evidence_and_a_symlink_is_rejected(workspace: Path) -> None:
    evidence = b"selected"
    server, intake = _github(
        workspace,
        _github_routes(_zip_bytes({"notes.txt": b"other", "evidence": evidence})),
    )
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@" + _SHA),
            declared_hosts=("api.github.com",),
        )
        assert item.sha256 == hashlib.sha256(evidence).hexdigest()
    finally:
        server.close()
    rejected, rejected_intake = _github(
        workspace,
        _github_routes(_zip_bytes({"evidence": b"link"}, mode=0o120777)),
    )
    try:
        item = _submit(
            rejected_intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@main"),
            declared_hosts=("api.github.com",),
        )
        assert item.fetch_error is not None
        assert item.fetch_error.code == "malformed_archive"
    finally:
        rejected.close()
    escaped, escaped_intake = _github(
        workspace,
        _github_routes(_zip_bytes({"../secret": b"no"})),
    )
    try:
        item = _submit(
            escaped_intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
        )
        assert item.fetch_error is not None
        assert item.fetch_error.code == "malformed_archive"
    finally:
        escaped.close()


def test_protected_branch_workflow_run_is_ruleset_sourced(workspace: Path) -> None:
    server, intake = _github(
        workspace,
        _github_routes(
            _zip_bytes({"report.json": b"{}"}),
            event="workflow_run",
            rulesets=[],
        ),
    )
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
            policy=_ephemeral(),
        )
        assert item.producer is not None
        assert item.producer.ruleset_sourced is True
        assert item.state == "computed"
        assert item.producer_unpinned is False
    finally:
        server.close()


def test_ruleset_failure_is_not_a_fault(workspace: Path) -> None:
    routes = _github_routes(_zip_bytes({"report.json": b"{}"}), event="push")
    routes["/repos/acme/app/rulesets?includes_parents=true&per_page=100&page=1"] = (
        _Route(status=500, body=b"nope")
    )
    server, intake = _github(workspace, routes)
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
            policy=_ephemeral(),
        )
        assert item.fetch_state == "resolved"
        assert item.producer is not None
        assert item.producer.ruleset_sourced is False
        assert item.state == "modeled"
        assert item.producer_unpinned is True
    finally:
        server.close()


def test_a_ruleset_sha_does_not_make_the_workflow_required(workspace: Path) -> None:
    routes = _github_routes(_zip_bytes({"report.json": b"{}"}))
    routes["/repos/acme/app/rulesets/3"] = _json_route(
        {
            "enforcement": "active",
            "rules": [
                {
                    "type": "workflows",
                    "parameters": {
                        "workflows": [
                            {
                                "path": ".github/workflows/ci.yml",
                                "repository_id": 9,
                                "ref": _SHA,
                            }
                        ]
                    },
                }
            ],
        }
    )
    server, intake = _github(workspace, routes)
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
            policy=_ephemeral(),
        )
        assert item.producer is not None
        assert item.producer.ruleset_sourced is False
        assert item.state == "modeled"
    finally:
        server.close()


def test_undeclared_computed_state_is_not_capped(workspace: Path) -> None:
    server, intake = _github(
        workspace,
        _github_routes(
            _zip_bytes({"report.json": b"{}"}),
            event="pull_request",
            path="acme/app/.github/workflows/pr.yml@refs/pull/3/merge",
            rulesets=[],
        ),
    )
    try:
        result = intake.intake_evidence(
            EvidenceSubmission(
                name="evidence",
                media_type="application/json",
                ref="gh-artifact:acme/app:42:evidence",
                state="computed",
            ),
            None,
            ("api.github.com",),
            _ephemeral(),
        )
        assert result.refusal is None
        assert result.item is not None
        assert result.item.state == "computed"
        assert result.item.producer_unpinned is True
        assert result.item.producer is not None
        assert result.item.producer.ruleset_sourced is False
    finally:
        server.close()


def test_undeclared_private_download_redirect_refuses_intake(workspace: Path) -> None:
    routes = _github_routes(_zip_bytes({"report.json": b"{}"}))
    routes["/repos/acme/app/actions/artifacts/7/zip"] = _Route(
        status=302,
        headers={"Location": "https://127.0.0.1/objects/evidence.zip"},
        body=b"redirect-body",
    )
    server, intake = _github(workspace, routes)
    try:
        result = intake.intake_evidence(
            EvidenceSubmission(
                name="evidence",
                media_type="application/json",
                ref="gh-artifact:acme/app:42:evidence",
            ),
            None,
            ("api.github.com",),
            _policy(),
        )
        assert result.item is None
        assert result.refusal is not None
        assert result.refusal.code == "source_private_address"
        assert server.hits["/objects/evidence.zip"] == 0
    finally:
        server.close()


def test_download_location_fragment_is_not_sent(workspace: Path) -> None:
    evidence = b'{"ok": true}'
    routes = _github_routes(_zip_bytes({"report.json": evidence}))
    routes["/repos/acme/app/actions/artifacts/7/zip"] = _Route(
        status=302,
        headers={"Location": "https://api.github.com/objects/evidence.zip#frag"},
        body=b"redirect-body",
    )
    server, intake = _github(workspace, routes)
    try:
        item = _submit(
            intake,
            "gh-artifact:acme/app:42:evidence",
            _declaration(".github/workflows/ci.yml@refs/heads/main"),
            declared_hosts=("api.github.com",),
        )
        assert item.sha256 == hashlib.sha256(evidence).hexdigest()
        assert server.hits["/objects/evidence.zip"] == 1
        assert server.hits["/objects/evidence.zip#frag"] == 0
    finally:
        server.close()


def test_directory_mode_and_extra_field_links_are_rejected(workspace: Path) -> None:
    asi = b"\x00\x00\x00\x00" + (0o120777).to_bytes(2, "little") + (b"\x00" * 8)
    link = (0x756E).to_bytes(2, "little") + len(asi).to_bytes(2, "little") + asi
    hard = b"\x00" * 13
    hard_extra = (0x000D).to_bytes(2, "little") + len(hard).to_bytes(2, "little") + hard
    cases = (
        _zip_bytes({"evidence": b"dir"}, mode=0o040755),
        _zip_bytes({"evidence": b"link"}, extra=link),
        _zip_bytes({"evidence": b"hard"}, extra=hard_extra),
    )
    for archive in cases:
        server, intake = _github(workspace, _github_routes(archive))
        try:
            item = _submit(
                intake,
                "gh-artifact:acme/app:42:evidence",
                _declaration(".github/workflows/ci.yml@refs/heads/main"),
                declared_hosts=("api.github.com",),
            )
            assert item.fetch_error is not None
            assert item.fetch_error.code == "malformed_archive"
        finally:
            server.close()
