from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import ssl
import threading
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from assay import DependencyFailure, ValidationFailed
from assay.contract.entities import ContextBinding
from assay.resolvers.context import (
    ContextRequest,
    ContextResult,
    HttpsContextResolver,
    caller,
    https,
    resolve_ordered_context,
    static,
)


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
        self.requests: list[str] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                server.hits[self.path] += 1
                server.requests.append(self.path)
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

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _certificate(directory: Path) -> tuple[Path, Path]:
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
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.fixture(scope="module")
def tls(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Server]:
    directory = tmp_path_factory.mktemp("context-resolution-tls")
    cert, key = _certificate(directory)
    previous = ssl._create_default_https_context
    ssl._create_default_https_context = ssl._create_unverified_context
    server = _Server(cert, key)
    try:
        yield server
    finally:
        server.close()
        ssl._create_default_https_context = previous


def _sha256_jcs(value: Any) -> str:
    canonical = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _request(
    *,
    name: str,
    binding: ContextBinding,
    extracted: Mapping[str, Any] | None = None,
    resolved_context: Mapping[str, Any] | None = None,
    static_values: Mapping[str, Any] | None = None,
    timeout_ms: int = 5_000,
) -> ContextRequest:
    return ContextRequest(
        name=name,
        binding=binding,
        timeout_ms=timeout_ms,
        extracted=dict(extracted or {}),
        resolved_context=dict(resolved_context or {}),
        static_values=dict(static_values or {}),
    )


def _resolver(candidate: Any) -> Any:
    if hasattr(candidate, "resolve") and hasattr(candidate, "name"):
        return candidate
    if callable(candidate):
        resolved = candidate()
        if hasattr(resolved, "resolve") and hasattr(resolved, "name"):
            return resolved
    raise AssertionError(f"unexpected context resolver shape: {candidate!r}")


def _call_resolve_ordered_context(
    *,
    order: Sequence[str],
    bindings: Mapping[str, ContextBinding],
    extracted: Mapping[str, Any],
    caller_values: Mapping[str, Any],
    prior_context: Mapping[str, Any],
) -> Any:
    resolver_registry = {
        _resolver(static).name: _resolver(static),
        _resolver(caller).name: _resolver(caller),
        _resolver(https).name: _resolver(https),
    }
    options: dict[str, Any] = {
        "order": tuple(order),
        "context_order": tuple(order),
        "stage_order": tuple(order),
        "bindings": dict(bindings),
        "context_bindings": dict(bindings),
        "binding_map": dict(bindings),
        "extracted": dict(extracted),
        "extracted_evidence": dict(extracted),
        "evidence": dict(extracted),
        "caller_values": dict(caller_values),
        "caller_context": dict(caller_values),
        "static_values": dict(caller_values),
        "prior_context": dict(prior_context),
        "resolved_context": dict(prior_context),
        "existing_context": dict(prior_context),
        "context": dict(prior_context),
        "resolvers": resolver_registry,
        "resolver_registry": resolver_registry,
        "context_resolvers": resolver_registry,
    }
    signature = inspect.signature(resolve_ordered_context)
    kwargs: dict[str, Any] = {}
    for param in signature.parameters.values():
        if (
            param.kind
            in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
            and param.name in options
        ):
            kwargs[param.name] = options[param.name]
    return resolve_ordered_context(**kwargs)


def _as_value_map(resolved: Any) -> dict[str, Any]:
    if isinstance(resolved, Mapping):
        mapped: dict[str, Any] = {}
        for key, value in resolved.items():
            if isinstance(value, ContextResult) or hasattr(value, "value"):
                mapped[str(key)] = value.value
            else:
                mapped[str(key)] = value
        return mapped
    if isinstance(resolved, Sequence) and not isinstance(resolved, (str, bytes)):
        mapped = {}
        for item in resolved:
            if hasattr(item, "name") and hasattr(item, "value"):
                mapped[str(item.name)] = item.value
                continue
            if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str):
                name, value = item
                mapped[name] = getattr(value, "value", value)
        if mapped:
            return mapped
    if hasattr(resolved, "context_values"):
        return _as_value_map(resolved.context_values)
    raise AssertionError(f"could not infer context value map from {type(resolved)!r}")


@pytest.mark.parametrize(
    "template",
    (
        "{evidence.scheme}://localhost:{port}/ctx",
        "https://{evidence.user}@localhost:{port}/ctx",
        "https://{evidence.host}:{port}/ctx",
        "https://localhost:{evidence.port}/ctx",
    ),
)
def test_https_rejects_placeholders_in_authority_without_network_call(
    tls: _Server,
    template: str,
) -> None:
    rendered = template.replace("{port}", str(tls.port))
    request = _request(
        name="ctx",
        binding=ContextBinding(resolver="https", url=rendered),
        extracted={
            "scheme": "https",
            "user": "caller",
            "host": "localhost",
            "port": tls.port,
        },
    )
    before_hits = sum(tls.hits.values())
    resolver = _resolver(https)
    with pytest.raises(ValidationFailed) as raised:
        resolver.resolve(request)
    assert raised.value.code == "validation_failed"
    assert sum(tls.hits.values()) == before_hits


def test_https_interpolation_keeps_host_and_encodes_dot_segment(
    tls: _Server,
) -> None:
    expected_path = "/ctx/%2E%2E?q=a%26b%3D1"
    selected = {"ok": True, "size": 2}
    tls.routes[expected_path] = _Route(
        body=json.dumps({"payload": selected}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    request = _request(
        name="ctx",
        binding=ContextBinding(
            resolver="https",
            url=f"https://localhost:{tls.port}/ctx/{{evidence.segment}}?q={{evidence.query}}",
            select="payload",
        ),
        extracted={"segment": "..", "query": "a&b=1"},
    )
    resolver = _resolver(https)
    result = resolver.resolve(request)
    source = urlsplit(result.effective_source)
    assert source.hostname == "localhost"
    assert source.port == tls.port
    assert tls.hits[expected_path] >= 1
    assert result.value == selected
    assert result.response_sha256 == _sha256_jcs(selected)


def test_https_template_port_zero_uses_zero_for_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_ports: list[int] = []

    def _record_connect(address: tuple[str, int], timeout: float) -> Any:
        del timeout
        recorded_ports.append(address[1])
        raise OSError("forced-connect-failure")

    monkeypatch.setattr("assay.resolvers.context._system_connect", _record_connect)
    resolver = HttpsContextResolver(
        resolve_addresses=lambda host, port: ("93.184.216.34",),
    )
    request = _request(
        name="ctx",
        binding=ContextBinding(resolver="https", url="https://example.com:0/ctx"),
    )
    with pytest.raises(DependencyFailure):
        resolver.resolve(request)
    assert recorded_ports
    assert recorded_ports[0] == 0


def test_stage_b_receives_stage_a_evidence_and_prior_context(
    tls: _Server,
) -> None:
    tls.routes["/stage-a/us-west"] = _Route(
        body=b'{"context":{"id":"acct-1","region":"us-west"}}',
        headers={"Content-Type": "application/json"},
    )
    tls.routes["/stage-b/acct-1?region=us-west&acct=acct-1"] = _Route(
        body=b'{"payload":{"limit":7,"window":"24h"}}',
        headers={"Content-Type": "application/json"},
    )
    stage_a_bindings = {
        "region": ContextBinding(resolver="caller", value="region"),
        "account": ContextBinding(
            resolver="https",
            url=f"https://localhost:{tls.port}/stage-a/{{context.region}}",
            select="context",
        ),
    }
    stage_a = _call_resolve_ordered_context(
        order=("region", "account"),
        bindings=stage_a_bindings,
        extracted={"account_id": "acct-1"},
        caller_values={"region": "us-west"},
        prior_context={},
    )
    stage_a_values = _as_value_map(stage_a)
    assert stage_a_values["region"] == "us-west"
    assert stage_a_values["account"]["id"] == "acct-1"

    stage_b_bindings = {
        "quota": ContextBinding(
            resolver="https",
            url=(
                f"https://localhost:{tls.port}/stage-b/{{evidence.account_id}}"
                "?region={context.region}&acct={context.account.id}"
            ),
            select="payload",
        )
    }
    stage_b = _call_resolve_ordered_context(
        order=("quota",),
        bindings=stage_b_bindings,
        extracted={"account_id": "acct-1"},
        caller_values={"region": "us-west"},
        prior_context=stage_a_values,
    )
    stage_b_values = _as_value_map(stage_b)
    assert stage_b_values["quota"] == {"limit": 7, "window": "24h"}


def test_https_503_is_dependency_failure_not_context_value_missing(
    tls: _Server,
) -> None:
    tls.routes["/unavailable"] = _Route(status=503, body=b"")
    resolver = _resolver(https)
    request = _request(
        name="ctx",
        binding=ContextBinding(
            resolver="https",
            url=f"https://localhost:{tls.port}/unavailable",
        ),
    )
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(request)
    assert raised.value.detail.context["cause"] == "source_unavailable"
    assert raised.value.code != "context_value_missing"
