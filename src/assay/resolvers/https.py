"""HTTPS evidence resolver: no redirects, resolve-check-pin, decoded-byte streaming.

LLD-05 §6 HTTPS. Proxies are never consulted, so the connected peer is the
checked address; the request is sent only after that peer and TLS are accepted.
"""

from __future__ import annotations

import http.client
import io
import ipaddress
import os
import socket
import ssl
import time
import zlib
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING

from assay.contract.entities import ArtifactProducer, SourceDecl
from assay.errors import DependencyFailure
from assay.resolvers.match import source_matches
from assay.resolvers.models import (
    EvidenceRef,
    EvidenceResolveRequest,
    ResolvedEvidence,
    SafeErrorCode,
    resolver_failure,
)
from assay.resolvers.normalize import HttpsParts, host_of_key, parse_https

if TYPE_CHECKING:
    from assay.config.models import AssayConfig

_NAME = "https"
_CHUNK = 65_536

AddressLookup = Callable[[str, int], Sequence[str]]
Connector = Callable[[tuple[str, int], float], socket.socket]


def _fault(cause: SafeErrorCode, *, retryable: bool = False) -> DependencyFailure:
    return resolver_failure(cause, scheme="https", resolver=_NAME, retryable=retryable)


def _system_lookup(host: str, port: int) -> Sequence[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(str(info[4][0]) for info in infos))


def _system_connect(address: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(address, timeout=timeout)


def _strip_default_port(key: str) -> str:
    return key.removesuffix(":443")


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(text.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return _ip(host)
    except ValueError:
        return None


def address_authorized(address: str, key: str, declared_hosts: frozenset[str]) -> bool:
    """LLD-05 §6 address authorization for one resolved or literal address."""
    try:
        ip = _ip(address)
    except ValueError:
        return False
    if ip.is_multicast or ip.is_unspecified:
        return False
    if not (ip.is_loopback or ip.is_link_local):
        if ip.is_reserved:
            return False
        if ip.is_global:
            return True
    if key in declared_hosts:
        return True
    return any(_literal(host_of_key(declared)) == ip for declared in declared_hosts)


class _Deadline:
    def __init__(self, timeout_ms: int) -> None:
        self._end = time.monotonic() + timeout_ms / 1000

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise _fault("source_timeout")
        return left


class _Body(io.RawIOBase):
    """Decoded response body; every socket read is bounded by the deadline."""

    def __init__(
        self,
        response: http.client.HTTPResponse,
        tls: ssl.SSLSocket,
        decoder: zlib._Decompress | None,
        deadline: _Deadline,
    ) -> None:
        super().__init__()
        self._response = response
        self._tls = tls
        self._decoder = decoder
        self._deadline = deadline
        self._pending = b""
        self._done = False

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: memoryview) -> int:  # type: ignore[override]
        while not self._pending and not self._done:
            self._fill(max(len(buffer), 1))
        count = min(len(buffer), len(self._pending))
        buffer[:count] = self._pending[:count]
        self._pending = self._pending[count:]
        return count

    def close(self) -> None:
        if not self.closed:
            self._response.close()
            self._tls.close()
        super().close()

    def _fill(self, size: int) -> None:
        if self._decoder is None:
            chunk = self._receive(size)
            if chunk:
                self._pending += chunk
            else:
                self._done = True
            return
        if self._decoder.unconsumed_tail:
            self._pending += self._decompress(self._decoder.unconsumed_tail, size)
            return
        if self._decoder.eof:
            self._done = True
            return
        chunk = self._receive(_CHUNK)
        if not chunk:
            raise _fault("source_unavailable")
        self._pending += self._decompress(chunk, size)

    def _decompress(self, data: bytes, size: int) -> bytes:
        assert self._decoder is not None
        try:
            return self._decoder.decompress(data, size)
        except zlib.error:
            raise _fault("source_unavailable") from None

    def _receive(self, size: int) -> bytes:
        self._tls.settimeout(self._deadline.remaining())
        try:
            return self._response.read(size)
        except TimeoutError:
            raise _fault("source_timeout") from None
        except (http.client.HTTPException, OSError):
            raise _fault("source_unavailable", retryable=True) from None


def _decoder(response: http.client.HTTPResponse) -> zlib._Decompress | None:
    encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
    if encoding in {"", "identity"}:
        return None
    if encoding in {"gzip", "x-gzip"}:
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if encoding == "deflate":
        return zlib.decompressobj()
    raise _fault("source_unavailable")


def _last_modified(response: http.client.HTTPResponse) -> datetime | None:
    header = response.getheader("Last-Modified")
    if header is None:
        return None
    try:
        parsed = parsedate_to_datetime(header)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        return None
    return parsed.astimezone(UTC)


def _content_length(response: http.client.HTTPResponse) -> int | None:
    header = response.getheader("Content-Length")
    if header is None or not header.strip().isdigit():
        return None
    return int(header.strip())


def _status_fault(status: int) -> DependencyFailure:
    if 300 <= status < 400:
        return _fault("source_redirect")
    if status in {404, 410}:
        return _fault("source_missing")
    if status in {401, 403}:
        return _fault("source_auth")
    retryable = status in {408, 429} or 500 <= status < 600
    return _fault("source_unavailable", retryable=retryable)


class HttpsResolver:
    """Fetch declared or allow-listed ``https`` evidence without following redirects."""

    def __init__(
        self,
        *,
        allow_hosts: Sequence[str] = (),
        credentials: Mapping[str, str] | None = None,
        environ: Mapping[str, str] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        resolve_addresses: AddressLookup | None = None,
        connect: Connector | None = None,
    ) -> None:
        if ssl_context is not None and (
            ssl_context.verify_mode != ssl.CERT_REQUIRED
            or not ssl_context.check_hostname
        ):
            raise ValueError("HTTPS evidence requires certificate and hostname checks")
        self._allow_hosts = frozenset(_strip_default_port(key) for key in allow_hosts)
        self._credentials = {
            _strip_default_port(key): value
            for key, value in (credentials or {}).items()
        }
        self._environ = environ
        self._context = ssl_context
        self._lookup = resolve_addresses or _system_lookup
        self._connect = connect or _system_connect

    @classmethod
    def from_config(cls, config: AssayConfig) -> HttpsResolver:
        return cls(
            allow_hosts=config.resolvers.https.allow_hosts,
            credentials=config.resolvers.credentials,
        )

    @property
    def name(self) -> str:
        return _NAME

    @property
    def version(self) -> str:
        return "1"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("https",)

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool:
        return source_matches(ref, source.source)

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence:
        if request.ref.scheme != "https":
            raise _fault("source_mismatch")
        parts = parse_https(request.ref.normalized)
        key = parts.host_key
        deadline = _Deadline(request.timeout_ms)
        declared_hosts = frozenset(
            _strip_default_port(host) for host in request.declared_hosts
        )
        if request.source is None and key not in self._allow_hosts:
            raise _fault("source_private_address")
        token = self._credential(key)
        addresses = self._addresses(parts, deadline)
        if not addresses:
            raise _fault("source_unavailable", retryable=True)
        if not all(
            address_authorized(address, key, declared_hosts) for address in addresses
        ):
            raise _fault("source_private_address")
        tls = self._open(parts, addresses, deadline)
        try:
            response = self._exchange(tls, parts, key, token, deadline)
        except DependencyFailure:
            tls.close()
            raise
        try:
            if response.status != 200:
                raise _status_fault(response.status)
            decoder = _decoder(response)
        except DependencyFailure:
            response.close()
            tls.close()
            raise
        media_type = (response.getheader("Content-Type") or "").split(";", 1)[0]
        return ResolvedEvidence(
            stream=io.BufferedReader(
                _Body(response, tls, decoder, deadline),
                buffer_size=_CHUNK,
            ),
            size=_content_length(response) if decoder is None else None,
            media_type=media_type.strip().lower() or "application/octet-stream",
            producer=ArtifactProducer(kind="resolver", id=_NAME),
            produced_at=_last_modified(response),
            effective_url=parts.url,
        )

    def _exchange(
        self,
        tls: ssl.SSLSocket,
        parts: HttpsParts,
        key: str,
        token: str | None,
        deadline: _Deadline,
        request_target: str | None = None,
    ) -> http.client.HTTPResponse:
        connection = http.client.HTTPConnection(parts.host, parts.port)
        connection.sock = tls
        try:
            tls.settimeout(deadline.remaining())
            connection.putrequest(
                "GET",
                request_target or parts.target,
                skip_host=True,
                skip_accept_encoding=True,
            )
            connection.putheader("Host", key)
            connection.putheader("Accept-Encoding", "gzip, deflate")
            if token is not None:
                connection.putheader("Authorization", f"Bearer {token}")
            connection.endheaders()
            connection.sock = None
            response = http.client.HTTPResponse(tls, method="GET")
            tls.settimeout(deadline.remaining())
            response.begin()
        except TimeoutError:
            raise _fault("source_timeout") from None
        except (http.client.HTTPException, OSError, ValueError):
            raise _fault("source_unavailable", retryable=True) from None
        return response

    def _credential(self, key: str) -> str | None:
        variable = self._credentials.get(key)
        if variable is None:
            return None
        environ = os.environ if self._environ is None else self._environ
        value = environ.get(variable)
        if not value:
            raise _fault("credential_missing")
        return value

    def _addresses(self, parts: HttpsParts, deadline: _Deadline) -> tuple[str, ...]:
        if _literal(parts.host) is not None:
            return (parts.host,)
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(self._lookup, parts.host, parts.port)
        executor.shutdown(wait=False)
        try:
            return tuple(future.result(timeout=deadline.remaining()))
        except FutureTimeout:
            raise _fault("source_timeout") from None
        except (OSError, UnicodeError):
            raise _fault("source_unavailable", retryable=True) from None

    def _open(
        self,
        parts: HttpsParts,
        addresses: Sequence[str],
        deadline: _Deadline,
    ) -> ssl.SSLSocket:
        # The stdlib default HTTPS context (http.client's hook) verifies
        # certificates and hostnames unless the host process replaced it.
        context = self._context or ssl._create_default_https_context()
        for address in addresses:
            try:
                sock = self._connect((address, parts.port), deadline.remaining())
            except DependencyFailure:
                raise
            except OSError:
                continue
            try:
                if _ip(str(sock.getpeername()[0])) != _ip(address):
                    raise _fault("source_private_address")
                sock.settimeout(deadline.remaining())
                return context.wrap_socket(sock, server_hostname=parts.host)
            except DependencyFailure:
                sock.close()
                raise
            except TimeoutError:
                sock.close()
                raise _fault("source_timeout") from None
            except (ssl.SSLError, OSError, ValueError):
                sock.close()
                raise _fault("source_unavailable", retryable=True) from None
        deadline.remaining()
        raise _fault("source_unavailable", retryable=True)

    def token_for(self, host_key: str) -> str | None:
        """Credential for one host key, or none when that key is not configured."""
        return self._credential(_strip_default_port(host_key))

    def fetch(
        self,
        url: str,
        *,
        token: str | None,
        deadline: _Deadline,
        max_bytes: int,
        declared_hosts: frozenset[str],
    ) -> tuple[int, str | None, bytes]:
        """GET one normalized URL. A redirect is not followed; its body is discarded."""
        return self._fetch_parts(
            parse_https(url),
            token=token,
            deadline=deadline,
            max_bytes=max_bytes,
            declared_hosts=declared_hosts,
            request_target=None,
        )

    def fetch_target(
        self,
        host: str,
        request_target: str,
        *,
        token: str | None,
        deadline: _Deadline,
        max_bytes: int,
        declared_hosts: frozenset[str],
    ) -> tuple[int, str | None, bytes]:
        """GET one request target on ``host`` without decoding the target again."""
        return self._fetch_parts(
            HttpsParts(host=host, port=443, path="/", query=None, fragment=None),
            token=token,
            deadline=deadline,
            max_bytes=max_bytes,
            declared_hosts=declared_hosts,
            request_target=request_target,
        )

    def _fetch_parts(
        self,
        parts: HttpsParts,
        *,
        token: str | None,
        deadline: _Deadline,
        max_bytes: int,
        declared_hosts: frozenset[str],
        request_target: str | None,
    ) -> tuple[int, str | None, bytes]:
        declared = frozenset(_strip_default_port(host) for host in declared_hosts)
        addresses = self._addresses(parts, deadline)
        if not addresses or not all(
            address_authorized(address, parts.host_key, declared)
            for address in addresses
        ):
            raise _fault("source_private_address")
        connected = self._open(parts, addresses, deadline)
        owned: ssl.SSLSocket | None = connected
        stream: _Body | None = None
        payload = bytearray()
        try:
            response = self._exchange(
                connected, parts, parts.host_key, token, deadline, request_target
            )
            status = response.status
            if 300 <= status < 400:
                location = response.getheader("Location")
                response.close()
                connected.close()
                owned = None
                return status, location, b""
            if status != 200:
                response.close()
                connected.close()
                owned = None
                raise _status_fault(status)
            stream = _Body(response, connected, _decoder(response), deadline)
            owned = None
            while len(payload) <= max_bytes:
                chunk = stream.read(65536)
                if not chunk:
                    break
                payload.extend(chunk)
        except DependencyFailure:
            if stream is not None:
                stream.close()
            elif owned is not None:
                owned.close()
            raise
        if stream is not None:
            stream.close()
        if len(payload) > max_bytes:
            raise _fault("evidence_too_large")
        return status, None, bytes(payload)


__all__ = ["HttpsResolver", "address_authorized"]
