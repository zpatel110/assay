"""Context resolvers: ``static``, ``caller`` and ``https`` (LLD-05 §4, §10).

The ``https`` context resolver interpolates only inside one path segment or one
query value of an owner-written template, keeps the template's scheme, host and
port, and fetches with the §6 resolve-check-pin rules. The owner-written host is
treated as a declared host key, so it may resolve to a private or loopback address.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import os
import re
import socket
import ssl
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import TYPE_CHECKING, Final, Protocol
from urllib.parse import quote, urlsplit

import jmespath  # type: ignore[import-untyped]
from jmespath.exceptions import JMESPathError  # type: ignore[import-untyped]
from pydantic import Field, TypeAdapter, ValidationError

from assay.contract.entities import ContextBinding
from assay.contract.primitives import (
    ContractModel,
    DecimalLexeme,
    EvidenceName,
    ExtractedValue,
    FrozenMapping,
    Sha256Hex,
    tuples_from_lists_recursively,
)
from assay.errors import (
    ConfigurationError,
    DependencyFailure,
    ValidationFailed,
    validation_failed_from_pydantic,
    validation_pointer,
)
from assay.extractors.json_yaml import parse_json
from assay.resolvers.https import (
    _CHUNK,
    _Body,
    _Deadline,
    _decoder,
    _fault,
    _ip,
    _literal,
    _status_fault,
    _strip_default_port,
    _system_connect,
    _system_lookup,
    address_authorized,
)
from assay.signing.canonical import canonicalize

if TYPE_CHECKING:
    from assay.config.models import AssayConfig

DEFAULT_CONTEXT_MAX_BYTES: Final = 10 * 1024 * 1024

AddressLookup = Callable[[str, int], Sequence[str]]
Connector = Callable[[tuple[str, int], float], socket.socket]

_VALUE: Final = TypeAdapter(ExtractedValue)
_DURATION = re.compile(r"^([1-9][0-9]*)(ms|s|m|h|d)$")
_DURATION_MS: Final = {
    "ms": 1,
    "s": 1_000,
    "m": 60_000,
    "h": 3_600_000,
    "d": 86_400_000,
}
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_REFERENCE = re.compile(r"[^.{}]+(?:\.[^.{}]+)*")
_PLUGIN_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MISSING: Final = object()


class ContextRequest(ContractModel):
    name: str
    binding: ContextBinding
    timeout_ms: int = Field(ge=1)
    extracted: FrozenMapping[EvidenceName, ExtractedValue]
    resolved_context: FrozenMapping[str, ExtractedValue]
    static_values: FrozenMapping[str, ExtractedValue]


class ContextResult(ContractModel):
    value: ExtractedValue
    resolver: str
    effective_source: str
    response_sha256: Sha256Hex


class ContextResolver(Protocol):
    @property
    def name(self) -> str: ...

    def resolve(self, request: ContextRequest) -> ContextResult: ...


def _extracted_value(value: object) -> ExtractedValue:
    return _VALUE.validate_python(tuples_from_lists_recursively(value), strict=True)


def context_value_sha256(value: object) -> str:
    """SHA-256 of the UTF-8 JCS bytes of one ``ExtractedValue`` (§10 preimage)."""
    plain = _VALUE.dump_python(_extracted_value(value), mode="json")
    return hashlib.sha256(canonicalize(plain)).hexdigest()


def duration_ms(text: str) -> int:
    match = _DURATION.fullmatch(text)
    if match is None:
        raise ValueError("duration is not DurationText")
    return int(match.group(1)) * _DURATION_MS[match.group(2)]


def _invalid(location: Sequence[int | str], kind: str) -> ValidationFailed:
    pointer = validation_pointer(location)
    return ValidationFailed(
        "validation_failed",
        field=pointer,
        context={"error_count": 1, "errors": ({"pointer": pointer, "type": kind},)},
    )


def _template_invalid(request: ContextRequest, kind: str) -> ValidationFailed:
    return _invalid(("context", request.name, "url"), kind)


def _result(value: object, *, resolver: str, source: str) -> ContextResult:
    selected = _extracted_value(value)
    return ContextResult(
        value=selected,
        resolver=resolver,
        effective_source=source,
        response_sha256=context_value_sha256(selected),
    )


def _require_binding(request: ContextRequest, resolver: str) -> None:
    if request.binding.resolver != resolver:
        raise _invalid(("context", request.name, "resolver"), "resolver_mismatch")


class StaticContextResolver:
    """Return ``ContextBinding.value`` unchanged."""

    @property
    def name(self) -> str:
        return "static"

    def resolve(self, request: ContextRequest) -> ContextResult:
        _require_binding(request, self.name)
        return _result(
            request.binding.value,
            resolver=self.name,
            source=f"static:{request.name}",
        )


class CallerContextResolver:
    """Look the binding value up as a key in the caller-supplied context."""

    @property
    def name(self) -> str:
        return "caller"

    def resolve(self, request: ContextRequest) -> ContextResult:
        _require_binding(request, self.name)
        key = request.binding.value
        if not isinstance(key, str):
            raise _invalid(("context", request.name, "value"), "caller_key")
        if key not in request.static_values:
            named = 0 < len(request.name) <= 256 and request.name.isprintable()
            raise ValidationFailed(
                "context_value_missing",
                context={"context_name": request.name} if named else None,
            )
        return _result(
            request.static_values[key],
            resolver=self.name,
            source=f"caller:{request.name}",
        )


def _lookup(reference: str, request: ContextRequest) -> object:
    root, *path = reference.split(".")
    source: Mapping[str, object] = request.extracted
    if root == "context":
        if not path:
            return _MISSING
        source = request.resolved_context
        root, *path = path
    elif root == "evidence" and root not in request.extracted and path:
        root, *path = path
    value = source.get(root, _MISSING)
    for key in path:
        if isinstance(value, Mapping) and key in value:
            value = value[key]
        elif (
            isinstance(value, tuple | list) and key.isdigit() and int(key) < len(value)
        ):
            value = value[int(key)]
        else:
            return _MISSING
    return value


def _scalar_text(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | str):
        return str(value)
    if isinstance(value, DecimalLexeme):
        return value.text
    return None


def _render(part: str, request: ContextRequest) -> str:
    def substitute(match: re.Match[str]) -> str:
        text = _scalar_text(_lookup(match.group(1), request))
        if text is None:
            raise _template_invalid(request, "context_path_missing")
        return quote(text.encode("utf-8"), safe="")

    return _PLACEHOLDER.sub(substitute, part)


class _Target:
    __slots__ = ("host", "key", "port", "target", "url")

    def __init__(self, url: str, host: str, port: int, target: str) -> None:
        self.url = url
        self.host = host
        self.port = port
        self.target = target
        bracketed = f"[{host}]" if ":" in host else host
        self.key = _strip_default_port(f"{bracketed}:{port}")


def _authority(url: str) -> tuple[str, int] | None:
    try:
        parts = urlsplit(url)
        port = 443 if parts.port is None else parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    try:
        host = parts.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return host, port


def render_template(request: ContextRequest) -> _Target:
    """Interpolate one ``https`` template; authority text is never interpolated."""
    template = request.binding.url
    if template is None:
        raise _template_invalid(request, "url_missing")
    for match in _PLACEHOLDER.finditer(template):
        if _REFERENCE.fullmatch(match.group(1)) is None:
            raise _template_invalid(request, "placeholder")
    if {"{", "}"} & set(_PLACEHOLDER.sub("", template)):
        raise _template_invalid(request, "placeholder")
    scheme, separator, rest = template.partition("://")
    if not separator or scheme.lower() != "https":
        raise _template_invalid(request, "scheme")
    end = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    authority, tail = rest[:end], rest[end:]
    if not authority or "{" in authority or "@" in authority:
        raise _template_invalid(request, "authority")
    expected = _authority(f"https://{authority}")
    if expected is None:
        raise _template_invalid(request, "authority")
    if "#" in tail:
        raise _template_invalid(request, "fragment")
    path, has_query, query = tail.partition("?")

    segments = []
    for segment in path.split("/"):
        rendered = _render(segment, request)
        if _PLACEHOLDER.search(segment) and rendered in {".", ".."}:
            rendered = "%2E" * len(rendered)
        segments.append(rendered)
    rendered_path = "/".join(segments)

    pairs = []
    if has_query:
        for pair in query.split("&"):
            key, equals, value = pair.partition("=")
            if "{" in key:
                raise _template_invalid(request, "query_key")
            pairs.append(f"{key}{equals}{_render(value, request)}")
    rendered_query = f"?{'&'.join(pairs)}" if has_query else ""

    url = f"https://{authority}{rendered_path}{rendered_query}"
    if _authority(url) != expected:
        raise _template_invalid(request, "authority_changed")
    host, port = expected
    return _Target(url, host, port, f"{rendered_path or '/'}{rendered_query}")


def _thaw(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_thaw(item) for item in value]
    return value


class HttpsContextResolver:
    """Fetch one owner-written ``https`` context template as JSON, then ``select``."""

    def __init__(
        self,
        *,
        credentials: Mapping[str, str] | None = None,
        environ: Mapping[str, str] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        resolve_addresses: AddressLookup | None = None,
        connect: Connector | None = None,
        max_bytes: int = DEFAULT_CONTEXT_MAX_BYTES,
    ) -> None:
        if ssl_context is not None and (
            ssl_context.verify_mode != ssl.CERT_REQUIRED
            or not ssl_context.check_hostname
        ):
            raise ValueError("HTTPS context requires certificate and hostname checks")
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self._credentials = {
            _strip_default_port(key): value
            for key, value in (credentials or {}).items()
        }
        self._environ = environ
        self._context = ssl_context
        self._lookup = resolve_addresses or _system_lookup
        self._connect = connect or _system_connect
        self._max_bytes = max_bytes

    @classmethod
    def from_config(cls, config: AssayConfig) -> HttpsContextResolver:
        return cls(
            credentials=config.resolvers.credentials,
            max_bytes=config.evidence.max_extract_bytes,
        )

    @property
    def name(self) -> str:
        return "https"

    def resolve(self, request: ContextRequest) -> ContextResult:
        _require_binding(request, self.name)
        expression = None
        if request.binding.select is not None:
            try:
                expression = jmespath.compile(request.binding.select)
            except JMESPathError:
                raise _invalid(("context", request.name, "select"), "select") from None
        target = render_template(request)
        body = self._fetch(target, _Deadline(request.timeout_ms))
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            raise _fault("invalid_utf8") from None
        try:
            document = parse_json(text)
        except ValueError:
            raise _fault("malformed_json") from None
        selected = (
            document if expression is None else expression.search(_thaw(document))
        )
        try:
            return _result(selected, resolver=self.name, source=target.url)
        except ValidationError:
            raise _invalid(
                ("context", request.name, "select"), "select_value"
            ) from None

    def _fetch(self, target: _Target, deadline: _Deadline) -> bytes:
        token = self._credential(target.key)
        addresses = self._addresses(target, deadline)
        if not addresses:
            raise _fault("source_unavailable", retryable=True)
        declared = frozenset({target.key})
        if not all(
            address_authorized(address, target.key, declared) for address in addresses
        ):
            raise _fault("source_private_address")
        tls = self._open(target, addresses, deadline)
        try:
            response = self._exchange(tls, target, token, deadline)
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
        with io.BufferedReader(
            _Body(response, tls, decoder, deadline), buffer_size=_CHUNK
        ) as stream:
            body = stream.read(self._max_bytes + 1)
        if len(body) > self._max_bytes:
            raise _fault("evidence_too_large")
        return body

    def _credential(self, key: str) -> str | None:
        variable = self._credentials.get(key)
        if variable is None:
            return None
        environ = os.environ if self._environ is None else self._environ
        value = environ.get(variable)
        if not value:
            raise _fault("credential_missing")
        return value

    def _addresses(self, target: _Target, deadline: _Deadline) -> tuple[str, ...]:
        if _literal(target.host) is not None:
            return (target.host,)
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(self._lookup, target.host, target.port)
        executor.shutdown(wait=False)
        try:
            return tuple(future.result(timeout=deadline.remaining()))
        except FutureTimeout:
            raise _fault("source_timeout") from None
        except (OSError, UnicodeError):
            raise _fault("source_unavailable", retryable=True) from None

    def _open(
        self,
        target: _Target,
        addresses: Sequence[str],
        deadline: _Deadline,
    ) -> ssl.SSLSocket:
        context = self._context or ssl._create_default_https_context()
        for address in addresses:
            try:
                sock = self._connect((address, target.port), deadline.remaining())
            except DependencyFailure:
                raise
            except OSError:
                continue
            try:
                if _ip(str(sock.getpeername()[0])) != _ip(address):
                    raise _fault("source_private_address")
                sock.settimeout(deadline.remaining())
                return context.wrap_socket(sock, server_hostname=target.host)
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

    def _exchange(
        self,
        tls: ssl.SSLSocket,
        target: _Target,
        token: str | None,
        deadline: _Deadline,
    ) -> http.client.HTTPResponse:
        connection = http.client.HTTPConnection(target.host, target.port)
        connection.sock = tls
        try:
            tls.settimeout(deadline.remaining())
            connection.putrequest(
                "GET", target.target, skip_host=True, skip_accept_encoding=True
            )
            connection.putheader("Host", target.key)
            connection.putheader("Accept", "application/json")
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


static = StaticContextResolver()
caller = CallerContextResolver()
https = HttpsContextResolver()

BUILTIN_CONTEXT_RESOLVERS: Final[Mapping[str, ContextResolver]] = {
    resolver.name: resolver for resolver in (static, caller, https)
}


def resolve_ordered_context(
    *,
    order: Sequence[str],
    bindings: Mapping[str, ContextBinding],
    extracted: Mapping[str, ExtractedValue] | None = None,
    caller_values: Mapping[str, ExtractedValue] | None = None,
    prior_context: Mapping[str, ExtractedValue] | None = None,
    resolvers: Mapping[str, ContextResolver] | None = None,
) -> dict[str, ContextResult]:
    """Resolve ``order`` in sequence; each binding sees earlier results as context."""
    prior = dict(prior_context or {})
    seen: set[str] = set()
    for index, name in enumerate(order):
        if name in seen or name in prior:
            raise _invalid(("context_order", index), "duplicate")
        if name not in bindings:
            raise _invalid(("context_order", index), "binding_missing")
        seen.add(name)
    registry = BUILTIN_CONTEXT_RESOLVERS if resolvers is None else resolvers
    visible: dict[str, ExtractedValue] = prior
    results: dict[str, ContextResult] = {}
    for name in order:
        binding = bindings[name]
        resolver = registry.get(binding.resolver)
        if resolver is None:
            raise ConfigurationError(
                "plugin_not_found",
                context=(
                    {"group": "assay.context_resolvers", "name": binding.resolver}
                    if _PLUGIN_NAME.fullmatch(binding.resolver)
                    else {"group": "assay.context_resolvers"}
                ),
            )
        try:
            request = ContextRequest(
                name=name,
                binding=binding,
                timeout_ms=duration_ms(binding.timeout),
                extracted=dict(extracted or {}),
                resolved_context=dict(visible),
                static_values=dict(caller_values or {}),
            )
        except ValidationError as error:
            raise validation_failed_from_pydantic(error, prefix="/context") from None
        result = resolver.resolve(request)
        results[name] = result
        visible[name] = result.value
    return results


__all__ = [
    "BUILTIN_CONTEXT_RESOLVERS",
    "DEFAULT_CONTEXT_MAX_BYTES",
    "CallerContextResolver",
    "ContextRequest",
    "ContextResolver",
    "ContextResult",
    "HttpsContextResolver",
    "StaticContextResolver",
    "caller",
    "context_value_sha256",
    "duration_ms",
    "https",
    "render_template",
    "resolve_ordered_context",
    "static",
]
