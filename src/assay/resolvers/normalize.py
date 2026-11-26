"""Evidence reference and source-pattern normalization (LLD-05 §5)."""

from __future__ import annotations

import ipaddress
import posixpath
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote_to_bytes, urlsplit

from assay.contract.entities import SourceDecl
from assay.resolvers.models import EvidenceRef

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_GIT_OBJECT = re.compile(r"^[0-9a-f]{40}$")
_ENCODED_STRUCTURE = re.compile(r"%(?:2[fF]|5[cC]|00)")
_DOUBLE_ENCODED = re.compile(r"%(?:2[fFeE]|5[cC]|00)")
_PATH_SAFE = "/!$&'()*+,;=:@~"
_QUERY_SAFE = "!$'()*+,;:@/?~"


class ReferenceNormalizationError(ValueError):
    """A reference or pattern that cannot be normalized; it is never fetched."""


@dataclass(frozen=True, slots=True)
class HttpsParts:
    host: str
    port: int
    path: str
    query: tuple[tuple[str, str | None], ...] | None
    fragment: str | None

    @property
    def host_key(self) -> str:
        return host_key(self.host, self.port)

    @property
    def connect_host(self) -> str:
        """Host text for DNS, SNI and certificate checks (IPv6 without brackets)."""
        return self.host

    @property
    def target(self) -> str:
        """Request target: encoded path and query, never the fragment."""
        encoded = quote(self.path, safe=_PATH_SAFE)
        if self.query is None:
            return encoded
        return f"{encoded}?{_encode_query(self.query)}"

    @property
    def url(self) -> str:
        return f"https://{self.host_key}{self.target}"

    @property
    def normalized(self) -> str:
        return self.url if self.fragment is None else f"{self.url}#{self.fragment}"


def host_key(host: str, port: int) -> str:
    rendered = f"[{host}]" if ":" in host else host
    return rendered if port == 443 else f"{rendered}:{port}"


def host_of_key(key: str) -> str:
    if key.startswith("["):
        return key[1 : key.index("]")]
    head, separator, tail = key.rpartition(":")
    return head if separator and tail.isdigit() else key


def _fail() -> ReferenceNormalizationError:
    return ReferenceNormalizationError("reference cannot be normalized")


def _check_text(text: str) -> None:
    if not text:
        raise _fail()
    if any(unicodedata.category(character) == "Cc" for character in text):
        raise _fail()
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise _fail() from None


def _decode_once(text: str) -> str:
    if _ENCODED_STRUCTURE.search(text):
        raise _fail()
    try:
        decoded = unquote_to_bytes(text).decode("utf-8")
    except UnicodeDecodeError:
        raise _fail() from None
    if decoded:
        _check_text(decoded)
    if _DOUBLE_ENCODED.search(decoded):
        raise _fail()
    return decoded


def _decode_component(text: str) -> str:
    try:
        decoded = unquote_to_bytes(text).decode("utf-8")
    except UnicodeDecodeError:
        raise _fail() from None
    if decoded:
        _check_text(decoded)
    return decoded


def _remove_dot_segments(path: str) -> str:
    output: list[str] = []
    for segment in path.split("/")[1:]:
        if segment == ".":
            continue
        if segment == "..":
            if output:
                output.pop()
            continue
        output.append(segment)
    trailing = path.endswith(("/.", "/.."))
    return "/" + "/".join(output) + ("/" if trailing and output else "")


def _normalize_host(hostname: str, bracketed: bool) -> str:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        if bracketed:
            raise _fail() from None
        try:
            normalized = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise _fail() from None
        if (
            not normalized
            or normalized.startswith(".")
            or normalized.endswith(".")
            or ".." in normalized
        ):
            raise _fail() from None
        return normalized
    if isinstance(address, ipaddress.IPv6Address) != bracketed:
        raise _fail()
    return address.compressed.lower()


def _encode_query(pairs: tuple[tuple[str, str | None], ...]) -> str:
    return "&".join(
        quote(key, safe=_QUERY_SAFE)
        if value is None
        else f"{quote(key, safe=_QUERY_SAFE)}={quote(value, safe=_QUERY_SAFE)}"
        for key, value in pairs
    )


def parse_https(text: str) -> HttpsParts:
    """Parse and normalize an ``https`` reference or pattern."""
    _check_text(text)
    if "\\" in text:
        raise _fail()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise _fail() from None
    if parts.scheme.lower() != "https" or not parts.netloc or "@" in parts.netloc:
        raise _fail()
    if parts.hostname is None or port == 0:
        raise _fail()
    host = _normalize_host(parts.hostname, parts.netloc.startswith("["))
    path = _remove_dot_segments(_decode_once(parts.path or "/"))
    query: tuple[tuple[str, str | None], ...] | None = None
    if parts.query:
        pairs: list[tuple[str, str | None]] = []
        for piece in parts.query.split("&"):
            key, separator, value = piece.partition("=")
            pairs.append(
                (
                    _decode_component(key),
                    _decode_component(value) if separator else None,
                )
            )
        query = tuple(pairs)
    fragment = parts.fragment if "#" in text else None
    return HttpsParts(
        host=host,
        port=443 if port is None else port,
        path=path,
        query=query,
        fragment=fragment,
    )


def _file_path(text: str) -> str:
    rest = text[len("file:") :]
    if rest.startswith("//"):
        authority, _, remainder = rest[2:].partition("/")
        if authority:
            raise _fail()
        rest = "/" + remainder
    if any(marker in rest for marker in ("\\", "?", "#")):
        raise _fail()
    return _decode_once(rest)


def _workspace_relative(path: str, workspace_root: Path | None) -> str:
    if not path:
        raise _fail()
    if workspace_root is None:
        if path.startswith("/"):
            raise _fail()
        relative = posixpath.normpath(path)
        if relative in {".", ".."} or relative.startswith("../"):
            raise _fail()
        return relative
    root = workspace_root.as_posix().rstrip("/")
    absolute = path if path.startswith("/") else f"{root}/{path}"
    lexical = posixpath.normpath(absolute)
    if lexical.startswith("//"):
        lexical = "/" + lexical.lstrip("/")
    if not lexical.startswith(f"{root}/"):
        raise _fail()
    return lexical[len(root) + 1 :]


def _normalize(text: str, workspace_root: Path | None) -> EvidenceRef:
    _check_text(text)
    if text.startswith(":"):
        raise _fail()
    matched = _SCHEME.match(text)
    if matched is None:
        relative = _workspace_relative(text, workspace_root)
    else:
        scheme = matched.group(1).lower()
        if scheme == "https":
            return EvidenceRef(
                original=text,
                normalized=parse_https(text).normalized,
                scheme="https",
            )
        if scheme == "git":
            return _git_ref(text)
        if scheme == "gh-artifact":
            return _github_ref(text)
        if scheme != "file":
            raise _fail()
        relative = _workspace_relative(_file_path(text), workspace_root)
    return EvidenceRef(original=text, normalized=f"file:{relative}", scheme="file")


def normalize_reference(text: str, workspace_root: Path) -> EvidenceRef:
    """Normalize a submitted reference once, before matching (LLD-05 §5)."""
    return _normalize(text, workspace_root.resolve(strict=True))


def normalize_pattern(text: str, workspace_root: Path | None) -> EvidenceRef:
    """Normalize a source pattern; ``*`` survives every normalization step.

    Without a workspace root only workspace-relative ``file`` patterns normalize.
    """
    root = None if workspace_root is None else workspace_root.resolve(strict=True)
    return _normalize(text, root)


def _git_path(path: str) -> str:
    decoded = _decode_once(path)
    if decoded.startswith("/") or "\\" in decoded:
        raise _fail()
    parts: list[str] = []
    for part in decoded.split("/"):
        if part == ".":
            continue
        if part == "..":
            if not parts:
                raise _fail()
            parts.pop()
            continue
        if part == "":
            raise _fail()
        parts.append(part)
    if not parts:
        raise _fail()
    return "/".join(parts)


def parse_git(text: str) -> tuple[str, str]:
    """Split ``git:<object>:<path>`` without decoding the path again."""
    prefix, separator, rest = text.partition(":")
    if separator != ":" or prefix.lower() != "git":
        raise _fail()
    object_id, separator, path = rest.partition(":")
    if separator != ":" or _GIT_OBJECT.fullmatch(object_id) is None or path == "":
        raise _fail()
    return object_id, path


def _git_ref(text: str) -> EvidenceRef:
    object_id, path = parse_git(text)
    return EvidenceRef(
        original=text,
        normalized=f"git:{object_id}:{_git_path(path)}",
        scheme="git",
    )


def _github_name(name: str) -> bool:
    if name == "" or "\\" in name or "\x00" in name:
        return False
    if _ENCODED_STRUCTURE.search(name):
        return False
    try:
        decoded = unquote_to_bytes(name).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return (
        _ENCODED_STRUCTURE.search(decoded) is None
        and _DOUBLE_ENCODED.search(decoded) is None
    )


def _github_segment(text: str) -> bool:
    return text not in {"", ".", ".."} and not any(
        character in text for character in "/\\?#@% \x00"
    )


def parse_github(text: str) -> tuple[str, str, str, str]:
    """Split ``gh-artifact:<owner>/<repo>:<run>:<name>`` without changing case."""
    prefix, separator, rest = text.partition(":")
    if separator != ":" or prefix.lower() != "gh-artifact":
        raise _fail()
    repository, separator, rest = rest.partition(":")
    run_id, separator, name = rest.partition(":")
    owner, slash, repo = repository.partition("/")
    if (
        slash != "/"
        or not _github_segment(owner)
        or not _github_segment(repo)
        or not run_id.isdecimal()
        or not _github_name(name)
    ):
        raise _fail()
    return owner, repo, run_id, name


def _github_ref(text: str) -> EvidenceRef:
    owner, repo, run_id, name = parse_github(text)
    return EvidenceRef(
        original=text,
        normalized=f"gh-artifact:{owner}/{repo}:{run_id}:{name}",
        scheme="gh-artifact",
    )


def file_relative_path(ref: EvidenceRef) -> str:
    if ref.scheme != "file":
        raise ValueError("reference is not a file reference")
    return ref.normalized[len("file:") :]


def declared_host_keys(sources: Iterable[SourceDecl]) -> tuple[str, ...]:
    """Host keys of every declared ``https`` source, in declaration order."""
    keys: dict[str, None] = {}
    for source in sources:
        if _SCHEME.match(source.source) is None:
            continue
        try:
            keys.setdefault(parse_https(source.source).host_key)
        except ReferenceNormalizationError:
            continue
    return tuple(keys)


__all__ = [
    "HttpsParts",
    "ReferenceNormalizationError",
    "declared_host_keys",
    "file_relative_path",
    "host_key",
    "host_of_key",
    "normalize_pattern",
    "normalize_reference",
    "parse_https",
]
