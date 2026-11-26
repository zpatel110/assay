"""GitHub Actions artifact evidence (LLD-05 §6 GitHub artifact)."""

from __future__ import annotations

import io
import os
import stat
import tempfile
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import IO, BinaryIO, cast
from urllib.parse import quote

from assay.contract.entities import ArtifactProducer, SourceDecl
from assay.errors import DependencyFailure
from assay.extractors.json_yaml import parse_json
from assay.resolvers.https import HttpsResolver, _Deadline
from assay.resolvers.match import source_matches
from assay.resolvers.models import (
    EvidenceRef,
    EvidenceResolveRequest,
    ResolvedEvidence,
    SafeErrorCode,
    failure_cause,
    resolver_failure,
)
from assay.resolvers.normalize import parse_github, parse_https

_NAME = "gh-artifact"
_API = "api.github.com"
_PAGE = 100
_GIT = set("0123456789abcdef")


def _fault(cause: SafeErrorCode, *, retryable: bool = False) -> DependencyFailure:
    return resolver_failure(
        cause, scheme="gh-artifact", resolver=_NAME, retryable=retryable
    )


def _as_github(error: DependencyFailure) -> DependencyFailure:
    cause = failure_cause(error)
    if cause is None:
        return error
    return resolver_failure(
        cause,
        scheme="gh-artifact",
        resolver=_NAME,
        retryable=error.detail.retryable,
    )


class _EntryStream(io.RawIOBase):
    """Decompressed zip entry. A CRC failure becomes ``malformed_archive``."""

    def __init__(
        self,
        package: zipfile.ZipFile,
        entry: IO[bytes],
        spool: io.BufferedIOBase,
    ) -> None:
        super().__init__()
        self._package = package
        self._entry = entry
        self._spool = spool

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        try:
            chunk = self._entry.read(size)
        except (zipfile.BadZipFile, RuntimeError):
            raise _fault("malformed_archive") from None
        if not isinstance(chunk, bytes):
            raise _fault("malformed_archive")
        return chunk

    def close(self) -> None:
        if self.closed:
            return
        self._entry.close()
        self._package.close()
        self._spool.close()
        super().close()


class GhArtifactResolver:
    """Fetch one artifact entry from ``api.github.com``."""

    def __init__(self, transport: HttpsResolver) -> None:
        self._transport = transport

    @property
    def name(self) -> str:
        return _NAME

    @property
    def version(self) -> str:
        return "1"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("gh-artifact",)

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool:
        return source_matches(ref, source.source)

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence:
        if request.ref.scheme != "gh-artifact":
            raise _fault("source_mismatch")
        try:
            owner, repo, run_id, name = parse_github(request.ref.normalized)
        except ValueError:
            raise _fault("source_mismatch") from None
        deadline = _Deadline(request.timeout_ms)
        declared = frozenset(request.declared_hosts)
        token = self._token()
        artifact = self._object(
            f"/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts",
            token,
            deadline,
            request,
            declared,
        )
        selected = _artifact(artifact, name)
        if _expired(selected):
            raise _fault("source_missing")
        produced = _created(selected.get("created_at"))
        run = self._object(
            f"/repos/{owner}/{repo}/actions/runs/{run_id}",
            token,
            deadline,
            request,
            declared,
        )
        workflow_sha = _head_sha(run)
        produced_workflow = _workflow(run, owner, repo)
        if request.source is not None and not _pin_matches(
            request.source.workflow,
            produced_workflow,
            workflow_sha,
        ):
            raise _fault("source_mismatch")
        ruleset = self._ruleset_sourced(
            owner,
            repo,
            produced_workflow,
            run,
            token,
            deadline,
            request,
            declared,
        )
        artifact_id = str(selected["id"])
        archive = self._download(
            f"/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip",
            token,
            deadline,
            request,
            declared,
        )
        stream = cast(BinaryIO, _entry(archive, name))
        download = (
            f"https://{_API}/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip"
        )
        return ResolvedEvidence(
            stream=stream,
            size=None,
            media_type="application/octet-stream",
            producer=ArtifactProducer(
                kind="github-actions",
                id=run_id,
                workflow_ref=produced_workflow.ref,
                workflow_sha=workflow_sha,
                run_id=run_id,
                ruleset_sourced=ruleset,
            ),
            produced_at=produced,
            effective_url=download,
        )

    def _token(self) -> str | None:
        try:
            return self._transport.token_for(_API)
        except DependencyFailure as error:
            raise _as_github(error) from None

    def _object(
        self,
        target: str,
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> Mapping[str, object]:
        body = self._json(target, token, deadline, request, declared)
        if not isinstance(body, Mapping):
            raise _fault("source_unavailable")
        return body

    def _json(
        self,
        target: str,
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> object:
        status, location, payload = self._get(
            f"https://{_API}{target}", token, deadline, request, declared
        )
        if location is not None or 300 <= status < 400:
            raise _fault("source_redirect")
        return _parse(payload)

    def _get(
        self,
        url: str,
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> tuple[int, str | None, bytes]:
        try:
            return self._transport.fetch(
                url,
                token=token,
                deadline=deadline,
                max_bytes=request.max_bytes,
                declared_hosts=declared,
            )
        except DependencyFailure as error:
            raise _as_github(error) from None

    def _download(
        self,
        target: str,
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> bytes:
        status, location, payload = self._get(
            f"https://{_API}{target}", token, deadline, request, declared
        )
        if location is None and status == 200:
            return payload
        if location is None:
            raise _fault("source_redirect")
        try:
            followed = parse_https(location)
        except ValueError:
            raise _fault("source_redirect") from None
        try:
            status, again, payload = self._get(
                followed.url, None, deadline, request, declared
            )
        except DependencyFailure as error:
            if failure_cause(error) == "source_private_address":
                error.download_follow_up = True  # type: ignore[attr-defined]
            raise
        if again is not None or status != 200:
            raise _fault("source_redirect")
        return payload

    def _ruleset_sourced(
        self,
        owner: str,
        repo: str,
        workflow: _Workflow,
        run: Mapping[str, object],
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> bool:
        if workflow.ref is None or workflow.path is None or workflow.full_ref is None:
            return False
        if self._required(
            owner,
            repo,
            workflow,
            run,
            token,
            deadline,
            request,
            declared,
        ):
            return True
        return self._protected(workflow, run, token, deadline, request, declared)

    def _required(
        self,
        owner: str,
        repo: str,
        workflow: _Workflow,
        run: Mapping[str, object],
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> bool:
        full_ref = workflow.full_ref or ""
        if full_ref.startswith("refs/pull/"):
            return False
        repository_id = self._repository_id(
            workflow, run, token, deadline, request, declared
        )
        if repository_id is None:
            return False
        seen: set[str] = set()
        page = 1
        while True:
            try:
                listed = self._json(
                    f"/repos/{owner}/{repo}/rulesets"
                    f"?includes_parents=true&per_page={_PAGE}&page={page}",
                    token,
                    deadline,
                    request,
                    declared,
                )
            except DependencyFailure as error:
                if failure_cause(error) == "source_timeout":
                    raise
                return False
            if not isinstance(listed, tuple):
                return False
            advanced = False
            for item in listed:
                if not isinstance(item, Mapping):
                    continue
                identifier = _decimal_id(item.get("id"))
                if identifier is None or identifier in seen:
                    continue
                seen.add(identifier)
                advanced = True
                try:
                    body = self._object(
                        f"/repos/{owner}/{repo}/rulesets/{identifier}",
                        token,
                        deadline,
                        request,
                        declared,
                    )
                except DependencyFailure as error:
                    if failure_cause(error) == "source_timeout":
                        raise
                    return False
                if _workflows_require(
                    body, workflow.path or "", full_ref, repository_id
                ):
                    return True
            if not advanced or len(listed) < _PAGE:
                return False
            page += 1

    def _repository_id(
        self,
        workflow: _Workflow,
        run: Mapping[str, object],
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> object | None:
        repository = run.get("repository")
        full_name = (
            repository.get("full_name") if isinstance(repository, Mapping) else None
        )
        if full_name == f"{workflow.owner}/{workflow.repo}":
            return repository.get("id") if isinstance(repository, Mapping) else None
        try:
            body = self._object(
                f"/repos/{workflow.owner}/{workflow.repo}",
                token,
                deadline,
                request,
                declared,
            )
        except DependencyFailure as error:
            if failure_cause(error) == "source_timeout":
                raise
            return None
        return body.get("id")

    def _protected(
        self,
        workflow: _Workflow,
        run: Mapping[str, object],
        token: str | None,
        deadline: _Deadline,
        request: EvidenceResolveRequest,
        declared: frozenset[str],
    ) -> bool:
        event = run.get("event")
        full_ref = workflow.full_ref or ""
        if event != "workflow_run" or not full_ref.startswith("refs/heads/"):
            return False
        if full_ref.startswith("refs/pull/"):
            return False
        branch = quote(full_ref.removeprefix("refs/heads/"), safe="")
        target = f"/repos/{workflow.owner}/{workflow.repo}/branches/{branch}"
        try:
            status, location, payload = self._transport.fetch_target(
                _API,
                target,
                token=token,
                deadline=deadline,
                max_bytes=request.max_bytes,
                declared_hosts=declared,
            )
        except DependencyFailure as error:
            error = _as_github(error)
            if failure_cause(error) == "source_timeout":
                raise error from None
            return False
        if location is not None or status != 200:
            return False
        try:
            body = _parse(payload)
        except DependencyFailure:
            return False
        return isinstance(body, Mapping) and body.get("protected") is True


class _Workflow:
    def __init__(
        self,
        ref: str | None,
        path: str | None,
        full_ref: str | None,
        owner: str,
        repo: str,
    ) -> None:
        self.ref = ref
        self.path = path
        self.full_ref = full_ref
        self.owner = owner
        self.repo = repo


def _artifact(body: Mapping[str, object], name: str) -> Mapping[str, object]:
    artifacts = body.get("artifacts")
    if not isinstance(artifacts, tuple):
        raise _fault("source_unavailable")
    matches = [
        item
        for item in artifacts
        if isinstance(item, Mapping)
        and item.get("name") == name
        and _decimal_id(item.get("id"))
    ]
    if not matches:
        raise _fault("source_missing")
    if len(matches) != 1:
        raise _fault("source_unavailable")
    return matches[0]


def _expired(artifact: Mapping[str, object]) -> bool:
    if artifact.get("expired") is True:
        return True
    expires = artifact.get("expires_at")
    if not isinstance(expires, str):
        return False
    parsed = _timestamp(expires)
    return parsed is not None and parsed <= datetime.now(UTC)


def _created(value: object) -> datetime:
    if not isinstance(value, str):
        raise _fault("source_unavailable")
    parsed = _timestamp(value)
    if parsed is None:
        raise _fault("source_unavailable")
    return parsed


def _timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _head_sha(body: Mapping[str, object]) -> str:
    head = body.get("head_sha")
    if (
        not isinstance(head, str)
        or len(head) != 40
        or any(char not in _GIT for char in head)
    ):
        raise _fault("source_unavailable")
    return head


def _workflow(body: Mapping[str, object], owner: str, repo: str) -> _Workflow:
    repository = body.get("repository")
    full_name = repository.get("full_name") if isinstance(repository, Mapping) else None
    if not isinstance(full_name, str) or full_name.count("/") != 1:
        full_name = f"{owner}/{repo}"
    default_owner, default_repo = full_name.split("/", 1)
    path = body.get("path")
    if not isinstance(path, str) or "@" not in path:
        return _Workflow(None, None, None, default_owner, default_repo)
    left, full_ref = path.rsplit("@", 1)
    if not full_ref.startswith("refs/"):
        return _Workflow(None, None, None, default_owner, default_repo)
    workflow_owner, workflow_repo, workflow_path = _prefix(left, full_name)
    if workflow_path == "":
        return _Workflow(None, None, None, workflow_owner, workflow_repo)
    return _Workflow(
        f"{workflow_owner}/{workflow_repo}/{workflow_path}@{full_ref}",
        workflow_path,
        full_ref,
        workflow_owner,
        workflow_repo,
    )


def _prefix(left: str, full_name: str) -> tuple[str, str, str]:
    owner, repo = full_name.split("/", 1)
    if left.startswith(f"{full_name}/"):
        return owner, repo, left[len(full_name) + 1 :]
    parts = left.split("/")
    if len(parts) >= 3 and parts[0][:1] not in {"", "."}:
        return parts[0], parts[1], "/".join(parts[2:])
    return owner, repo, left


def _pin_matches(pin: str | None, workflow: _Workflow, workflow_sha: str) -> bool:
    if (
        pin is None
        or workflow.path is None
        or workflow.full_ref is None
        or "@" not in pin
    ):
        return False
    pin_path, pin_ref = pin.rsplit("@", 1)
    if pin_path == "" or pin_ref == "" or pin_path != workflow.path:
        return False
    if pin_ref in {workflow.full_ref, workflow_sha}:
        return True
    for prefix in ("refs/heads/", "refs/tags/"):
        if (
            workflow.full_ref.startswith(prefix)
            and pin_ref == workflow.full_ref[len(prefix) :]
        ):
            return True
    return False


def _workflows_require(
    body: Mapping[str, object],
    path: str,
    full_ref: str,
    repository_id: object,
) -> bool:
    if full_ref.startswith("refs/pull/") or body.get("enforcement") != "active":
        return False
    rules = body.get("rules")
    if not isinstance(rules, tuple):
        return False
    for rule in rules:
        if not isinstance(rule, Mapping) or rule.get("type") != "workflows":
            continue
        parameters = rule.get("parameters")
        entries = (
            parameters.get("workflows") if isinstance(parameters, Mapping) else None
        )
        if not isinstance(entries, tuple):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("path") != path or entry.get("repository_id") != repository_id:
                continue
            ref = entry.get("ref")
            if not isinstance(ref, str) or ref == "":
                continue
            if ref == full_ref:
                return True
            for prefix in ("refs/heads/", "refs/tags/"):
                if full_ref.startswith(prefix) and ref == full_ref[len(prefix) :]:
                    return True
    return False


def _decimal_id(value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return str(value)


def _parse(payload: bytes) -> object:
    try:
        return parse_json(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _fault("source_unavailable") from None


def _entry(archive: bytes, name: str) -> _EntryStream:
    spool = _spool(archive)
    try:
        package = zipfile.ZipFile(spool)
    except zipfile.BadZipFile:
        spool.close()
        raise _fault("malformed_archive") from None
    try:
        infos = package.infolist()
        if not infos or any(
            _rejected_name(info) or _rejected_type(info) for info in infos
        ):
            raise _fault("malformed_archive")
        chosen = _select(infos, name)
        if chosen is None or _directory(chosen) or _rejected_entry(chosen):
            raise _fault("malformed_archive")
        opened = package.open(chosen, "r")
    except DependencyFailure:
        package.close()
        spool.close()
        raise
    except (zipfile.BadZipFile, RuntimeError):
        package.close()
        spool.close()
        raise _fault("malformed_archive") from None
    return _EntryStream(package, opened, spool)


def _select(infos: list[zipfile.ZipInfo], name: str) -> zipfile.ZipInfo | None:
    if len(infos) == 1:
        return infos[0]
    named = [info for info in infos if info.filename == name]
    if len(named) != 1:
        return None
    return named[0]


def _rejected_name(info: zipfile.ZipInfo) -> bool:
    name = info.filename
    if name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":"):
        return True
    return any(part == ".." for part in name.replace("\\", "/").split("/"))


def _rejected_type(info: zipfile.ZipInfo) -> bool:
    modes = _modes(info)
    if modes is None:
        return True
    return any(
        stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR} for mode in modes
    )


def _directory(info: zipfile.ZipInfo) -> bool:
    if info.is_dir() or bool(info.external_attr & 0x10):
        return True
    modes = _modes(info)
    if modes is None:
        return True
    return any(stat.S_IFMT(mode) == stat.S_IFDIR for mode in modes)


def _modes(info: zipfile.ZipInfo) -> tuple[int, ...] | None:
    """Unix modes from the external attributes and the ASi Unix extra field."""
    modes = [info.external_attr >> 16]
    extra = info.extra
    offset = 0
    while offset < len(extra):
        if offset + 4 > len(extra):
            return None
        header = int.from_bytes(extra[offset : offset + 2], "little")
        size = int.from_bytes(extra[offset + 2 : offset + 4], "little")
        start = offset + 4
        if start + size > len(extra):
            return None
        payload = extra[start : start + size]
        offset = start + size
        if header == 0x756E and len(payload) >= 6:
            modes.append(int.from_bytes(payload[4:6], "little"))
        elif header == 0x000D and len(payload) > 12:
            # PKWARE Unix variable data is a link target.
            modes.append(stat.S_IFLNK)
    return tuple(modes)


def _rejected_entry(info: zipfile.ZipInfo) -> bool:
    if info.flag_bits & 0x1:
        return True
    return info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}


def _spool(payload: bytes) -> io.BufferedIOBase:
    descriptor, name = tempfile.mkstemp(prefix=".assay-artifact-")
    os.fchmod(descriptor, 0o600)
    os.unlink(name)
    try:
        written = os.write(descriptor, payload)
        if written != len(payload):
            raise _fault("source_unavailable")
        os.lseek(descriptor, 0, os.SEEK_SET)
    except DependencyFailure:
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, "rb+")


__all__ = ["GhArtifactResolver"]
