"""Per-item evidence intake: match, resolve once, hash, snapshot (LLD-05 §7)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import TypeAdapter

from assay.config.models import AssayConfig
from assay.contract.entities import ArtifactProducer, EvidenceItem, SourceDecl
from assay.contract.primitives import ExtractedValue, JsonValue, compare_evidence_state
from assay.contract.schema import EvidenceSubmission
from assay.errors import DependencyFailure, ValidationFailed
from assay.extractors.csv import CsvExtractor
from assay.extractors.json_yaml import JsonExtractor, YamlExtractor
from assay.extractors.junit import JUnitExtractor
from assay.extractors.models import Extractor, extracted_jcs, freeze_extracted
from assay.extractors.sarif import SarifExtractor
from assay.extractors.text import TextExtractor
from assay.intake.redaction import redact
from assay.intake.shared_fetch import RetainedFetch, source_identity
from assay.intake.snapshot import build_snapshot, drift_state, validate_content
from assay.resolvers.file import FileResolver
from assay.resolvers.git import GitResolver
from assay.resolvers.github import GhArtifactResolver
from assay.resolvers.https import HttpsResolver
from assay.resolvers.models import (
    EvidenceContentError,
    EvidencePolicy,
    EvidenceResolver,
    EvidenceResolveRequest,
    IntakeEvidenceResult,
    ResolvedEvidence,
    failure_cause,
    safe_error,
)
from assay.resolvers.normalize import (
    ReferenceNormalizationError,
    normalize_pattern,
    normalize_reference,
)

_CHUNK = 65_536
_JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)
_FetchedMatch = Literal["declared", "undeclared"]


class EvidenceTooLargeError(Exception):
    """Decoded evidence exceeded ``max_bytes`` while streaming."""

    def __init__(self, size: int | None) -> None:
        super().__init__("evidence exceeds the configured size limit")
        self.size = size


def hash_and_buffer(
    resolved: ResolvedEvidence, max_bytes: int
) -> tuple[str, int, bytes]:
    """Stream decoded bytes through SHA-256 into a buffer bounded by ``max_bytes``."""
    attested = resolved.size
    if attested is not None and attested > max_bytes:
        raise EvidenceTooLargeError(attested)
    digest = hashlib.sha256()
    buffer = bytearray()
    while True:
        chunk = resolved.stream.read(min(_CHUNK, max_bytes + 1 - len(buffer)))
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > max_bytes:
            raise EvidenceTooLargeError(attested)
        digest.update(chunk)
    return digest.hexdigest(), len(buffer), bytes(buffer)


def _too_large() -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field="/evidence/*/inline",
        context={
            "error_count": 1,
            "errors": ({"pointer": "/evidence/*/inline", "type": "less_than_equal"},),
        },
    )


def _stored_inline(
    value: JsonValue, patterns: tuple[str, ...], limit: int
) -> tuple[bytes, ExtractedValue]:
    """Return the redacted value and its JCS, bounded before and after redaction."""
    try:
        frozen = freeze_extracted(_JSON.dump_python(value, mode="python"))
        raw = extracted_jcs(frozen)
    except (TypeError, ValueError) as exc:
        raise ValidationFailed(
            "validation_failed",
            field="/evidence/*/inline",
            context={
                "error_count": 1,
                "errors": ({"pointer": "/evidence/*/inline", "type": "invalid"},),
            },
        ) from exc
    if len(raw) > limit:
        raise _too_large()
    stored_value = redact(frozen, patterns)
    stored = extracted_jcs(stored_value)
    if len(stored) > limit:
        raise _too_large()
    return stored, stored_value


def _require_policy(policy: EvidencePolicy) -> None:
    configured = policy.configured_max_bytes
    if configured is None or policy.max_bytes > configured:
        raise ValidationFailed(
            "validation_failed",
            field="config:evidence.max_extract_bytes",
            context={
                "error_count": 1,
                "errors": ({"pointer": "/max_bytes", "type": "less_than_equal"},),
            },
        )


def _declared_mutable(declaration: SourceDecl) -> bool:
    if declaration.mutable is not None:
        return declaration.mutable
    return declaration.source.split(":", 1)[0].lower() == "https"


class EvidenceIntake:
    """Intake for ``file`` and ``https`` references against one workspace."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        resolvers: Mapping[str, EvidenceResolver],
        extractors: Iterable[Extractor],
    ) -> None:
        self._root = workspace_root.resolve(strict=True)
        self._resolvers = dict(resolvers)
        self._extractors = {
            media_type: extractor
            for extractor in extractors
            for media_type in extractor.media_types
        }

    def _inline_item(
        self,
        submission: EvidenceSubmission,
        declaration: SourceDecl | None,
        policy: EvidencePolicy,
        consumed: bool,
    ) -> IntakeEvidenceResult:
        inline = submission.inline
        assert inline is not None
        stored, stored_value = _stored_inline(
            inline, policy.redaction_patterns, policy.inline_max_bytes
        )
        mutable = declaration is not None and _declared_mutable(declaration)
        base: dict[str, Any] = {
            "name": submission.name,
            "media_type": submission.media_type,
            "state": (
                declaration.state
                if declaration is not None
                else submission.state or "modeled"
            ),
            "mutable": mutable,
            "sha256": hashlib.sha256(stored).hexdigest(),
            "size": len(stored),
            "fetch_state": "resolved",
            "source_match": "declared" if declaration is not None else "undeclared",
            "producer": ArtifactProducer(kind="worker", id=submission.name),
            "inline": stored_value,
        }
        if submission.produced_at is not None:
            base["produced_at"] = submission.produced_at
            base["produced_at_source"] = "worker"
        source_match: _FetchedMatch = (
            "declared" if declaration is not None else "undeclared"
        )
        if mutable:
            if len(stored) > policy.max_snapshot_bytes:
                raise ValidationFailed(
                    "snapshot_too_large",
                    context={
                        "evidence_name": submission.name,
                        "limit_bytes": policy.max_snapshot_bytes,
                    },
                )
            base["snapshot"] = stored_value
        elif consumed:
            fault = validate_content(
                media_type=submission.media_type,
                content=stored,
                policy=policy,
                extractors=self._extractors,
            )
            if fault is not None:
                return _failed(
                    _inline_failure_base(base),
                    source_match,
                    extract_error=fault.to_safe_error(),
                )
        return IntakeEvidenceResult(item=EvidenceItem.model_validate(base))

    @classmethod
    def from_config(cls, workspace_root: Path, config: AssayConfig) -> EvidenceIntake:
        return cls(
            workspace_root=workspace_root,
            resolvers={
                "file": FileResolver(),
                "https": HttpsResolver.from_config(config),
                "git": GitResolver(),
                "gh-artifact": GhArtifactResolver(HttpsResolver.from_config(config)),
            },
            extractors=(
                JsonExtractor(),
                YamlExtractor(),
                JUnitExtractor(),
                SarifExtractor(),
                CsvExtractor(),
                TextExtractor(),
            ),
        )

    def intake_evidence(
        self,
        submission: EvidenceSubmission,
        declaration: SourceDecl | None,
        declared_hosts: Sequence[str],
        policy: EvidencePolicy,
        *,
        consumed: bool = False,
    ) -> IntakeEvidenceResult:
        result, _ = self.intake_retained(
            submission, declaration, declared_hosts, policy, consumed=consumed
        )
        return result

    def intake_retained(
        self,
        submission: EvidenceSubmission,
        declaration: SourceDecl | None,
        declared_hosts: Sequence[str],
        policy: EvidencePolicy,
        *,
        consumed: bool = False,
    ) -> tuple[IntakeEvidenceResult, RetainedFetch | None]:
        """Intake one item and return what a ``submit --assess`` cache may retain.

        ``consumed`` marks a declared item whose content a criterion reads; an
        immutable consumed item has its first-fetched bytes validated (§7 step 6).
        """
        _require_policy(policy)
        if submission.ref is None:
            if submission.inline is None:
                raise ValidationFailed(
                    "validation_failed",
                    field="/evidence/*/ref",
                    context={
                        "error_count": 1,
                        "errors": ({"pointer": "/evidence/*/ref", "type": "missing"},),
                    },
                )
            return self._inline_item(submission, declaration, policy, consumed), None
        base: dict[str, Any] = {
            "name": submission.name,
            "media_type": submission.media_type,
            "ref": submission.ref,
            "state": (
                declaration.state
                if declaration is not None
                else submission.state or "modeled"
            ),
            "mutable": declaration is not None and _declared_mutable(declaration),
        }
        declared = declaration is not None
        try:
            ref = normalize_reference(submission.ref, self._root)
        except ReferenceNormalizationError:
            return _not_fetched(base, "mismatch"), None
        resolver = self._resolvers.get(ref.scheme)
        if resolver is None:
            return _not_fetched(base, "mismatch"), None
        if declaration is not None:
            if not resolver.matches(ref, self._pattern(declaration)):
                return _not_fetched(base, "mismatch"), None
        elif policy.undeclared == "reject":
            return _not_fetched(base, "undeclared"), None

        identity = source_identity(
            resolver=resolver.name,
            resolver_version=resolver.version,
            scheme=ref.scheme,
            declaration=declaration,
            undeclared_policy=None if declared else policy.undeclared,
            workspace_mode=policy.workspace_mode,
        )
        request = EvidenceResolveRequest(
            ref=ref,
            source=declaration,
            declared_hosts=tuple(declared_hosts),
            workspace_root=self._root,
            max_bytes=policy.max_bytes,
            workspace_mode=policy.workspace_mode,
        )
        source_match: _FetchedMatch = "declared" if declared else "undeclared"
        unfetched = RetainedFetch(
            source_identity=identity, normalized_ref=ref.normalized, content=None
        )
        try:
            resolved = resolver.resolve(request)
        except DependencyFailure as error:
            return _classify(error, base, declared=declared), unfetched
        try:
            with resolved.stream:
                digest, size, content = hash_and_buffer(resolved, policy.max_bytes)
        except EvidenceTooLargeError as error:
            return _failed(
                base,
                source_match,
                fetch_error=safe_error("evidence_too_large"),
                size=error.size,
                producer=resolved.producer,
            ), unfetched
        except DependencyFailure as error:
            return _classify(error, base, declared=declared), unfetched
        retained = RetainedFetch(
            source_identity=identity, normalized_ref=ref.normalized, content=content
        )

        if (
            policy.workspace_mode == "ephemeral"
            and resolved.producer.ruleset_sourced is False
        ):
            base["producer_unpinned"] = True
            if declared and compare_evidence_state(base["state"], "modeled") > 0:
                base["state"] = "modeled"
        metadata: dict[str, Any] = {
            "sha256": digest,
            "size": size,
            "producer": resolved.producer,
        }
        if resolved.produced_at is not None:
            metadata.update(
                produced_at=resolved.produced_at, produced_at_source="resolver"
            )
        elif submission.produced_at is not None:
            metadata.update(
                produced_at=submission.produced_at, produced_at_source="worker"
            )

        snapshot = None
        if base["mutable"]:
            outcome = build_snapshot(
                name=submission.name,
                media_type=submission.media_type,
                content=content,
                policy=policy,
                extractors=self._extractors,
            )
            if isinstance(outcome, EvidenceContentError):
                return _failed(
                    base,
                    source_match,
                    extract_error=outcome.to_safe_error(),
                    **metadata,
                ), retained
            snapshot = outcome
        elif declared and consumed:
            fault = validate_content(
                media_type=submission.media_type,
                content=content,
                policy=policy,
                extractors=self._extractors,
            )
            if fault is not None:
                return _failed(
                    base,
                    source_match,
                    extract_error=fault.to_safe_error(),
                    **metadata,
                ), retained
        return IntakeEvidenceResult(
            item=EvidenceItem(
                **base,
                **metadata,
                fetch_state="resolved",
                source_match=source_match,
                snapshot=snapshot,
            )
        ), retained

    def check_drift(
        self,
        item: EvidenceItem,
        declaration: SourceDecl | None,
        declared_hosts: Sequence[str],
        policy: EvidencePolicy,
    ) -> Literal["true", "false", "unknown", "not_checked"]:
        """Re-hash the current source of a resolved mutable item; never a failure."""
        if not item.mutable or item.fetch_state != "resolved" or item.ref is None:
            return "not_checked"
        assert item.sha256 is not None
        _require_policy(policy)
        try:
            ref = normalize_reference(item.ref, self._root)
            resolver = self._resolvers[ref.scheme]
            if declaration is not None and not resolver.matches(
                ref, self._pattern(declaration)
            ):
                return "unknown"
            resolved = resolver.resolve(
                EvidenceResolveRequest(
                    ref=ref,
                    source=declaration,
                    declared_hosts=tuple(declared_hosts),
                    workspace_root=self._root,
                    max_bytes=policy.max_bytes,
                    workspace_mode=policy.workspace_mode,
                )
            )
            with resolved.stream:
                current, _, _ = hash_and_buffer(resolved, policy.max_bytes)
        except (
            ReferenceNormalizationError,
            DependencyFailure,
            EvidenceTooLargeError,
            KeyError,
        ):
            return drift_state(item.sha256, None)
        return drift_state(item.sha256, current)

    def _pattern(self, declaration: SourceDecl) -> SourceDecl:
        try:
            normalized = normalize_pattern(declaration.source, self._root)
        except ReferenceNormalizationError:
            return declaration
        if normalized.scheme != "file":
            return declaration
        return declaration.model_copy(update={"source": normalized.normalized})


def _not_fetched(
    base: dict[str, Any], source_match: Literal["mismatch", "undeclared"]
) -> IntakeEvidenceResult:
    return IntakeEvidenceResult(
        item=EvidenceItem(**base, fetch_state="not_fetched", source_match=source_match)
    )


def _inline_failure_base(base: dict[str, Any]) -> dict[str, Any]:
    kept: dict[str, Any] = {
        key: base[key]
        for key in ("name", "media_type", "state", "mutable")
        if key in base
    }
    if "produced_at" in base:
        kept["produced_at"] = base["produced_at"]
        kept["produced_at_source"] = base["produced_at_source"]
    return kept


def _failed(
    base: dict[str, Any], source_match: _FetchedMatch, **fields: Any
) -> IntakeEvidenceResult:
    return IntakeEvidenceResult(
        item=EvidenceItem(
            **base, **fields, fetch_state="failed", source_match=source_match
        )
    )


def _classify(
    error: DependencyFailure, base: dict[str, Any], *, declared: bool
) -> IntakeEvidenceResult:
    cause = failure_cause(error)
    if cause is None:
        raise error
    if cause == "source_mismatch" or (cause == "source_redirect" and not declared):
        return _not_fetched(base, "mismatch")
    if (
        cause == "source_private_address"
        and not declared
        and not getattr(error, "download_follow_up", False)
    ):
        return _not_fetched(base, "undeclared")
    if cause in {"source_missing", "evidence_too_large", "malformed_archive"}:
        return _failed(
            base,
            "declared" if declared else "undeclared",
            fetch_error=safe_error(cause),
        )
    retryable = error.detail.retryable if cause == "source_unavailable" else None
    return IntakeEvidenceResult(refusal=safe_error(cause, retryable=retryable))


__all__ = ["EvidenceIntake", "EvidenceTooLargeError", "hash_and_buffer"]
