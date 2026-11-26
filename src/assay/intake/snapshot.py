"""Mutable-evidence intake snapshots and drift comparison (LLD-05 §7, §9)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Literal

from assay.contract.primitives import ExtractedValue
from assay.errors import ValidationFailed
from assay.extractors.models import (
    Extractor,
    ExtractRequest,
    extracted_jcs,
    media_type_key,
)
from assay.intake.redaction import redact
from assay.resolvers.models import EvidenceContentError, EvidencePolicy

DriftState = Literal["true", "false", "unknown"]


def build_snapshot(
    *,
    name: str,
    media_type: str,
    content: bytes,
    policy: EvidencePolicy,
    extractors: Mapping[str, Extractor],
) -> ExtractedValue | EvidenceContentError:
    """Extract, redact and bound the stored snapshot of fetched mutable bytes.

    Unknown media has no snapshot. Over ``max_snapshot_bytes`` refuses intake.
    """
    extractor = extractors.get(media_type_key(media_type))
    if extractor is None:
        return None
    result = extractor.extract(
        ExtractRequest(
            media_type=media_type,
            content=content,
            max_output_bytes=policy.max_bytes,
        )
    )
    if result.error is not None:
        return result.error
    snapshot = redact(result.value, policy.redaction_patterns)
    if len(extracted_jcs(snapshot)) > policy.max_snapshot_bytes:
        raise ValidationFailed(
            "snapshot_too_large",
            context={"evidence_name": name, "limit_bytes": policy.max_snapshot_bytes},
        )
    return snapshot


def validate_content(
    *,
    media_type: str,
    content: bytes,
    policy: EvidencePolicy,
    extractors: Mapping[str, Extractor],
) -> EvidenceContentError | None:
    """Parse consumed immutable bytes once and discard the value.

    Unknown media is valid; only the content fault is returned.
    """
    extractor = extractors.get(media_type_key(media_type))
    if extractor is None:
        return None
    return extractor.extract(
        ExtractRequest(
            media_type=media_type,
            content=content,
            max_output_bytes=policy.max_bytes,
        )
    ).error


def snapshot_sha256(snapshot: ExtractedValue) -> str:
    """SHA-256 of the redacted snapshot's JCS bytes."""
    return hashlib.sha256(extracted_jcs(snapshot)).hexdigest()


def drift_state(intake_sha256: str, current_sha256: str | None) -> DriftState:
    """Compare a later raw hash with the intake hash; a failed fetch is unknown."""
    if current_sha256 is None:
        return "unknown"
    return "false" if current_sha256 == intake_sha256 else "true"


__all__ = [
    "DriftState",
    "build_snapshot",
    "drift_state",
    "snapshot_sha256",
    "validate_content",
]
