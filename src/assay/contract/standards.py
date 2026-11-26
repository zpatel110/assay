"""Canonical content hashes for normalized DoDs and standards."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from assay.contract.assertions import PortableCelArtifact, domain_digest
from assay.contract.dod import CanonicalTaskFile, ResolvedTemplate
from assay.contract.entities import (
    CompiledCriterion,
    ContextBinding,
    Criterion,
    EvidenceAlias,
    ReadbackContract,
    SourceDecl,
    StandardIdentity,
)
from assay.contract.primitives import JsonValue

_DOD_BODY_PREFIX = b"ASSAY-DOD-BODY-V1\x00"
_COMPILATION_PREFIX = b"ASSAY-DOD-COMPILATION-V1\x00"
_STANDARD_CRITERIA_PREFIX = b"ASSAY-STANDARD-CRITERIA-V1\x00"
_TEMPLATE_BODY_PREFIX = b"ASSAY-TEMPLATE-BODY-V1\x00"


def template_body(document: CanonicalTaskFile) -> JsonValue:
    """Return normalized template content with task identity excluded."""
    return document.model_dump(mode="json", by_alias=True, exclude={"task"})


def template_body_hash(document: CanonicalTaskFile) -> str:
    return domain_digest(_TEMPLATE_BODY_PREFIX, template_body(document))


def compilation_body(
    *,
    evidence_aliases: Sequence[EvidenceAlias],
    criteria: Sequence[CompiledCriterion],
    readback: PortableCelArtifact | None,
) -> JsonValue:
    return {
        "schema": "assay/compilation-v1",
        "evidence_aliases": tuple(
            item.model_dump(mode="json", by_alias=True) for item in evidence_aliases
        ),
        "criteria": tuple(
            item.model_dump(mode="json", by_alias=True) for item in criteria
        ),
        "readback": (
            None
            if readback is None
            else readback.model_dump(mode="json", by_alias=True)
        ),
    }


def compilation_digest(
    *,
    evidence_aliases: Sequence[EvidenceAlias],
    criteria: Sequence[CompiledCriterion],
    readback: PortableCelArtifact | None,
) -> str:
    return domain_digest(
        _COMPILATION_PREFIX,
        compilation_body(
            evidence_aliases=evidence_aliases,
            criteria=criteria,
            readback=readback,
        ),
    )


def expanded_criteria_hash(criteria: Sequence[Criterion]) -> str:
    return domain_digest(
        _STANDARD_CRITERIA_PREFIX,
        tuple(item.model_dump(mode="json", by_alias=True) for item in criteria),
    )


def standard_identity(
    criteria: Sequence[Criterion],
    *,
    template: ResolvedTemplate | None,
) -> StandardIdentity:
    digest = expanded_criteria_hash(criteria)
    if template is None:
        return StandardIdentity(ref=None, version=None, hash=digest)
    return StandardIdentity(
        ref=template.reference.ref,
        version=template.reference.version,
        hash=digest,
    )


def dod_body(
    *,
    task_id: str,
    reason: str,
    evidence: Mapping[str, SourceDecl],
    context: Mapping[str, ContextBinding],
    criteria: Sequence[Criterion],
    readback: ReadbackContract | None,
    compilation: object,
) -> JsonValue:
    if not hasattr(compilation, "model_dump"):
        raise TypeError("compilation must be a contract model")
    compilation_value = compilation.model_dump(mode="json", by_alias=True)
    return {
        "task_id": task_id,
        "reason": reason,
        "evidence": {
            name: item.model_dump(mode="json", by_alias=True)
            for name, item in evidence.items()
        },
        "context": {
            name: item.model_dump(mode="json", by_alias=True)
            for name, item in context.items()
        },
        "criteria": tuple(
            item.model_dump(mode="json", by_alias=True) for item in criteria
        ),
        "readback": (
            None
            if readback is None
            else readback.model_dump(mode="json", by_alias=True)
        ),
        "compilation": compilation_value,
    }


def dod_body_hash(body: JsonValue) -> str:
    return domain_digest(_DOD_BODY_PREFIX, body)


__all__ = [
    "compilation_body",
    "compilation_digest",
    "dod_body",
    "dod_body_hash",
    "expanded_criteria_hash",
    "standard_identity",
    "template_body",
    "template_body_hash",
]
