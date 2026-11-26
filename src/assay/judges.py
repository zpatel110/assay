"""Public judge request, result, and provider contracts (LLD-07 §3, §10)."""

import hashlib
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal, Protocol

import rfc8785
from pydantic import Field

from assay.contract.primitives import (
    ContractModel,
    FrozenMapping,
    JsonValue,
    Sha256Hex,
    Ulid,
)

PROMPT_TEMPLATE_HASH: Final = (
    "d8e3c6f61c53d3227b0219436ebe883d7d3e0c78102b8ad512e70ac30ba58200"
)


class JudgeClause(ContractModel):
    id: str
    text: str


class EvidenceBlock(ContractModel):
    name: str
    media_type: str
    sha256: Sha256Hex
    content: JsonValue
    chunk_index: int = 0


class JudgeLimits(ContractModel):
    max_output_tokens: int = Field(ge=1)
    timeout_seconds: int = Field(ge=1)


class JudgeRequest(ContractModel):
    request_id: Ulid
    criterion_id: str
    clauses: tuple[JudgeClause, ...]
    scale: Literal["0-4"] = "0-4"
    evidence: tuple[EvidenceBlock, ...]
    variant_index: int = Field(ge=0)
    limits: JudgeLimits
    prompt_template_hash: Sha256Hex


class ClauseGrade(ContractModel):
    clause_id: str
    grade: int = Field(ge=0, le=4)
    rationale: str = Field(min_length=1, max_length=4000)


class JudgeUsage(ContractModel):
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


class JudgeResult(ContractModel):
    clauses: tuple[ClauseGrade, ...]
    injection_suspected: bool
    model_id: str
    provider: str
    request_parameters: FrozenMapping[str, JsonValue]
    usage: JudgeUsage


class JudgeProvider(Protocol):
    """Grade one rendered rubric presentation."""

    @property
    def name(self) -> str: ...

    def grade(self, request: JudgeRequest) -> JudgeResult: ...


class UnknownJudgeFixture(Exception):
    """The fake provider has no fixture for this presentation digest."""


def _presentation_digest(request: JudgeRequest) -> str:
    encoded = rfc8785.dumps(
        {
            "v": 1,
            "criterion_id": request.criterion_id,
            "clauses": [clause.id for clause in request.clauses],
            "evidence": [
                {"name": block.name, "sha256": block.sha256, "chunks": [0]}
                for block in request.evidence
            ],
        }
    )
    return hashlib.sha256(encoded).hexdigest()


class FakeJudgeProvider:
    """Return fixture results keyed by presentation digest; never grade."""

    def __init__(self, fixtures: Mapping[str, JudgeResult]) -> None:
        self._fixtures = MappingProxyType(dict(fixtures))

    @property
    def name(self) -> str:
        return "fake"

    def grade(self, request: JudgeRequest) -> JudgeResult:
        digest = _presentation_digest(request)
        result = self._fixtures.get(digest)
        if result is None:
            raise UnknownJudgeFixture(digest)
        return result


__all__ = [
    "PROMPT_TEMPLATE_HASH",
    "ClauseGrade",
    "EvidenceBlock",
    "FakeJudgeProvider",
    "JudgeClause",
    "JudgeLimits",
    "JudgeProvider",
    "JudgeRequest",
    "JudgeResult",
    "JudgeUsage",
    "UnknownJudgeFixture",
]
