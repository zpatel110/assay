"""Rubric variant, score, injection, and assessment tests (LLD-07 sections 6-9)."""

from __future__ import annotations

import json

import pytest

from assay._internal.rubric import (
    BudgetFault,
    IndependenceAssessmentFailure,
    RubricAssessmentRecord,
    VariantOrder,
    aggregate_basis_points,
    apply_injection,
    assess_rubric,
    counter_block,
    measure_confidence,
    randbelow_word,
    round_half_up,
    score_status,
    variant_basis_points,
    variant_orders,
    variant_seed,
)
from assay.judges import (
    ClauseGrade,
    EvidenceBlock,
    JudgeClause,
    JudgeRequest,
    JudgeResult,
    JudgeUsage,
)

_SEED = "edf089120b2094d9b7448c890f5e4ca56e605c068a6ff36379bf57d063e07c28"
_COUNTER_BLOCKS = (
    "3a193e544efd070fd0be8ac3efa230eeb52edb19146417686038b1dea5c6c782",
    "1074edd5a0060451e5f694ab7a93d3be19aa6ee582d73d71eeaa25f015f61ce2",
    "77e1a619595d43dcf20601d50aad225e7258ecc0b919667a6d120d0e73176b3d",
    "f4df2b59bc510dc5c82f25680eac006ff4a71a29905bc064802e94afae4274a9",
)
_CLAUSE = JudgeClause(id="c01", text="quality is present")
_EVIDENCE = EvidenceBlock(
    name="note",
    media_type="text/plain",
    sha256="a" * 64,
    content="ok",
)


class _StubJudge:
    """Local judge. No network. Returns one grade for each requested clause."""

    def __init__(self, *, injection_suspected: bool = False) -> None:
        self.calls = 0
        self.requests: list[JudgeRequest] = []
        self._injection_suspected = injection_suspected

    def grade(self, request: JudgeRequest) -> JudgeResult:
        self.calls += 1
        self.requests.append(request)
        return JudgeResult(
            clauses=tuple(
                ClauseGrade(clause_id=clause.id, grade=4, rationale="meets")
                for clause in request.clauses
            ),
            injection_suspected=self._injection_suspected,
            model_id="judge-model",
            provider="fake",
            request_parameters={},
            usage=JudgeUsage(input_tokens=1, output_tokens=1),
        )


def _assess(
    judge: _StubJudge,
    *,
    on_injection: str = "record",
    always_run: bool = True,
    prior_status: str | None = None,
    worker_model_id: str = "worker-model",
    judge_model_id: str = "judge-model",
    distinct_model: str = "strict",
    token_budget: int = 250_000,
) -> RubricAssessmentRecord | IndependenceAssessmentFailure | BudgetFault:
    return assess_rubric(
        criterion_id="quality",
        clauses=(_CLAUSE,),
        evidence=(_EVIDENCE,),
        manifest_hash=bytes(32),
        judge=judge,
        variants=1,
        threshold_bp=8000,
        min_confidence=8000,
        on_low_confidence="fail",
        on_injection=on_injection,
        always_run=always_run,
        prior_status=prior_status,
        worker_model_id=worker_model_id,
        judge_model_id=judge_model_id,
        distinct_model=distinct_model,
        token_budget=token_budget,
        max_evidence_tokens=32_000,
    )


def test_variant_seed_and_counter_blocks() -> None:
    seed = variant_seed("quality", bytes(32), 1)
    assert seed.hex() == _SEED
    assert tuple(counter_block(seed, counter).hex() for counter in range(4)) == (
        _COUNTER_BLOCKS
    )


def test_randbelow_word_rejects_biased_word() -> None:
    assert randbelow_word(10, 0xFFFFFFFFFFFFFFFF) is None
    assert randbelow_word(10, 7) == 7


def test_variant_orders_permutes_clauses_evidence_and_chunks() -> None:
    order = variant_orders(
        "quality",
        bytes(32),
        1,
        [0, 1, 2, 3],
        [[0, 1], [0, 1, 2, 3], [0, 1, 2]],
    )
    assert isinstance(order, VariantOrder)
    assert order.clauses == (1, 0, 2, 3)
    assert order.evidence == (0, 2, 1)
    # Chunk tuples follow permuted evidence order e0, e2, e1.
    assert order.chunks == ((1, 0), (1, 2, 0), (1, 3, 2, 0))


def test_basis_points_round_half_up() -> None:
    assert variant_basis_points((1, 0, 0, 0, 0, 0, 0, 0)) == 313
    assert aggregate_basis_points((0, 1)) == 1
    assert round_half_up(1, 2) == 1


def test_measure_confidence_requires_two_complete_variants() -> None:
    assert measure_confidence((10000,), truncated=False) == (None, "unmeasured")
    assert measure_confidence((10000, 9000), truncated=True) == (None, "unmeasured")
    assert measure_confidence((10000, 9000), truncated=False) == (9000, "measured")


@pytest.mark.parametrize(
    ("aggregate_bp", "confidence_bp", "on_low_confidence", "expected"),
    [
        pytest.param(7999, 8000, "escalate", "fail", id="below-measured-at-min"),
        pytest.param(7999, 10000, "fail", "fail", id="below-measured-above-min"),
        pytest.param(7999, 7999, "escalate", "open", id="below-low-escalate"),
        pytest.param(7999, 7999, "fail", "fail", id="below-low-fail"),
        pytest.param(7999, None, "escalate", "open", id="below-unmeasured-escalate"),
        pytest.param(7999, None, "fail", "fail", id="below-unmeasured-fail"),
        pytest.param(8000, 9000, "escalate", "pass", id="threshold-measured"),
        pytest.param(8000, 1000, "fail", "pass", id="threshold-low"),
        pytest.param(8000, None, "escalate", "pass", id="threshold-unmeasured"),
        pytest.param(10000, None, "fail", "pass", id="above-unmeasured"),
    ],
)
def test_score_status(
    aggregate_bp: int,
    confidence_bp: int | None,
    on_low_confidence: str,
    expected: str,
) -> None:
    assert (
        score_status(
            aggregate_bp,
            8000,
            confidence_bp,
            min_confidence=8000,
            on_low_confidence=on_low_confidence,
        )
        == expected
    )


def test_apply_injection_replaces_pass_only_when_suspected() -> None:
    assert apply_injection("pass", suspected=True, policy="open") == "open"
    assert apply_injection("pass", suspected=True, policy="fail") == "fail"
    assert apply_injection("pass", suspected=True, policy="record") == "pass"
    assert apply_injection("pass", suspected=False, policy="fail") == "pass"
    assert apply_injection("fail", suspected=False, policy="open") == "fail"


def test_assess_rubric_single_variant_passes_unmeasured() -> None:
    judge = _StubJudge()
    record = _assess(judge)
    assert isinstance(record, RubricAssessmentRecord)
    assert record.status == "pass"
    assert record.confidence_status == "unmeasured"
    assert judge.calls == 1


def test_assess_rubric_injection_open_replaces_pass() -> None:
    judge = _StubJudge(injection_suspected=True)
    record = _assess(judge, on_injection="open")
    assert isinstance(record, RubricAssessmentRecord)
    assert record.status == "open"
    assert judge.calls == 1


def test_assess_rubric_prior_fail_skips_provider() -> None:
    judge = _StubJudge()
    record = _assess(judge, prior_status="fail", always_run=False)
    assert isinstance(record, RubricAssessmentRecord)
    assert judge.calls == 0
    assert record.status == "fail"


def test_assess_rubric_always_run_keeps_prior_fail() -> None:
    judge = _StubJudge()
    record = _assess(judge, prior_status="fail", always_run=True)
    assert isinstance(record, RubricAssessmentRecord)
    assert judge.calls == 1
    assert record.status == "fail"


def test_assess_rubric_same_model_is_not_independent() -> None:
    judge = _StubJudge()
    result = _assess(
        judge,
        distinct_model="strict",
        worker_model_id=" same",
        judge_model_id="same ",
    )
    assert isinstance(result, IndependenceAssessmentFailure)
    assert result.code == "judge_model_not_independent"
    assert judge.calls == 0


def test_assess_rubric_budget_exhausted_before_call() -> None:
    judge = _StubJudge()
    result = _assess(judge, token_budget=1)
    assert isinstance(result, BudgetFault)
    assert result.code == "judge_budget_exhausted"
    assert judge.calls == 0


def test_oversized_evidence_keeps_a_prefix_chunk() -> None:
    content = "x" * 5000
    rendered_bytes = len(json.dumps(content).encode("utf-8"))
    judge = _StubJudge()
    result = assess_rubric(
        criterion_id="quality",
        clauses=(_CLAUSE,),
        evidence=(
            EvidenceBlock(
                name="note",
                media_type="text/plain",
                sha256="a" * 64,
                content=content,
            ),
        ),
        manifest_hash=bytes(32),
        judge=judge,
        variants=2,
        threshold_bp=8000,
        min_confidence=8000,
        on_low_confidence="record",
        on_injection="open",
        always_run=True,
        prior_status=None,
        worker_model_id="worker-model",
        judge_model_id="judge-model",
        distinct_model="warn",
        token_budget=250_000,
        max_evidence_tokens=4000,
    )
    assert isinstance(result, RubricAssessmentRecord)
    assert result.status in ("pass", "fail", "open")
    assert result.confidence_status == "unmeasured"
    assert result.truncated is True
    assert result.omissions
    assert result.omissions[0].name == "note"
    assert 0 < result.omissions[0].tokens < rendered_bytes
    assert result.variants[0].order.chunks[0] == (0,)
    assert judge.calls >= 1
    assert judge.requests
    for request in judge.requests:
        joined = "".join(block.content for block in request.evidence)
        assert "x" * 5000 not in joined
        assert 0 < joined.count("x") < 5000


def test_permuted_chunks_keep_their_original_index() -> None:
    judge = _StubJudge()
    result = assess_rubric(
        criterion_id="quality",
        clauses=(_CLAUSE,),
        evidence=(
            EvidenceBlock(
                name="note",
                media_type="text/plain",
                sha256="a" * 64,
                content="y" * 8000,
            ),
        ),
        manifest_hash=bytes(32),
        judge=judge,
        variants=2,
        threshold_bp=8000,
        min_confidence=8000,
        on_low_confidence="record",
        on_injection="record",
        always_run=True,
        prior_status=None,
        worker_model_id="worker-model",
        judge_model_id="judge-model",
        distinct_model="warn",
        token_budget=250_000,
        max_evidence_tokens=8000,
    )
    presented = variant_orders("quality", bytes(32), 1, [0], [[0, 1]]).chunks[0]
    assert isinstance(result, RubricAssessmentRecord)
    assert judge.requests
    for request in judge.requests:
        for block in request.evidence:
            assert hasattr(block, "chunk_index")
    by_variant = {
        request.variant_index: tuple(block.chunk_index for block in request.evidence)
        for request in judge.requests
    }
    assert by_variant[0] == (0, 1)
    if presented != (0, 1):
        assert 1 in by_variant
        assert by_variant[1] == presented
