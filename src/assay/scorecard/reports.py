"""Scorecard report readings, layer counts, and checker grouping (R1-50)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol

from assay.contract.entities import RateReading, StandardIdentity
from assay.contract.schema import CheckerGroup, CheckerReport
from assay.scorecard.metrics import rate_bp, wilson_half_width_bp

_FULL_AGREEMENT = 10000


class _Criterion(Protocol):
    @property
    def check(self) -> str: ...

    @property
    def gating(self) -> bool: ...


class _CheckerRow(Protocol):
    @property
    def task_type(self) -> str: ...

    @property
    def standard_hash(self) -> str: ...

    @property
    def standard_ref(self) -> str | None: ...

    @property
    def standard_version(self) -> str | None: ...

    @property
    def accepted(self) -> bool: ...

    @property
    def negative(self) -> bool: ...

    @property
    def reviewed(self) -> bool: ...

    @property
    def disagree(self) -> bool: ...

    @property
    def leak_criterion(self) -> str | None: ...

    @property
    def gap(self) -> bool: ...

    @property
    def evaluation_error(self) -> bool: ...

    @property
    def injection(self) -> bool: ...

    @property
    def reassessment(self) -> bool: ...

    @property
    def reassessment_match(self) -> bool | None: ...

    @property
    def agreement_match(self) -> int | None: ...


@dataclass(frozen=True, slots=True)
class LayerCounts:
    deterministic: int
    rubric: int
    human: int
    non_gating: int
    total: int


@dataclass(frozen=True, slots=True)
class ClauseAgreement:
    agreement: int | None
    per_clause: Mapping[str, int]


def _reading(numerator: int, denominator: int) -> RateReading:
    value = rate_bp(numerator, denominator)
    half_width = wilson_half_width_bp(numerator, denominator)
    if value is None or half_width is None:
        return RateReading(value=None, n=0, confidence_half_width=None)
    return RateReading(
        value=value,
        n=denominator,
        confidence_half_width=half_width,
        statistical_half_width=half_width,
        disagreement_penalty=0,
    )


def acceptance_precision(accepted: int, negative: int) -> RateReading:
    """Share of accepted outcomes without a negative signal."""
    return _reading(accepted - negative, accepted)


def post_acceptance_failure(accepted: int, failed: int) -> RateReading:
    """Share of accepted outcomes that later failed."""
    return _reading(failed, accepted)


def audit_disagreement(reviewed: int, disagree: int) -> RateReading:
    """Share of audited verdicts the reviewer disagreed with."""
    return _reading(disagree, reviewed)


def layer_counts(criteria: Iterable[_Criterion]) -> LayerCounts:
    """Count criteria per check layer, plus non-gating criteria."""
    deterministic = rubric = human = non_gating = total = 0
    for criterion in criteria:
        total += 1
        if criterion.check == "deterministic":
            deterministic += 1
        elif criterion.check == "rubric":
            rubric += 1
        elif criterion.check == "human":
            human += 1
        if not criterion.gating:
            non_gating += 1
    return LayerCounts(
        deterministic=deterministic,
        rubric=rubric,
        human=human,
        non_gating=non_gating,
        total=total,
    )


def clause_agreement(
    left: Mapping[str, object], right: Mapping[str, object]
) -> ClauseAgreement:
    """Exact-match agreement over the union of clause keys."""
    per_clause: dict[str, int] = {}
    for key in sorted(left.keys() | right.keys()):
        matched = key in left and key in right and left[key] == right[key]
        per_clause[key] = _FULL_AGREEMENT if matched else 0
    matches = sum(1 for score in per_clause.values() if score == _FULL_AGREEMENT)
    return ClauseAgreement(
        agreement=rate_bp(matches, len(per_clause)),
        per_clause=per_clause,
    )


def _checker_group(rows: list[_CheckerRow]) -> CheckerGroup:
    first = rows[0]
    accepted = sum(1 for row in rows if row.accepted)
    negative = sum(1 for row in rows if row.accepted and row.negative)
    reviewed = sum(1 for row in rows if row.reviewed)
    disagree = sum(1 for row in rows if row.reviewed and row.disagree)
    graded = [row.agreement_match for row in rows if row.agreement_match is not None]
    reassessed = [row for row in rows if row.reassessment]
    leaks: dict[str, int] = {}
    for row in rows:
        if row.leak_criterion is not None:
            leaks[row.leak_criterion] = leaks.get(row.leak_criterion, 0) + 1
    return CheckerGroup(
        task_type=first.task_type,
        standard=StandardIdentity(
            ref=first.standard_ref,
            version=first.standard_version,
            hash=first.standard_hash,
        ),
        acceptance_precision=acceptance_precision(accepted, negative),
        audit_disagreement=audit_disagreement(reviewed, disagree),
        rubric_human_agreement=_reading(
            sum(1 for match in graded if match == 1), len(graded)
        ),
        readback_leaks=sum(leaks.values()),
        leaks_by_criterion={key: leaks[key] for key in sorted(leaks)},
        gap_count=sum(1 for row in rows if row.gap),
        evaluation_error_count=sum(1 for row in rows if row.evaluation_error),
        injection_suspected_count=sum(1 for row in rows if row.injection),
        reassessment_comparison=_reading(
            sum(1 for row in reassessed if row.reassessment_match), len(reassessed)
        ),
    )


def group_checker(rows: Iterable[_CheckerRow]) -> CheckerReport:
    """Group checker rows by task type and standard hash into a report."""
    grouped: dict[tuple[str, str], list[_CheckerRow]] = {}
    for row in rows:
        grouped.setdefault((row.task_type, row.standard_hash), []).append(row)
    groups = tuple(_checker_group(grouped[key]) for key in sorted(grouped))
    return CheckerReport(schema="assay/v0.1", groups=groups)


__all__ = [
    "ClauseAgreement",
    "LayerCounts",
    "acceptance_precision",
    "audit_disagreement",
    "clause_agreement",
    "group_checker",
    "layer_counts",
    "post_acceptance_failure",
]
