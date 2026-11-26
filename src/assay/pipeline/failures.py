"""Assessment-failure retry and commit planning (LLD-06 §6).

Pure planning only: this module appends no event, writes no scorecard fact,
and issues no verdict.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Generic, Literal, TypeVar

__all__ = [
    "RETRYABLE_FAULT_CODES",
    "DependencyFault",
    "FailurePlan",
    "RunResult",
    "attempt_budget",
    "backoff_ms",
    "fault_is_retryable",
    "plan_failure",
    "run_dependency",
]

T = TypeVar("T")

RETRYABLE_FAULT_CODES: frozenset[str] = frozenset(
    {
        "dependency_timeout",
        "dependency_dns",
        "dependency_tls",
        "dependency_service",
        "judge_unreachable",
        "sandbox_infrastructure",
    }
)

_BACKOFF_BASE_MS: Final[int] = 250
_BACKOFF_CAP_MS: Final[int] = 2000


class DependencyFault(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class FailurePlan:
    new_count: int | None
    escalation: bool
    verdict: Literal[False]
    scorecard: Literal[False]
    retryable: bool
    event: Literal["assessment.failed"]


@dataclass(frozen=True, slots=True)
class RunResult(Generic[T]):
    attempts: int
    exhausted: bool
    value: T | None


def fault_is_retryable(code: str) -> bool:
    return code in RETRYABLE_FAULT_CODES


def backoff_ms(attempt: int) -> int:
    delay = _BACKOFF_BASE_MS
    for _ in range(1, attempt):
        delay *= 2
        if delay >= _BACKOFF_CAP_MS:
            return _BACKOFF_CAP_MS
    return delay


def attempt_budget(max_retries: int) -> int:
    return 1 + max_retries


def plan_failure(
    *,
    kind: str,
    stored_count: int,
    escalate_after: int,
    code: str,
) -> FailurePlan:
    if kind == "record":
        record_count = stored_count + 1
        new_count: int | None = record_count
        escalation = stored_count < escalate_after <= record_count
    elif kind == "reassessment":
        new_count = None
        escalation = False
    else:
        raise ValueError(f"unknown assessment kind: {kind!r}")
    return FailurePlan(
        new_count=new_count,
        escalation=escalation,
        verdict=False,
        scorecard=False,
        retryable=fault_is_retryable(code),
        event="assessment.failed",
    )


def run_dependency(
    call: Callable[[], T],
    *,
    max_retries: int,
    sleeps: list[int],
) -> RunResult[T]:
    budget = attempt_budget(max_retries)
    attempt = 0
    while True:
        attempt += 1
        try:
            value = call()
        except DependencyFault as fault:
            if not fault_is_retryable(fault.code) or attempt >= budget:
                return RunResult(attempts=attempt, exhausted=True, value=None)
            sleeps.append(backoff_ms(attempt))
            continue
        return RunResult(attempts=attempt, exhausted=False, value=value)
