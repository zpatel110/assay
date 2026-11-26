"""Unit tests for assessment-failure retry and commit planning.

LLD-06 §6. Product code lives in `assay.pipeline.failures`, which this
suite imports before that module exists.
"""

from __future__ import annotations

import pytest

from assay.pipeline.failures import (
    DependencyFault,
    attempt_budget,
    backoff_ms,
    fault_is_retryable,
    plan_failure,
    run_dependency,
)

RETRYABLE_CODES = (
    "dependency_timeout",
    "dependency_dns",
    "dependency_tls",
    "dependency_service",
    "judge_unreachable",
    "sandbox_infrastructure",
)

TERMINAL_CODES = (
    "dependency_redirect",
    "dependency_auth",
    "context_parser",
    "evidence_unavailable",
    "judge_malformed",
    "judge_out_of_scale",
    "judge_budget_exhausted",
    "judge_independence",
    "compiled_contract_invalid",
    "compiled_artifact_unsupported",
    "compiled_recompile_mismatch",
    "shared_fetch_scope_mismatch",
    "not_assessable",
)


@pytest.mark.parametrize("code", RETRYABLE_CODES)
def test_fault_is_retryable_for_transport_judge_and_sandbox(code: str) -> None:
    assert fault_is_retryable(code) is True


@pytest.mark.parametrize("code", TERMINAL_CODES)
def test_fault_is_not_retryable_for_terminal_assessment_codes(code: str) -> None:
    assert fault_is_retryable(code) is False


@pytest.mark.parametrize(
    ("attempt", "expected_ms"),
    (
        (1, 250),
        (2, 500),
        (3, 1000),
        (4, 2000),
        (5, 2000),
    ),
)
def test_backoff_ms_doubles_from_250_and_caps_at_2000_without_jitter(
    attempt: int,
    expected_ms: int,
) -> None:
    assert backoff_ms(attempt) == expected_ms


@pytest.mark.parametrize("max_retries", (0, 1, 2, 5))
def test_attempt_budget_is_one_plus_max_retries(max_retries: int) -> None:
    assert attempt_budget(max_retries) == 1 + max_retries


def test_record_failure_increments_from_zero_without_escalation() -> None:
    planned = plan_failure(
        kind="record",
        stored_count=0,
        escalate_after=3,
        code="dependency_timeout",
    )

    assert planned.new_count == 1
    assert planned.escalation is False
    assert planned.verdict is False
    assert planned.scorecard is False
    assert planned.retryable is True
    assert planned.event == "assessment.failed"


def test_record_failure_opens_one_escalation_when_count_reaches_threshold() -> None:
    planned = plan_failure(
        kind="record",
        stored_count=2,
        escalate_after=3,
        code="dependency_timeout",
    )

    assert planned.new_count == 3
    assert planned.escalation is True
    assert planned.verdict is False
    assert planned.scorecard is False
    assert planned.retryable is True
    assert planned.event == "assessment.failed"


def test_record_failure_past_threshold_raises_count_without_another_escalation() -> (
    None
):
    planned = plan_failure(
        kind="record",
        stored_count=3,
        escalate_after=3,
        code="dependency_timeout",
    )

    assert planned.new_count == 4
    assert planned.escalation is False
    assert planned.verdict is False
    assert planned.scorecard is False
    assert planned.retryable is True
    assert planned.event == "assessment.failed"


def test_reassessment_failure_appends_event_without_projection_or_escalation() -> None:
    planned = plan_failure(
        kind="reassessment",
        stored_count=2,
        escalate_after=3,
        code="dependency_auth",
    )

    assert planned.new_count is None
    assert planned.escalation is False
    assert planned.verdict is False
    assert planned.scorecard is False
    assert planned.retryable is False
    assert planned.event == "assessment.failed"


def test_retryable_dependency_uses_full_budget_then_stops() -> None:
    calls = 0
    sleeps: list[int] = []

    def call() -> str:
        nonlocal calls
        calls += 1
        raise DependencyFault("dependency_timeout")

    result = run_dependency(call, max_retries=2, sleeps=sleeps)

    assert calls == 3
    assert result.attempts == 3
    assert result.exhausted is True
    assert sleeps == [250, 500]


def test_auth_dependency_is_not_retried() -> None:
    calls = 0
    sleeps: list[int] = []

    def call() -> str:
        nonlocal calls
        calls += 1
        raise DependencyFault("dependency_auth")

    result = run_dependency(call, max_retries=2, sleeps=sleeps)

    assert calls == 1
    assert result.attempts == 1
    assert result.exhausted is True
    assert sleeps == []


def test_dependency_returns_on_second_attempt() -> None:
    calls = 0
    sleeps: list[int] = []

    def call() -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise DependencyFault("dependency_timeout")
        return "ok"

    result = run_dependency(call, max_retries=2, sleeps=sleeps)

    assert calls == 2
    assert result.attempts == 2
    assert result.exhausted is False
    assert result.value == "ok"
    assert sleeps == [250]
