"""R1-59 discovery learning status, decision, follow-ups, and acknowledgement."""

from dataclasses import dataclass

from assay.pipeline.discovery import (
    acknowledgement_link,
    discovery_decision,
    learning_status,
    record_followups,
)


@dataclass(frozen=True, slots=True)
class _FrozenResult:
    status: str
    reason: str
    gating: bool


def test_r1_59_informational_kpi_miss_accepts_discovery() -> None:
    hypothesis = _FrozenResult(status="pass", reason="hypothesis", gating=True)
    protocol = _FrozenResult(status="pass", reason="protocol", gating=True)
    results_recorded = _FrozenResult(
        status="pass", reason="results-recorded", gating=True
    )
    kpi_target = _FrozenResult(status="fail", reason="kpi_miss", gating=False)
    next_step = _FrozenResult(status="pass", reason="next-step", gating=True)
    results = (hypothesis, protocol, results_recorded, kpi_target, next_step)

    learned = learning_status(kpi_target)
    assert learned.status == "informational"
    assert learned.reason == "kpi_miss"

    assert discovery_decision(results) == "accepted"

    proposal = object()
    assert record_followups(
        (proposal,),
        work_type="discovery",
        decision="accepted",
        allowed=True,
    ) == (proposal,)

    assert acknowledgement_link(followup_id="follow-1", task_id="segment-tier-3") == (
        "follow-1",
        "segment-tier-3",
    )
