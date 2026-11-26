"""Discovery learning status, decision, follow-ups, and acknowledgement links.

LLD-06 §4: a non-gating pass or fail becomes informational and keeps its
reason; a skipped non-gating result stays skipped. Only gating results affect
the decision.

LLD-06 §8: follow-ups are recorded only for an accepted discovery outcome
when policy allows them. Assay does not create a task.
"""

from types import SimpleNamespace

import pytest

from assay.pipeline.discovery import (
    acknowledgement_link,
    discovery_decision,
    learning_status,
    record_followups,
    signoff_decision,
)


def _result(status, *, gating, reason):
    return SimpleNamespace(status=status, reason=reason, gating=gating)


class TestLearningStatus:
    def test_nongating_pass_becomes_informational_and_keeps_reason(self):
        got = learning_status(_result("pass", gating=False, reason="passed"))

        assert got.status == "informational"
        assert got.reason == "passed"
        assert got.gating is False

    def test_nongating_fail_becomes_informational_and_keeps_reason(self):
        got = learning_status(_result("fail", gating=False, reason="assertion_failed"))

        assert got.status == "informational"
        assert got.reason == "assertion_failed"
        assert got.gating is False

    @pytest.mark.parametrize("reason", ["condition_false", "prior_gate_failed"])
    def test_skipped_nongating_stays_skipped(self, reason):
        got = learning_status(_result("skipped", gating=False, reason=reason))

        assert got.status == "skipped"
        assert got.reason == reason
        assert got.gating is False

    def test_gating_pass_stays_pass(self):
        got = learning_status(_result("pass", gating=True, reason="passed"))

        assert got.status == "pass"
        assert got.reason == "passed"
        assert got.gating is True

    def test_gating_fail_stays_fail(self):
        got = learning_status(_result("fail", gating=True, reason="assertion_failed"))

        assert got.status == "fail"
        assert got.reason == "assertion_failed"
        assert got.gating is True


class TestDiscoveryDecision:
    def test_gating_fail_returns_rejected(self):
        gating_fail = _result("fail", gating=True, reason="assertion_failed")
        nongating_pass = _result("pass", gating=False, reason="passed")
        nongating_fail = _result("fail", gating=False, reason="assertion_failed")

        assert discovery_decision((gating_fail,)) == "rejected"
        assert discovery_decision((nongating_pass, gating_fail)) == "rejected"
        assert discovery_decision((gating_fail, nongating_fail)) == "rejected"

    def test_nongating_fail_with_gating_pass_returns_accepted(self):
        gating_pass = _result("pass", gating=True, reason="passed")
        nongating_fail = _result("fail", gating=False, reason="assertion_failed")

        assert discovery_decision((gating_pass, nongating_fail)) == "accepted"
        assert discovery_decision((nongating_fail, gating_pass)) == "accepted"

    def test_nongating_fail_alone_returns_accepted(self):
        nongating_fail = _result("fail", gating=False, reason="assertion_failed")

        assert discovery_decision((nongating_fail,)) == "accepted"

    def test_no_gating_fail_and_no_open_gating_returns_accepted(self):
        results = (
            _result("pass", gating=True, reason="passed"),
            _result("skipped", gating=True, reason="condition_false"),
            _result("informational", gating=False, reason="assertion_failed"),
        )

        assert discovery_decision(results) == "accepted"
        assert discovery_decision(()) == "accepted"

    def test_open_nongating_result_does_not_change_acceptance(self):
        results = (
            _result("pass", gating=True, reason="passed"),
            _result("open", gating=False, reason="open"),
        )

        assert discovery_decision(results) == "accepted"

    def test_open_gating_without_gating_fail_returns_escalated(self):
        open_gating = _result("open", gating=True, reason="open")
        gating_pass = _result("pass", gating=True, reason="passed")

        assert discovery_decision((open_gating,)) == "escalated"
        assert discovery_decision((gating_pass, open_gating)) == "escalated"

    def test_gating_fail_rejects_when_another_gating_result_is_open(self):
        results = (
            _result("fail", gating=True, reason="assertion_failed"),
            _result("open", gating=True, reason="open"),
        )

        assert discovery_decision(results) == "rejected"


class TestRecordFollowups:
    def test_accepted_discovery_with_allowed_policy_returns_same_proposals(self):
        first = SimpleNamespace(summary="limit")
        second = SimpleNamespace(summary="gap")

        got = record_followups(
            (first, second),
            work_type="discovery",
            decision="accepted",
            allowed=True,
        )

        assert isinstance(got, tuple)
        assert got == (first, second)
        assert got[0] is first
        assert got[1] is second
        assert not hasattr(got, "task_id")
        assert not hasattr(first, "task_id")
        assert not hasattr(second, "task_id")

    def test_empty_proposals_stay_empty_when_recording_is_allowed(self):
        got = record_followups(
            (),
            work_type="discovery",
            decision="accepted",
            allowed=True,
        )

        assert got == ()

    @pytest.mark.parametrize(
        ("work_type", "decision", "allowed"),
        [
            ("discovery", "rejected", True),
            ("discovery", "escalated", True),
            ("discovery", "accepted", False),
            ("record", "accepted", True),
            ("reassessment", "accepted", True),
        ],
    )
    def test_followups_are_withheld_unless_every_condition_holds(
        self, work_type, decision, allowed
    ):
        proposal = SimpleNamespace(summary="limit")

        got = record_followups(
            (proposal,),
            work_type=work_type,
            decision=decision,
            allowed=allowed,
        )

        assert got == ()
        assert not hasattr(got, "task_id")
        assert not hasattr(proposal, "task_id")


class TestSignoffDecision:
    @pytest.mark.parametrize(
        ("proposals", "resolved"),
        [
            ((SimpleNamespace(summary="limit"),), False),
            ((SimpleNamespace(summary="limit"),), True),
            ((), False),
        ],
    )
    def test_rejected_stays_rejected_when_signoff_is_required(
        self, proposals, resolved
    ):
        assert (
            signoff_decision(
                require_signoff=True,
                proposals=proposals,
                resolved=resolved,
                automated="rejected",
            )
            == "rejected"
        )

    def test_unresolved_signoff_with_proposals_returns_escalated(self):
        assert (
            signoff_decision(
                require_signoff=True,
                proposals=(SimpleNamespace(summary="limit"),),
                resolved=False,
                automated="accepted",
            )
            == "escalated"
        )

    def test_resolved_signoff_with_proposals_returns_accepted(self):
        assert (
            signoff_decision(
                require_signoff=True,
                proposals=(
                    SimpleNamespace(summary="limit"),
                    SimpleNamespace(summary="gap"),
                ),
                resolved=True,
                automated="accepted",
            )
            == "accepted"
        )

    def test_required_signoff_with_no_proposals_returns_automated(self):
        assert (
            signoff_decision(
                require_signoff=True,
                proposals=(),
                resolved=False,
                automated="accepted",
            )
            == "accepted"
        )

    @pytest.mark.parametrize("automated", ["accepted", "rejected", "escalated"])
    def test_signoff_not_required_returns_automated(self, automated):
        assert (
            signoff_decision(
                require_signoff=False,
                proposals=(SimpleNamespace(summary="limit"),),
                resolved=False,
                automated=automated,
            )
            == automated
        )


class TestAcknowledgementLink:
    def test_returns_only_followup_id_and_task_id(self):
        got = acknowledgement_link(followup_id="followup-1", task_id="task-1")

        assert isinstance(got, tuple)
        assert len(got) == 2
        assert got == ("followup-1", "task-1")
        assert isinstance(got[0], str)
        assert isinstance(got[1], str)

    def test_returns_task_id_unchanged(self):
        got = acknowledgement_link(followup_id="followup-1", task_id=" task-1 ")

        assert got == ("followup-1", " task-1 ")

    @pytest.mark.parametrize("task_id", ["", " ", "\t", "\n", " \t\n "])
    def test_empty_or_whitespace_task_id_raises_value_error(self, task_id):
        with pytest.raises(ValueError):
            acknowledgement_link(followup_id="followup-1", task_id=task_id)
