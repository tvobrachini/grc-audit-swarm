"""Gate 1 names the risks that got no control, and lists the suggestions."""

from unittest.mock import patch

import pytest
from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    crew_result,
    make_flow,
    make_racm,
)

from swarm.plan_notes import listed_risks, plan_notes
from swarm.schema import ControlTestStep


def _named(racm, listed):
    notes = plan_notes(racm, listed)
    assert notes is not None
    return [(n.id, n.text) for n in notes.risks_without_control]


def test_reads_the_risk_list():
    text = (
        "1. RISK-01 | Public buckets | Likelihood H | Impact H | Worse with RISK-02.\n\n"
        " **RISK-02** | Late detection | Likelihood: M\n"
        "- risk-03 | Title only"
    )
    assert listed_risks(text) == {
        "RISK-01": "Public buckets",
        "RISK-02": "Late detection",
        "RISK-03": "Title only",
    }


@pytest.mark.parametrize(
    "text",
    [
        "",
        "RISK-01 | A | H\nRisk two: no control stated",
        "RISK-01 | A | H\nRISK-01 | B | H",
        "RISK-01",
        "RISK-1 | A | H\nRISK-01 | B | H",
        "RISK-01 | A | H | why. RISK-02 | B | H | why",
        "RISK-01 | A | H | why\\nRISK-02 | B | H | why",
    ],
)
def test_a_list_that_cannot_be_read_in_full_is_not_used(text):
    assert listed_risks(text) == {}


def test_names_a_listed_risk_that_is_not_in_the_plan():
    listed = {"RISK-01": "Public buckets", "RISK-02": "Late detection"}
    assert _named(make_racm(), listed) == [("RISK-02", "Late detection")]


def test_a_risk_is_the_same_with_other_zeros():
    assert _named(make_racm(), {"RISK-1": "Public buckets"}) == []
    assert _named(make_racm(), {"RISK-10": "Ten"}) == [("RISK-10", "Ten")]


@pytest.mark.parametrize("listed", [None, {}, {"RISK-01": "Public buckets"}])
def test_names_a_risk_in_the_plan_without_controls(listed):
    racm = make_racm()
    racm.risks[0].controls = []
    assert [risk_id for risk_id, _ in _named(racm, listed)] == ["RISK-01"]
    notes = plan_notes(racm, listed)
    assert notes is not None and notes.risk_list_known is bool(listed)


def test_lists_the_suggestions_of_every_step_list():
    racm = make_racm()
    testing = racm.risks[0].controls[0].testing_procedures
    testing.test_of_design = [
        ControlTestStep(
            step_description="Suggestion, not in the scope: check MFA Delete: on or off",
            expected_result="For information",
        ),
        ControlTestStep(
            step_description="Read the suggestion box: any entry",
            expected_result="OK",
        ),
    ]
    testing.substantive_testing = [
        ControlTestStep(
            step_description="suggestion: RISK-02 was left out",
            expected_result="For information",
        )
    ]
    notes = plan_notes(racm, None)
    assert notes is not None
    assert [(s.id, s.text) for s in notes.suggestions] == [
        ("CTRL-01", "check MFA Delete: on or off"),
        ("CTRL-01", "suggestion: RISK-02 was left out"),
    ]


@pytest.mark.parametrize(
    "text, shown",
    [
        ("**Suggestion, not in the scope:** check X", "check X"),
        ("4. Suggestion, not in the scope: check X", None),
        ("Step 4: Suggestion, not in the scope: check X", None),
        ("Suggestions, not in the scope: check X", None),
        ("Suggestion, not in the scope. Check X", None),
        ("Suggestion, not in the scope - check MFA: on", None),
        ("Suggestion, not in the scope (CIS AWS Benchmark v3.0, 2.1.2): X", None),
    ],
)
def test_a_suggestion_in_other_words_is_shown_in_full(text, shown):
    racm = make_racm()
    racm.risks[0].controls[0].testing_procedures.substantive_testing = [
        ControlTestStep(step_description=text, expected_result="For information")
    ]
    notes = plan_notes(racm, None)
    assert notes is not None
    assert [s.text for s in notes.suggestions] == [shown or text]


def test_no_plan_no_notes():
    assert plan_notes(None, {"RISK-01": "Public buckets"}) is None


def test_planning_goes_on_without_a_risk_list():
    result = crew_result(1, APPROVED, make_racm())
    result.tasks_output = [t for t in result.tasks_output if t.name != "weighting_task"]
    flow = make_flow(1)
    with patch("swarm.audit_flow.PlanningCrew") as crew:
        crew.return_value.crew.return_value.kickoff.return_value = result
        flow.generate_planning()
    assert flow.state.status == "WAITING_HUMAN_GATE_1"
    notes = plan_notes(flow.state.racm_plan, flow.state.listed_risks)
    assert notes is not None and not notes.risk_list_known
