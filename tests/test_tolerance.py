"""A tolerance in the RACM: where its basis has to be, and that an audit without
one does not change."""

import io
import json
from datetime import UTC, datetime

import pytest
from flow_builders import APPROVED, crew_result, make_flow, make_racm, run_phase
from openpyxl import load_workbook
from pydantic import ValidationError

from api.exports import ExportContext, racm_xlsx
from api.scope_document import ExtractedDocument, merge_business_context
from swarm.audit_flow import AuditFlow
from swarm.prompt_inputs import racm_summary, racm_test_plan
from swarm.schema import RiskControlMatrixSchema, Tolerance
from swarm.tolerance import tolerance_text
from swarm.trail import artifact_digest, changed_since_approval

TODAY = datetime.now(UTC).date().isoformat()
BASIS = "at least 95% of IAM users must have MFA"
FIVE_PERCENT = {
    "max_failed_percent": 5,
    "basis": BASIS,
    "measure": "iam_users_without_mfa",
}
# A RACM as stored before the field existed, and the digest its approval sealed,
# computed by the code of commit 0d4a1bc.
SEALED = """{"theme": "IAM", "risks": [{"risk_id": "R1", "description": "Access",
"regulatory_mapping": ["CIS"], "controls": [{"control_id": "C1",
"description": "All users have MFA", "testing_procedures":
{"test_of_design": [], "test_of_effectiveness": []}}]}]}"""
SEALED_DIGEST = "63660b34ea9e3d7f1d13d14225d9a687ddedc1403eb27c18a4dbb61ee4f85868"  # pragma: allowlist secret


def _racm(**changes):
    racm = make_racm()
    tolerance = Tolerance.model_validate(FIVE_PERCENT | changes)
    racm.risks[0].controls[0].tolerance = tolerance
    return racm


def _planned(racm, context="", *notes):
    """The flow at Gate 1 after planning drafted ``racm``."""
    flow = make_flow(1)
    for note in filter(None, notes):
        trail = flow.state.approval_trail
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
        flow.state.approval_trail = trail
        flow.return_for_rework(1, "Lea", note)
    flow.state.business_context = context
    run_phase(flow, 1, [crew_result(1, APPROVED, racm)])
    assert flow.state.status == "WAITING_HUMAN_GATE_1"
    return flow


def _tolerance(flow):
    return flow.state.racm_plan.risks[0].controls[0].tolerance


def test_audit_sealed_before_the_field_existed():
    racm = RiskControlMatrixSchema.model_validate_json(SEALED)
    assert artifact_digest(racm) == SEALED_DIGEST
    approval = {
        "action": "gate_approval",
        "gate": "Gate 1 (Planning)",
        "artifact": "racm_plan",
        "artifact_digest": SEALED_DIGEST,
    }
    assert changed_since_approval([approval], {"racm_plan": racm}) == []
    assert "tolerance" not in json.dumps(racm.model_dump())
    assert "tolerance" not in racm.model_dump_json()


def test_tolerance_is_sealed_and_survives_storage():
    racm = _racm()
    stored = RiskControlMatrixSchema.model_validate_json(racm.model_dump_json())
    assert stored == racm
    assert artifact_digest(stored) == artifact_digest(racm)
    assert artifact_digest(racm) != artifact_digest(make_racm())


def test_the_models_are_not_offered_the_field():
    schema = json.dumps(RiskControlMatrixSchema.model_json_schema())
    assert "olerance" not in schema
    for text in (racm_test_plan, racm_summary):
        assert text(_racm()) == text(make_racm())


@pytest.mark.parametrize(
    "limits",
    [
        {"max_failed_percent": None},
        {"max_failed_count": 1},
        {"max_failed_percent": 0},
        {"max_failed_percent": 100},
        {"max_failed_percent": float("nan")},
        {"max_failed_percent": None, "max_failed_count": 0},
    ],
)
def test_exactly_one_limit(limits):
    with pytest.raises(ValidationError):
        Tolerance.model_validate(FIVE_PERCENT | limits)


def _document(text):
    return merge_business_context(
        "Payroll audit.", ExtractedDocument("p.txt", text, False)
    )


@pytest.mark.parametrize(
    ("changes", "context", "note", "source"),
    [
        ({}, f"Policy: {BASIS}.", None, "the scope"),
        (
            {},
            _document(f"4.2 {BASIS}".replace(" IAM", "\nIAM")),
            None,
            "the uploaded document",
        ),
        ({}, "", f"Allow this: {BASIS}", f"the rework note of Lea of {TODAY}"),
        (
            {
                "max_failed_percent": None,
                "max_failed_count": 2,
                "basis": "up to 2 users without MFA",
            },
            "We accept up to 2 users without MFA.",
            None,
            "the scope",
        ),
    ],
)
def test_basis_that_is_found(changes, context, note, source):
    flow = _planned(_racm(**changes), context, note)
    assert _tolerance(flow) is not None
    dossier = flow.state.current_human_dossier
    assert f"CTRL-01 (basis in {source})" in dossier
    assert "more than the limit make a pass an Exception" in dossier


@pytest.mark.parametrize(
    ("changes", "context", "reason"),
    [
        ({}, "Fintech", "its basis was not found"),
        ({}, BASIS.replace("95", "99"), "its basis was not found"),
        # The quote is there, but not with this limit.
        ({"max_failed_percent": 10}, BASIS, "its basis does not state the limit"),
        (
            {"basis": "IAM users must have MFA"},
            BASIS,
            "its basis does not state the limit",
        ),
        ({"basis": "95%"}, BASIS, "its basis was not found"),
        # A number of users says nothing about buckets.
        (
            {
                "max_failed_percent": None,
                "max_failed_count": 5,
                "basis": "at most 5 users may fail",
                "measure": "public_s3_buckets",
            },
            "at most 5 users may fail",
            "its basis does not state the limit",
        ),
    ],
)
def test_tolerance_that_is_dropped(changes, context, reason):
    flow = _planned(_racm(**changes), context)
    assert _tolerance(flow) is None
    assert artifact_digest(flow.state.racm_plan) == artifact_digest(make_racm())
    dossier = flow.state.current_human_dossier
    assert "CTRL-01" in dossier and reason in dossier


@pytest.mark.parametrize(
    ("limit", "basis", "text", "kept"),
    [
        ("5%", "5% may lack MFA", "at most 0.5% may lack MFA", False),
        ("5%", "95% must have MFA", "99.95% must have MFA", False),
        ("5%", "5% may lack MFA", "at most 15% may lack MFA", False),
        ("5%", "users without MFA: 5%", "Xusers without MFA: 5%", False),
        (5, "users without MFA: 5", "users without MFA: 5.5", False),
        (5, "users without MFA: 5", "users without MFA: 5 Percent", False),
        (10, "users without MFA: 10", "users without MFA: 10 000", False),
        (500, "500 users may lack MFA", "1 500 users may lack MFA", False),
        # One clean match is enough.
        ("5%", "5% may lack MFA", "15% may lack MFA; 5% may lack MFA.", True),
        (5, "at most 5% may fail", None, False),
        (5, "at most 5 percent may fail", None, False),
        (1, "at most 1,000 users may fail", None, False),
        (1000, "at most 1,000 users may fail", None, True),
        (1000, "at most 1.000 users may fail", None, True),
        (1, "at most 1 000% may fail", None, False),
        ("2.5%", "at most 2,5% may fail", None, True),
        ("50%", "at most 0.050% may fail", None, False),
        ("50%", "at most 50 per cent may fail", None, True),
        # Not certainly a plain count.
        (5, "at most 5, which is 1％, may fail", None, False),
        (5, "at most 5 (five) pct may fail", None, False),
        (5, "at most 5‰ of users may fail", None, False),
        (5, "at most 3-5 users may fail", None, False),
        (5, "at most 5–10 users may fail", None, False),
        (1, "at most 1/5 of users may fail", None, False),
        (10, "at most 10'000 users may fail", None, False),
        (10, "at most 10’000 users may fail", None, False),
        (5, "at most 5k users may fail", None, False),
        (5, "at most 5 thousand may fail", None, False),
        (5, "failures allowed: 5", "failures allowed: 5-10%", False),
        (5, "failures allowed: 5", "failures allowed: 5 (five) percent", False),
        (5, "failures allowed: 5", "failures allowed: 5K", False),
        (5, "5 failures allowed", "3-5 failures allowed", False),
        (5, "5 failures allowed", "- 5 failures allowed", True),
        (5, "failures allowed: 5", "failures allowed: 5. Then", True),
        (5, "at most 5 may fail", None, False),
        (5, "at most 5 per 100 may fail", None, False),
        (5, "at most 5 users per 100 may fail", None, False),
        (5, "at most 5 users", "at most 5 users out of every 100", False),
        (5, "5 users may fail", "of every hundred, 5 users may fail", False),
        (5, "failures allowed: 5", "percentage of failures allowed: 5", False),
        (5, "failures allowed: 5", "failures allowed: 5:100", False),
        (5, "at most 5 to 10 users may fail", None, False),
        (5, "at most 5e3 users may fail", None, False),
        (5, "at most 5 dozen users may fail", None, False),
        (5, "at most 5 basis points may fail", None, False),
        (5, "at most 5 parts per thousand", None, False),
        (5, "at most 5 users max. per team", None, False),
        (
            5,
            "at most 5 IAM users may fail",
            "In 2026, at most 5 IAM users may fail",
            False,
        ),
        (
            5,
            "at most 5 IAM users may fail",
            "In 2026: 3%. So at most 5 IAM users may fail. 7",
            True,
        ),
        (5, "at most 5 users out of twenty may fail", None, False),
        (5, "at most 5 users in Twenty-five may fail", None, False),
        (5, "at most 5 users, or a tenth of them", None, False),
        (5, "at most 5 users in eighteen may fail", None, False),
        (5, "at most 5 accounts may fail", None, True),
        (5, "the check is performed: 5 users of the tenant may fail", None, True),
        # Drafted the wrong way round.
        ("95%", BASIS, None, False),
    ],
)
def test_number_in_the_basis(limit, basis, text, kept):
    percent = float(limit[:-1]) if isinstance(limit, str) else None
    count = None if percent else limit
    racm = _racm(max_failed_percent=percent, max_failed_count=count, basis=basis)
    flow = _planned(racm, text or basis)
    assert (_tolerance(flow) is not None) == kept
    if limit == "95%":
        assert "more than 50% may fail" in flow.state.current_human_dossier


@pytest.mark.parametrize(
    "value",
    [
        "5%",
        {},
        "none",
        [],
        {"max_failed_percent": 5},
        # The form before `measure`.
        {"max_failed_percent": 5, "basis": BASIS, "population": "all_iam_users"},
        FIVE_PERCENT | {"measure": "old_access_keys"},
        FIVE_PERCENT | {"max_failed_count": 1},
    ],
)
def test_malformed_tolerance_does_not_reject_the_plan(value):
    data = make_racm().model_dump(mode="json")
    data["risks"][0]["controls"][0]["tolerance"] = value
    racm = RiskControlMatrixSchema.model_validate_json(json.dumps(data))
    assert artifact_digest(racm) == artifact_digest(make_racm())
    dossier = _planned(racm).state.current_human_dossier
    assert "CTRL-01 (it cannot be read)" in dossier


def test_later_note_may_withdraw_it():
    later = "A later Gate 1 note exists: check that it does not withdraw it"
    withdrawn = "No tolerance after all."
    for context, notes, shown in (
        ("", [BASIS], False),
        ("", [BASIS, withdrawn], True),
        ("", [withdrawn, BASIS], False),
        (BASIS, [withdrawn], True),
        (BASIS, [], False),
    ):
        flow = _planned(_racm(), context, *notes)
        assert (later in flow.state.current_human_dossier) == shown


def test_only_a_return_of_planning_at_gate_1_is_a_basis():
    flow = make_flow(1)
    for entry in (
        {"action": "retry", "artifact": "racm_plan"},
        {"action": "return_for_rework", "artifact": "working_papers"},
    ):
        flow._stamp_trail("x", "Lea", notes=BASIS, **entry)
    run_phase(flow, 1, [crew_result(1, APPROVED, _racm())])
    assert _tolerance(flow) is None


def test_qa_override_checks_it_too():
    flow = AuditFlow(initial_status="QA_REJECTED_PHASE_1")
    flow.state.racm_plan = _racm()
    flow.override_qa_rejection(1, "Lea", "Accepted")
    assert _tolerance(flow) is None
    assert "its basis was not found" in flow.state.current_human_dossier
    sealed = flow.state.approval_trail[-1]["artifact_digest"]
    assert sealed == artifact_digest(flow.state.racm_plan)


@pytest.mark.parametrize(
    ("limit", "text"),
    [
        ({"max_failed_percent": 49.99999999}, "49.99999999% of all IAM users may be"),
        ({"max_failed_percent": 50}, "50% of all IAM users may be"),
        ({"max_failed_percent": 0.00001}, "0.00001% of all IAM users may be"),
        (
            {"max_failed_percent": None, "max_failed_count": 1000000},
            "1000000 of all IAM users may be",
        ),
    ],
)
def test_the_exact_limit_is_shown(limit, text):
    tolerance = Tolerance.model_validate(FIVE_PERCENT | limit)
    assert tolerance_text(tolerance) == f"At most {text} without MFA"


def test_racm_xlsx():
    gate_1 = ExportContext("s", "Audit", "WAITING_HUMAN_GATE_1")
    rejected = ExportContext("s", "Audit", "QA_REJECTED_PHASE_1")
    rows = []
    for racm, context in (
        (_racm(), gate_1),
        (make_racm(), gate_1),
        (_racm(), rejected),
    ):
        sheet = load_workbook(io.BytesIO(racm_xlsx(racm, context)))["Controls"]
        header, row = sheet.iter_rows(values_only=True)
        rows.append(dict(zip(header, row, strict=True)))
    assert rows[0]["Tolerance"] == (
        "At most 5% of all IAM users may be without MFA. A pass with counted "
        "failures within the limit needs a supervisor's override; more are an "
        "Exception."
    )
    assert rows[2]["Tolerance"].endswith("Exception. Not checked yet.")
    assert rows[0]["Tolerance Basis"] == BASIS
    assert not rows[1]["Tolerance"] and not rows[1]["Tolerance Basis"]
