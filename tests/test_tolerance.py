"""A tolerance in the RACM: where its basis has to be, and that an audit without
one does not change."""

import io
import json

import pytest
from flow_builders import APPROVED, crew_result, make_flow, make_racm, run_phase
from openpyxl import load_workbook
from pydantic import ValidationError

from api.exports import ExportContext, racm_xlsx
from api.scope_document import ExtractedDocument, merge_business_context
from swarm.audit_flow import AuditFlow
from swarm.prompt_inputs import racm_summary, racm_test_plan
from swarm.schema import RiskControlMatrixSchema, Tolerance
from swarm.trail import artifact_digest, changed_since_approval

BASIS = "at least 95% of IAM users must have MFA"
FIVE_PERCENT = {
    "max_failed_percent": 5,
    "basis": BASIS,
    "population": "all_iam_users",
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


def _planned(racm, context="", note=None):
    """The flow at Gate 1 after planning drafted ``racm``."""
    flow = make_flow(1)
    if note:
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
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
        ({}, "", f"Allow this: {BASIS}", "the rework note of Lea"),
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
    assert f"CTRL-01 (basis in {source})" in flow.state.current_human_dossier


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
        ({"population": "privileged_users"}, BASIS, "only part of a population"),
    ],
)
def test_tolerance_that_is_dropped(changes, context, reason):
    flow = _planned(_racm(**changes), context)
    assert _tolerance(flow) is None
    assert artifact_digest(flow.state.racm_plan) == artifact_digest(make_racm())
    dossier = flow.state.current_human_dossier
    assert "CTRL-01" in dossier and reason in dossier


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


def test_racm_xlsx():
    context = ExportContext("s", "Audit", "WAITING_HUMAN_GATE_1")
    rows = []
    for racm in (_racm(), make_racm()):
        sheet = load_workbook(io.BytesIO(racm_xlsx(racm, context)))["Controls"]
        header, row = sheet.iter_rows(values_only=True)
        rows.append(dict(zip(header, row, strict=True)))
    assert rows[0]["Tolerance (shown only)"] == "At most 5% of all IAM users may fail"
    assert rows[0]["Tolerance Basis"] == BASIS
    assert not rows[1]["Tolerance (shown only)"] and not rows[1]["Tolerance Basis"]
