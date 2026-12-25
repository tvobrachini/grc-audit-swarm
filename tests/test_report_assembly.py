"""
The final report is what the tone QA reviewed (DECISIONS.md ADR-001, note of
2026-12-23). Runs the real ReportingCrew through AuditFlow with a fake
completion function in the gateway: no network, no model.
"""

import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import make_racm  # type: ignore[import-not-found]

from swarm.audit_flow import AuditFlow
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.llm_gateway import ZeroFrameworkLLMGateway
from swarm.schema import (
    AuditFindingSchema,
    DeficiencyEvaluationSchema,
    DeficiencyEvaluationSetSchema,
    FinalReportSchema,
    OSCAL_SAR_ImportAP,
    OSCAL_SAR_Metadata,
    OSCAL_SAR_Observation,
    OSCAL_SAR_Result,
    OSCAL_SAR_Schema,
    QA_PushbackSchema,
    WorkingPaperSchema,
)

DRAFT = "CTRL-01: public access is not blocked. Proposed High."
SUMMARY = "One High-rated deficiency: customer data is publicly readable."
NARRATIVE = "Bucket policy allows public reads."


def _evaluation(
    classification: str, covered: str = "CTRL-01"
) -> DeficiencyEvaluationSchema:
    return DeficiencyEvaluationSchema(
        deficiency_id="DEF-01",
        title="Public access",
        related_findings=[covered],
        compensating_controls="None identified",
        likelihood="High",
        magnitude="High",
        classification=classification,
        rationale="Exposed.",
    )


OSCAL = OSCAL_SAR_Schema(
    metadata=OSCAL_SAR_Metadata(title="S3", last_modified="2026-10-24", version="1"),
    import_ap=OSCAL_SAR_ImportAP(href="RACM"),
    results=[
        OSCAL_SAR_Result(
            assessment_result_id="r-1",
            start_date="2026-10-24",
            end_date="2026-10-24",
            observations=[
                OSCAL_SAR_Observation(
                    observation_id="o-1",
                    description=NARRATIVE,
                    methods=["test"],
                    subjects=["CTRL-01"],
                    relevant_evidence=[],
                )
            ],
        )
    ],
)


class _Model:
    """Answers every reporting task; a model asked to assemble the report
    changes it."""

    def __init__(self, *, approved: bool = True, draft: str = DRAFT):
        self.approved = approved
        self.draft = draft
        self.prompts: dict[type, str] = {}
        self.sent: list[str] = []
        self.covered = "CTRL-01"

    def __call__(self, *, spec, system_prompt, user_prompt, response_model):
        self.prompts[response_model] = user_prompt
        self.sent.append(user_prompt)
        if response_model is DeficiencyEvaluationSetSchema:
            return DeficiencyEvaluationSetSchema(
                deficiency_scale="Risk rating",
                evaluations=[_evaluation("High", self.covered)],
            )
        if response_model is QA_PushbackSchema:
            reason = None if self.approved else "Softened."
            return QA_PushbackSchema(approved=self.approved, rejection_reason=reason)
        if response_model is OSCAL_SAR_Schema:
            return OSCAL
        if response_model is FinalReportSchema:
            return FinalReportSchema(
                executive_summary="Everything is fine.",
                detailed_report="Nothing to report.",
                compliance_tone_approved=False,
                deficiency_scale="Risk rating",
                deficiency_evaluations=[_evaluation("Low")],
            )
        summary = user_prompt.startswith("Consume the Draft Audit Report")
        return {"content": SUMMARY if summary else self.draft}


def _run(model: _Model, monkeypatch) -> AuditFlow:
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.delenv("DEMO_MODE", raising=False)
    monkeypatch.delenv("AUDIT_STRICT_LINTER", raising=False)
    quote = "BlockPublicAcls: false for bucket exports"
    record = EvidenceAssuranceProtocol.register_evidence(quote, "test_fixture")
    flow = AuditFlow(initial_status="RUNNING_PHASE_3")
    flow.state.theme = "AWS S3"
    flow.state.evidence_source = "simulated"  # made up, so it may go to a model
    flow.state.racm_plan = make_racm()
    flow.state.working_papers = WorkingPaperSchema(
        theme="AWS S3",
        findings=[
            AuditFindingSchema(
                control_id="CTRL-01",
                vault_id_reference=record["vault_id"],
                exact_quote_from_evidence=quote,
                tod_conclusion="Ineffective",
                toe_conclusion="Not tested",
                test_conclusion="Not implemented.",
            )
        ],
    )
    gateway = ZeroFrameworkLLMGateway(completion_fn=model)
    with patch("swarm.crews._compat.ZeroFrameworkLLMGateway", return_value=gateway):
        flow.generate_reporting()
    return flow


def test_report_is_the_reviewed_output(monkeypatch):
    model = _Model()
    flow = _run(model, monkeypatch)
    assert flow.state.status == "WAITING_HUMAN_GATE_3"
    report = flow.state.final_report
    assert report is not None
    assert report.executive_summary == SUMMARY
    assert report.detailed_report == DRAFT
    assert [str(e.classification) for e in report.deficiency_evaluations] == ["High"]
    assert str(report.deficiency_scale) == "Risk rating"
    assert report.oscal_sar == OSCAL
    assert report.compliance_tone_approved is True


def test_every_part_of_the_report_was_in_the_qa_prompt(monkeypatch):
    model = _Model()
    flow = _run(model, monkeypatch)
    report = flow.state.final_report
    assert report is not None and report.oscal_sar is not None
    reviewed = model.prompts[QA_PushbackSchema]
    assert report.executive_summary in reviewed
    assert report.detailed_report in reviewed
    assert '"deficiency_id": "DEF-01"' in reviewed
    assert '"classification": "High"' in reviewed
    assert report.oscal_sar.results[0].observations[0].description in reviewed


def test_every_reviewed_task_gets_the_rejection_reason(monkeypatch):
    """Five tasks per attempt; the QA task itself is the last."""
    model = _Model(approved=False)
    _run(model, monkeypatch)
    first, retry = model.sent[:5], model.sent[5:]
    assert len(retry) == 5
    assert ["Softened." in p for p in first[:4]] == [False] * 4
    assert ["Softened." in p for p in retry[:4]] == [True] * 4


def test_oscal_task_sees_the_evaluation_it_is_judged_against(monkeypatch):
    model = _Model()
    _run(model, monkeypatch)
    assert '"classification": "High"' in model.prompts[OSCAL_SAR_Schema]


def test_rejected_draft_says_the_tone_was_not_approved(monkeypatch):
    flow = _run(_Model(approved=False), monkeypatch)
    assert flow.state.status == "QA_REJECTED_PHASE_3"
    assert flow.state.final_report is not None
    assert flow.state.final_report.compliance_tone_approved is False
    assert flow.state.final_report.detailed_report == DRAFT
    # Accepting the draft does not rewrite what QA said about it.
    flow.override_qa_rejection(3, "Mona Manager", "Wording is acceptable")
    assert flow.state.final_report.compliance_tone_approved is False


@pytest.mark.parametrize("draft", ["", "  \n"])
def test_blank_draft_is_an_error_not_an_empty_report(draft, monkeypatch):
    flow = _run(_Model(draft=draft), monkeypatch)
    assert flow.state.status == "ERROR_PHASE_3"
    assert flow.state.final_report is None


def test_blank_draft_that_qa_also_rejects_leaves_nothing_to_override(monkeypatch):
    flow = _run(_Model(approved=False, draft=""), monkeypatch)
    assert flow.state.status == "QA_REJECTED_PHASE_3"
    assert flow.state.final_report is None


def test_tone_verdict_is_not_changed_by_a_code_check(monkeypatch):
    model = _Model()
    model.covered = "CTRL-99"
    flow = _run(model, monkeypatch)
    assert flow.state.status == "QA_REJECTED_PHASE_3"
    assert flow.state.final_report is not None
    assert flow.state.final_report.compliance_tone_approved is True
