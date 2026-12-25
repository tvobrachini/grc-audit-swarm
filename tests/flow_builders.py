"""Shared builders for AuditFlow tests: schema-valid artifacts and mocked crew results."""

import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm.audit_flow import AuditFlow
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.review_policy import GATE_LABELS
from swarm.schema import (
    AuditFindingSchema,
    Control,
    ControlTesting,
    ControlTestStep,
    DeficiencyEvaluationSetSchema,
    FinalReportSchema,
    Population,
    QA_PushbackSchema,
    Risk,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.trail import artifact_digest


def make_racm() -> RiskControlMatrixSchema:
    step = ControlTestStep(step_description="Inspect policy", expected_result="OK")
    return RiskControlMatrixSchema(
        theme="AWS S3",
        risks=[
            Risk(
                risk_id="RISK-01",
                description="Public buckets expose customer data",
                regulatory_mapping=["CIS AWS 2.1.5"],
                controls=[
                    Control(
                        control_id="CTRL-01",
                        description="Block public access enabled account-wide",
                        control_owner="Cloud Platform Lead",
                        frequency="Continuous",
                        nature="Automated",
                        control_type="Preventive",
                        key_control=True,
                        assertions=["Confidentiality"],
                        testing_procedures=ControlTesting(
                            test_of_design=[step],
                            test_of_effectiveness=[step],
                            substantive_testing=[step],
                            population=Population(
                                source="All S3 buckets",
                                completeness_procedure="Agree to console count",
                            ),
                            sample_size=1,
                            sampling_method="Test of one",
                            period_of_reliance="FY2026",
                        ),
                    )
                ],
            )
        ],
    )


def make_papers() -> WorkingPaperSchema:
    return WorkingPaperSchema(
        theme="AWS S3",
        findings=[
            AuditFindingSchema(
                control_id="CTRL-01",
                vault_id_reference="vault-abc123",
                exact_quote_from_evidence="BlockPublicAcls: true",
                tod_conclusion="Effective",
                toe_conclusion="Effective",
                toe_basis="Test of one; relies on change-management ITGCs.",
                test_conclusion="Control operating effectively.",
            )
        ],
    )


def make_verified_papers() -> WorkingPaperSchema:
    """make_papers() with its quote registered in the (test) evidence vault.

    Fieldwork runs verify every quote against the vault; the tests' vault is
    a per-test temp dir (conftest.py), so call this inside the test.
    """
    papers = make_papers()
    quote = papers.findings[0].exact_quote_from_evidence
    record = EvidenceAssuranceProtocol.register_evidence(
        f"PublicAccessBlockConfiguration: {quote}", "test_fixture"
    )
    papers.findings[0].vault_id_reference = record["vault_id"]
    return papers


def make_report() -> FinalReportSchema:
    return FinalReportSchema(
        executive_summary="No exceptions.",
        detailed_report="CTRL-01 passed.",
        compliance_tone_approved=True,
        deficiency_scale="Risk rating",
    )


PHASES = {
    1: {
        "crew": "PlanningCrew",
        "tasks": [
            "context_task",
            "crosswalk_task",
            "weighting_task",
            "racm_drafting_task",
            "qa_gate_task",
        ],
        "qa": "qa_gate_task",
        "artifact": "racm_drafting_task",
        "field": "racm_plan",
        "make": make_racm,
        "start": "WAITING_FOR_SCOPE",
        "run": "generate_planning",
    },
    2: {
        "crew": "FieldworkCrew",
        "tasks": [
            "evidence_collection_task",
            "execution_evaluation_task",
            "eval_qa_gate_task",
        ],
        "qa": "eval_qa_gate_task",
        "artifact": "execution_evaluation_task",
        "field": "working_papers",
        "make": make_verified_papers,
        "start": "RUNNING_PHASE_2",
        "run": "generate_fieldwork",
    },
    3: {
        "crew": "ReportingCrew",
        "tasks": [
            "deficiency_evaluation_task",
            "drafting_task",
            "executive_summary_task",
            "generate_oscal_sar_task",
            "tone_qa_task",
        ],
        "qa": "tone_qa_task",
        # The report is assembled in code from the other four tasks' outputs.
        "artifact": None,
        "field": "final_report",
        "make": make_report,
        "start": "RUNNING_PHASE_3",
        "run": "generate_reporting",
    },
}


def _report_outputs(report: FinalReportSchema | None) -> dict:
    """The reporting tasks' outputs that ``report`` is assembled from."""
    if report is None:
        return {}
    return {
        "deficiency_evaluation_task": DeficiencyEvaluationSetSchema(
            deficiency_scale=report.deficiency_scale,
            evaluations=report.deficiency_evaluations,
        ),
        "drafting_task": report.detailed_report,
        "executive_summary_task": report.executive_summary,
        "generate_oscal_sar_task": report.oscal_sar,
    }


def crew_result(phase: int, qa, artifact):
    spec = PHASES[phase]
    outputs_by_task = (
        _report_outputs(artifact) if phase == 3 else {spec["artifact"]: artifact}
    )
    outputs_by_task[spec["qa"]] = qa
    outputs = []
    for name in spec["tasks"]:
        t = MagicMock()
        t.name = name
        output = outputs_by_task.get(name)
        t.raw = output if isinstance(output, str) else ""
        t.pydantic = None if isinstance(output, str) else output
        outputs.append(t)
    result = MagicMock()
    result.tasks_output = outputs
    return result


def make_flow(phase: int) -> AuditFlow:
    flow = AuditFlow(initial_status=PHASES[phase]["start"])
    flow.state.theme = "AWS S3"
    flow.state.business_context = "Fintech storing customer data in S3"
    flow.state.frameworks = ["CIS AWS"]
    if phase >= 2:
        flow.state.racm_plan = make_racm()
        flow.state.evidence_source = "none"  # as Gate 1 sets it
    if phase >= 3:
        flow.state.working_papers = make_papers()
        flow.state.evidence_source = "simulated"  # made up, so it may go to a model
    return flow


def approve_earlier_gates(flow: AuditFlow, gate: int) -> None:
    """Record approvals of the current artifacts for the gates before ``gate``.

    For a flow built at a later state: Gates 2 and 3 are refused without them.
    """
    for n in range(1, gate):
        field = PHASES[n]["field"]
        flow._stamp_trail(
            GATE_LABELS[n],
            "Earlier Approver",
            "gate_approval",
            artifact=field,
            artifact_digest=artifact_digest(getattr(flow.state, field)),
        )


def run_phase(flow: AuditFlow, phase: int, results):
    mock_crew = MagicMock()
    mock_crew.kickoff.side_effect = list(results)
    with patch(f"swarm.audit_flow.{PHASES[phase]['crew']}") as MockCrew:
        MockCrew.return_value.crew.return_value = mock_crew
        getattr(flow, PHASES[phase]["run"])()
    return mock_crew, MockCrew


APPROVED = QA_PushbackSchema(approved=True)
