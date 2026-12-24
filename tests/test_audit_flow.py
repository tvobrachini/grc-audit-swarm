"""
Tests for AuditFlow orchestration logic.
All crew calls are mocked — no LLM keys required.
Covers: Phase 3 auto-retry, approval trail stamping, QA rejection states.
"""

import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    make_racm,
    make_report,
    make_verified_papers,
)

from swarm.audit_flow import AuditFlow
from swarm.schema import QA_PushbackSchema


def _make_qa_output(approved: bool, reason: str = ""):
    qa = MagicMock(spec=QA_PushbackSchema)
    qa.approved = approved
    qa.rejection_reason = reason
    return qa


def _make_report_output():
    return make_report()


def _make_crew_result(report_output, qa_output):
    """Build a mock crew kickoff result with 5 tasks (drafting, summary, qa, oscal, assembly)."""
    result = MagicMock()
    result.pydantic = report_output
    t_drafting = MagicMock()
    t_drafting.name = "drafting_task"
    t_summary = MagicMock()
    t_summary.name = "executive_summary_task"
    t_qa = MagicMock()
    t_qa.name = "tone_qa_task"
    t_qa.pydantic = qa_output
    t_oscal = MagicMock()
    t_oscal.name = "generate_oscal_sar_task"
    t_assembly = MagicMock()
    t_assembly.name = "final_report_assembly_task"
    t_assembly.pydantic = report_output
    result.tasks_output = [t_drafting, t_summary, t_qa, t_oscal, t_assembly]
    return result


class TestGenerateReportingPhase3Retry:
    def _flow_with_fieldwork_done(self):
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_2")
        flow.state.business_context = "Fintech S3 audit"
        flow.state.racm_plan = make_racm()
        flow.state.working_papers = make_verified_papers()
        return flow

    def test_approved_on_first_attempt_sets_completed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = self._flow_with_fieldwork_done()
        flow.begin_phase_3("auditor@co.com")

        qa_ok = _make_qa_output(approved=True)
        report = _make_report_output()
        crew_result = _make_crew_result(report, qa_ok)

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = crew_result

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        assert flow.state.status == "WAITING_HUMAN_GATE_3"
        assert flow.state.final_report is not None
        assert mock_crew.kickoff.call_count == 1

        flow.finalize_audit("manager@co.com")
        assert flow.state.status == "COMPLETED"

    def test_qa_rejection_triggers_single_retry(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = self._flow_with_fieldwork_done()
        flow.begin_phase_3("auditor@co.com")

        qa_rejected = _make_qa_output(approved=False, reason="Tone too aggressive")
        qa_ok = _make_qa_output(approved=True)
        report = _make_report_output()

        first_result = _make_crew_result(report, qa_rejected)
        second_result = _make_crew_result(report, qa_ok)

        mock_crew = MagicMock()
        mock_crew.kickoff.side_effect = [first_result, second_result]

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        assert flow.state.status == "WAITING_HUMAN_GATE_3"
        assert mock_crew.kickoff.call_count == 2

        flow.finalize_audit("manager@co.com")
        assert flow.state.status == "COMPLETED"

    def test_retry_injects_tone_feedback_into_inputs(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = self._flow_with_fieldwork_done()
        flow.begin_phase_3("auditor@co.com")

        qa_rejected = _make_qa_output(approved=False, reason="Subjective language used")
        qa_ok = _make_qa_output(approved=True)
        report = _make_report_output()

        first_result = _make_crew_result(report, qa_rejected)
        second_result = _make_crew_result(report, qa_ok)

        mock_crew = MagicMock()
        mock_crew.kickoff.side_effect = [first_result, second_result]

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        second_call_inputs = mock_crew.kickoff.call_args_list[1][1]["inputs"]
        assert "Subjective language used" in second_call_inputs.get(
            "tone_qa_feedback", ""
        )

    def test_double_rejection_sets_qa_rejected_phase_3(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = self._flow_with_fieldwork_done()
        flow.begin_phase_3("auditor@co.com")

        qa_rejected = _make_qa_output(approved=False, reason="Bad tone")
        report = _make_report_output()
        rejected_result = _make_crew_result(report, qa_rejected)

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = rejected_result

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        assert flow.state.status == "QA_REJECTED_PHASE_3"
        assert flow.state.qa_rejection_reason == "Bad tone"
        assert mock_crew.kickoff.call_count == 2

    def test_crew_exception_sets_error_status(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = self._flow_with_fieldwork_done()
        flow.begin_phase_3("auditor@co.com")

        mock_crew = MagicMock()
        mock_crew.kickoff.side_effect = RuntimeError("LLM timeout")

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        assert flow.state.status == "ERROR_PHASE_3"
        assert "LLM timeout" in flow.state.qa_rejection_reason


class TestApprovalTrail:
    def test_gate1_approval_stamped_with_human_id(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
        flow.state.racm_plan = make_racm()

        # begin_phase_2 stamps the trail before the crew runs
        flow.begin_phase_2("jane.doe@company.com")

        qa_ok = MagicMock()
        qa_ok.approved = True
        qa_ok.rejection_reason = None

        t_collection = MagicMock()
        t_collection.name = "evidence_collection_task"
        t_evaluation = MagicMock()
        t_evaluation.name = "execution_evaluation_task"
        t_evaluation.pydantic = make_verified_papers()
        t_qa = MagicMock()
        t_qa.name = "eval_qa_gate_task"
        t_qa.pydantic = qa_ok

        result = MagicMock()
        result.pydantic = qa_ok
        result.tasks_output = [t_collection, t_evaluation, t_qa]

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = result

        with patch("swarm.audit_flow.FieldworkCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_fieldwork()

        assert any(
            e.get("human") == "jane.doe@company.com" for e in flow.state.approval_trail
        )

    def test_gate2_approval_stamped_with_human_id(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_2")
        flow.state.business_context = "ctx"
        flow.state.racm_plan = make_racm()
        flow.state.working_papers = make_verified_papers()

        # begin_phase_3 stamps the trail before the crew runs
        flow.begin_phase_3("cfo@company.com")

        qa_ok = _make_qa_output(approved=True)
        report = _make_report_output()
        crew_result = _make_crew_result(report, qa_ok)

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = crew_result

        with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
            MockCrew.return_value.crew.return_value = mock_crew
            flow.generate_reporting()

        assert any(
            e.get("human") == "cfo@company.com" for e in flow.state.approval_trail
        )
