"""
An audit cannot pass a gate while something required is missing or
contradictory (DECISIONS.md ADR-013, note of 2026-12-23). Driven through the
AuditFlow methods the API calls, with mocked crews and the default
(non-strict) linter mode.
"""

import json
import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_flow,
    make_racm,
    make_report,
    run_phase,
)

from api.exports import (
    ExportContext,
    oscal_json,
    report_markdown,
    working_papers_xlsx,
)
from swarm.audit_flow import (
    AuditFlow,
    MissingReviewDecisionsError,
    ReviewBlockedError,
)
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.linters import LintReport
from swarm.schema import (
    AuditFindingSchema,
    DeficiencyClassification,
    DeficiencyEvaluationSchema,
    FinalReportSchema,
    ReviewDecision,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.state.machine import AuditStateMachine, AuditStatus
from swarm.trail import artifact_digest

PREPARER = "Pat Preparer"
IN_CHARGE = "Ivan In-Charge"
MANAGER = "Mona Manager"


@pytest.fixture(autouse=True)
def _default_linter_mode(monkeypatch):
    monkeypatch.delenv("AUDIT_STRICT_LINTER", raising=False)
    monkeypatch.delenv("DEMO_MODE", raising=False)


def _racm(*ids: str, key: bool = True) -> RiskControlMatrixSchema:
    racm = make_racm()
    control = racm.risks[0].controls[0]
    racm.risks[0].controls = [
        control.model_copy(update={"control_id": i, "key_control": key}) for i in ids
    ]
    return racm


def _finding(control_id: str, result: str, **kw) -> AuditFindingSchema:
    if result == "Not tested":
        return AuditFindingSchema(
            control_id=control_id,
            tod_conclusion="Not tested",
            toe_conclusion="Not tested",
            test_conclusion="No evidence.",
        )
    quote = f"BlockPublicAcls for {control_id}: {result}"
    record = EvidenceAssuranceProtocol.register_evidence(quote, "test_fixture")
    return AuditFindingSchema(
        control_id=control_id,
        vault_id_reference=record["vault_id"],
        exact_quote_from_evidence=quote,
        tod_conclusion="Ineffective" if result == "Exception" else "Effective",
        toe_conclusion="Not tested",
        test_conclusion=f"{control_id}: {result}",
        **kw,
    )


def _papers(*findings: AuditFindingSchema) -> WorkingPaperSchema:
    return WorkingPaperSchema(theme="AWS S3", findings=list(findings))


def _report(*covered: str, ids: tuple[str, ...] | None = None) -> FinalReportSchema:
    report = make_report()
    return FinalReportSchema(
        executive_summary=report.executive_summary,
        detailed_report=report.detailed_report,
        compliance_tone_approved=True,
        deficiency_scale="Risk rating",
        deficiency_evaluations=[
            DeficiencyEvaluationSchema(
                deficiency_id=ids[i] if ids else f"DEF-{i + 1:02d}",
                title="Public access",
                related_findings=[c],
                compensating_controls="None identified",
                likelihood="High",
                magnitude="High",
                classification="High",
                rationale="Exposed.",
            )
            for i, c in enumerate(covered)
        ],
    )


def _running(
    phase: int, racm: RiskControlMatrixSchema, papers=None, *, required: bool = False
) -> AuditFlow:
    flow = make_flow(phase)
    flow.state.racm_plan = racm if phase > 1 else None
    flow.state.working_papers = papers
    flow.record_preparer(PREPARER, require_review_decisions=required)
    if phase == 2:
        approve_earlier_gates(flow, 2)
    return flow


def _saved_at_gate(gate: int, racm, papers=None, report=None, *, required=False):
    """State as an older version could have saved it at ``gate``."""
    flow = _running(3, racm, papers, required=required)
    flow.state.final_report = report
    approve_earlier_gates(flow, gate)
    flow.machine = AuditStateMachine(AuditStatus(f"WAITING_HUMAN_GATE_{gate}"))
    flow._commit_status()
    return flow


def _reject(flow: AuditFlow, phase: int, artifact):
    crew, _ = run_phase(flow, phase, [crew_result(phase, APPROVED, artifact)] * 2)
    assert flow.state.status == f"QA_REJECTED_PHASE_{phase}"
    assert crew.kickoff.call_count == 2  # one automatic retry
    return crew


def _oscal(flow: AuditFlow) -> dict:
    s = flow.state
    assert s.final_report and s.working_papers
    ctx = ExportContext(session_id="s-1", session_name="S3", status=s.status)
    doc = json.loads(
        oscal_json(
            s.final_report,
            s.working_papers,
            s.racm_plan,
            s.approval_trail,
            ctx,
            theme=s.theme,
            prepared_by=s.prepared_by,
            view=flow.effective_view(),
            decisions=s.review_decisions,
        )
    )
    return doc["assessment-results"]["results"][0]


# Each case: phase, RACM ids, papers, report, text the refusal must name.
def _contradiction(name: str):
    ok1, ok2 = _finding("CTRL-01", "No exception"), _finding("CTRL-02", "No exception")
    bad1 = _finding("CTRL-01", "Exception")
    two = ("CTRL-01", "CTRL-02")
    return {
        "racm_duplicate": (1, ("CTRL-01", "CTRL-01"), None, None, "CTRL-01"),
        "racm_near_duplicate": (1, ("AC-2", "ac-2"), None, None, "ac-2"),
        "racm_unicode_duplicate": (1, ("AC-2", "\uff21C-2"), None, None, "AC-2"),
        "racm_without_controls": (1, (), None, None, "at least one control"),
        "racm_blank_id": (1, ("CTRL-01", " "), None, None, "blank control_id"),
        "racm_comma_id": (1, ("AC-2, AC-3",), None, None, "AC-2, AC-3"),
        "racm_padded_id": (1, ("CTRL-01", "B "), None, None, "'B '"),
        "paper_outside_racm": (
            2,
            two,
            _papers(ok1, ok2, _finding("CTRL-99", "Not tested")),
            None,
            "CTRL-99",
        ),
        "paper_near_duplicate": (
            2,
            two,
            _papers(ok1, ok2, _finding("ctrl-01", "Exception")),
            None,
            "ctrl-01",
        ),
        "paper_duplicate": (2, two, _papers(ok1, bad1, ok2), None, "CTRL-01"),
        "exception_uncovered": (3, two, _papers(bad1, ok2), _report(), "CTRL-01"),
        "exception_not_flagged_as_preliminary": (
            3,
            two,
            _papers(
                _finding("CTRL-01", "Exception", preliminary_deficiency=False), ok2
            ),
            _report(),
            "CTRL-01",
        ),
        "deficiency_duplicate": (
            3,
            two,
            _papers(bad1, _finding("CTRL-02", "Exception")),
            _report("CTRL-01", "CTRL-02", ids=("DEF-01", "DEF-01")),
            "DEF-01",
        ),
        "deficiency_near_duplicate": (
            3,
            two,
            _papers(bad1, _finding("CTRL-02", "Exception")),
            _report("CTRL-01", "CTRL-02", ids=("DEF-01", "def-01")),
            "def-01",
        ),
        "deficiency_blank_id": (
            3,
            two,
            _papers(bad1, ok2),
            _report("CTRL-01", ids=("",)),
            "blank deficiency_id",
        ),
        "deficiency_padded_id": (
            3,
            two,
            _papers(bad1, ok2),
            _report("CTRL-01", ids=(" DEF-01",)),
            "' DEF-01'",
        ),
        "deficiency_for_unknown_finding": (
            3,
            two,
            _papers(bad1, ok2),
            _report("CTRL-01", "CTRL-77"),
            "CTRL-77",
        ),
    }[name]


CONTRADICTIONS = [
    "racm_duplicate",
    "racm_near_duplicate",
    "racm_unicode_duplicate",
    "racm_without_controls",
    "racm_blank_id",
    "racm_comma_id",
    "racm_padded_id",
    "paper_outside_racm",
    "paper_near_duplicate",
    "paper_duplicate",
    "exception_uncovered",
    "exception_not_flagged_as_preliminary",
    "deficiency_duplicate",
    "deficiency_near_duplicate",
    "deficiency_blank_id",
    "deficiency_padded_id",
    "deficiency_for_unknown_finding",
]


@pytest.mark.parametrize("case", CONTRADICTIONS)
class TestContradictionsAlwaysBlock:
    def test_draft_is_retried_once_then_rejected(self, case):
        phase, ids, papers, report, named = _contradiction(case)
        artifact = {1: _racm(*ids), 2: papers, 3: report}[phase]
        flow = _running(phase, _racm(*ids), papers if phase == 3 else None)
        crew = _reject(flow, phase, artifact)
        assert named in (flow.state.qa_rejection_reason or "")
        assert "completeness check" in flow.state.current_human_dossier
        key = "tone_qa_feedback" if phase == 3 else "qa_feedback"
        assert named in crew.kickoff.call_args_list[1].kwargs["inputs"][key]

    def test_override_cannot_accept_it(self, case):
        phase, ids, papers, report, named = _contradiction(case)
        artifact = {1: _racm(*ids), 2: papers, 3: report}[phase]
        flow = _running(phase, _racm(*ids), papers if phase == 3 else None)
        _reject(flow, phase, artifact)
        entries = len(flow.state.approval_trail)
        with pytest.raises(ReviewBlockedError, match=named):
            flow.override_qa_rejection(phase, IN_CHARGE, "Accept it")
        assert flow.state.status == f"QA_REJECTED_PHASE_{phase}"
        assert len(flow.state.approval_trail) == entries

    def test_saved_state_is_refused_at_the_gate(self, case):
        phase, ids, papers, report, named = _contradiction(case)
        flow = _saved_at_gate(phase, _racm(*ids), papers, report)
        entries = len(flow.state.approval_trail)
        approve = {
            1: flow.begin_phase_2,
            2: flow.begin_phase_3,
            3: flow.finalize_audit,
        }[phase]
        with pytest.raises(ReviewBlockedError, match=named):
            approve(MANAGER)
        assert flow.state.status == f"WAITING_HUMAN_GATE_{phase}"
        assert len(flow.state.approval_trail) == entries


class TestControlWithoutWorkingPaper:
    def _overridden(self, *, key: bool = True, required: bool = True) -> AuditFlow:
        flow = _running(2, _racm("CTRL-01", "CTRL-02", key=key), required=required)
        _reject(flow, 2, _papers(_finding("CTRL-01", "No exception")))
        assert "CTRL-02" in (flow.state.qa_rejection_reason or "")
        flow.override_qa_rejection(2, IN_CHARGE, "CTRL-02 evidence is not in AWS")
        return flow

    def test_override_records_the_gap_and_the_gates_still_list_it(self):
        flow = self._overridden()
        assert flow.state.approval_trail[-1]["missing_findings"] == "CTRL-02"
        assert "CTRL-02" in flow.state.current_human_dossier

        with pytest.raises(MissingReviewDecisionsError) as exc:
            flow.begin_phase_3(IN_CHARGE)
        assert {m["subject_id"] for m in exc.value.missing} == {"CTRL-01", "CTRL-02"}
        for cid in ("CTRL-01", "CTRL-02"):
            flow.record_decision(
                decision_type="sign_off", subject_id=cid, decided_by=IN_CHARGE
            )
        flow.begin_phase_3(IN_CHARGE)
        crew, _ = run_phase(flow, 3, [crew_result(3, APPROVED, _report())])
        # The reporting crew is told the control was not tested.
        sent = crew.kickoff.call_args.kwargs["inputs"]["working_papers_string"]
        assert "CTRL-02" in sent
        assert flow.state.status == "WAITING_HUMAN_GATE_3"

        flow.record_decision(
            decision_type="engagement_conclusion",
            subject_id="engagement",
            decided_by=MANAGER,
            values={"conclusion": "Needs improvement"},
            rationale="One key control has no working paper.",
        )
        with pytest.raises(MissingReviewDecisionsError) as exc:
            flow.finalize_audit(MANAGER)
        assert [(m["subject_id"], m["required"]) for m in exc.value.missing] == [
            ("CTRL-01", ["scope_limitation"]),  # tested for design only
            ("CTRL-02", ["scope_limitation"]),
        ]
        for cid, why in (
            ("CTRL-01", "Tested for design only."),
            ("CTRL-02", "Evidence is held outside AWS."),
        ):
            flow.record_decision(
                decision_type="scope_limitation",
                subject_id=cid,
                decided_by=MANAGER,
                rationale=why,
            )
        flow.finalize_audit(MANAGER)
        assert flow.state.status == "COMPLETED"

        # The gap is in the exports, not only in the trail.
        observed = json.dumps(_oscal(flow)["observations"])
        assert "CTRL-02" in observed
        assert "Evidence is held outside AWS." in observed

    def test_working_papers_export_lists_the_control(self):
        import io

        from openpyxl import load_workbook

        flow = self._overridden()
        assert flow.state.working_papers is not None
        body = working_papers_xlsx(
            flow.state.working_papers,
            ExportContext(session_id="s-1", session_name="S3", status="x"),
            flow.effective_view(),
            racm=flow.state.racm_plan,
        )
        sheet = load_workbook(io.BytesIO(body))["Findings"]
        assert "CTRL-02" in [row[0].value for row in sheet.iter_rows()]

    def test_override_does_not_cover_changed_papers(self):
        flow = self._overridden(required=False)
        papers = _papers(_finding("CTRL-01", "Not tested"))
        flow.state.working_papers = papers
        with pytest.raises(ReviewBlockedError, match="CTRL-02"):
            flow.begin_phase_3(IN_CHARGE)

    @pytest.mark.parametrize("required", [True, False])
    def test_saved_state_at_gate_2_is_refused(self, required):
        flow = _saved_at_gate(
            2,
            _racm("CTRL-01", "CTRL-02"),
            _papers(_finding("CTRL-01", "No exception")),
            required=required,
        )
        with pytest.raises(ReviewBlockedError, match="CTRL-02"):
            flow.begin_phase_3(IN_CHARGE)

    @pytest.mark.parametrize("key", [True, False])
    def test_saved_state_at_gate_3_needs_a_scope_limitation(self, key):
        """Even for a non-key control and an audit from before ADR-011."""
        flow = _saved_at_gate(
            3,
            _racm("CTRL-01", "CTRL-02", key=key),
            _papers(_finding("CTRL-01", "No exception")),
            _report(),
        )
        with pytest.raises(MissingReviewDecisionsError) as exc:
            flow.finalize_audit(MANAGER)
        assert [m["subject_id"] for m in exc.value.missing] == ["CTRL-02"]
        flow.record_decision(
            decision_type="scope_limitation",
            subject_id="CTRL-02",
            decided_by=MANAGER,
            rationale="Not tested.",
        )
        flow.finalize_audit(MANAGER)
        assert flow.state.status == "COMPLETED"


class TestRacmApprovedBeforeTheIdRules:
    """Gate 1 is the only place a control ID can be corrected, so an audit
    already past it must be able to finish with the IDs it has."""

    @pytest.mark.parametrize("cid", ["AC-2, AC-3", "B ", " ", "", "ctrl-01"])
    def test_control_without_a_paper_can_reach_completed(self, cid):
        flow = _running(2, _racm("CTRL-01", cid), required=True)
        _reject(flow, 2, _papers(_finding("CTRL-01", "No exception")))
        flow.override_qa_rejection(2, IN_CHARGE, "No evidence for it")
        for subject in ("CTRL-01", cid):
            flow.record_decision(
                decision_type="sign_off", subject_id=subject, decided_by=IN_CHARGE
            )
        flow.begin_phase_3(IN_CHARGE)
        run_phase(flow, 3, [crew_result(3, APPROVED, _report())])
        for subject in ("CTRL-01", cid):
            flow.record_decision(
                decision_type="scope_limitation",
                subject_id=subject,
                decided_by=MANAGER,
                rationale="Not tested.",
            )
        flow.record_decision(
            decision_type="engagement_conclusion",
            subject_id="engagement",
            decided_by=MANAGER,
            values={"conclusion": "Needs improvement"},
            rationale="One control was not tested.",
        )
        flow.finalize_audit(MANAGER)
        assert flow.state.status == "COMPLETED"

    def test_unverified_quote_of_a_control_with_a_comma(self):
        cid = "AC-2, AC-3"
        finding = _finding(cid, "No exception")
        finding.exact_quote_from_evidence = "not in the evidence"
        flow = _running(2, _racm(cid))
        _reject(flow, 2, _papers(finding))
        flow.override_qa_rejection(2, IN_CHARGE, "Checked by hand")
        flow.begin_phase_3(IN_CHARGE)
        assert flow.state.status == "RUNNING_PHASE_3"

    def test_a_comma_joined_trail_value_is_still_read(self):
        flow = _running(2, _racm("CTRL-01", "CTRL-02", "CTRL-03"))
        _reject(flow, 2, _papers(_finding("CTRL-01", "No exception")))
        flow.override_qa_rejection(2, IN_CHARGE, "No evidence for them")
        entry = flow.state.approval_trail[-1]
        assert entry["missing_findings"] == "CTRL-02,CTRL-03"
        flow.begin_phase_3(IN_CHARGE)
        assert flow.state.status == "RUNNING_PHASE_3"

    def test_a_padded_subject_still_finds_a_clean_id(self):
        flow = _saved_at_gate(
            2, _racm("CTRL-01"), _papers(_finding("CTRL-01", "No exception"))
        )
        flow.record_decision(
            decision_type="sign_off", subject_id=" CTRL-01 ", decided_by=IN_CHARGE
        )
        assert flow.state.review_decisions[-1].subject_id == "CTRL-01"


class TestDuplicatesNeverResolveToTheBetterResult:
    @pytest.mark.parametrize(
        "results,record",
        [
            (("No exception", "Exception"), "Exception"),
            (("Exception", "No exception"), "Exception"),
            (("No exception", "Not tested"), "Not tested"),
        ],
    )
    def test_effective_view(self, results, record):
        flow = _saved_at_gate(
            2, _racm("CTRL-01"), _papers(*[_finding("CTRL-01", r) for r in results])
        )
        view = flow.effective_view()
        assert [f.effective.result for f in view.findings] == [record]

    def test_oscal_marks_every_copy_not_satisfied(self):
        flow = _saved_at_gate(
            3,
            _racm("CTRL-01"),
            _papers(
                _finding("CTRL-01", "No exception"), _finding("CTRL-01", "Exception")
            ),
            _report("CTRL-01"),
        )
        states = [f["target"]["status"]["state"] for f in _oscal(flow)["findings"]]
        assert states == ["not-satisfied", "not-satisfied"]

    @pytest.mark.parametrize("order", [("Low", "High"), ("High", "Low")])
    def test_duplicated_deficiency_keeps_the_worse_classification(self, order):
        report = _report("CTRL-01", "CTRL-01", ids=("DEF-01", "DEF-01"))
        for evaluation, rating in zip(report.deficiency_evaluations, order):
            evaluation.classification = DeficiencyClassification(rating)
        papers = _papers(_finding("CTRL-01", "Exception"))
        flow = _saved_at_gate(3, _racm("CTRL-01"), papers, report)
        view = flow.effective_view()
        assert [d.effective.classification for d in view.deficiencies] == ["High"]

    def test_challenge_of_the_better_copy_does_not_change_the_adverse_one(self):
        """An older version could record it against either copy."""
        papers = _papers(
            _finding("CTRL-01", "No exception"), _finding("CTRL-01", "Exception")
        )
        flow = _saved_at_gate(2, _racm("CTRL-01"), papers)
        flow.state.review_decisions.append(
            ReviewDecision(
                decision_id="d-1",
                phase=2,
                artifact="working_papers",
                draft_digest=artifact_digest(papers),
                subject_type="finding",
                subject_id="CTRL-01",
                decision_type="challenge",
                values={"tod_conclusion": "Not tested"},
                rationale="Evidence too weak.",
                decided_by=IN_CHARGE,
                identity_source="declared",
                decided_at="2026-11-01T00:00:00+00:00",
            )
        )
        [finding] = flow.effective_view().findings
        assert finding.review_status == "challenged"
        assert finding.effective.tod_conclusion == "Ineffective"
        assert finding.effective.result == "Exception"

    @pytest.mark.parametrize("order", [("Low", "High"), ("High", "Low")])
    def test_report_export_shows_the_deficiency_that_was_decided_on(self, order):
        report = _report("CTRL-01", "CTRL-01", ids=("DEF-01", "DEF-01"))
        for evaluation, rating in zip(report.deficiency_evaluations, order):
            evaluation.classification = DeficiencyClassification(rating)
            evaluation.title = f"Rated {rating}"
        papers = _papers(_finding("CTRL-01", "Exception"))
        flow = _saved_at_gate(3, _racm("CTRL-01"), papers, report)
        flow.record_decision(
            decision_type="classify",
            subject_id="DEF-01",
            decided_by=MANAGER,
            values={
                "likelihood": "High",
                "magnitude": "High",
                "classification": "High",
            },
        )
        text = report_markdown(
            report,
            flow.state.approval_trail,
            ExportContext(session_id="s-1", session_name="S3", status="x"),
            view=flow.effective_view(),
        )
        assert "| DEF-01 | Rated High |" in text

    def test_key_flag_of_a_duplicated_control_is_kept(self):
        racm = _racm("CTRL-01", "CTRL-01")
        racm.risks[0].controls[0].key_control = False
        flow = _saved_at_gate(2, racm, _papers(_finding("CTRL-01", "No exception")))
        assert flow.effective_view().findings[0].key_control is True


class TestLinterCrash:
    def test_a_linter_that_did_not_run_has_not_passed(self):
        assert LintReport(ran=False).passed is False

    def test_crash_is_recorded_as_not_run(self):
        flow = _running(2, _racm("CTRL-01"))
        papers = _papers(_finding("CTRL-01", "No exception"))
        with patch("swarm.linters.lint_working_papers", side_effect=RuntimeError("x")):
            run_phase(flow, 2, [crew_result(2, APPROVED, papers)])
        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert flow.state.generation_runs[-1].linter_passed is None

    def test_completeness_check_still_blocks_when_the_linter_crashes(self):
        flow = _running(2, _racm("CTRL-01", "CTRL-02"))
        papers = _papers(_finding("CTRL-01", "No exception"))
        with patch("swarm.linters.lint_working_papers", side_effect=RuntimeError("x")):
            _reject(flow, 2, papers)
        assert "CTRL-02" in (flow.state.qa_rejection_reason or "")

    def test_completeness_crash_fails_closed(self):
        flow = _running(2, _racm("CTRL-01"))
        papers = _papers(_finding("CTRL-01", "No exception"))
        with patch(
            "swarm.linters.papers_completeness", side_effect=RuntimeError("boom")
        ):
            _reject(flow, 2, papers)
            assert "could not run" in (flow.state.qa_rejection_reason or "")
            with pytest.raises(ReviewBlockedError, match="could not run"):
                flow.override_qa_rejection(2, IN_CHARGE, "Accept it")

    def test_style_rules_stay_advisory(self):
        flow = _running(2, _racm("CTRL-01"))
        papers = _papers(_finding("CTRL-01", "No exception"))
        papers.findings[0].test_conclusion = "A testament to a robust framework."
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)])
        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert flow.state.generation_runs[-1].linter_passed is False
