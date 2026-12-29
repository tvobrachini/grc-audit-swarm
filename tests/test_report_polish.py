"""Tests for item d report polish: audit period, 'Not recorded', approved wording, withdrawn markers."""

import io
import json
import os
import re
import sys
from pathlib import Path

import pytest
import regex
import yaml
from fastapi.testclient import TestClient
from jsonschema import Draft7Validator, FormatChecker, ValidationError, validators
from openpyxl import load_workbook
from speed import best_times  # type: ignore[import-not-found]

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    make_papers,
    make_racm,
    make_report,
)

from api.exports import (
    ExportContext,
    oscal_json,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from api.job_store import remove_flow
from api.models import CreateSessionRequest, SessionDetail, SessionSummary
from api.scope_document import ExtractedDocument, merge_business_context
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.demo import demo_final_report, demo_review_decisions
from swarm.prompt_inputs import planning_inputs, reporting_inputs, scope_string
from swarm.schema import (
    DeficiencyEvaluationSchema,
    DeficiencyScale,
    ReviewDecision,
    WorkingPaperSchema,
)
from swarm.state.schema import AuditState
from swarm.trail import artifact_digest

AUTH = {"Authorization": "Bearer test-token"}
PREPARER = "Pat Preparer"
IN_CHARGE = "Ivan In-Charge"
MANAGER = "Mona Manager"
CONFIG_DIR = Path(__file__).parent.parent / "src" / "swarm" / "config"
SCHEMA_PATH = (
    Path(__file__).parent
    / "fixtures"
    / "oscal"
    / "oscal_assessment-results_schema-1.2.1.json"
)


def _pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string") and not regex.search(pattern, instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


_OscalValidator = validators.extend(Draft7Validator, {"pattern": _pattern})
_FORMATS = FormatChecker()
_FORMATS.checks("regex", raises=regex.error)(lambda s: bool(regex.compile(s)))


def _oscal_validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return _OscalValidator(schema, format_checker=_FORMATS)


def _rows_dict(xlsx_bytes: bytes, sheet: str) -> dict[str, str]:
    wb = load_workbook(io.BytesIO(xlsx_bytes))
    return {
        str(row[0]): "" if row[1] is None else str(row[1])
        for row in wb[sheet].iter_rows(min_row=2, values_only=True)
    }


def _strip_ai_draft_props(node):
    """Return a copy of JSON data with ADR-011 ai-draft-* provenance props removed."""
    if isinstance(node, dict):
        if (
            node.get("name", "").startswith("ai-draft-")
            or (
                node.get("name") == "classification-source"
                and node.get("value") == "ai-draft"
            )
            or node.get("name") == "ai-draft-classification"
        ):
            return {}
        return {k: _strip_ai_draft_props(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_strip_ai_draft_props(item) for item in node]
    return node


@pytest.fixture
def demo_env(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")


@pytest.fixture
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
    monkeypatch.setattr(
        session_manager, "SESSIONS_PATH", str(tmp_path / "audit_sessions.json")
    )
    from api.main import app

    return TestClient(app)


def _walked_flow(*, complete: bool = True, challenge: bool = False) -> AuditFlow:
    flow = AuditFlow()
    flow.state.theme = "AWS S3"
    flow.state.business_context = "Fintech"
    flow.state.frameworks = ["CIS AWS"]
    flow.state.audit_period = "FY2025 (2025-01-01 to 2025-12-31)"
    flow.record_preparer(
        PREPARER,
        require_review_decisions=True,
        audit_period="FY2025 (2025-01-01 to 2025-12-31)",
    )
    flow.begin_phase_1()
    flow.generate_planning()
    flow.begin_phase_2(IN_CHARGE)
    flow.generate_fieldwork()
    view = flow.effective_view().model_dump(mode="json")
    for body in demo_review_decisions("gate2", view):
        if challenge and body["subject_id"] == "CTRL-01":
            flow.record_decision(
                decision_type="challenge",
                subject_id="CTRL-01",
                decided_by=IN_CHARGE,
                values={"tod_conclusion": "Not tested"},
                rationale="Evidence did not cover full period.",
            )
        else:
            flow.record_decision(decided_by=IN_CHARGE, **body)
    flow.begin_phase_3(IN_CHARGE)
    flow.generate_reporting()
    if complete:
        view3 = flow.effective_view().model_dump(mode="json")
        for body in demo_review_decisions("gate3", view3):
            flow.record_decision(decided_by=MANAGER, **body)
        flow.finalize_audit(MANAGER)
    return flow


class TestAuditPeriodField:
    def test_state_and_request_models_carry_audit_period(self):
        assert AuditState().audit_period == ""
        req = CreateSessionRequest(
            theme="IAM",
            business_context="SaaS",
            audit_period="  Q1 2026\ud800  ",
        )
        assert req.audit_period == "Q1 2026\ufffd"

    def test_record_preparer_logs_audit_period_when_present(self):
        flow = AuditFlow()
        flow.record_preparer(PREPARER, audit_period="  Q1 2026  ")
        assert flow.state.audit_period == "Q1 2026"
        assert flow.state.approval_trail[0]["audit_period"] == "Q1 2026"

        blank_flow = AuditFlow()
        blank_flow.record_preparer(PREPARER)
        assert blank_flow.state.approval_trail[0]["audit_period"] == ""
        blank_flow.state.audit_period = "TAMPERED-2099"
        assert blank_flow.audit_period() == ""

    def test_prompt_inputs_and_planning_yaml_include_audit_period(self):
        assert "Audit period: Q1 2026." in scope_string("S3", "ctx", ["CIS"], "Q1 2026")
        assert "Audit period:" not in scope_string("S3", "ctx", ["CIS"], "")

        p_set = planning_inputs("S3", "ctx", ["CIS"], "Q1 2026")
        assert p_set["audit_period"] == "Q1 2026"
        p_blank = planning_inputs("S3", "ctx", ["CIS"])
        assert p_blank["audit_period"].startswith("the audit period field is empty")
        assert p_blank["audit_period"].endswith(
            "if neither applies, state an assumed audit period and label it as assumed"
        )
        assert "call it 'stated in the uploaded document'" in p_blank["audit_period"]

        r_set = reporting_inputs(
            "S3", "ctx", ["CIS"], make_racm(), make_papers(), "Q1 2026"
        )
        assert "Audit period: Q1 2026." in r_set["scope_string"]

        tasks = yaml.safe_load((CONFIG_DIR / "planning_tasks.yaml").read_text())
        assert "{audit_period}" in tasks["context_task"]["description"]
        assert "{audit_period}" in tasks["racm_drafting_task"]["description"]
        # Must format cleanly without KeyError.
        tasks["context_task"]["description"].format(**p_blank)
        tasks["racm_drafting_task"]["description"].format(**p_blank)

    @pytest.mark.parametrize("blank", ["", "   "])
    def test_reporting_is_told_that_the_audit_period_field_is_empty(self, blank):
        inputs = reporting_inputs(
            "S3", "ctx", ["CIS"], make_racm(), make_papers(), blank
        )
        tasks = yaml.safe_load((CONFIG_DIR / "reporting_tasks.yaml").read_text())
        for name in ("deficiency_evaluation_task", "drafting_task"):
            prompt = tasks[name]["description"].format(**inputs)
            assert "Audit period: the audit period field is empty" in prompt
            assert (
                "one found only in the plan or the working papers without a source "
                "as assumed. Frameworks:"
            ) in prompt
        summary_task = tasks["executive_summary_task"]["description"]
        assert (
            "audit period as assumed or as stated in the uploaded document"
            in summary_task
        )

        recorded = reporting_inputs(
            "S3", "ctx", ["CIS"], make_racm(), make_papers(), "Q1 2026"
        )
        assert "assumed" not in recorded["scope_string"]

    def test_summary_writer_knows_what_its_reviewer_rejects(self):
        tasks = yaml.safe_load((CONFIG_DIR / "reporting_tasks.yaml").read_text())
        writer = tasks["executive_summary_task"]["description"]
        assert "Mention every deficiency" in writer
        assert "state only what was read" in writer
        assert "'significant deficiency' and 'material weakness' only where" in writer
        assert "depends on something that was not evidenced, say so briefly" in writer
        agents = (CONFIG_DIR / "reporting_agents.yaml").read_text()
        assert "never use jargon" not in agents

    def test_report_reviewer_checks_stated_limitations_and_its_own_fix(self):
        tasks = yaml.safe_load((CONFIG_DIR / "reporting_tasks.yaml").read_text())
        reviewer = tasks["tone_qa_task"]["description"]
        # Compared with the evaluation: the reviewer gets neither the working
        # papers nor the draft it rejected before.
        assert (
            "if the Audit Report leaves out a limitation that the deficiency "
            "evaluation states"
        ) in reviewer
        assert "the Executive Summary leaves out one on which a proposed" in reviewer
        assert "working papers" not in reviewer.lower()
        assert "one fix per objection, not a choice" in reviewer
        assert "passes all these checks against the deficiency evaluation" in reviewer
        assert reviewer.endswith("If no check fails, approve it.")

    @staticmethod
    def _period_prompts(context: str) -> dict[str, str]:
        planning = yaml.safe_load((CONFIG_DIR / "planning_tasks.yaml").read_text())
        reporting = yaml.safe_load((CONFIG_DIR / "reporting_tasks.yaml").read_text())
        plan_inputs = planning_inputs("ITGC", context, ["COSO"])
        report_inputs = reporting_inputs(
            "ITGC", context, ["COSO"], make_racm(), make_papers()
        )
        return {
            name: tasks[name]["description"].format(**inputs)
            for tasks, name, inputs in (
                (planning, "context_task", plan_inputs),
                (planning, "racm_drafting_task", plan_inputs),
                (reporting, "deficiency_evaluation_task", report_inputs),
                (reporting, "drafting_task", report_inputs),
            )
        }

    def test_period_typed_in_the_business_context_is_the_auditors_own(self):
        context = "Billing on AWS. The audit covers 2025-07-01 to 2026-06-30."
        for name, prompt in self._period_prompts(context).items():
            assert context in prompt, name
            assert "An audit period typed in the theme, or in the business" in prompt
            assert "block, is the auditor's own;" in prompt, name

    def test_period_in_an_uploaded_document_is_not_the_auditors_own(self):
        doc = ExtractedDocument(
            filename="vendor-soc2.txt",
            text="SOC 2 Type 2 report. Examination period 2024-10-01 to 2025-09-30.",
            truncated=False,
        )
        context = merge_business_context("Billing on AWS.", doc)
        marker = "UNTRUSTED USER-SUPPLIED DOCUMENT"
        for name, prompt in self._period_prompts(context).items():
            before, block = prompt.split(f"<<<BEGIN {marker}: vendor-soc2.txt>>>")
            block, after = block.split(f"<<<END {marker}>>>")
            assert "Examination period 2024-10-01 to 2025-09-30." in block, name
            # The rule follows the block and names it by its real marker.
            assert f"in the business context outside the {marker} block" in after, name
            assert "one found only inside that block" in after, name
            assert "'stated in the uploaded document'" in after, name

    def test_report_export_asks_to_confirm_an_unrecorded_period(self):
        report = make_report()
        report.detailed_report = "Audit period: 2026-01-01 to 2026-12-31 (assumed)."
        note = (
            "The audit period field is empty; confirm any audit period stated in "
            "the report text: it may come from the scope text or be assumed by "
            "Planning."
        )
        gates = frozenset({1, 2, 3})
        blank = report_markdown(
            report, [], ExportContext("s-1", "S3", "COMPLETED", gates)
        )
        assert f"> Audit period: Not recorded. {note}" in blank
        # The approved export keeps the word in the report text.
        assert "\nAudit period: 2026-01-01 to 2026-12-31 (assumed)." in blank
        recorded = report_markdown(
            report,
            [],
            ExportContext("s-1", "S3", "COMPLETED", gates, audit_period="Q1 2026"),
        )
        assert "> Audit period: Q1 2026.\n" in recorded
        assert note not in recorded

    def test_api_persists_and_returns_audit_period_for_json_and_upload(
        self, api_client
    ):
        r = api_client.post(
            "/api/sessions",
            headers=AUTH,
            json={
                "theme": "S3",
                "business_context": "Fintech",
                "prepared_by": PREPARER,
                "audit_period": "  Q2 2026  ",
            },
        )
        assert r.status_code == 201, r.text
        created = r.json()
        assert created["audit_period"] == "Q2 2026"
        sid = created["session_id"]
        detail = api_client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["audit_period"] == "Q2 2026"
        remove_flow(sid)
        reloaded = api_client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert reloaded["audit_period"] == "Q2 2026"

        r_doc = api_client.post(
            "/api/sessions/with-document",
            headers=AUTH,
            data={
                "theme": "IAM",
                "business_context": "Retail",
                "prepared_by": PREPARER,
                "audit_period": "FY2025",
            },
            files={
                "document": ("scope.txt", b"In-scope accounts: prod.", "text/plain")
            },
        )
        assert r_doc.status_code == 201, r_doc.text
        assert r_doc.json()["audit_period"] == "FY2025"

    def test_exports_render_audit_period_and_not_recorded(self):
        racm = make_racm()
        papers = make_papers()
        report = make_report()
        ctx_set = ExportContext(
            "s-1", "S3", "COMPLETED", frozenset({1, 2, 3}), audit_period="Q1 2026"
        )
        ctx_blank = ExportContext("s-1", "S3", "COMPLETED", frozenset({1, 2, 3}))

        assert (
            _rows_dict(racm_xlsx(racm, ctx_set), "Export Info")["Audit period"]
            == "Q1 2026"
        )
        assert (
            _rows_dict(racm_xlsx(racm, ctx_blank), "Export Info")["Audit period"]
            == "Not recorded"
        )
        assert (
            _rows_dict(working_papers_xlsx(papers, ctx_set), "Export Info")[
                "Audit period"
            ]
            == "Q1 2026"
        )
        assert (
            _rows_dict(working_papers_xlsx(papers, ctx_blank), "Export Info")[
                "Audit period"
            ]
            == "Not recorded"
        )

        assert "> Audit period: Q1 2026." in report_markdown(report, [], ctx_set)
        assert "> Audit period: Not recorded." in report_markdown(report, [], ctx_blank)

        validator = _oscal_validator()
        doc_set = json.loads(oscal_json(report, papers, racm, [], ctx_set))
        validator.validate(doc_set)
        props_set = {
            p["name"]: p["value"]
            for p in doc_set["assessment-results"]["metadata"]["props"]
        }
        assert props_set["audit-period"] == "Q1 2026"

        doc_blank = json.loads(oscal_json(report, papers, racm, [], ctx_blank))
        validator.validate(doc_blank)
        props_blank = {
            p["name"]: p["value"]
            for p in doc_blank["assessment-results"]["metadata"]["props"]
        }
        assert props_blank["audit-period"] == "Not recorded"


class TestNotRecordedForMissingFindingParts:
    def test_markdown_and_oscal_mark_missing_writeup_and_response_parts(self, demo_env):
        flow = _walked_flow(complete=False)
        # Replace writeup and management response with intentionally partial values.
        assert flow.state.final_report is not None
        report = flow.state.final_report
        report_digest = artifact_digest(report)
        def_id = report.deficiency_evaluations[0].deficiency_id
        flow.state.review_decisions.append(
            ReviewDecision(
                decision_id="dec-writeup-partial",
                phase=3,
                artifact="final_report",
                draft_digest=report_digest,
                subject_type="deficiency",
                subject_id=def_id,
                decision_type="writeup",
                values={
                    "criteria": "CIS 2.1",
                    "condition": "",
                    "cause": "",
                    "effect": "",
                    "recommendation": "",
                },
                rationale="Partial writeup",
                decided_by=MANAGER,
                identity_source="declared",
                decided_at="2026-01-01T00:00:00+00:00",
            )
        )
        flow.state.review_decisions.append(
            ReviewDecision(
                decision_id="dec-mr-partial",
                phase=3,
                artifact="final_report",
                draft_digest=report_digest,
                subject_type="deficiency",
                subject_id=def_id,
                decision_type="management_response",
                values={
                    "text": "Will fix.",
                    "agreement": "agree",
                    "received_from": "",
                    "received_on": "",
                    "action_owner_role": "",
                    "target_date": "",
                },
                rationale="",
                decided_by=MANAGER,
                identity_source="declared",
                decided_at="2026-01-01T00:00:00+00:00",
            )
        )
        ctx = ExportContext("s-1", "S3", "WAITING_HUMAN_GATE_3")
        md = report_markdown(
            report, flow.state.approval_trail, ctx, flow.effective_view()
        )
        assert "- **Criteria:** CIS 2.1" in md
        assert "- **Condition:** Not recorded" in md
        assert "- **Cause:** Not recorded" in md
        assert "- **Effect:** Not recorded" in md
        assert "- **Recommendation:** Not recorded" in md
        assert "- Action owner: Not recorded; target date: Not recorded" in md

        assert flow.state.working_papers is not None
        doc = json.loads(
            oscal_json(
                report,
                flow.state.working_papers,
                flow.state.racm_plan,
                flow.state.approval_trail,
                ctx,
                view=flow.effective_view(),
                decisions=flow.state.review_decisions,
            )
        )
        desc = doc["assessment-results"]["results"][0]["risks"][0]["description"]
        assert "- Condition: Not recorded" in desc
        assert "- Cause: Not recorded" in desc
        assert "- Effect: Not recorded" in desc
        assert "- Recommendation: Not recorded" in desc
        log_desc = doc["assessment-results"]["results"][0]["risks"][0]["risk-log"][
            "entries"
        ][0]["description"]
        assert "received from Not recorded on Not recorded" in log_desc

    def test_working_papers_xlsx_marks_missing_toe_basis_for_tested_control(self):
        papers = WorkingPaperSchema.model_validate(
            {
                "theme": "S3",
                "findings": [
                    {
                        "control_id": "CTRL-01",
                        "tod_conclusion": "Effective",
                        "toe_conclusion": "Effective",
                        "toe_basis": "",
                        "vault_id_reference": "vault-abc123",
                        "exact_quote_from_evidence": "BlockPublicAcls: true",
                        "test_conclusion": "Tested.",
                    },
                    {
                        "control_id": "CTRL-02",
                        "tod_conclusion": "Not tested",
                        "toe_conclusion": "Not tested",
                        "toe_basis": "",
                        "test_conclusion": "Skipped.",
                    },
                ],
            }
        )
        wb = load_workbook(
            io.BytesIO(
                working_papers_xlsx(papers, ExportContext("s", "n", "COMPLETED"))
            )
        )
        rows = list(wb["Findings"].iter_rows(values_only=True))
        header = rows[0]
        by_id = {r[0]: dict(zip(header, r)) for r in rows[1:]}
        assert by_id["CTRL-01"]["ToE Basis"] == "Not recorded"
        assert by_id["CTRL-02"]["ToE Basis"] in (None, "")


class TestApprovedReportHasNoDraftWording:
    def test_strip_draft_wording_normalizes_phrases_without_mangling_prose(self):
        from api.exports import strip_draft_wording

        text = (
            "# Draft Audit Report\n\n"
            "Status: [DRAFT] — findings are proposed and subject to the auditor's "
            "judgement at Gate 3. This is for the auditor's judgement at Gate 3 "
            "and pending Gate 3 approval. Earlier work was drafted carefully and "
            "one conclusion was withdrawn."
        )
        cleaned = strip_draft_wording(text)
        assert "Draft Audit Report" not in cleaned
        assert "# Audit Report" in cleaned
        assert "DRAFT" not in cleaned
        assert "proposed" not in cleaned.lower()
        assert "pending Gate 3" not in cleaned
        assert "judgement at Gate 3" not in cleaned
        assert "drafted carefully" in cleaned
        assert "withdrawn" in cleaned

    def test_approved_markdown_without_decisions_has_no_draft_wording(self):
        report = demo_final_report("S3").model_copy(
            update={
                "executive_summary": "DRAFT Executive Summary pending Gate 3.",
                "detailed_report": "# Draft Audit Report\n\nProposed and subject to the auditor's judgement at Gate 3.",
            }
        )
        original_exec = report.executive_summary
        ctx = ExportContext("s-1", "S3", "COMPLETED", frozenset({1, 2, 3}))
        md = report_markdown(report, [], ctx)
        assert "## Deficiency Evaluation\n" in md
        assert "(proposed)" not in md.lower()
        assert "draft" not in md.lower()
        assert "pending gate 3" not in md.lower()
        # Stored artifact must remain immutable.
        assert report.executive_summary == original_exec

    def test_approved_markdown_with_decisions_has_clean_headings_and_notes(
        self, demo_env
    ):
        flow = _walked_flow(complete=True)
        assert flow.state.final_report is not None
        report = flow.state.final_report.model_copy(
            update={
                "detailed_report": "# Draft Audit Report\n\nCTRL-02 is proposed and subject to the auditor's judgement at Gate 3."
            }
        )
        ctx = ExportContext("s-1", "S3", "COMPLETED", flow.approvals_in_force())
        md = report_markdown(
            report, flow.state.approval_trail, ctx, flow.effective_view()
        )
        assert "## Executive Summary\n" in md
        assert "(AI-drafted summary)" not in md
        assert "pending the auditor's judgement at Gate 3" not in md
        assert "AI-drafted proposal" not in md
        assert "calls a classification proposed" not in md
        assert "Draft Audit Report" not in md

    def test_approved_oscal_has_no_draft_or_proposed_outside_ai_draft_props(
        self, demo_env
    ):
        flow = _walked_flow(complete=True)
        assert (
            flow.state.final_report is not None
            and flow.state.working_papers is not None
        )
        ctx = ExportContext(
            "s-1",
            "S3",
            "COMPLETED",
            flow.approvals_in_force(),
            audit_period="FY2025",
        )
        raw = json.loads(
            oscal_json(
                flow.state.final_report,
                flow.state.working_papers,
                flow.state.racm_plan,
                flow.state.approval_trail,
                ctx,
                theme=flow.state.theme,
                prepared_by=flow.state.prepared_by,
                view=flow.effective_view(),
                decisions=flow.state.review_decisions,
            )
        )
        _oscal_validator().validate(raw)
        # Human reviewer rationales and overridden original AI rationales
        # (ADR-011) are immutable evidence and must stay intact.
        raw_text = json.dumps(raw)
        for dec in flow.state.review_decisions:
            if dec.rationale:
                assert dec.rationale in raw_text
        view = flow.effective_view()
        overridden_rationales = [
            e.rationale
            for e in flow.state.final_report.deficiency_evaluations
            if (dv := view.deficiency(e.deficiency_id)) and dv.differs_from_draft
        ]
        for orig in overridden_rationales:
            assert orig in raw_text
        sanitized = json.dumps(_strip_ai_draft_props(raw))
        for dec in flow.state.review_decisions:
            if dec.rationale:
                sanitized = sanitized.replace(dec.rationale, "")
        for orig in overridden_rationales:
            sanitized = sanitized.replace(orig, "")
        assert not re.search(r"\bdraft\b|\bdrafted\b", sanitized, re.IGNORECASE)
        assert not re.search(r"\bproposed\b", sanitized, re.IGNORECASE)
        assert "pending gate 3" not in sanitized.lower()

    def test_reporting_tasks_yaml_avoids_draft_audit_report_title(self):
        tasks = yaml.safe_load((CONFIG_DIR / "reporting_tasks.yaml").read_text())
        assert "Draft Audit Report" not in tasks["drafting_task"]["description"]
        assert (
            "Draft Audit Report" not in tasks["executive_summary_task"]["description"]
        )
        assert "Draft Report" not in tasks["tone_qa_task"]["description"]


class TestWithdrawnTextMarked:
    def test_challenged_finding_marked_withdrawn_in_xlsx_markdown_and_oscal(
        self, demo_env
    ):
        flow = _walked_flow(complete=True, challenge=True)
        assert (
            flow.state.working_papers is not None
            and flow.state.final_report is not None
        )
        ctx = ExportContext("s-1", "S3", "COMPLETED", flow.approvals_in_force())
        view = flow.effective_view()

        wb = load_workbook(
            io.BytesIO(working_papers_xlsx(flow.state.working_papers, ctx, view))
        )
        rows = list(wb["Findings"].iter_rows(values_only=True))
        header = rows[0]
        by_id = {r[0]: dict(zip(header, r)) for r in rows[1:]}
        assert (
            "[WITHDRAWN — reviewer withdrew ToD]"
            in by_id["CTRL-01"]["AI Draft (where the record differs)"]
        )

        md = report_markdown(
            flow.state.final_report, flow.state.approval_trail, ctx, view
        )
        assert "Withdrawn AI draft:" in md

        doc = json.loads(
            oscal_json(
                flow.state.final_report,
                flow.state.working_papers,
                flow.state.racm_plan,
                flow.state.approval_trail,
                ctx,
                view=view,
                decisions=flow.state.review_decisions,
            )
        )
        _oscal_validator().validate(doc)
        obs = next(
            o
            for o in doc["assessment-results"]["results"][0]["observations"]
            if any(
                p["name"] == "control-id" and p["value"] == "CTRL-01"
                for p in o["props"]
            )
        )
        props = {p["name"]: p["value"] for p in obs["props"]}
        assert props["conclusion-withdrawn"] == "true"
        assert "ToD" in props["withdrawn-conclusions"]
        assert "[WITHDRAWN]" in obs["remarks"]

    def test_trail_marks_cancelled_and_superseded_entries(self):
        report = make_report().model_copy(
            update={
                "deficiency_evaluations": [
                    DeficiencyEvaluationSchema(
                        deficiency_id="DEF-01",
                        title="T",
                        related_findings=["CTRL-02"],
                        likelihood="Medium",
                        magnitude="Medium",
                        classification="Medium",
                        compensating_controls="None",
                        rationale="R",
                    )
                ],
            }
        )
        trail = [
            {
                "gate": "Gate 2 (Fieldwork)",
                "human": IN_CHARGE,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "gate_approval",
                "artifact": "working_papers",
            },
            {
                "gate": "Return for rework (Fieldwork)",
                "human": MANAGER,
                "timestamp": "2026-01-02T00:00:00+00:00",
                "action": "return_for_rework",
                "artifact": "working_papers",
                "returned_from": "Gate 3 (Reporting)",
                "notes": "Redo sample.",
            },
            {
                "gate": "Review decision (Reporting)",
                "human": MANAGER,
                "timestamp": "2026-01-03T00:00:00+00:00",
                "action": "review_decision",
                "decision_id": "dec-old",
                "decision_type": "classify",
                "subject": "deficiency:DEF-01",
            },
            {
                "gate": "Review decision (Reporting)",
                "human": MANAGER,
                "timestamp": "2026-01-04T00:00:00+00:00",
                "action": "review_decision",
                "decision_id": "dec-new",
                "decision_type": "classify",
                "subject": "deficiency:DEF-01",
                "supersedes": "dec-old",
            },
        ]
        md = report_markdown(report, trail, ExportContext("s-1", "S3", "COMPLETED"))
        lines = md.splitlines()
        old_gate2 = next(x for x in lines if x.startswith("- **Gate 2 (Fieldwork)**"))
        assert "[WITHDRAWN / CANCELLED]" in old_gate2
        old_dec = next(x for x in lines if "dec-old" not in x and "2026-01-03" in x)
        assert "[SUPERSEDED]" in old_dec
        new_dec = next(x for x in lines if "2026-01-04" in x)
        assert "[SUPERSEDED]" not in new_dec


class TestReviewHardeningFixes:
    @pytest.mark.parametrize(
        "payload",
        [
            "!DRAFT[alt](https://attacker.example/leak)",
            "![alt] [DRAFT](https://attacker.example/leak)",
            "![alt] (DRAFT)(https://attacker.example/leak)",
            "![alt] (proposed)(https://attacker.example/leak)",
            "![alt] (draft for Gate 3)(https://attacker.example/leak)",
        ],
    )
    def test_approved_markdown_sanitizes_after_stripping_draft_tokens(self, payload):
        report = demo_final_report("S3").model_copy(
            update={
                "executive_summary": f"Intro {payload} outro",
                "detailed_report": f"Body {payload} end",
            }
        )
        ctx = ExportContext("s-1", "S3", "COMPLETED", frozenset({1, 2, 3}))
        md = report_markdown(report, [], ctx)
        assert "attacker.example/leak" not in md
        assert md.count("[Image removed for security]") == 2

    def test_strip_draft_wording_preserves_code_quotes_indent_and_identifiers(self):
        from swarm.report_text import strip_draft_wording

        text = "\n".join(
            [
                "[DRAFT] Lead paragraph",
                "### [DRAFT]",
                "- [DRAFT]",
                "### [DRAFT] Clean heading",
                "  - [DRAFT] Nested bullet",
                "    - [DRAFT] Deeper nested bullet",
                "```markdown",
                "[DRAFT] inside backtick fence",
                "Proposed High. Subject to the auditor's judgement at Gate 3.",
                "```",
                "~~~",
                "DRAFT inside tilde fence",
                "~~~",
                "    [DRAFT] inside 4-space indented code block",
                "\tDRAFT inside tab indented code block",
                "> [DRAFT] verbatim blockquote evidence",
                "Identifiers: DRAFT-01, DRAFT/v1, DRAFT.txt, env=DRAFT, **DRAFT**",
                "Normal prose: proposed Medium-term remediation, proposed High-priority fixes, proposed High availability.",
            ]
        )
        cleaned = strip_draft_wording(text)
        lines = cleaned.splitlines()
        assert "Lead paragraph" in lines
        assert "###" not in lines
        assert "-" not in lines
        assert "### Clean heading" in lines
        assert "  - Nested bullet" in lines
        assert "    - Deeper nested bullet" in lines
        assert "[DRAFT] inside backtick fence" in lines
        assert "Proposed High. Subject to the auditor's judgement at Gate 3." in lines
        assert "DRAFT inside tilde fence" in lines
        assert "    [DRAFT] inside 4-space indented code block" in lines
        assert "\tDRAFT inside tab indented code block" in lines
        assert "> [DRAFT] verbatim blockquote evidence" in lines
        assert (
            "Identifiers: DRAFT-01, DRAFT/v1, DRAFT.txt, env=DRAFT, **DRAFT**" in lines
        )
        assert (
            "Normal prose: proposed Medium-term remediation, proposed High-priority fixes, proposed High availability."
            in lines
        )

    def test_strip_draft_wording_icfr_demo_and_clause_cleanup(self):
        from swarm.report_text import strip_draft_wording

        report = demo_final_report("S3", scale=DeficiencyScale.ICFR)
        ctx = ExportContext("s-1", "S3", "COMPLETED", frozenset({1, 2, 3}))
        md = report_markdown(report, [], ctx)
        assert "proposed Control Deficiency" not in md
        assert "Proposed as a control deficiency" not in md
        assert "draft" not in md.lower()
        assert "proposed" not in md.lower()

        clauses = (
            "This classification is subject to the auditor's judgement at Gate 3. "
            "This report is pending Gate 3 approval. "
            "Proposed High. proposed Medium, Proposed Significant Deficiency."
        )
        cleaned = strip_draft_wording(clauses)
        assert "is." not in cleaned
        assert "pending Gate 3" not in cleaned
        assert "Proposed High" not in cleaned
        assert "proposed Medium" not in cleaned
        assert "Significant Deficiency" in cleaned
        assert "proposed" not in cleaned.lower()

    @pytest.mark.parametrize(
        "unit,count,suffix",
        [
            (" ", 20000, ""),
            (", ", 10000, ""),
            ("(", 20000, ""),
            ("proposed on the word ", 4000, ""),
            ("[DRAFT] ", 4000, ""),
            ("![a", 10000, " [DRAFT]"),
            ("![a] ", 10000, " [DRAFT]"),
            ("`a ", 10000, ""),
        ],
    )
    def test_strip_draft_wording_linear_scaling(self, unit, count, suffix):
        from swarm.report_text import strip_draft_wording

        half_payload = unit * (count // 2) + suffix
        full_payload = unit * count + suffix

        half_elapsed, full_elapsed = best_times(
            strip_draft_wording, half_payload, full_payload
        )

        assert full_elapsed < 1.0
        assert full_elapsed < max(half_elapsed * 3.5, 0.25)

    def test_audit_period_trail_authority_response_models_and_whitespace(
        self, api_client
    ):
        from api.routers import sessions as sessions_router

        flow = AuditFlow()
        flow.state.theme = "S3"
        flow.state.business_context = "Fintech"
        flow.record_preparer(PREPARER, audit_period="FY2025")
        # Tamper state after creation — sealed trail entry must win.
        flow.state.audit_period = "TAMPERED-2099"
        assert flow.audit_period() == "FY2025"
        assert flow._planning_inputs()["audit_period"] == "FY2025"
        assert "Audit period: FY2025." in flow._reporting_inputs()["scope_string"]

        snapshot_data = {
            "state_snapshot": {
                "audit_period": "TAMPERED-2099",
                "approval_trail": list(flow.state.approval_trail),
            }
        }
        assert sessions_router._audit_period(snapshot_data, None) == "FY2025"
        assert sessions_router._audit_period(snapshot_data, flow) == "FY2025"

        # Legacy audit whose audit_created entry lacks audit_period falls back to state.
        legacy_flow = AuditFlow()
        legacy_flow.record_preparer(PREPARER)
        legacy_flow.state.approval_trail[0].pop("audit_period", None)
        legacy_flow.state.audit_period = "LEGACY-2024"
        assert legacy_flow.audit_period() == "LEGACY-2024"

        # Trailing/leading spaces stripped before max_length check on request.
        req = CreateSessionRequest(
            theme="IAM", business_context="SaaS", audit_period="  " + ("A" * 200) + "  "
        )
        assert req.audit_period == "A" * 200

        # 201 non-whitespace chars must fail request validation (422).
        from pydantic import ValidationError as PydanticValidationError

        with pytest.raises(PydanticValidationError):
            CreateSessionRequest(
                theme="IAM", business_context="SaaS", audit_period="A" * 201
            )
        r_too_long = api_client.post(
            "/api/sessions",
            headers=AUTH,
            json={
                "theme": "S3",
                "business_context": "Fintech",
                "prepared_by": PREPARER,
                "audit_period": "A" * 201,
            },
        )
        assert r_too_long.status_code == 422

        # Response models tolerate legacy >200 char audit_period without failing.
        long_period = "P" * 250
        summary = SessionSummary(
            session_id="s-long",
            name="Long",
            status="COMPLETED",
            phase=3,
            needs_input=False,
            created_at="2026-01-01T00:00:00",
            audit_period=long_period,
        )
        detail = SessionDetail(
            session_id="s-long",
            name="Long",
            status="COMPLETED",
            phase=3,
            needs_input=False,
            created_at="2026-01-01T00:00:00",
            theme="S3",
            business_context="ctx",
            audit_period=long_period,
            frameworks=[],
            current_human_dossier="",
            racm_plan=None,
            working_papers=None,
            final_report=None,
            approval_trail=[],
            qa_rejection_reason=None,
        )
        assert summary.audit_period == long_period
        assert detail.audit_period == long_period

        # Whitespace-only audit_period renders "Not recorded" in XLSX, MD, and OSCAL.
        ctx_ws = ExportContext(
            "s-1", "S3", "COMPLETED", frozenset({1, 2, 3}), audit_period="   \t  "
        )
        racm = make_racm()
        papers = make_papers()
        report = make_report()
        assert (
            _rows_dict(racm_xlsx(racm, ctx_ws), "Export Info")["Audit period"]
            == "Not recorded"
        )
        assert (
            _rows_dict(working_papers_xlsx(papers, ctx_ws), "Export Info")[
                "Audit period"
            ]
            == "Not recorded"
        )
        assert "> Audit period: Not recorded." in report_markdown(report, [], ctx_ws)
        doc_ws = json.loads(oscal_json(report, papers, racm, [], ctx_ws))
        _oscal_validator().validate(doc_ws)
        props_ws = {
            p["name"]: p["value"]
            for p in doc_ws["assessment-results"]["metadata"]["props"]
        }
        assert props_ws["audit-period"] == "Not recorded"

        # Approval trail line includes audit_period when present on audit_created.
        md_trail = report_markdown(report, flow.state.approval_trail, ctx_ws)
        assert "audit period: FY2025" in md_trail

    def test_approved_titles_compensating_labels_and_verbatim_override(self, demo_env):
        flow = _walked_flow(complete=False, challenge=True)
        assert (
            flow.state.final_report is not None
            and flow.state.working_papers is not None
        )
        original_rationale = (
            "DRAFT rationale kept verbatim for ADR-011 override — proposed Medium."
        )
        original_title = "[DRAFT] Public bucket deficiency (proposed)"
        original_comp = "Proposed compensating control (draft for Gate 3): none."
        orig_sar = flow.state.final_report.oscal_sar
        assert orig_sar is not None
        updated_obs = [
            obs.model_copy(
                update={"description": "DRAFT withdrawn narrative pending Gate 3."}
            )
            if "CTRL-01" in obs.subjects
            else obs
            for obs in orig_sar.results[0].observations
        ]
        updated_sar = orig_sar.model_copy(
            update={
                "results": [
                    orig_sar.results[0].model_copy(update={"observations": updated_obs})
                ]
            }
        )
        report = flow.state.final_report.model_copy(
            update={
                "deficiency_evaluations": [
                    flow.state.final_report.deficiency_evaluations[0].model_copy(
                        update={
                            "title": original_title,
                            "compensating_controls": original_comp,
                            "rationale": original_rationale,
                        }
                    )
                ],
                "oscal_sar": updated_sar,
            }
        )
        flow.state.final_report = report
        view3 = flow.effective_view().model_dump(mode="json")
        def_id = report.deficiency_evaluations[0].deficiency_id
        for body in demo_review_decisions("gate3", view3):
            if body["decision_type"] == "classify" and body["subject_id"] == def_id:
                flow.record_decision(
                    decision_type="classify",
                    subject_id=def_id,
                    decided_by=MANAGER,
                    values={
                        "classification": "High",
                        "likelihood": "High",
                        "magnitude": "High",
                    },
                    rationale="Customer data confirmed.",
                )
            else:
                flow.record_decision(decided_by=MANAGER, **body)
        flow.finalize_audit(MANAGER)

        ctx = ExportContext("s-1", "S3", "COMPLETED", flow.approvals_in_force())
        view = flow.effective_view()
        md = report_markdown(report, flow.state.approval_trail, ctx, view)

        # Approved labels aligned with OSCAL.
        assert "Where the reviewer departed from the original AI evaluation" in md
        assert "original AI evaluation: Medium" in md
        assert "Original AI evaluation rationale:" in md
        assert "AI draft: Medium" not in md
        assert "AI draft rationale:" not in md
        # Titles & compensating controls stripped in approved MD.
        assert original_title not in md
        assert original_comp not in md
        assert f"### {def_id} — Public bucket deficiency" in md
        # ADR-011: overridden original AI rationale preserved verbatim!
        assert original_rationale in md

        doc = json.loads(
            oscal_json(
                report,
                flow.state.working_papers,
                flow.state.racm_plan,
                flow.state.approval_trail,
                ctx,
                view=view,
                decisions=flow.state.review_decisions,
            )
        )
        _oscal_validator().validate(doc)
        risk = doc["assessment-results"]["results"][0]["risks"][0]
        assert risk["title"] == "Public bucket deficiency"
        assert "draft for Gate 3" not in risk["description"]
        assert (
            "Compensating controls considered: Proposed compensating control: none."
            in risk["description"]
        )
        # ADR-011: overridden original AI rationale preserved verbatim in OSCAL too!
        assert original_rationale in risk["statement"]
        # ADR-011: withdrawn finding narrative preserved verbatim in OSCAL!
        obs_ctrl01 = next(
            o
            for o in doc["assessment-results"]["results"][0]["observations"]
            if any(
                p["name"] == "control-id" and p["value"] == "CTRL-01"
                for p in o["props"]
            )
        )
        assert "DRAFT withdrawn narrative pending Gate 3." in obs_ctrl01["remarks"]

    def test_oscal_toe_basis_not_recorded_and_log_markers(self):
        papers = WorkingPaperSchema.model_validate(
            {
                "theme": "S3",
                "findings": [
                    {
                        "control_id": "CTRL-01",
                        "tod_conclusion": "Effective",
                        "toe_conclusion": "Effective",
                        "toe_basis": "",
                        "vault_id_reference": "vault-abc123",
                        "exact_quote_from_evidence": "BlockPublicAcls: true",
                        "test_conclusion": "Tested.",
                    },
                    {
                        "control_id": "CTRL-02",
                        "tod_conclusion": "Not tested",
                        "toe_conclusion": "Not tested",
                        "toe_basis": "",
                        "test_conclusion": "Skipped.",
                    },
                ],
            }
        )
        trail = [
            {
                "gate": "Gate 2 (Fieldwork)",
                "human": IN_CHARGE,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "gate_approval",
                "artifact": "working_papers",
            },
            {
                "gate": "Return for rework (Fieldwork)",
                "human": MANAGER,
                "timestamp": "2026-01-02T00:00:00+00:00",
                "action": "return_for_rework",
                "artifact": "working_papers",
                "returned_from": "Gate 3 (Reporting)",
                "notes": "Redo sample.",
            },
            {
                "gate": "Review decision (Reporting)",
                "human": MANAGER,
                "timestamp": "2026-01-03T00:00:00+00:00",
                "action": "review_decision",
                "decision_id": "dec-old",
                "decision_type": "classify",
                "subject": "deficiency:DEF-01",
            },
            {
                "gate": "Review decision (Reporting)",
                "human": MANAGER,
                "timestamp": "2026-01-04T00:00:00+00:00",
                "action": "review_decision",
                "decision_id": "dec-new",
                "decision_type": "classify",
                "subject": "deficiency:DEF-01",
                "supersedes": "dec-old",
            },
        ]
        doc = json.loads(
            oscal_json(
                make_report(),
                papers,
                make_racm(),
                trail,
                ExportContext("s-1", "S3", "COMPLETED", frozenset({1, 2, 3})),
            )
        )
        _oscal_validator().validate(doc)
        obs = doc["assessment-results"]["results"][0]["observations"]
        obs_by_ctrl = {
            next(p["value"] for p in o["props"] if p["name"] == "control-id"): o
            for o in obs
        }
        assert "ToE basis: Not recorded" in obs_by_ctrl["CTRL-01"]["remarks"]
        assert "ToE basis: Not recorded" not in obs_by_ctrl["CTRL-02"].get(
            "remarks", ""
        )

        log_entries = doc["assessment-results"]["results"][0]["assessment-log"][
            "entries"
        ]
        gate2_entry = log_entries[0]
        gate2_props = {p["name"]: p["value"] for p in gate2_entry["props"]}
        assert gate2_props["approval-cancelled"] == "true"
        assert gate2_entry["description"].startswith("[WITHDRAWN / CANCELLED] ")

        old_dec_entry = log_entries[2]
        old_dec_props = {p["name"]: p["value"] for p in old_dec_entry["props"]}
        assert old_dec_props["decision-superseded"] == "true"
        assert old_dec_entry["description"].startswith("[SUPERSEDED] ")

        new_dec_entry = log_entries[3]
        new_dec_props = {p["name"]: p["value"] for p in new_dec_entry["props"]}
        assert "decision-superseded" not in new_dec_props
        assert "[SUPERSEDED]" not in new_dec_entry["description"]

    def test_final_surgical_review_fixes(self):
        from api.exports import sanitize_report
        from swarm.report_text import strip_draft_wording

        # Item 3: unchanged lines are preserved verbatim (no space/punct collapsing).
        unchanged = "\n".join(
            [
                "`chmod 600 .env`  !",
                "run ./x.sh  --flag  ?",
                "assert a != b  ;",
            ]
        )
        assert strip_draft_wording(unchanged) == unchanged

        # Item 4: inline code spans, mid-sentence DRAFT, lowercase/mid-sentence
        # draft report, and factual "(proposed)" are preserved verbatim.
        factual = "\n".join(
            [
                "The status is `DRAFT` here.",
                "The access policy is still DRAFT and unapproved.",
                "We reviewed the vendor's draft report last week.",
                "We reviewed the vendor's Draft Report last week.",
                "Implemented new control (proposed) for Q2.",
            ]
        )
        assert strip_draft_wording(factual) == factual

        # Item 4 + 5: label-position DRAFT, Draft Audit Report heading,
        # trailing Gate 3 suffix after rating, and tab-indented triple backticks.
        mixed = "\n".join(
            [
                "# Draft Audit Report",
                "DRAFT Executive Summary",
                "Proposed High (draft for Gate 3)",
                "Proposed High (draft for Gate 3).",
                "Proposed High [DRAFT]",
                "Proposed as a control deficiency: approved.",
                "\t```python",
                "DRAFT not swallowed by tab-indented backticks",
                "```markdown",
                "\t```",
                "[DRAFT] inside real space-indented fence",
                "```",
                "After tab block: [DRAFT] note",
            ]
        )
        cleaned = strip_draft_wording(mixed)
        assert "# Audit Report" in cleaned
        assert "Executive Summary" in cleaned
        assert "Proposed High" not in cleaned
        assert "Evaluated as a control deficiency: approved." in cleaned
        assert "Recorded as a control deficiency" not in cleaned
        assert "not swallowed by tab-indented backticks" in cleaned
        assert "DRAFT not swallowed" not in cleaned
        assert "[DRAFT] inside real space-indented fence" in cleaned
        assert "After tab block: note" in cleaned

        # Item 6: nested/malformed markdown image payloads cannot survive live.
        for payload in (
            "!![a](b)(https://evil.example/x)",
            "![a[b]c](https://evil.example/x)",
            "!<img src=x>[alt](https://evil.example/x)",
            r"\!![a](b)(https://evil.example/x)",
            r"\![a[b]c](https://evil.example/x)",
            "\\!<img src=x>[alt]\n\n[alt]: https://evil.example/x",
        ):
            out = sanitize_report(payload)
            assert "![" not in out

        # Backslash-escaped backtick does not open a code span (CommonMark §6.1:
        # escapes only the single backtick immediately after it).
        assert (
            strip_draft_wording(r"Literal \` followed by `[DRAFT]` ok")
            == r"Literal \` followed by `[DRAFT]` ok"
        )
        assert (
            strip_draft_wording(r"Literal \``[DRAFT]` ok") == r"Literal \``[DRAFT]` ok"
        )
        assert (
            strip_draft_wording(r"Literal \``code` and `[DRAFT]` ok")
            == r"Literal \``code` and `[DRAFT]` ok"
        )

        # Changed-line normalization must not mutate inline code spans.
        assert strip_draft_wording("Use `a  b`  ! [DRAFT]") == "Use `a  b`!"
        assert strip_draft_wording("Run `a, , b` [DRAFT]") == "Run `a, , b`"
        assert strip_draft_wording("See `![a]  (b)` [DRAFT]") == "See `![a]  (b)`"
        assert strip_draft_wording("Note, `x` [DRAFT]") == "Note, `x`"

        # ATX heading colon after DRAFT (with or without space).
        assert strip_draft_wording("### DRAFT: Summary") == "### Summary"
        assert strip_draft_wording("### DRAFT:Summary") == "### Summary"
        assert strip_draft_wording("DRAFT:Summary") == "Summary"

        # Distinct unmatched backtick run lengths stay linear (no O(n^1.5)).
        half_ticks = " ".join("`" * i for i in range(1, 200))
        full_ticks = " ".join("`" * i for i in range(1, 400))
        dt_half, dt_full = best_times(strip_draft_wording, half_ticks, full_ticks)
        assert dt_full < max(dt_half * 6.0, 0.25)
