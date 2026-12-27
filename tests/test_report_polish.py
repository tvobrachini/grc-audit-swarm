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
from api.models import CreateSessionRequest
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.demo import demo_final_report, demo_review_decisions
from swarm.prompt_inputs import planning_inputs, reporting_inputs, scope_string
from swarm.schema import (
    DeficiencyEvaluationSchema,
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
        assert "audit_period" not in blank_flow.state.approval_trail[0]

    def test_prompt_inputs_and_planning_yaml_include_audit_period(self):
        assert "Audit period: Q1 2026." in scope_string("S3", "ctx", ["CIS"], "Q1 2026")
        assert "Audit period:" not in scope_string("S3", "ctx", ["CIS"], "")

        p_set = planning_inputs("S3", "ctx", ["CIS"], "Q1 2026")
        assert p_set["audit_period"] == "Q1 2026"
        p_blank = planning_inputs("S3", "ctx", ["CIS"])
        assert p_blank["audit_period"] == "not specified — state an assumed period"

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
        # Human reviewer rationales are immutable evidence and must stay intact.
        raw_text = json.dumps(raw)
        for dec in flow.state.review_decisions:
            if dec.rationale:
                assert dec.rationale in raw_text
        sanitized = json.dumps(_strip_ai_draft_props(raw))
        for dec in flow.state.review_decisions:
            if dec.rationale:
                sanitized = sanitized.replace(dec.rationale, "")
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
