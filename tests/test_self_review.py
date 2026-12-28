"""Explicit self-review mode (ADR-015).

Created with a written reason, recorded in the chained trail, marked on every
action the preparer takes as their own reviewer, disclosed in reports and
OSCAL, and never silently available: two-person review stays the default for
every audit that does not opt in.
"""

import io
import json
import os
import re
import sys
import uuid
from unittest.mock import MagicMock, patch

import openpyxl
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_flow,
    make_racm,
    make_report,
    make_verified_papers,
    run_phase,
)

from api.exports import (
    ExportContext,
    oscal_json,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from api.job_store import get_flow, remove_flow, set_flow
from swarm import session_manager
from swarm.audit_flow import AuditFlow, DecisionValidationError
from swarm.review_policy import (
    MAX_SELF_REVIEW_REASON,
    SegregationOfDutiesError,
    self_review_disclosure,
    self_review_reason_problem,
)
from swarm.schema import QA_PushbackSchema
from swarm.state.machine import AuditStateMachine, AuditStatus
from swarm.state.repository import FlowRepository
from swarm.state.schema import AuditState

AUTH = {"Authorization": "Bearer test-token"}
PREPARER = "Pat Preparer"
REASON = "Solo practitioner; the client has no other qualified reviewer."


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    monkeypatch.setenv("TRAIL_ANCHORS_PATH", str(tmp_path / "anchors.json"))
    monkeypatch.delenv("REVIEWER_TOKENS_FILE", raising=False)
    monkeypatch.setattr(
        session_manager, "SESSIONS_PATH", str(tmp_path / "audit_sessions.json")
    )
    from api.main import app

    return TestClient(app)


@pytest.fixture
def executor():
    ex = MagicMock()
    with patch("api.routers.sessions.get_executor", return_value=ex):
        yield ex


def _post_create(client, **overrides):
    body = {
        "theme": "S3 exposure",
        "business_context": "Fintech storing customer data in S3",
        "prepared_by": PREPARER,
        "scope_no_client_data_confirmed": True,
    }
    body.update(overrides)
    return client.post("/api/sessions", headers=AUTH, json=body)


def _store(flow: AuditFlow, *, cache: bool = True) -> str:
    sid = f"sess-{uuid.uuid4()}"
    session_manager.save_session(sid, "Self-review audit", flow.state.business_context)
    FlowRepository().save(sid, flow)
    if cache:
        set_flow(sid, flow)
    else:
        remove_flow(sid)
    return sid


def _at_gate(
    phase: int,
    *,
    self_review: bool = True,
    reason: str = REASON,
    prepared_by: str = PREPARER,
    identity_source: str = "declared",
    require_review_decisions: bool = False,
) -> AuditFlow:
    """A flow waiting at ``phase``'s gate, optionally in self-review mode."""
    flow = make_flow(min(phase + 1, 3))
    if prepared_by:
        flow.record_preparer(
            prepared_by,
            require_review_decisions=require_review_decisions,
            identity_source=identity_source,
            self_review=self_review,
            self_review_reason=reason if self_review else "",
        )
    if phase == 1:
        flow.state.racm_plan = make_racm()
    if phase >= 2:
        flow.state.working_papers = make_verified_papers()
    if phase == 3:
        flow.state.final_report = make_report()
    approve_earlier_gates(flow, phase)
    flow.machine = AuditStateMachine(AuditStatus(f"WAITING_HUMAN_GATE_{phase}"))
    flow._commit_status()
    return flow


def _completed_flow() -> AuditFlow:
    """A hash-chained audit created in self-review and approved by its preparer."""
    flow = AuditFlow()
    flow.state.theme = "AWS S3"
    flow.state.business_context = "Fintech storing customer data in S3"
    flow.state.frameworks = ["CIS AWS"]
    flow.record_preparer(
        PREPARER,
        self_review=True,
        self_review_reason=REASON,
    )
    flow.begin_phase_1()
    flow.state.racm_plan = make_racm()
    flow.machine = AuditStateMachine(AuditStatus.WAITING_HUMAN_GATE_1)
    flow._commit_status()
    flow.begin_phase_2(PREPARER)
    flow.state.working_papers = make_verified_papers()
    flow.machine = AuditStateMachine(AuditStatus.WAITING_HUMAN_GATE_2)
    flow._commit_status()
    flow.begin_phase_3(PREPARER)
    flow.state.final_report = make_report()
    flow.machine = AuditStateMachine(AuditStatus.WAITING_HUMAN_GATE_3)
    flow._commit_status()
    flow.finalize_audit(PREPARER)
    return flow


# ── Creation validation and exposure ────────────────────────────────────────


class TestCreation:
    def test_state_defaults_to_two_person(self):
        state = AuditState()
        assert state.self_review is False
        assert state.self_review_reason == ""
        assert AuditState.model_validate(
            {"status": "WAITING_FOR_SCOPE"}
        ).self_review is (False)

    def test_self_review_off_rejects_a_reason(self, client, executor):
        r = _post_create(client, self_review_reason="Need to review my own work.")
        assert r.status_code == 422
        assert "self_review_reason" in r.json()["detail"]
        executor.submit.assert_not_called()

    @pytest.mark.parametrize(
        "reason",
        [
            "",
            "   ",
            "\t\n",
            "...",
            "?!",
            "\u200b\u200b",
            "Solo auditor \u200b",
            "Solo auditor \x00",
            "x" * (MAX_SELF_REVIEW_REASON + 1),
        ],
    )
    def test_self_review_on_requires_a_substantive_bounded_reason(
        self, client, executor, reason
    ):
        r = _post_create(client, self_review=True, self_review_reason=reason)
        assert r.status_code == 422
        executor.submit.assert_not_called()

    def test_create_stores_records_and_exposes_self_review(self, client, executor):
        reason = f"  {REASON}  "
        r = _post_create(client, self_review=True, self_review_reason=reason)
        assert r.status_code == 201, r.text
        body = r.json()
        sid = body["session_id"]
        assert body["self_review"] is True
        assert body["self_review_reason"] == REASON

        saved = session_manager.get_session(sid)
        assert saved is not None
        snapshot = saved["state_snapshot"]
        assert snapshot["self_review"] is True
        assert snapshot["self_review_reason"] == REASON
        first = snapshot["approval_trail"][0]
        assert first["action"] == "audit_created"
        assert first["self_review"] == "true"
        assert first["self_review_reason"] == REASON
        assert "self_reviewed" not in first

        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["self_review"] is True
        assert detail["self_review_reason"] == REASON
        listed = client.get("/api/sessions", headers=AUTH).json()
        assert listed[0]["self_review"] is True
        assert listed[0]["self_review_reason"] == REASON

        # Still exposed from the stored snapshot after a restart/cache eviction.
        remove_flow(sid)
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["self_review"] is True
        assert detail["self_review_reason"] == REASON
        listed = client.get("/api/sessions", headers=AUTH).json()
        assert listed[0]["self_review"] is True
        assert listed[0]["self_review_reason"] == REASON

    def test_default_creation_is_two_person(self, client, executor):
        r = _post_create(client)
        assert r.status_code == 201, r.text
        body = r.json()
        sid = body["session_id"]
        assert body["self_review"] is False
        assert body["self_review_reason"] == ""
        first = session_manager.get_session(sid)["state_snapshot"]["approval_trail"][0]
        assert "self_review" not in first
        assert "self_review_reason" not in first

    def test_with_document_accepts_and_rejects_self_review(self, client, executor):
        r = client.post(
            "/api/sessions/with-document",
            headers=AUTH,
            data={
                "theme": "IAM",
                "business_context": "Cloud",
                "prepared_by": PREPARER,
                "self_review": "true",
                "self_review_reason": REASON,
                "scope_no_client_data_confirmed": "true",
            },
            files={"document": ("scope.txt", b"IAM roles and policies", "text/plain")},
        )
        assert r.status_code == 201, r.text
        assert r.json()["self_review"] is True
        assert r.json()["self_review_reason"] == REASON

        bad = client.post(
            "/api/sessions/with-document",
            headers=AUTH,
            data={
                "theme": "IAM",
                "prepared_by": PREPARER,
                "self_review": "true",
                "self_review_reason": "   ",
            },
            files={"document": ("scope.txt", b"IAM roles and policies", "text/plain")},
        )
        assert bad.status_code == 422

    def test_legacy_snapshot_loads_as_two_person(self, client):
        sid = "legacy-self-review"
        session_manager.save_session(
            sid,
            "Old audit",
            "ctx",
            status="WAITING_HUMAN_GATE_1",
            state_snapshot={
                "status": "WAITING_HUMAN_GATE_1",
                "prepared_by": PREPARER,
                "approval_trail": [
                    {
                        "gate": "Audit created",
                        "human": PREPARER,
                        "timestamp": "2026-01-01T00:00:00",
                        "action": "audit_created",
                    }
                ],
            },
        )
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["self_review"] is False
        assert detail["self_review_reason"] == ""
        listed = client.get("/api/sessions", headers=AUTH).json()
        entry = next(s for s in listed if s["session_id"] == sid)
        assert entry["self_review"] is False
        assert entry["self_review_reason"] == ""

    def test_flag_and_reason_cannot_be_toggled_after_creation(self):
        two_person = _at_gate(1, self_review=False)
        two_person.state.self_review = True
        two_person.state.self_review_reason = "Forged later."
        assert two_person.self_review_enabled() is False
        assert two_person.self_review_reason() == ""
        with pytest.raises(SegregationOfDutiesError):
            two_person.begin_phase_2(PREPARER)

        self_review = _at_gate(1, self_review=True)
        self_review.state.self_review = False
        self_review.state.self_review_reason = ""
        assert self_review.self_review_enabled() is True
        assert self_review.self_review_reason() == REASON
        self_review.begin_phase_2(PREPARER)
        assert self_review.state.approval_trail[-1]["self_reviewed"] == "true"

    def test_first_audit_created_is_authoritative_over_later_entries_and_state(
        self, client
    ):
        # (a) Appended second audit_created cannot flip two-person -> self-review.
        two_person = _at_gate(1, self_review=False)
        two_person.state.approval_trail.append(
            {
                "gate": "Audit created",
                "human": PREPARER,
                "timestamp": "2026-01-01T00:01:00+00:00",
                "action": "audit_created",
                "self_review": "true",
                "self_review_reason": "Injected later.",
            }
        )
        assert two_person.self_review_enabled() is False
        assert two_person.self_review_reason() == ""
        with pytest.raises(SegregationOfDutiesError):
            two_person.begin_phase_2(PREPARER)
        sid_two = _store(two_person, cache=False)
        detail_two = client.get(f"/api/sessions/{sid_two}", headers=AUTH).json()
        assert detail_two["self_review"] is False
        assert detail_two["self_review_reason"] == ""

        # (a) Appended second audit_created cannot overwrite original reason.
        self_review = _at_gate(1, self_review=True)
        self_review.state.approval_trail.append(
            {
                "gate": "Audit created",
                "human": PREPARER,
                "timestamp": "2026-01-01T00:01:00+00:00",
                "action": "audit_created",
                "self_review": "true",
                "self_review_reason": "Overwritten reason.",
            }
        )
        assert self_review.self_review_enabled() is True
        assert self_review.self_review_reason() == REASON
        sid_sr = _store(self_review, cache=False)
        detail_sr = client.get(f"/api/sessions/{sid_sr}", headers=AUTH).json()
        assert detail_sr["self_review"] is True
        assert detail_sr["self_review_reason"] == REASON

        # (b) Missing reason on audit_created[0] never falls back to mutable state.
        missing_reason = _at_gate(1, self_review=True)
        missing_reason.state.approval_trail[0].pop("self_review_reason", None)
        missing_reason.state.self_review_reason = "Spoofed state reason."
        assert missing_reason.self_review_enabled() is True
        assert missing_reason.self_review_reason() == ""
        sid_mr = _store(missing_reason, cache=False)
        detail_mr = client.get(f"/api/sessions/{sid_mr}", headers=AUTH).json()
        assert detail_mr["self_review"] is True
        assert detail_mr["self_review_reason"] == ""

        # (c) Legacy audit with approvals and no audit_created ignores state flag.
        legacy = AuditFlow(initial_status="WAITING_HUMAN_GATE_2")
        legacy.state.self_review = True
        legacy.state.self_review_reason = "Edited onto legacy audit."
        legacy.state.approval_trail = [
            {
                "gate": "Gate 1 (Planning)",
                "human": "Alice",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "gate_approval",
            }
        ]
        assert legacy.self_review_enabled() is False
        assert legacy.self_review_reason() == ""
        sid_leg = _store(legacy, cache=False)
        detail_leg = client.get(f"/api/sessions/{sid_leg}", headers=AUTH).json()
        assert detail_leg["self_review"] is False
        assert detail_leg["self_review_reason"] == ""

        # (d) record_preparer refuses when audit_created exists even if prepared_by cleared.
        cleared = _at_gate(1, self_review=False)
        cleared.state.prepared_by = ""
        with pytest.raises(ValueError, match="already set"):
            cleared.record_preparer(
                PREPARER, self_review=True, self_review_reason=REASON
            )

    @pytest.mark.parametrize("bad_flag", ["true", "false", "0", 1, 0, None])
    def test_strict_boolean_self_review_checks(self, client, bad_flag):
        flow = AuditFlow()
        with pytest.raises(ValueError, match="boolean"):
            flow.record_preparer(
                PREPARER,
                self_review=bad_flag,  # type: ignore[arg-type]
                self_review_reason=REASON,
            )

        sid = f"strict-bool-{uuid.uuid4()}"
        session_manager.save_session(
            sid,
            "Strict bool audit",
            "ctx",
            status="WAITING_FOR_SCOPE",
            state_snapshot={
                "status": "WAITING_FOR_SCOPE",
                "self_review": bad_flag,
                "self_review_reason": REASON,
                "approval_trail": [],
            },
        )
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["self_review"] is False
        assert detail["self_review_reason"] == ""

    @pytest.mark.parametrize(
        "reason",
        [
            "\u115f",
            "\u1160",
            "\u3164",
            "\uffa0",
            "Solo auditor\u3164",
            "Solo auditor\uffa0",
            None,
            123,
            ["Solo practitioner."],
        ],
    )
    def test_reason_validation_rejects_hangul_fillers_and_non_strings(self, reason):
        assert self_review_reason_problem(reason, self_review=True) is not None
        if not isinstance(reason, str):
            assert (
                self_review_reason_problem(reason, self_review=False)
                == "self_review_reason must be a string"
            )


# ── Policy: default unchanged, explicit self-review relaxed and marked ───────


class TestDefaultTwoPersonUnchanged:
    def test_preparer_cannot_approve_override_return_or_decide(self):
        flow = _at_gate(1, self_review=False)
        with pytest.raises(SegregationOfDutiesError):
            flow.begin_phase_2(PREPARER)
        with pytest.raises(SegregationOfDutiesError):
            flow.return_for_rework(1, PREPARER, "Rework it.")

        override_flow = make_flow(1)
        override_flow.record_preparer(PREPARER)
        rejected = QA_PushbackSchema(approved=False, rejection_reason="bad")
        run_phase(override_flow, 1, [crew_result(1, rejected, make_racm())] * 2)
        with pytest.raises(SegregationOfDutiesError):
            override_flow.override_qa_rejection(1, PREPARER, "Accept.")

        decision_flow = _at_gate(2, self_review=False)
        with pytest.raises(SegregationOfDutiesError):
            decision_flow.record_decision(
                decision_type="sign_off",
                subject_id="CTRL-01",
                decided_by=PREPARER,
            )

    def test_same_approver_at_gate_2_and_gate_3_is_refused(self):
        flow = _at_gate(2, self_review=False)
        flow.begin_phase_3("Ivan In-Charge")
        run_phase(flow, 3, [crew_result(3, APPROVED, make_report())])
        with pytest.raises(SegregationOfDutiesError, match="Gate 2"):
            flow.finalize_audit("ivan in-charge")


class TestSelfReviewActions:
    def test_preparer_approves_all_gates_and_completes(self):
        flow = _completed_flow()
        assert flow.state.status == "COMPLETED"
        assert flow.self_review_enabled() is True
        assert flow.self_review_reason() == REASON
        approvals = [
            e for e in flow.state.approval_trail if e["action"] == "gate_approval"
        ]
        assert [e["gate"] for e in approvals] == [
            "Gate 1 (Planning)",
            "Gate 2 (Fieldwork)",
            "Gate 3 (Reporting)",
        ]
        assert all(e["human"] == PREPARER for e in approvals)
        assert all(e["self_reviewed"] == "true" for e in approvals)
        assert flow.verify_trail()["ok"] is True

    def test_self_review_allows_preparer_override_return_and_decision(self):
        returned = _at_gate(1)
        returned.return_for_rework(1, PREPARER, "Add the sampling rationale.")
        entry = returned.state.approval_trail[-1]
        assert entry["action"] == "return_for_rework"
        assert entry["self_reviewed"] == "true"
        assert returned.verify_trail()["ok"] is True

        override_flow = make_flow(1)
        override_flow.record_preparer(
            PREPARER, self_review=True, self_review_reason=REASON
        )
        rejected = QA_PushbackSchema(approved=False, rejection_reason="bad")
        run_phase(override_flow, 1, [crew_result(1, rejected, make_racm())] * 2)
        override_flow.override_qa_rejection(1, PREPARER, "Accept the draft.")
        entry = override_flow.state.approval_trail[-1]
        assert entry["action"] == "qa_override"
        assert entry["self_reviewed"] == "true"
        assert override_flow.verify_trail()["ok"] is True

        decision_flow = _at_gate(2)
        decision = decision_flow.record_decision(
            decision_type="sign_off",
            subject_id="CTRL-01",
            decided_by="  pat   PREPARER ",
        )
        assert decision.decided_by
        entry = decision_flow.state.approval_trail[-1]
        assert entry["action"] == "review_decision"
        assert entry["self_reviewed"] == "true"
        assert decision_flow.verify_trail()["ok"] is True

    def test_self_review_does_not_mark_a_different_reviewer(self):
        flow = _at_gate(1)
        flow.begin_phase_2("Rita Reviewer")
        entry = flow.state.approval_trail[-1]
        assert entry["action"] == "gate_approval"
        assert "self_reviewed" not in entry
        assert flow.verify_trail()["ok"] is True

    def test_same_person_matches_with_authenticated_identities(self):
        flow = _at_gate(1, identity_source="authenticated")
        flow.begin_phase_2("  pat   preparer ", identity_source="authenticated")
        entry = flow.state.approval_trail[-1]
        assert entry["identity_source"] == "authenticated"
        assert entry["self_reviewed"] == "true"
        assert flow.verify_trail()["ok"] is True

    def test_reviewer_token_identity_works_for_creation_and_approval(
        self, monkeypatch, tmp_path
    ):
        from api import reviewer_tokens as rt

        tokens_path = tmp_path / "reviewer_tokens.json"
        token = rt.add_reviewer(tokens_path, PREPARER)
        monkeypatch.setenv(rt.ENV_VAR, str(tokens_path))
        monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
        monkeypatch.setenv("TRAIL_ANCHORS_PATH", str(tmp_path / "anchors.json"))
        monkeypatch.setattr(
            session_manager, "SESSIONS_PATH", str(tmp_path / "audit_sessions.json")
        )
        from api.main import app

        headers = {**AUTH, rt.HEADER: token}
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            client = TestClient(app)
            r = client.post(
                "/api/sessions",
                headers=headers,
                json={
                    "theme": "S3 exposure",
                    "business_context": "Fintech",
                    "self_review": True,
                    "self_review_reason": REASON,
                    "scope_no_client_data_confirmed": True,
                },
            )
            assert r.status_code == 201, r.text
            sid = r.json()["session_id"]
            flow = get_flow(sid)
            assert flow is not None
            first = flow.state.approval_trail[0]
            assert first["human"] == PREPARER
            assert first["identity_source"] == "authenticated"
            assert first["self_review"] == "true"

            flow.state.racm_plan = make_racm()
            flow.machine = AuditStateMachine(AuditStatus.WAITING_HUMAN_GATE_1)
            flow._commit_status()
            FlowRepository().save(sid, flow)
            approval = client.patch(
                f"/api/sessions/{sid}/approve",
                headers=headers,
                json={"gate_number": 1},
            )
            assert approval.status_code == 200, approval.text
            flow = get_flow(sid)
            assert flow is not None
            entry = flow.state.approval_trail[-1]
            assert entry["human"] == PREPARER
            assert entry["identity_source"] == "authenticated"
            assert entry["self_reviewed"] == "true"


# ── Reports, OSCAL, and API exports ─────────────────────────────────────────


class TestDisclosure:
    def test_report_disclosure_present_only_in_self_review(self):
        trail = _completed_flow().state.approval_trail
        on = report_markdown(
            make_report(),
            trail,
            ExportContext(
                "s1",
                "Self audit",
                "COMPLETED",
                frozenset({1, 2, 3}),
                self_review=True,
                self_review_reason=REASON,
            ),
        )
        assert "Self-Review Disclosure (IIA 15.1)" in on
        assert REASON in on
        assert "allowing the preparer to review and approve work" in on
        assert "[self-reviewed:" in on

        off_trail = [dict(e) for e in trail]
        for e in off_trail:
            e.pop("self_review", None)
            e.pop("self_review_reason", None)
            e.pop("self_reviewed", None)
        off = report_markdown(
            make_report(),
            off_trail,
            ExportContext("s1", "Self audit", "COMPLETED", frozenset({1, 2, 3})),
        )
        assert "Self-Review Disclosure" not in off
        # Without its times: one with the seconds 15.1 is not the standard's number.
        assert "15.1" not in re.sub(r"T\d\d:\d\d:[\d.]+", "", off)
        assert "[self-reviewed:" not in off

    def test_oscal_disclosure_present_only_in_self_review(self):
        from test_oscal_ar import (  # type: ignore[import-not-found]
            _FORMATS,
            SCHEMA_PATH,
            _OscalValidator,
            assert_valid,
        )

        trail = _completed_flow().state.approval_trail
        on_ctx = ExportContext(
            "s1",
            "Self audit",
            "COMPLETED",
            frozenset({1, 2, 3}),
            self_review=True,
            self_review_reason=REASON,
        )
        doc = json.loads(
            oscal_json(
                make_report(),
                make_verified_papers(),
                make_racm(),
                trail,
                on_ctx,
                prepared_by=PREPARER,
                trail_verification={"status": "ok", "detail": "Chain intact."},
            )
        )
        results = doc["assessment-results"]["results"]
        result = results[0]
        result_props = {p["name"]: p["value"] for p in result["props"]}
        assert result_props["self-review"] == "true"
        assert result_props["self-review-reason"] == REASON
        assert "allowing the preparer to review and approve work" in result["remarks"]
        metadata_remarks = doc["assessment-results"]["metadata"]["remarks"]
        assert "15.1" in metadata_remarks
        entries = result["assessment-log"]["entries"]
        approval_entries = [
            e
            for e in entries
            if any(
                p["name"] == "trail-action" and p["value"] == "gate_approval"
                for p in e.get("props", [])
            )
        ]
        assert approval_entries
        assert all(
            any(
                p["name"] == "self-reviewed" and p["value"] == "true"
                for p in e["props"]
            )
            for e in approval_entries
        )
        assert all("Self-reviewed" in e["description"] for e in approval_entries)

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        assert_valid(_OscalValidator(schema, format_checker=_FORMATS), doc)

        off_ctx = ExportContext("s1", "Self audit", "COMPLETED", frozenset({1, 2, 3}))
        off_trail = [{**e} for e in trail]
        for e in off_trail:
            e.pop("self_review", None)
            e.pop("self_review_reason", None)
            e.pop("self_reviewed", None)
        off_doc = json.loads(
            oscal_json(
                make_report(),
                make_verified_papers(),
                make_racm(),
                off_trail,
                off_ctx,
                prepared_by=PREPARER,
            )
        )
        off_result = off_doc["assessment-results"]["results"][0]
        off_props = {p["name"]: p["value"] for p in off_result.get("props", [])}
        assert "self-review" not in off_props
        assert "Self-Review Disclosure" not in off_result["remarks"]
        assert "15.1" not in off_doc["assessment-results"]["metadata"]["remarks"]
        assert "self-reviewed" not in json.dumps(off_doc)

    def test_api_exports_self_review_audit_and_trail_verifies(self, client, executor):
        flow = _completed_flow()
        sid = _store(flow)

        verified = client.get(f"/api/sessions/{sid}/trail/verify", headers=AUTH)
        assert verified.status_code == 200
        assert verified.json()["ok"] is True

        report = client.get(f"/api/sessions/{sid}/export/report.md", headers=AUTH)
        assert report.status_code == 200, report.text
        assert "Self-Review Disclosure (IIA 15.1)" in report.text
        assert REASON in report.text
        assert "allowing the preparer to review and approve work" in report.text
        assert "[self-reviewed:" in report.text

        oscal = client.get(f"/api/sessions/{sid}/export/oscal.json", headers=AUTH)
        assert oscal.status_code == 200, oscal.text
        doc = oscal.json()
        props = {
            p["name"]: p["value"]
            for p in doc["assessment-results"]["results"][0]["props"]
        }
        assert props["self-review"] == "true"
        assert props["self-review-reason"] == REASON

        # Default audit export stays free of the disclosure and marker.
        plain = _at_gate(3, self_review=False)
        plain_sid = _store(plain)
        plain_report = client.get(
            f"/api/sessions/{plain_sid}/export/report.md", headers=AUTH
        )
        assert plain_report.status_code == 200, plain_report.text
        assert "Self-Review Disclosure" not in plain_report.text
        assert "[self-reviewed:" not in plain_report.text

    def test_policy_helpers_are_shared_with_disclosure(self):
        assert self_review_disclosure("  ") == (
            "Self-review mode was enabled when this audit was created, allowing "
            "the preparer to review and approve work and the same person to "
            "approve Gates 2 and 3. Reason recorded at creation: "
            "(not recorded). This is disclosed under IIA Global Internal Audit "
            "Standards 15.1."
        )
        # The trail line renders the reason without raw newlines.
        ctx = ExportContext(
            "s1",
            "A",
            "COMPLETED",
            self_review=True,
            self_review_reason=REASON,
        )
        md = report_markdown(make_report(), [], ctx)
        assert "## Self-Review Disclosure (IIA 15.1)" in md
        assert REASON in md

    def test_xlsx_info_sheets_include_self_review_rows_only_when_on(self):
        formula_reason = "=SUM(1,1) sole practitioner"
        on_ctx = ExportContext(
            "s1",
            "Self audit",
            "COMPLETED",
            frozenset({1, 2, 3}),
            self_review=True,
            self_review_reason=formula_reason,
        )
        off_ctx = ExportContext(
            "s1",
            "Plain audit",
            "COMPLETED",
            frozenset({1, 2, 3}),
        )

        for data_on, data_off in (
            (racm_xlsx(make_racm(), on_ctx), racm_xlsx(make_racm(), off_ctx)),
            (
                working_papers_xlsx(make_verified_papers(), on_ctx),
                working_papers_xlsx(make_verified_papers(), off_ctx),
            ),
        ):
            wb_on = openpyxl.load_workbook(io.BytesIO(data_on))
            rows_on = {
                row[0]: row[1]
                for row in wb_on["Export Info"].iter_rows(values_only=True)
                if row and row[0] is not None
            }
            assert rows_on["Self-review mode"] == "Enabled at creation (IIA 15.1)"
            # Sanitized exactly once (not double-prefixed).
            assert rows_on["Self-review reason"] == f"'{formula_reason}"

            wb_off = openpyxl.load_workbook(io.BytesIO(data_off))
            labels_off = {
                row[0]
                for row in wb_off["Export Info"].iter_rows(values_only=True)
                if row and row[0] is not None
            }
            assert "Self-review mode" not in labels_off
            assert "Self-review reason" not in labels_off

    def test_generate_reporting_dossier_matches_self_review_mode(self):
        sr_flow = _at_gate(2, self_review=True)
        sr_flow.begin_phase_3(PREPARER)
        run_phase(sr_flow, 3, [crew_result(3, APPROVED, make_report())])
        assert "Self-review mode is enabled" in sr_flow.state.current_human_dossier
        assert "IIA 15.1" in sr_flow.state.current_human_dossier
        assert (
            "someone other than the Gate 2 approver"
            not in sr_flow.state.current_human_dossier
        )

        plain_flow = _at_gate(2, self_review=False)
        plain_flow.begin_phase_3("Ivan In-Charge")
        run_phase(plain_flow, 3, [crew_result(3, APPROVED, make_report())])
        assert (
            "someone other than the Gate 2 approver"
            in plain_flow.state.current_human_dossier
        )
        assert (
            "Self-review mode is enabled" not in plain_flow.state.current_human_dossier
        )

    def test_decision_validation_still_requires_rationale_when_self_review(self):
        flow = _at_gate(2)
        with pytest.raises(DecisionValidationError):
            flow.record_decision(
                decision_type="challenge",
                subject_id="CTRL-01",
                decided_by=PREPARER,
                rationale="",
            )

    def test_retry_is_not_marked_as_self_reviewed(self):
        flow = AuditFlow(initial_status="ERROR_PHASE_1")
        flow.record_preparer(PREPARER, self_review=True, self_review_reason=REASON)
        flow.retry_phase(1, PREPARER)
        entry = flow.state.approval_trail[-1]
        assert entry["action"] == "retry"
        assert "self_reviewed" not in entry
        assert flow.verify_trail()["ok"] is True

    def test_trail_entry_marker_survives_hash_chain(self):
        flow = _at_gate(1)
        flow.begin_phase_2(PREPARER)
        entry = flow.state.approval_trail[-1]
        assert entry["self_reviewed"] == "true"
        assert flow.verify_trail()["ok"] is True
        # The marker is covered by the entry hash: changing it breaks the chain.
        entry["self_reviewed"] = "false"
        assert flow.verify_trail()["status"] == "broken"

    def test_self_review_fields_on_an_old_unhashed_trail_still_load(self):
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_2")
        flow.state.approval_trail = [
            {
                "gate": "Audit created",
                "human": PREPARER,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "audit_created",
                "self_review": "true",
                "self_review_reason": REASON,
            },
            {
                "gate": "Gate 1 (Planning)",
                "human": PREPARER,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "gate_approval",
                "self_reviewed": "true",
            },
        ]
        assert flow.self_review_enabled() is True
        assert flow.self_review_reason() == REASON
        assert flow.verify_trail()["status"] == "legacy_unchained"
