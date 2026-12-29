"""
API gate idempotency, retry and QA-override endpoints.

Uses real AuditFlow instances and a temp sessions file; crews are mocked and
the phase executor is replaced so no crew runs unless a test asks for it.
"""

import json
import os
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_racm,
    make_report,
    make_verified_papers,
)

from api.job_store import get_flow, remove_flow, set_flow
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.state.repository import FlowRepository
from swarm.trail import artifact_digest

AUTH = {"Authorization": "Bearer test-token"}
DEL = {"deleted_by": "J. Rivera"}  # who deletes a draft (required)


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    monkeypatch.setattr(
        session_manager, "SESSIONS_PATH", str(tmp_path / "audit_sessions.json")
    )
    from api.main import app

    return TestClient(app)


@pytest.fixture
def executor():
    """Record submissions without running them."""
    ex = MagicMock()
    with patch("api.routers.sessions.get_executor", return_value=ex):
        yield ex


def _new_session(
    status: str,
    *,
    cache: bool = True,
    racm: bool = True,
    papers: bool = False,
    report: bool = False,
    prepared_by: str = "",
) -> str:
    sid = f"sess-{uuid.uuid4()}"
    flow = AuditFlow(initial_status=status)
    flow.state.theme = "AWS S3"
    flow.state.business_context = "Fintech storing customer data in S3"
    if prepared_by:
        flow.record_preparer(prepared_by)
    if racm:
        flow.state.racm_plan = make_racm()
    if papers:
        flow.state.working_papers = make_verified_papers()
    if report:
        flow.state.final_report = make_report()
    if status == "WAITING_HUMAN_GATE_3":
        approve_earlier_gates(flow, 3)
    session_manager.save_session(sid, "S3 audit", flow.state.business_context)
    FlowRepository().save(sid, flow)
    if cache:
        set_flow(sid, flow)
    else:
        remove_flow(sid)
    return sid


def _approve(client, sid, gate=1, human="alice"):
    return client.patch(
        f"/api/sessions/{sid}/approve",
        headers=AUTH,
        json={"gate_number": gate, "human_id": human},
    )


@pytest.mark.parametrize("cache", [True, False])
def test_detail_names_a_risk_left_out_of_the_plan(client, executor, cache):
    sid = _new_session("WAITING_HUMAN_GATE_1", racm=False)
    flow = get_flow(sid)
    flow.state.racm_plan = make_racm()
    flow.state.listed_risks = {"RISK-01": "Buckets", "RISK-02": "Late detection"}
    FlowRepository().save(sid, flow)
    if not cache:
        remove_flow(sid)
    detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
    assert detail["plan_notes"] == {
        "risks_without_control": [{"id": "RISK-02", "text": "Late detection"}],
        "risk_list_known": True,
        "suggestions": [],
    }
    # It blocks nothing, also after a reload, and is not in what is sealed.
    assert _approve(client, sid).status_code == 200
    entry = client.get(f"/api/sessions/{sid}", headers=AUTH).json()["approval_trail"][
        -1
    ]
    assert entry["artifact_digest"] == artifact_digest(make_racm())


class TestApproveIdempotency:
    def test_double_approve_runs_one_crew(self, client, executor):
        sid = _new_session("WAITING_HUMAN_GATE_1")

        first = _approve(client, sid)
        second = _approve(client, sid)

        assert first.status_code == 200
        assert first.json()["status"] == "RUNNING_PHASE_2"
        assert second.status_code == 409
        assert "RUNNING_PHASE_2" in second.json()["detail"]
        assert executor.submit.call_count == 1
        trail = get_flow(sid).state.approval_trail
        assert [e["gate"] for e in trail] == ["Gate 1 (Planning)"]

    def test_concurrent_approvals_on_uncached_flow_run_one_crew(self, client, executor):
        # Flow only on disk: without the per-session lock both requests would
        # load *separate* AuditFlow copies, both transition, both submit.
        sid = _new_session("WAITING_HUMAN_GATE_1", cache=False)
        real_load = FlowRepository.load
        barrier = threading.Barrier(2, timeout=5)

        def slow_load(self, session_id):
            result = real_load(self, session_id)
            time.sleep(0.05)
            return result

        def call(_):
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            return _approve(client, sid).status_code

        with patch.object(FlowRepository, "load", slow_load):
            with ThreadPoolExecutor(max_workers=2) as pool:
                codes = sorted(pool.map(call, range(2)))

        assert codes == [200, 409]
        assert executor.submit.call_count == 1

    def test_wrong_state_returns_409_and_submits_nothing(self, client, executor):
        sid = _new_session("RUNNING_PHASE_1", racm=False)
        resp = _approve(client, sid, gate=1)
        assert resp.status_code == 409
        executor.submit.assert_not_called()
        assert get_flow(sid).state.approval_trail == []

    def test_gate_2_before_gate_1_is_409(self, client, executor):
        sid = _new_session("WAITING_HUMAN_GATE_1")
        assert _approve(client, sid, gate=2).status_code == 409
        executor.submit.assert_not_called()

    def test_gate_3_twice_is_409(self, client, executor):
        sid = _new_session("WAITING_HUMAN_GATE_3", papers=True, report=True)
        assert _approve(client, sid, gate=3).status_code == 200
        assert _approve(client, sid, gate=3).status_code == 409
        saved = session_manager.get_session(sid)
        assert saved["status"] == "COMPLETED"
        assert saved["state_snapshot"]["status"] == "COMPLETED"

    def test_gate_3_lists_a_control_without_a_working_paper(self, client, executor):
        sid = _new_session("WAITING_HUMAN_GATE_3", papers=True, report=True)
        flow = get_flow(sid)
        extra = make_racm().risks[0].controls[0]
        extra.control_id = "CTRL-02"
        flow.state.racm_plan.risks[0].controls.append(extra)
        flow.state.approval_trail = []
        approve_earlier_gates(flow, 3)
        # The trail was replaced on purpose: forget the anchor of the old one.
        session_manager._save({}, session_manager._anchors_path())
        resp = _approve(client, sid, gate=3)
        assert resp.status_code == 409
        assert [
            (m["subject_id"], m["required"]) for m in resp.json()["missing_decisions"]
        ] == [("CTRL-02", ["scope_limitation"])]
        assert flow.state.status == "WAITING_HUMAN_GATE_3"

    def test_duplicate_findings_block_gate_2_and_the_override(self, client, executor):
        for status in ("WAITING_HUMAN_GATE_2", "QA_REJECTED_PHASE_2"):
            sid = _new_session(status, papers=True)
            papers = get_flow(sid).state.working_papers
            papers.findings.append(papers.findings[0])
            if status == "WAITING_HUMAN_GATE_2":
                resp = _approve(client, sid, gate=2)
            else:
                resp = client.post(
                    f"/api/sessions/{sid}/qa-override",
                    headers=AUTH,
                    json={"phase": 2, "human_id": "alice", "reason": "Accept"},
                )
            assert resp.status_code == 409
            assert "more than one finding" in resp.json()["detail"]
            assert get_flow(sid).state.status == status
        executor.submit.assert_not_called()

    def test_blank_approver_is_422(self, client, executor):
        sid = _new_session("WAITING_HUMAN_GATE_1")
        assert _approve(client, sid, human="   ").status_code == 422
        executor.submit.assert_not_called()
        assert get_flow(sid).state.status == "WAITING_HUMAN_GATE_1"

    @pytest.mark.parametrize("bad", ["\u200b", ".", "...", "$", "+", "😀"])
    def test_approver_without_letters_or_digits_is_422(self, client, executor, bad):
        sid = _new_session("WAITING_HUMAN_GATE_1")
        resp = _approve(client, sid, human=bad)
        assert resp.status_code == 422
        assert "letter or digit" in resp.json()["detail"]
        executor.submit.assert_not_called()
        assert get_flow(sid).state.status == "WAITING_HUMAN_GATE_1"

    def test_session_without_flow_is_404(self, client, executor):
        sid = f"sess-{uuid.uuid4()}"
        session_manager.save_session(sid, "Empty", "ctx")  # no snapshot
        assert _approve(client, sid).status_code == 404
        executor.submit.assert_not_called()


class TestRetryEndpoint:
    def test_retry_rejected_phase_submits_crew(self, client, executor):
        sid = _new_session("QA_REJECTED_PHASE_2")
        resp = client.post(
            f"/api/sessions/{sid}/retry",
            headers=AUTH,
            json={"phase": 2, "human_id": "supervisor"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "RUNNING_PHASE_2"
        assert executor.submit.call_count == 1
        from api.routers.sessions import _run_phase_2

        assert executor.submit.call_args.args[1] is _run_phase_2
        entry = get_flow(sid).state.approval_trail[-1]
        assert entry["action"] == "retry"
        assert entry["human"] == "supervisor"

    def test_retry_errored_phase_1(self, client, executor):
        sid = _new_session("ERROR_PHASE_1", racm=False)
        resp = client.post(
            f"/api/sessions/{sid}/retry",
            headers=AUTH,
            json={"phase": 1, "human_id": "supervisor"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "RUNNING_PHASE_1"

    def test_retry_wrong_phase_is_409(self, client, executor):
        sid = _new_session("QA_REJECTED_PHASE_2")
        resp = client.post(
            f"/api/sessions/{sid}/retry",
            headers=AUTH,
            json={"phase": 1, "human_id": "supervisor"},
        )
        assert resp.status_code == 409
        executor.submit.assert_not_called()

    def test_double_retry_is_409(self, client, executor):
        sid = _new_session("ERROR_PHASE_2")
        body = {"phase": 2, "human_id": "supervisor"}
        assert (
            client.post(f"/api/sessions/{sid}/retry", headers=AUTH, json=body)
        ).status_code == 200
        assert (
            client.post(f"/api/sessions/{sid}/retry", headers=AUTH, json=body)
        ).status_code == 409
        assert executor.submit.call_count == 1

    @pytest.mark.parametrize(
        "body", [{"phase": 4, "human_id": "x"}, {"phase": 1, "human_id": ""}]
    )
    def test_invalid_body_is_422(self, client, executor, body):
        sid = _new_session("ERROR_PHASE_1", racm=False)
        resp = client.post(f"/api/sessions/{sid}/retry", headers=AUTH, json=body)
        assert resp.status_code == 422

    @pytest.mark.parametrize("bad", ["\u200b", ".", "...", "$", "+", "😀"])
    def test_retry_identity_without_letters_or_digits_is_422(
        self, client, executor, bad
    ):
        sid = _new_session("ERROR_PHASE_1", racm=False)
        resp = client.post(
            f"/api/sessions/{sid}/retry",
            headers=AUTH,
            json={"phase": 1, "human_id": bad},
        )
        assert resp.status_code == 422
        assert "letter or digit" in resp.json()["detail"]
        executor.submit.assert_not_called()

    def test_missing_session_is_404(self, client, executor):
        resp = client.post(
            "/api/sessions/nope/retry",
            headers=AUTH,
            json={"phase": 1, "human_id": "x"},
        )
        assert resp.status_code == 404

    def test_anonymous_is_401(self, client):
        resp = client.post(
            "/api/sessions/nope/retry", json={"phase": 1, "human_id": "x"}
        )
        assert resp.status_code == 401


class TestQAOverrideEndpoint:
    def _override(self, client, sid, **kw):
        body = {"phase": 1, "human_id": "cae@co.com", "reason": "Accepted risk"}
        body.update(kw)
        return client.post(f"/api/sessions/{sid}/qa-override", headers=AUTH, json=body)

    def test_override_moves_to_gate_and_persists(self, client, executor):
        sid = _new_session("QA_REJECTED_PHASE_1")
        resp = self._override(client, sid)

        assert resp.status_code == 200
        assert resp.json()["status"] == "WAITING_HUMAN_GATE_1"
        assert resp.json()["needs_input"] is True
        executor.submit.assert_not_called()

        saved = session_manager.get_session(sid)
        assert saved["state_snapshot"]["status"] == "WAITING_HUMAN_GATE_1"
        entry = saved["state_snapshot"]["approval_trail"][-1]
        assert entry["action"] == "qa_override"
        assert entry["human"] == "cae@co.com"
        assert entry["reason"] == "Accepted risk"

        # The normal gate approval then proceeds.
        assert _approve(client, sid, gate=1).status_code == 200

    def test_override_without_artifact_is_409(self, client, executor):
        sid = _new_session("QA_REJECTED_PHASE_1", racm=False)
        assert self._override(client, sid).status_code == 409

    def test_override_wrong_state_is_409(self, client, executor):
        sid = _new_session("ERROR_PHASE_1")
        assert self._override(client, sid).status_code == 409

    def test_override_blank_reason_is_422(self, client, executor):
        sid = _new_session("QA_REJECTED_PHASE_1")
        assert self._override(client, sid, reason="").status_code == 422
        assert self._override(client, sid, reason="   ").status_code == 422
        assert get_flow(sid).state.status == "QA_REJECTED_PHASE_1"

    @pytest.mark.parametrize("bad", ["\u200b", ".", "...", "$", "+", "😀"])
    def test_override_identity_without_letters_or_digits_is_422(
        self, client, executor, bad
    ):
        sid = _new_session("QA_REJECTED_PHASE_1")
        resp = self._override(client, sid, human_id=bad)
        assert resp.status_code == 422
        assert "letter or digit" in resp.json()["detail"]
        assert get_flow(sid).state.status == "QA_REJECTED_PHASE_1"


class TestPhaseRunIntegration:
    def test_gate_1_runs_fieldwork_and_persists(self, client):
        sid = _new_session("WAITING_HUMAN_GATE_1")
        submitted = []
        ex = MagicMock()
        ex.submit.side_effect = lambda _sid, fn, *args: submitted.append((fn, args))

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = crew_result(
            2, APPROVED, make_verified_papers()
        )
        with (
            patch("api.routers.sessions.get_executor", return_value=ex),
            patch("swarm.audit_flow.FieldworkCrew") as MockCrew,
        ):
            MockCrew.return_value.crew.return_value = mock_crew
            assert _approve(client, sid).status_code == 200
            fn, args = submitted[0]
            fn(*args)

        saved = session_manager.get_session(sid)
        assert saved["status"] == "WAITING_HUMAN_GATE_2"
        finding = saved["state_snapshot"]["working_papers"]["findings"][0]
        assert finding["exact_quote_from_evidence"] == "BlockPublicAcls: true"

    def test_phase_finishing_after_delete_does_not_resurrect(self, client):
        # Only unapproved drafts can be deleted, so the race is a Planning
        # re-run finishing after its draft audit was deleted.
        sid = _new_session("ERROR_PHASE_1", racm=False)
        submitted = []
        ex = MagicMock()
        ex.submit.side_effect = lambda _sid, fn, *args: submitted.append((fn, args))

        mock_crew = MagicMock()
        mock_crew.kickoff.return_value = crew_result(1, APPROVED, make_racm())
        with (
            patch("api.routers.sessions.get_executor", return_value=ex),
            patch("swarm.audit_flow.PlanningCrew") as MockCrew,
        ):
            MockCrew.return_value.crew.return_value = mock_crew
            resp = client.post(
                f"/api/sessions/{sid}/retry",
                headers=AUTH,
                json={"phase": 1, "human_id": "alice"},
            )
            assert resp.status_code == 200
            flow = get_flow(sid)
            assert (
                client.delete(
                    f"/api/sessions/{sid}", headers=AUTH, params=DEL
                ).status_code
                == 204
            )

            # The phase thread still holds its flow reference and finishes.
            with patch("api.routers.sessions._get_or_load_flow", return_value=flow):
                fn, args = submitted[0]
                fn(*args)

        assert session_manager.get_session(sid) is None
        assert client.get(f"/api/sessions/{sid}", headers=AUTH).status_code == 404


class TestSnapshotDetailMigratesArtifacts:
    """A session read from disk (not in memory) returns current-schema artifacts."""

    def test_legacy_severity_is_migrated_in_snapshot_detail(self):
        import json as _json

        from api.routers.sessions import _migrated_snapshot_artifact
        from swarm.schema import WorkingPaperSchema

        path = os.path.join(
            os.path.dirname(__file__), "mock_data", "legacy_session_snapshot.json"
        )
        with open(path) as fh:
            legacy = _json.load(fh)["working_papers"]
        assert any("severity" in f for f in legacy["findings"])

        migrated = _migrated_snapshot_artifact(WorkingPaperSchema, legacy)

        for finding in migrated["findings"]:
            assert "toe_conclusion" in finding and "result" in finding
            assert finding.get("legacy_severity")

    def test_unvalidatable_artifact_is_returned_as_stored(self):
        from api.routers.sessions import _migrated_snapshot_artifact
        from swarm.schema import WorkingPaperSchema

        raw = {"not": "a working paper"}
        assert _migrated_snapshot_artifact(WorkingPaperSchema, raw) == raw
        assert _migrated_snapshot_artifact(WorkingPaperSchema, None) is None


class TestLoneSurrogates:
    """JSON can carry half of a surrogate pair, which no UTF-8 response can hold."""

    @pytest.mark.parametrize(
        "field", ["theme", "business_context", "name", "prepared_by", "frameworks"]
    )
    def test_new_audit_is_cleaned_before_it_is_stored(self, client, executor, field):
        body: dict = {
            "theme": "AWS S3",
            "business_context": "Fintech",
            "prepared_by": "J. Rivera",
            "scope_no_client_data_confirmed": True,
        }
        body[field] = ["CIS \ud800"] if field == "frameworks" else "CIS \ud800"

        # json.dumps writes the character as an escape, as a browser does.
        created = client.post(
            "/api/sessions",
            headers={**AUTH, "Content-Type": "application/json"},
            content=json.dumps(body),
        )

        assert created.status_code == 201
        sid = created.json()["session_id"]
        assert "\\ud800" not in json.dumps(session_manager.get_session(sid))
        assert client.get("/api/sessions", headers=AUTH).status_code == 200
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH)
        assert detail.status_code == 200
        value = detail.json()[field]
        assert value == (["CIS \ufffd"] if field == "frameworks" else "CIS \ufffd")

    @pytest.mark.parametrize("cached", [True, False])
    def test_audit_already_stored_with_one_can_be_listed_and_opened(
        self, client, cached
    ):
        good = _new_session("WAITING_HUMAN_GATE_1")
        bad = f"sess-{uuid.uuid4()}"
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
        flow.state.theme = "S3 \ud800"
        session_manager.save_session(bad, "S3 \ud800 audit", "", prepared_by="J\udfff")
        FlowRepository().save(bad, flow)
        if cached:
            set_flow(bad, flow)

        listed = client.get("/api/sessions", headers=AUTH)

        assert listed.status_code == 200
        names = {s["session_id"]: s["name"] for s in listed.json()}
        assert names == {good: "S3 audit", bad: "S3 \ufffd audit"}
        detail = client.get(f"/api/sessions/{bad}", headers=AUTH)
        assert detail.status_code == 200
        assert detail.json()["theme"] == "S3 \ufffd"
