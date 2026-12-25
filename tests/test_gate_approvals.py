"""Gate 3 rests on the approvals of Gates 1 and 2.

A stored audit can be edited so that it reaches Gate 3 without them. The gate
and the trail verification then refuse it, by the same rule. Old audits, whose
approvals hold only a gate label, still verify.
"""

import base64
import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    crew_result,
    run_phase,
)
from review_helpers import record_flow_decisions  # type: ignore[import-not-found]

from api.exports import ExportContext, oscal_json, report_markdown
from api.job_store import set_flow
from swarm import session_manager
from swarm import trail as audit_trail
from swarm.audit_flow import AuditFlow
from swarm.review_policy import ReviewBlockedError, SegregationOfDutiesError
from swarm.state.repository import FlowRepository

AUTH = {"Authorization": "Bearer test-token"}
PREPARER, LEAD, IN_CHARGE, MANAGER = "Pat", "Lea", "Ivan", "Mona"
KEY = base64.urlsafe_b64encode(b"k" * 32).decode()
GATE_2 = "Gate 2 (Fieldwork)"


@pytest.fixture(autouse=True)
def demo_env(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DEMO_STEP_DELAY", "0")
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    for name in ("ENVIRONMENT", "DEMO_QA_REJECT_PHASE", "VAULT_ENCRYPTION_KEY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(params=["plain", "key"])
def key(request, monkeypatch):
    if request.param == "key":
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)


@pytest.fixture(params=[True, False], ids=["anchor", "no anchor"])
def anchored(request) -> bool:
    return request.param


def _at_gate_2() -> AuditFlow:
    flow = AuditFlow()
    flow.state.theme = "S3 exposure"
    flow.record_preparer(PREPARER, require_review_decisions=True)
    flow.begin_phase_1()
    flow.generate_planning()
    flow.begin_phase_2(LEAD)
    flow.generate_fieldwork()
    record_flow_decisions(flow, "gate2", IN_CHARGE)
    return flow


def _at_gate_3() -> AuditFlow:
    flow = _at_gate_2()
    flow.begin_phase_3(IN_CHARGE)
    flow.generate_reporting()
    record_flow_decisions(flow, "gate3", MANAGER)
    return flow


def _edited_on_disk(flow: AuditFlow, **edits) -> tuple[str, AuditFlow]:
    """Save the audit, edit the sessions file, and load it as the API does."""
    sid = str(uuid.uuid4())
    session_manager.save_session(sid, "S3 audit")
    FlowRepository().save(sid, flow)
    with open(session_manager.SESSIONS_PATH) as fh:
        sessions = json.load(fh)
    sessions[sid]["state_snapshot"].update(edits)
    sessions[sid]["status"] = edits["status"]
    with open(session_manager.SESSIONS_PATH, "w") as fh:
        json.dump(sessions, fh)
    loaded = FlowRepository().load(sid)
    assert loaded is not None
    set_flow(sid, loaded.flow)
    return sid, loaded.flow


def _dump(artifact, **changes) -> dict:
    return {**artifact.model_dump(mode="json"), **changes}


def _assert_refused(sid: str, flow: AuditFlow, anchored: bool) -> None:
    record_flow_decisions(flow, "gate3", MANAGER)
    entries = len(flow.state.approval_trail)
    with pytest.raises(ReviewBlockedError, match="no approval in force") as exc:
        flow.finalize_audit(MANAGER)
    assert GATE_2 in str(exc.value)
    assert flow.state.status == "WAITING_HUMAN_GATE_3"
    assert len(flow.state.approval_trail) == entries
    anchor = session_manager.get_trail_anchor(sid)
    assert anchor is not None
    result = flow.verify_trail(anchor if anchored else None)
    assert result["status"] == "approval_missing"
    assert not result["ok"] and GATE_2 in result["detail"]


# ── Edited state ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("papers", [{}, {"theme": "edited"}], ids=["same", "edited"])
def test_report_put_back_after_a_return_is_refused(key, anchored, papers):
    flow = _at_gate_3()
    report = _dump(flow.state.final_report)
    flow.return_for_rework(2, MANAGER, "Larger sample.", gate=3)
    sid, flow = _edited_on_disk(
        flow,
        status="WAITING_HUMAN_GATE_3",
        final_report=report,
        working_papers=_dump(flow.state.working_papers, **papers),
    )
    _assert_refused(sid, flow, anchored)


def test_skipping_gate_2_is_refused(key, anchored):
    report = _dump(_at_gate_3().state.final_report)
    sid, flow = _edited_on_disk(
        _at_gate_2(), status="WAITING_HUMAN_GATE_3", final_report=report
    )
    _assert_refused(sid, flow, anchored)


def test_an_audit_that_skipped_gate_2_is_not_exported():
    from api.main import app

    report = _dump(_at_gate_3().state.final_report)
    sid, _ = _edited_on_disk(_at_gate_2(), status="COMPLETED", final_report=report)
    client = TestClient(app)
    detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
    assert detail["trail_verification"]["status"] == "approval_missing"
    r = client.get(f"/api/sessions/{sid}/export/report.md", headers=AUTH)
    assert r.status_code == 409


def test_an_approval_after_the_report_approval_does_not_count():
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    entries, flow.state.approval_trail = flow.state.approval_trail, []
    for e in sorted(entries, key=lambda e: e["gate"] == GATE_2):
        audit_trail.append_entry(flow.state.approval_trail, e)
    result = audit_trail.verify_trail(flow.state.approval_trail, artifacts=_all(flow))
    assert result["status"] == "approval_missing"


def _all(flow: AuditFlow) -> dict:
    return {f: getattr(flow.state, f) for f in audit_trail.ARTIFACT_PHASE}


@pytest.mark.parametrize("edit", ["no approval", "plan edited"])
def test_gate_2_needs_the_approval_of_the_current_plan(edit):
    flow = _at_gate_2()
    if edit == "no approval":
        entries, flow.state.approval_trail = flow.state.approval_trail, []
        for e in entries:
            if e["gate"] != "Gate 1 (Planning)":
                audit_trail.append_entry(flow.state.approval_trail, e)
    else:
        assert flow.state.racm_plan is not None
        flow.state.racm_plan.theme = "edited"
    with pytest.raises(ReviewBlockedError, match=r"no approval in force.*Gate 1"):
        flow.begin_phase_3(IN_CHARGE)
    assert flow.state.status == "WAITING_HUMAN_GATE_2"


def test_decisions_on_identical_papers_stay_active(monkeypatch):
    """The cancelled Gate 2 approval still has to be given again."""
    flow = _at_gate_3()
    papers = flow.state.working_papers
    flow.return_for_rework(2, MANAGER, "Check again.", gate=3)
    monkeypatch.delenv("DEMO_MODE")
    run_phase(flow, 2, [crew_result(2, APPROVED, papers)])
    assert flow.state.status == "WAITING_HUMAN_GATE_2"
    states = flow.decision_states()
    active = [
        d for d in flow.state.review_decisions if states[d.decision_id] == "active"
    ]
    # Those on the dropped report are not.
    assert {d.artifact for d in active} == {"working_papers"}
    flow.begin_phase_3(LEAD)
    assert flow.verify_trail()["status"] == "ok"
    trail = flow.state.approval_trail
    [old] = audit_trail.cancelled_approvals(trail)
    assert trail[old]["human"] == IN_CHARGE


# ── Old audits ───────────────────────────────────────────────────────────────

OLD = {
    "before digests": ("artifact", "artifact_digest"),
    "before actions": ("artifact", "artifact_digest", "action"),
}


def _as_old(flow: AuditFlow, drop: tuple[str, ...], chained: bool = False) -> AuditFlow:
    """The same audit with a trail as an earlier version wrote it."""
    drop = ("decisions_digest", "decisions_count", *audit_trail._HASH_FIELDS, *drop)
    entries = [e for e in flow.state.approval_trail if e["action"] == "gate_approval"]
    old = [{k: v for k, v in e.items() if k not in drop} for e in entries]
    flow.state.review_decisions = []
    flow.state.review_decisions_required = False
    flow.state.approval_trail = [] if chained else old
    for e in old if chained else []:
        audit_trail.append_entry(flow.state.approval_trail, e)
    return flow


@pytest.mark.parametrize("chained", [False, True], ids=["unchained", "chained"])
@pytest.mark.parametrize("completed", [False, True], ids=["at Gate 3", "completed"])
@pytest.mark.parametrize("drop", OLD.values(), ids=OLD)
def test_old_approvals_count(drop, completed, chained):
    flow = _at_gate_3()
    if completed:
        flow.finalize_audit(MANAGER)
    _as_old(flow, drop, chained)
    assert flow.verify_trail()["status"] == ("ok" if chained else "legacy_unchained")
    if not completed:
        with pytest.raises(SegregationOfDutiesError):
            flow.finalize_audit(IN_CHARGE)  # approved Gate 2
        flow.finalize_audit(MANAGER)
        assert flow.verify_trail()["status"] == "ok"


def test_legacy_snapshot_still_verifies():
    path = os.path.join(
        os.path.dirname(__file__), "mock_data", "legacy_session_snapshot.json"
    )
    with open(path) as fh:
        snapshot = json.load(fh)
    artifacts = {f: snapshot[f] for f in audit_trail.ARTIFACT_PHASE}
    trail = snapshot["approval_trail"]
    for entries, status in (
        (trail, "legacy_unchained"),
        (trail[:1], "approval_missing"),
    ):
        assert (
            audit_trail.verify_trail(entries, artifacts=artifacts)["status"] == status
        )


@pytest.mark.parametrize("drop", OLD.values(), ids=OLD)
def test_exports_mark_a_cancelled_old_approval(drop):
    flow = _as_old(_at_gate_3(), drop)
    flow.return_for_rework(2, MANAGER, "Larger sample.", gate=3)
    flow.generate_fieldwork()
    flow.begin_phase_3(LEAD)
    flow.generate_reporting()
    state, trail = flow.state, flow.state.approval_trail
    assert state.final_report and state.working_papers
    ctx = ExportContext("s-1", "S3", state.status)
    text = report_markdown(state.final_report, trail, ctx)
    [old, new] = [x for x in text.splitlines() if x.startswith("- **Gate 2")]
    assert "no longer counts" in old and "no longer counts" not in new
    doc = json.loads(
        oscal_json(
            state.final_report, state.working_papers, state.racm_plan, trail, ctx
        )
    )
    log = doc["assessment-results"]["results"][0]["assessment-log"]["entries"]
    marked = [
        i
        for i, e in enumerate(log)
        if any(p["name"] == "approval-cancelled" for p in e["props"])
    ]
    assert marked == [1]
    assert "No longer counts" in log[1]["description"]


def test_oscal_dates_fieldwork_by_the_approval_in_force():
    flow = _at_gate_3()
    flow.state.approval_trail[_gate_2(flow)]["timestamp"] = "2020-01-01T00:00:00+00:00"
    report = flow.state.final_report
    flow.return_for_rework(2, MANAGER, "Larger sample.", gate=3)
    papers = flow.state.working_papers
    assert report and papers
    ctx = ExportContext("s-1", "S3", "WAITING_HUMAN_GATE_3")
    text = oscal_json(report, papers, None, flow.state.approval_trail, ctx)
    observations = json.loads(text)["assessment-results"]["results"][0]["observations"]
    assert not [o for o in observations if o["collected"].startswith("2020")]


def _gate_2(flow: AuditFlow) -> int:
    return next(
        i for i, e in enumerate(flow.state.approval_trail) if e["gate"] == GATE_2
    )


# ── What cancels an approval ─────────────────────────────────────────────────


def _approval(gate: str, **fields: str) -> dict[str, str]:
    return {"gate": gate, "human": LEAD, **fields}


def _return(**fields: str) -> dict[str, str]:
    return {
        "gate": "Return for rework (Fieldwork)",
        "human": MANAGER,
        "action": "return_for_rework",
        "artifact": "working_papers",
        "artifact_digest": "a",
        "returned_from": "Gate 3 (Reporting)",
        **fields,
    }


@pytest.mark.parametrize(
    "trail, cancelled",
    [
        ([_approval(GATE_2, artifact_digest="a"), _return()], {0}),
        ([_approval(GATE_2, artifact_digest="b"), _return()], set()),
        ([_approval(GATE_2), _return(returned_from=GATE_2)], set()),
        ([_approval(GATE_2), _return(artifact="racm_plan")], set()),
        (
            [
                _approval(
                    "Gate 1 (Planning)",
                    action="gate_approval",
                    artifact="racm_plan",
                    artifact_digest="a",
                ),
                _return(artifact="racm_plan"),
            ],
            set(),
        ),
        ([_approval(GATE_2), _approval("Gate 3 (Reporting)"), _return()], set()),
    ],
    ids=["match", "digest", "other gate", "artifact", "plan", "after old Gate 3"],
)
def test_what_a_return_cancels(trail, cancelled):
    assert audit_trail.cancelled_approvals(trail) == cancelled
