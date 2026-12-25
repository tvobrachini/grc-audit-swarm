"""Gate 3 rests on the approvals of Gates 1 and 2, and COMPLETED on all three.

A stored audit can be edited so that it reaches Gate 3, or COMPLETED, without
them. The gate and the trail verification then refuse it, by the same rule. Old
audits, whose approvals hold only a gate label, still verify, and so do those
completed before Gate 3 was recorded.
"""

import base64
import hashlib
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
from api.job_store import remove_flow, set_flow
from swarm import session_manager
from swarm import trail as audit_trail
from swarm.audit_flow import AuditFlow
from swarm.review_policy import ReviewBlockedError, SegregationOfDutiesError
from swarm.schema import WorkingPaperSchema
from swarm.state.repository import FlowRepository

AUTH = {"Authorization": "Bearer test-token"}
PREPARER, LEAD, IN_CHARGE, MANAGER = "Pat", "Lea", "Ivan", "Mona"
KEY = base64.urlsafe_b64encode(b"k" * 32).decode()
GATE_1 = "Gate 1 (Planning)"
GATE_2 = "Gate 2 (Fieldwork)"
GATE_3 = "Gate 3 (Reporting)"
CONCLUSION = "engagement_conclusion"
EXPORTS = ("racm.xlsx", "working-papers.xlsx", "report.md", "oscal.json")
RESPONSE = {
    "text": "Agreed.",
    "agreement": "agree",
    "received_from": "Omar",
    "received_on": "2026-01-05",
    "action_owner_role": "Cloud lead",
    "target_date": "2027-01-31",
}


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


def _get(sid: str, path: str = ""):
    from api.main import app

    return TestClient(app).get(f"/api/sessions/{sid}{path}", headers=AUTH)


@pytest.mark.parametrize("build", [_at_gate_2, _at_gate_3], ids=["gate 2", "gate 3"])
def test_completed_without_a_gate_3_approval_is_reported(key, anchored, build):
    flow = build()
    assert flow.verify_trail()["status"] == "ok"
    sid, flow = _edited_on_disk(flow, status="COMPLETED")
    anchor = session_manager.get_trail_anchor(sid)
    result = flow.verify_trail(anchor if anchored else None)
    assert result["status"] == "approval_missing"
    assert "COMPLETED" in result["detail"] and GATE_3 in result["detail"]
    assert _get(sid, "/trail/verify").json()["status"] == "approval_missing"
    assert _get(sid).json()["trail_verification"]["status"] == "approval_missing"
    for name in EXPORTS:
        assert _get(sid, f"/export/{name}").status_code == 409


def test_the_gate_3_approval_must_match_the_report():
    """Unchained entries are not compared with their artifact elsewhere."""
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    for e in flow.state.approval_trail:
        for f in audit_trail._HASH_FIELDS:
            del e[f]
    assert flow.verify_trail()["status"] == "legacy_unchained"
    assert flow.state.final_report is not None
    flow.state.final_report.executive_summary = "edited"
    result = flow.verify_trail()
    assert result["status"] == "approval_missing" and GATE_3 in result["detail"]


def test_status_is_completed_only_once_the_approval_is_recorded(monkeypatch):
    """The API reads the status and the trail while an approval is recorded."""
    flow = _at_gate_3()
    seen = []
    append = audit_trail.append_entry

    def spy(trail, entry):
        seen.append((flow.state.status, flow.machine.status.value))
        return append(trail, entry)

    monkeypatch.setattr(audit_trail, "append_entry", spy)
    flow.finalize_audit(MANAGER)
    assert seen == [("WAITING_HUMAN_GATE_3", "WAITING_HUMAN_GATE_3")]
    assert flow.state.status == flow.machine.status.value == "COMPLETED"


def test_an_approval_that_cannot_be_recorded_changes_nothing(monkeypatch):
    flow = _at_gate_3()
    before = flow.state.model_copy(deep=True)

    def fails(trail, entry):
        raise RuntimeError("not recorded")

    with monkeypatch.context() as m:
        m.setattr(audit_trail, "append_entry", fails)
        with pytest.raises(RuntimeError, match="not recorded"):
            flow.finalize_audit(MANAGER)
    assert flow.state == before
    assert flow.machine.status.value == "WAITING_HUMAN_GATE_3"
    flow.finalize_audit(MANAGER)
    assert flow.state.status == "COMPLETED"


@pytest.mark.parametrize("now", ["key added", "key gone"])
def test_a_trail_the_key_cannot_verify_still_needs_the_approvals(monkeypatch, now):
    if now == "key gone":
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
    skipped, approved = _at_gate_3(), _at_gate_3()
    approved.finalize_audit(MANAGER)
    if now == "key gone":
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
    else:
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
    sid, flow = _edited_on_disk(skipped, status="COMPLETED")
    result = flow.verify_trail()
    assert result["status"] == "approval_missing" and GATE_3 in result["detail"]
    assert "intact" not in result["detail"]
    assert _get(sid, "/export/report.md").status_code == 409
    sid, flow = _edited_on_disk(approved, status="COMPLETED")
    expected = "unkeyed" if now == "key added" else "key_unavailable"
    assert flow.verify_trail()["status"] == expected
    assert _get(sid, "/export/report.md").status_code == 200


def _conclude(sid: str, flow: AuditFlow) -> None:
    from api.main import app

    [old] = [d for d in flow.state.review_decisions if d.decision_type == CONCLUSION]
    r = TestClient(app).post(
        f"/api/sessions/{sid}/decisions",
        headers=AUTH,
        json={
            "decision_type": CONCLUSION,
            "subject_id": "",
            "decided_by": MANAGER,
            "values": {"conclusion": "Unsatisfactory"},
            "rationale": "Changed after the approval.",
            "supersedes": old.decision_id,
        },
    )
    assert r.status_code in (200, 201), r.text


def test_a_conclusion_changed_after_gate_3_is_reported(key):
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    sid, flow = _edited_on_disk(flow, status="WAITING_HUMAN_GATE_3")
    _conclude(sid, flow)
    loaded = FlowRepository().load(sid)
    assert loaded is not None
    sid, flow = _edited_on_disk(loaded.flow, status="COMPLETED")
    result = flow.verify_trail()
    assert result["status"] == "approval_missing" and GATE_3 in result["detail"]
    assert _get(sid, "/export/report.md").status_code == 409


def test_a_follow_up_after_gate_3_keeps_the_approval(key):
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    _respond(flow)
    assert flow.verify_trail()["status"] == "ok"
    assert flow.approvals_in_force() == {1, 2, 3}


@pytest.mark.parametrize("edited", [False, True], ids=["stored", "edited"])
def test_an_unreadable_artifact_is_verified_as_stored(monkeypatch, edited):
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    sid = str(uuid.uuid4())
    session_manager.save_session(sid, "S3 audit")
    FlowRepository().save(sid, flow)
    if edited:
        data = session_manager._load()
        data[sid]["state_snapshot"]["working_papers"] = {"findings": "not a list"}
        session_manager._save(data)

    def unreadable(raw):
        return WorkingPaperSchema.model_validate({"findings": "not a list"})

    from swarm.state import repository

    monkeypatch.setitem(
        repository._ARTIFACT_FIELDS,
        "working_papers",
        type("Unreadable", (), {"model_validate": staticmethod(unreadable)}),
    )
    loaded = FlowRepository().load(sid)
    assert loaded is not None and loaded.skipped_fields == ["working_papers"]
    status = "artifact_changed" if edited else "ok"
    assert loaded.flow.verify_trail()["status"] == status
    assert _get(sid, "/trail/verify").json()["status"] == status


@pytest.mark.parametrize("field", audit_trail.ARTIFACT_PHASE)
def test_a_changed_artifact_that_cannot_be_read_is_reported(key, field):
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    broken = {**_dump(getattr(flow.state, field)), "theme": ["x"]}
    broken |= {"risks": "x", "findings": "x", "executive_summary": ["x"]}
    sid, flow = _edited_on_disk(flow, status="COMPLETED", **{field: broken})
    remove_flow(sid)  # only readable audits are kept in memory
    assert flow.unreadable_artifacts == {field: broken}
    result = flow.verify_trail()
    assert result["status"] == "artifact_changed"
    assert _get(sid, "/trail/verify").json()["status"] == "artifact_changed"
    for name in EXPORTS:
        r = _get(sid, f"/export/{name}")
        assert r.status_code == 409 and "artifact_changed" in r.json()["detail"]


@pytest.mark.parametrize("old", [False, True], ids=["now", "before digests"])
def test_exports_need_a_readable_plan(monkeypatch, old):
    """Without it, none could name a control that has no working paper."""
    from swarm.state import repository

    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    if old:
        _as_old(flow, OLD["before digests"])
    sid, _ = _edited_on_disk(flow, status="COMPLETED")
    remove_flow(sid)
    for name in EXPORTS:
        assert _get(sid, f"/export/{name}").status_code == 200
    monkeypatch.setitem(repository._ARTIFACT_FIELDS, "racm_plan", WorkingPaperSchema)
    expected = "legacy_unchained" if old else "ok"
    assert _get(sid, "/trail/verify").json()["status"] == expected
    for name in EXPORTS:
        r = _get(sid, f"/export/{name}")
        assert r.status_code == 409
        assert "the stored plan (racm_plan) cannot be read" in r.json()["detail"]


def test_an_audit_without_a_plan_is_exported():
    flow = _at_gate_2()
    flow.state.approval_trail, flow.state.review_decisions = [], []
    sid, _ = _edited_on_disk(flow, status="WAITING_HUMAN_GATE_2", racm_plan=None)
    remove_flow(sid)
    assert _get(sid, "/export/working-papers.xlsx").status_code == 200


def _entry_without_the_key(trail: list[dict[str, str]], alg: str) -> dict[str, str]:
    """An entry that links to the trail, by someone who does not have the key."""
    entry = {
        "gate": "Note",
        "human": "x",
        "timestamp": "2026-12-25T10:00:00+00:00",
        "action": "note",
        "hash_alg": alg,
        "prev_hash": trail[-1]["entry_hash"],
    }
    digest = hashlib.sha256(audit_trail.canonical_entry(entry)).hexdigest()
    return {**entry, "entry_hash": digest}


@pytest.mark.parametrize("edit", ["conclusion", "cut", "entry removed"])
@pytest.mark.parametrize("alg", [audit_trail.ALG_PLAIN, audit_trail.ALG_KEYED])
def test_an_entry_the_key_cannot_verify_hides_no_change(monkeypatch, alg, edit):
    if alg == audit_trail.ALG_PLAIN:
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    _respond(flow)
    state = json.loads(flow.state.model_dump_json())
    trail, decisions = state["approval_trail"], state["review_decisions"]
    if edit == "conclusion":
        [conclusion] = [d for d in decisions if d["decision_type"] == CONCLUSION]
        conclusion["values"]["conclusion"] = "Satisfactory"
        expected = "artifact_changed"  # sealed by the Gate 3 approval
    elif edit == "cut":
        trail.pop(), decisions.pop()
        expected = "anchor_mismatch"
    else:
        del trail[1]
        expected = "broken"
    trail.append(_entry_without_the_key(trail, alg))
    sid, _ = _edited_on_disk(
        flow, status="COMPLETED", approval_trail=trail, review_decisions=decisions
    )
    remove_flow(sid)
    result = _get(sid, "/trail/verify").json()
    assert result["status"] == expected
    assert "intact" not in result["detail"]
    for name in EXPORTS:
        assert _get(sid, f"/export/{name}").status_code == 409


def _edit_last_decision(flow: AuditFlow) -> None:
    decisions = flow.state.review_decisions
    decisions[-1] = decisions[-1].model_copy(update={"rationale": "edited"})


def test_a_change_in_a_keyed_trail_is_found_without_the_key(monkeypatch):
    """What only links entries or names a digest needs no key."""
    monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
    assert flow.verify_trail()["status"] == "key_unavailable"
    trail = flow.state.approval_trail
    flow.state.approval_trail = trail[:2] + trail[3:]
    assert flow.verify_trail()["status"] == "broken"
    flow.state.approval_trail = trail
    _edit_last_decision(flow)
    assert flow.verify_trail()["status"] == "artifact_changed"
    assert "intact" not in flow.verify_trail()["detail"]


def test_a_changed_response_is_found_without_the_key(monkeypatch):
    monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    _respond(flow)
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
    _edit_last_decision(flow)
    result = flow.verify_trail()
    assert result["status"] == "decision_changed" and "intact" not in result["detail"]


def _respond(flow: AuditFlow) -> None:
    assert flow.state.final_report is not None
    flow.record_decision(
        decision_type="management_response",
        subject_id=flow.state.final_report.deficiency_evaluations[0].deficiency_id,
        decided_by=MANAGER,
        values=RESPONSE,
    )


def test_completed_session_without_a_snapshot_is_reported():
    sid = str(uuid.uuid4())
    session_manager.save_session(sid, "S3 audit")
    assert _get(sid, "/trail/verify").json()["status"] == "ok"
    session_manager.update_session(sid, status="COMPLETED")
    assert _get(sid, "/trail/verify").json()["status"] == "approval_missing"
    assert _get(sid).json()["trail_verification"]["status"] == "approval_missing"


@pytest.mark.parametrize("gate", [1, 2, 3])
def test_an_approval_without_digest_needs_its_artifact(gate):
    artifacts = _all(_at_gate_3())
    trail = _bare(GATE_1, GATE_2, GATE_3)
    assert audit_trail.approvals_in_force(trail, artifacts) == {1, 2, 3}
    field = {1: "racm_plan", 2: "working_papers", 3: "final_report"}[gate]
    artifacts[field] = None
    in_force = audit_trail.approvals_in_force(trail, artifacts)
    assert in_force == {1, 2, 3} - {gate}
    result = audit_trail.verify_trail(trail, artifacts=artifacts, status="COMPLETED")
    assert result["status"] == "approval_missing"


def test_an_approval_after_the_report_approval_does_not_count():
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    entries, flow.state.approval_trail = flow.state.approval_trail, []
    for e in sorted(entries, key=lambda e: e["gate"] == GATE_2):
        audit_trail.append_entry(flow.state.approval_trail, e)
    result = audit_trail.verify_trail(flow.state.approval_trail, artifacts=_all(flow))
    assert result["status"] == "approval_missing"


def _oscal(flow: AuditFlow, approvals: frozenset[int]) -> dict:
    s = flow.state
    assert s.final_report and s.working_papers
    ctx = ExportContext("s-1", "S3", s.status, approvals)
    text = oscal_json(
        s.final_report, s.working_papers, s.racm_plan, s.approval_trail, ctx
    )
    return json.loads(text)["assessment-results"]


@pytest.mark.parametrize("status", ["COMPLETED", "WAITING_HUMAN_GATE_3"])
@pytest.mark.parametrize("in_force", [True, False])
def test_exports_agree_on_the_report_approval(status, in_force):
    """An entry in the trail is not enough: the approval must be in force."""
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    flow.state.status = status
    approvals = flow.approvals_in_force() if in_force else frozenset({1, 2})
    approved = in_force and status == "COMPLETED"
    doc = _oscal(flow, approvals)
    states = {
        p["value"]
        for r in doc["results"][0]["risks"]
        for p in r["props"]
        if p["name"] == "classification-state"
    }
    assert states == {"approved-with-report" if approved else "draft"}
    roles = {r["id"] for r in doc["metadata"]["roles"]}
    assert ("content-approver" in roles) is approved
    assert flow.state.final_report is not None
    ctx = ExportContext("s-1", "S3", status, approvals)
    text = report_markdown(flow.state.final_report, flow.state.approval_trail, ctx)
    assert ("was approved at Gate 3 (see Approval Trail)" in text) is approved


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


# What versions before 2026-09-25 could store with an audit they completed:
# until 2026-09-17 the report completed it, and an override in the Streamlit UI
# did so until 2026-09-25.
def _bare(*gates: str) -> list[dict[str, str]]:
    at = "2026-05-02T10:00:00+00:00"
    return [{"gate": g, "human": LEAD, "timestamp": at} for g in gates]


OLD_OVERRIDE = "Gate 3 (Reporting — QA Override)"


@pytest.mark.parametrize("last", [(), (OLD_OVERRIDE,)], ids=["no gate 3", "override"])
def test_audit_completed_before_gate_3_was_recorded(last):
    flow = _at_gate_3()
    flow.state.review_decisions = []
    flow.state.review_decisions_required = False
    flow.state.approval_trail = _bare(GATE_1, GATE_2, *last)
    sid, flow = _edited_on_disk(flow, status="COMPLETED")
    result = flow.verify_trail()
    assert result["status"] == "legacy_unchained" and not result["ok"]
    assert "No approval of Gate 3 (Reporting) is recorded" in result["detail"]
    report = _get(sid, "/export/report.md")
    assert report.status_code == 200
    assert "Report status: No approval in force at Gate 3" in report.text
    assert "approved at Gate 3 (see Approval Trail)" not in report.text
    oscal = _get(sid, "/export/oscal.json")
    assert oscal.status_code == 200
    assert "No approval in force at Gate 3" in oscal.text
    assert "approved with the report" not in oscal.text


@pytest.mark.parametrize("last", [(), (OLD_OVERRIDE,)], ids=["no gate 3", "override"])
def test_a_stripped_trail_with_a_follow_up_decision_is_reported(key, last):
    """Only a report with deficiencies takes one, so the audit is not old."""
    flow = _at_gate_3()
    flow.state.review_decisions = []
    flow.state.approval_trail = _bare(GATE_1, GATE_2, *last)
    sid, flow = _edited_on_disk(flow, status="COMPLETED")
    _respond(flow)
    result = flow.verify_trail()
    assert result["status"] == "approval_missing" and GATE_3 in result["detail"]
    assert _get(sid, "/export/report.md").status_code == 409


FOLLOW_UPS = {
    "management_response": RESPONSE,
    "remediation_verification": {
        "status": "remediated",
        "verified_on": "2026-01-05",
    },
}


@pytest.mark.parametrize("dtype", FOLLOW_UPS)
def test_a_real_old_report_takes_no_follow_up_decision(dtype):
    """As stored before 2026-09-17: no deficiency evaluations to decide on."""
    from api.main import app

    flow = AuditFlow(initial_status="COMPLETED")
    flow.state.racm_plan = _at_gate_2().state.racm_plan
    flow.state.approval_trail = _bare(GATE_1, GATE_2)
    finding = {
        "control_id": "CTRL-01",
        "vault_id_reference": "v",
        "exact_quote_from_evidence": "q",
        "test_conclusion": "Not enforced.",
        "severity": "Material Weakness",
    }
    report = {
        "executive_summary": "Summary.",
        "detailed_report": "Details.",
        "compliance_tone_approved": True,
    }
    sid, flow = _edited_on_disk(
        flow,
        status="COMPLETED",
        working_papers={"theme": "S3", "findings": [finding]},
        final_report=report,
    )
    for subject in ("CTRL-01", "DEF-01"):
        r = TestClient(app).post(
            f"/api/sessions/{sid}/decisions",
            headers=AUTH,
            json={
                "decision_type": dtype,
                "subject_id": subject,
                "decided_by": MANAGER,
                "values": FOLLOW_UPS[dtype],
                "rationale": "r",
            },
        )
        assert r.status_code == 422
        assert "no deficiency evaluation" in r.json()["detail"]
    assert _get(sid, "/trail/verify").json()["status"] == "legacy_unchained"
    assert _get(sid, "/export/report.md").status_code == 200


@pytest.mark.parametrize(
    "field",
    [
        "artifact",
        "artifact_digest",
        "decisions_digest",
        "identity_source",
        "generation_run_id",
    ],
)
def test_a_field_of_a_later_version_shows_the_trail_is_not_old(field):
    flow = _at_gate_3()
    trail = _bare(GATE_1, GATE_2)
    trail[0][field] = (
        audit_trail.artifact_digest(flow.state.racm_plan)
        if field == "artifact_digest"
        else "x"
    )
    result = audit_trail.verify_trail(trail, artifacts=_all(flow), status="COMPLETED")
    assert result["status"] == "approval_missing"


def test_an_old_completed_audit_has_a_report():
    artifacts = {**_all(_at_gate_3()), "final_report": None}
    trail = _bare(GATE_1, GATE_2)
    result = audit_trail.verify_trail(trail, artifacts=artifacts, status="COMPLETED")
    assert result["status"] == "approval_missing"


@pytest.mark.parametrize(
    "edit", ["no gate 2", "named action", "chained", "chained later", "empty"]
)
def test_other_trails_without_gate_3_are_not_taken_for_old_ones(edit):
    flow = _at_gate_3()
    flow.state.review_decisions = []
    flow.state.status = "COMPLETED"
    old = _bare(GATE_1, GATE_2)
    if edit == "no gate 2":
        old = old[:1]
    elif edit == "named action":  # recorded since 2026-09-25, with Gate 3
        old[1]["action"] = "gate_approval"
    elif edit == "empty":
        old, flow.state.final_report = [], None
    flow.state.approval_trail = [] if edit == "chained" else old
    if edit == "chained":
        for e in old:
            audit_trail.append_entry(flow.state.approval_trail, e)
    elif edit == "chained later":
        later = {"gate": "x", "human": LEAD, "action": "retry"}
        audit_trail.append_entry(flow.state.approval_trail, later)
    assert flow.verify_trail()["status"] == "approval_missing"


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
