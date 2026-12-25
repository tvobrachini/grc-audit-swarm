"""At Gate 3 a reviewer can send the audit back to fieldwork.

The Gate 2 approval is then cancelled: verification accepts that only with the
matching return entry in the trail. Drafts come from DEMO_MODE; each fieldwork
run writes different working papers (new evidence records).
"""

import json
import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from review_helpers import (  # type: ignore[import-not-found]
    record_demo_decisions,
    record_flow_decisions,
)

from api.exports import ExportContext, report_markdown
from api.job_store import set_flow
from swarm import session_manager
from swarm import trail as audit_trail
from swarm.audit_flow import (
    AuditFlow,
    IncompleteAuditError,
    InvalidTransitionError,
    SegregationOfDutiesError,
)
from swarm.state.repository import FlowRepository

AUTH = {"Authorization": "Bearer test-token"}
PREPARER, LEAD, IN_CHARGE, MANAGER = "Pat", "Lea", "Ivan", "Mona"
NOTES = "Extend the CTRL-02 sample."


@pytest.fixture(autouse=True)
def demo_env(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DEMO_STEP_DELAY", "0")
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    for name in ("ENVIRONMENT", "DEMO_QA_REJECT_PHASE", "VAULT_ENCRYPTION_KEY"):
        monkeypatch.delenv(name, raising=False)


def _to_gate_3(flow: AuditFlow, gate_2_approver: str) -> AuditFlow:
    flow.generate_fieldwork()
    record_flow_decisions(flow, "gate2", gate_2_approver)
    flow.begin_phase_3(gate_2_approver)
    flow.generate_reporting()
    record_flow_decisions(flow, "gate3", MANAGER)
    return flow


def _at_gate_3() -> AuditFlow:
    flow = AuditFlow()
    flow.state.theme = "S3 exposure"
    flow.record_preparer(PREPARER, require_review_decisions=True)
    flow.begin_phase_1()
    flow.generate_planning()
    flow.begin_phase_2(LEAD)
    return _to_gate_3(flow, IN_CHARGE)


def _index(flow: AuditFlow, action: str, **fields: str) -> int:
    want = {"action": action, **fields}
    return next(
        i for i, e in enumerate(flow.state.approval_trail) if want.items() <= e.items()
    )


def _edit_papers(flow: AuditFlow) -> None:
    papers = flow.state.working_papers
    assert papers is not None
    flow.state.working_papers = papers.model_copy(update={"theme": "edited"})


# ── The transition ───────────────────────────────────────────────────────────


def test_return_reopens_fieldwork_and_drops_the_report():
    flow = _at_gate_3()
    papers, report = flow.state.working_papers, flow.state.final_report
    flow.return_for_rework(2, MANAGER, NOTES, gate=3)
    assert flow.state.status == "RUNNING_PHASE_2"
    assert flow.state.final_report is None
    entry = flow.state.approval_trail[-1]
    assert entry["gate"] == "Return for rework (Fieldwork)"
    assert entry["returned_from"] == "Gate 3 (Reporting)"
    assert entry["notes"] == NOTES
    assert entry["artifact_digest"] == audit_trail.artifact_digest(papers)
    assert entry["discarded_report_digest"] == audit_trail.artifact_digest(report)
    assert "Gate 2 must be approved again" in flow.state.current_human_dossier
    assert flow.verify_trail()["status"] == "ok"

    flow.fail_phase(2, "429")
    flow.retry_phase(2, PREPARER)
    assert NOTES in (flow._carried_feedback(2) or "")
    flow.generate_fieldwork()
    assert flow.state.status == "WAITING_HUMAN_GATE_2"
    assert flow.verify_trail()["status"] == "ok"
    # Every decision on the dropped drafts has to be made again.
    assert set(flow.decision_states().values()) == {"stale"}
    record_flow_decisions(flow, "gate2", LEAD)
    flow.begin_phase_3(LEAD)
    assert flow._carried_feedback(3) is None


def test_only_the_new_gate_2_approver_is_excluded_from_gate_3():
    flow = _at_gate_3()
    flow.return_for_rework(2, MANAGER, NOTES, gate=3)
    _to_gate_3(flow, LEAD)
    for excluded in (LEAD, PREPARER):
        with pytest.raises(SegregationOfDutiesError):
            flow.finalize_audit(excluded)
    flow.finalize_audit(IN_CHARGE)
    assert flow.verify_trail()["status"] == "ok"


@pytest.mark.parametrize(
    "phase, gate, human, notes, error",
    [
        (1, None, MANAGER, NOTES, InvalidTransitionError),
        # Made at Gate 2, submitted after someone else approved it.
        (2, None, MANAGER, NOTES, InvalidTransitionError),
        (2, 2, MANAGER, NOTES, InvalidTransitionError),
        (1, 3, MANAGER, NOTES, ValueError),
        (2, 1, MANAGER, NOTES, ValueError),
        (3, 2, MANAGER, NOTES, ValueError),
        (2, 3, PREPARER, NOTES, SegregationOfDutiesError),
        (2, 3, MANAGER, "  ", ValueError),
    ],
)
def test_refused_return_changes_nothing(phase, gate, human, notes, error):
    flow = _at_gate_3()
    before = flow.state.model_dump()
    with pytest.raises(error):
        flow.return_for_rework(phase, human, notes, gate=gate)
    assert flow.state.model_dump() == before


@pytest.mark.parametrize("gate", [None, 3])
@pytest.mark.parametrize("status", ["WAITING_HUMAN_GATE_1", "COMPLETED"])
def test_fieldwork_is_returned_only_from_its_gate_or_gate_3(status, gate):
    flow = AuditFlow(initial_status=status)
    with pytest.raises(InvalidTransitionError):
        flow.return_for_rework(2, MANAGER, NOTES, gate=gate)


def test_report_rework_at_gate_3_keeps_the_gate_2_approval():
    flow = _at_gate_3()
    flow.return_for_rework(3, MANAGER, NOTES)
    assert flow.state.status == "RUNNING_PHASE_3"
    assert flow.state.final_report is not None
    assert "returned_from" not in flow.state.approval_trail[-1]
    _edit_papers(flow)
    assert flow.verify_trail()["status"] == "artifact_changed"


def test_gate_3_says_that_incomplete_papers_can_go_back_to_fieldwork():
    flow = _at_gate_3()
    assert flow.state.working_papers is not None
    flow.state.working_papers.findings *= 2
    with pytest.raises(IncompleteAuditError, match="back to fieldwork") as exc:
        flow.finalize_audit(MANAGER)
    assert "new audit" not in str(exc.value)


# ── Tampering ────────────────────────────────────────────────────────────────


def _remove(trail, i):
    trail.pop(i)


def _move_before_the_approval(trail, i):
    trail.insert(1, trail.pop(i))


@pytest.mark.parametrize("approved_again", [False, True])
@pytest.mark.parametrize(
    "change",
    [
        _remove,
        _move_before_the_approval,
        lambda trail, i: trail[i].update(artifact_digest="0" * 64),
        lambda trail, i: trail[i].update(artifact="racm_plan"),
        lambda trail, i: trail[i].pop("returned_from"),  # as in older audits
    ],
    ids=["removed", "moved", "digest", "artifact", "no returned_from"],
)
def test_approval_is_cancelled_only_by_its_own_return(change, approved_again):
    flow = _at_gate_3()
    flow.return_for_rework(2, MANAGER, NOTES, gate=3)
    if approved_again:
        _to_gate_3(flow, LEAD)
    else:
        flow.generate_fieldwork()
    assert flow.verify_trail()["status"] == "ok"
    change(flow.state.approval_trail, _index(flow, "return_for_rework"))
    # A return cut from the end leaves a valid chain; the papers give it away.
    cut = change is _remove and not approved_again
    assert flow.verify_trail()["status"] == ("artifact_changed" if cut else "broken")
    # Someone without a key to stop them can recompute every hash.
    entries, flow.state.approval_trail = flow.state.approval_trail, []
    for entry in entries:
        audit_trail.append_entry(flow.state.approval_trail, entry)
    result = flow.verify_trail()
    assert result["status"] == "artifact_changed"
    assert result["changed_since_approval"] == ["Gate 2 (Fieldwork)"]


def test_papers_changed_between_approval_and_return_stay_reported():
    flow = _at_gate_3()
    _edit_papers(flow)
    flow.return_for_rework(2, MANAGER, NOTES, gate=3)
    assert flow.verify_trail()["status"] == "artifact_changed"
    _to_gate_3(flow, LEAD)
    assert flow.verify_trail()["status"] == "artifact_changed"


def test_papers_changed_after_the_new_approval_are_reported():
    flow = _at_gate_3()
    flow.return_for_rework(2, MANAGER, NOTES, gate=3)
    _to_gate_3(flow, LEAD)
    _edit_papers(flow)
    assert flow.verify_trail()["changed_since_approval"] == ["Gate 2 (Fieldwork)"]


@pytest.mark.parametrize("chained", [False, True])
def test_forged_return_does_not_reopen_a_completed_audit(chained):
    flow = _at_gate_3()
    flow.finalize_audit(MANAGER)
    trail = flow.state.approval_trail
    approval = trail[_index(flow, "gate_approval", artifact="working_papers")]
    forged = {
        "gate": "Return for rework (Fieldwork)",
        "human": MANAGER,
        "timestamp": approval["timestamp"],
        "action": "return_for_rework",
        "artifact": "working_papers",
        "artifact_digest": approval["artifact_digest"],
        "returned_from": "Gate 3 (Reporting)",
    }
    _edit_papers(flow)
    if chained:
        audit_trail.append_entry(trail, forged)
    else:
        trail.append(forged)
    expected = "artifact_changed" if chained else "broken"
    assert flow.verify_trail()["status"] == expected


# ── API and exports ──────────────────────────────────────────────────────────


class _Inline:
    def submit(self, session_id, fn, *args):
        fn(*args)


def test_api_and_exports():
    from api.main import app

    client, flow, sid = TestClient(app), _at_gate_3(), str(uuid.uuid4())
    session_manager.save_session(sid, "S3 audit")
    FlowRepository().save(sid, flow)
    set_flow(sid, flow)
    url = f"/api/sessions/{sid}"

    def approve(gate, human):
        body = {"gate_number": gate, "human_id": human}
        r = client.patch(f"{url}/approve", headers=AUTH, json=body)
        assert r.status_code == 200, r.text

    with patch("api.routers.sessions.get_executor", return_value=_Inline()):
        body = {"phase": 2, "human_id": MANAGER, "notes": NOTES}
        # A Gate 2 form submitted late: Gate 2 was approved in the meantime.
        before = flow.state.model_dump()
        assert client.post(f"{url}/return", headers=AUTH, json=body).status_code == 409
        for phase, gate in ((1, 3), (3, 2), (2, 1), (2, 4)):
            pair = {**body, "phase": phase, "gate": gate}
            r = client.post(f"{url}/return", headers=AUTH, json=pair)
            assert r.status_code == 422
        assert flow.state.model_dump() == before
        body["gate"] = 3
        assert client.post(f"{url}/return", headers=AUTH, json=body).status_code == 200
        detail = client.get(url, headers=AUTH).json()
        assert detail["status"] == "WAITING_HUMAN_GATE_2"
        assert detail["final_report"] is None
        assert detail["trail_verification"]["status"] == "ok"
        for name in ("report.md", "oscal.json"):
            assert client.get(f"{url}/export/{name}", headers=AUTH).status_code == 404
        record_demo_decisions(client, sid, "gate2", LEAD, AUTH)
        approve(2, LEAD)
        record_demo_decisions(client, sid, "gate3", MANAGER, AUTH)
        approve(3, MANAGER)
    report = client.get(f"{url}/export/report.md", headers=AUTH).text
    assert "> Trail verification at export: ok" in report
    [old, new] = [x for x in report.splitlines() if x.startswith("- **Gate 2")]
    assert IN_CHARGE in old and "no longer counts" in old
    assert LEAD in new and "no longer counts" not in new
    assert "sent back from Gate 3 (Reporting), report draft dropped" in report

    oscal = client.get(f"{url}/export/oscal.json", headers=AUTH).json()
    results = oscal["assessment-results"]
    parties = {p["uuid"]: p["name"] for p in results["metadata"]["parties"]}
    [approvers] = [
        r["party-uuids"]
        for r in results["metadata"]["responsible-parties"]
        if r["role-id"] == "gate-approver"
    ]
    assert {parties[u] for u in approvers} == {LEAD, MANAGER}
    log = json.dumps(results["results"][0]["assessment-log"])
    assert "Returned from: Gate 3 (Reporting)" in log
    assert "discarded-report-digest" in log


def test_report_lists_the_notes_of_every_return():
    flow = _at_gate_3()
    flow.return_for_rework(3, MANAGER, "Shorten the summary.")
    flow.generate_reporting()
    assert flow.state.final_report is not None
    ctx = ExportContext("s-1", "S3", flow.state.status)
    text = report_markdown(flow.state.final_report, flow.state.approval_trail, ctx)
    [line] = [x for x in text.splitlines() if x.startswith("- **Return")]
    assert line.endswith("review notes: Shorten the summary.")
