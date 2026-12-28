"""An audit stays usable after a restart, a failed job, a failed save or bad stored data."""

import base64
import json
import threading
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    PHASES,
    crew_result,
    make_verified_papers,
    run_phase,
)

from api.job_store import (
    _session_locks,
    get_flow,
    get_job,
    peek_queue,
    remove_flow,
    set_flow,
)
from api.routers import exports, sessions
from swarm import session_manager
from swarm import trail as audit_trail
from swarm.audit_flow import AuditFlow
from swarm.aws_identity import account_fingerprint
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.schema import QA_PushbackSchema
from swarm.state import repository
from swarm.state.schema import AuditState

AUTH = {"Authorization": "Bearer test-token"}
REJECTED = QA_PushbackSchema(approved=False, rejection_reason="Weak ToE")


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    for name in ("DEMO_MODE", "TRAIL_ANCHORS_PATH", "VAULT_ENCRYPTION_KEY"):
        monkeypatch.delenv(name, raising=False)
    from api.main import app

    return app


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def executor():
    """Record submitted jobs without running them."""
    ex = MagicMock()
    with patch("api.routers.sessions.get_executor", return_value=ex):
        yield ex


@pytest.fixture
def disk(monkeypatch):
    """Saving to disk fails while ``disk.full`` is set."""
    state, real = MagicMock(full=False), session_manager._save

    def save(data, path=None):
        if state.full:
            raise OSError(28, "No space left on device")
        real(data, path)

    monkeypatch.setattr(session_manager, "_save", save)
    return state


def _result(phase, qa=APPROVED):
    return crew_result(phase, qa, PHASES[phase]["make"]())


def _audit(phase: int, *, qa=APPROVED, running: bool = False, bound: str = "") -> str:
    """A stored audit at gate ``phase``, QA-rejected there, or still running it."""
    flow = AuditFlow()
    flow.state.theme = "AWS S3"
    flow.record_preparer("Pat", expected_account_fingerprint=bound)
    flow.begin_phase_1()
    for n in range(1, phase + 1):
        if n > 1:
            (flow.begin_phase_2 if n == 2 else flow.begin_phase_3)("Rita")
        if n < phase or not running:
            run_phase(flow, n, [_result(n, qa if n == phase else APPROVED)] * 2)
    sid = str(uuid.uuid4())
    session_manager.save_session(sid, "S3 audit")
    repository.FlowRepository().save(sid, flow)
    set_flow(sid, flow)
    return sid


def _stored(sid: str) -> dict:
    return session_manager._load()[sid]["state_snapshot"]


def _detail(client, sid: str) -> dict:
    return client.get(f"/api/sessions/{sid}", headers=AUTH).json()


def _act(client, sid: str, path: str, **body):
    method = "PATCH" if path == "approve" else "POST"
    body = {"human_id": "Mona", "decided_by": "Mona", **body}
    return client.request(
        method, f"/api/sessions/{sid}/{path}", headers=AUTH, json=body
    )


def _run_job(executor, phase: int, results) -> tuple[dict, dict]:
    """Run the last submitted job; returns the job and the crew's first inputs."""
    _, fn, *args = executor.submit.call_args.args
    crew = MagicMock()
    crew.kickoff.side_effect = results
    with patch(f"swarm.audit_flow.{PHASES[phase]['crew']}") as crew_cls:
        crew_cls.return_value.crew.return_value = crew
        fn(*args)
    call = crew.kickoff.call_args_list
    return get_job(args[1]), dict(call[0].kwargs["inputs"]) if call else {}


@pytest.mark.parametrize("phase", [1, 2, 3])
def test_restart_during_a_phase_can_be_retried(app, executor, phase):
    sid = _audit(phase, running=True)
    remove_flow(sid)
    with TestClient(app) as client:
        detail = _detail(client, sid)
        assert detail["status"] == _stored(sid)["status"] == f"ERROR_PHASE_{phase}"
        assert "The API stopped" in detail["qa_rejection_reason"]
        assert _act(client, sid, "retry", phase=phase).status_code == 200
        _run_job(executor, phase, [_result(phase)])
        detail = _detail(client, sid)
    assert detail["status"] == f"WAITING_HUMAN_GATE_{phase}"
    assert detail["trail_verification"]["status"] == "ok"


def test_malformed_sessions_do_not_stop_startup_or_hide_others(app):
    sid = _audit(1, running=True)
    data = session_manager._load()
    bad = [None, "text", {"state_snapshot": []}, {"created_at": 5, "name": ["x"]}]
    bad += [{"state_snapshot": {"status": "RUNNING_PHASE_1", "racm_plan": 1}}]
    bad += [{"name": "\ud800"}]
    session_manager._save({**{f"bad{i}": b for i, b in enumerate(bad)}, **data})
    remove_flow(sid)
    with TestClient(app) as client:
        listed = client.get("/api/sessions", headers=AUTH).json()
    assert {s["session_id"]: s["status"] for s in listed}[sid] == "ERROR_PHASE_1"
    assert session_manager._load()["bad4"] == bad[4]


def test_exception_outside_the_crew_ends_in_error(client, executor, disk, monkeypatch):
    sid = _audit(1, qa=REJECTED)
    broken = MagicMock(side_effect=RuntimeError("no run record"))
    monkeypatch.setattr(AuditFlow, "_start_generation_run", broken)
    for full in (False, True):  # True: the error status cannot be saved either
        assert _act(client, sid, "retry", phase=1).status_code == 200
        disk.full = full
        job, _ = _run_job(executor, 1, [])
        disk.full = False
        assert job["status"] == "failed"
        detail = _detail(client, sid)
        assert detail["status"] == "ERROR_PHASE_1"
        assert "no run record" in detail["qa_rejection_reason"]


def test_result_that_cannot_be_saved_ends_in_error(client, executor, disk):
    sid = _audit(1, qa=REJECTED)
    assert _act(client, sid, "retry", phase=1).status_code == 200
    disk.full = True
    job, _ = _run_job(executor, 1, [_result(1)])
    assert job["status"] == "failed"
    assert _detail(client, sid)["status"] == "ERROR_PHASE_1"
    # Disk and memory differ now: a refused retry must not fall back to RUNNING.
    assert _act(client, sid, "retry", phase=1).status_code == 503
    disk.full = False
    assert _act(client, sid, "retry", phase=1).status_code == 200


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("phase", [1, 2, 3])
def test_review_notes_reach_every_retry_of_the_round(client, executor, phase, restart):
    sid, key = _audit(phase), "tone_qa_feedback" if phase == 3 else "qa_feedback"

    def step(results, path="retry", **body):
        if restart:
            remove_flow(sid)
        assert _act(client, sid, path, phase=phase, **body).status_code == 200
        return _run_job(executor, phase, results)[1][key]

    step([_result(phase)], "return", notes="OLDER NOTE")
    step([RuntimeError("429")], "return", notes="COVER ROOT MFA")
    assert "COVER ROOT MFA" in step([_result(phase, REJECTED)] * 2)
    assert "Weak ToE" in step([RuntimeError("429")])
    feedback = step([_result(phase)])
    assert "COVER ROOT MFA" in feedback and "Weak ToE" in feedback
    assert "OLDER NOTE" not in feedback and "429" not in feedback
    if phase == 1:
        assert _act(client, sid, "approve", gate_number=1).status_code == 200
        _, inputs = _run_job(executor, 2, [RuntimeError("429")])
        assert inputs["qa_feedback"] == ""
        phase = 2
        assert step([_result(2)]) == ""


ACTIONS = {
    "gate 1": (1, APPROVED, "approve", {"gate_number": 1}),
    "gate 2": (2, APPROVED, "approve", {"gate_number": 2}),
    "gate 3": (3, APPROVED, "approve", {"gate_number": 3}),
    "retry": (1, REJECTED, "retry", {"phase": 1}),
    "return": (1, APPROVED, "return", {"phase": 1, "notes": "Redo"}),
    "override": (1, REJECTED, "qa-override", {"phase": 1, "reason": "Accepted"}),
    "decision": (
        2,
        APPROVED,
        "decisions",
        {"decision_type": "sign_off", "subject_id": "CTRL-01"},
    ),
}


@pytest.mark.parametrize("action", ACTIONS)
def test_failed_save_leaves_the_action_repeatable(client, executor, disk, action):
    phase, qa, path, body = ACTIONS[action]
    sid = _audit(phase, qa=qa)
    before, view = _stored(sid), _detail(client, sid)
    disk.full = True
    assert _act(client, sid, path, **body).status_code == 503
    assert _detail(client, sid) == view and _stored(sid) == before
    executor.submit.assert_not_called()
    disk.full = False
    assert _act(client, sid, path, **body).status_code in (200, 201)
    assert _stored(sid)["approval_trail"] == get_flow(sid).state.approval_trail
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


def test_approval_that_cannot_be_stamped_is_undone(client, executor):
    sid = _audit(1)
    state = get_flow(sid).state
    state.racm_plan.theme = "S3 \ud800"  # has no UTF-8 form, so no digest
    for _ in range(2):
        assert _act(client, sid, "approve", gate_number=1).status_code == 422
        flow = get_flow(sid)
        assert flow.state.status == flow.machine.status == "WAITING_HUMAN_GATE_1"
        assert len(flow.state.approval_trail) == 1
    flow.state.racm_plan.theme = "S3"
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    executor.submit.assert_called_once()


def test_action_during_a_phase_leaves_the_crew_its_state(
    client, executor, disk, monkeypatch
):
    sid = _audit(1, running=True)
    flow = get_flow(sid)
    state, copy = flow.state, AuditState.model_copy

    def _phase_ends_after_the_copy(self, **kwargs):
        before = copy(self, **kwargs)
        monkeypatch.setattr(AuditState, "model_copy", copy)
        run_phase(flow, 1, [_result(1)])
        return before

    monkeypatch.setattr(AuditState, "model_copy", _phase_ends_after_the_copy)
    disk.full = True
    assert _act(client, sid, "approve", gate_number=1).status_code == 409
    assert flow.state is state
    assert len(state.approval_trail) == 1


def test_error_after_an_approval_is_saved_does_not_undo_it(client, executor):
    sid = _audit(1)
    executor.submit.side_effect = RuntimeError("cannot schedule new futures")
    assert _act(client, sid, "approve", gate_number=1).status_code == 500
    assert get_flow(sid).state.approval_trail == _stored(sid)["approval_trail"]
    assert get_flow(sid).state.status == _stored(sid)["status"] == "RUNNING_PHASE_2"
    remove_flow(sid)
    sessions.recover_interrupted_sessions()
    assert _stored(sid)["status"] == "ERROR_PHASE_2"
    assert get_flow(sid).state.approval_trail == _stored(sid)["approval_trail"]


def test_failed_save_on_create_and_delete(client, executor, disk):
    body = {
        "theme": "S3",
        "business_context": "x",
        "prepared_by": "Pat",
        "scope_no_client_data_confirmed": True,
    }
    sid = _audit(1)
    disk.full = True
    assert client.post("/api/sessions", headers=AUTH, json=body).status_code == 503
    url = f"/api/sessions/{sid}?deleted_by=Pat"
    assert client.delete(url, headers=AUTH).status_code == 503
    disk.full = False
    assert list(session_manager._load()) == [sid]
    executor.submit.assert_not_called()
    assert client.delete(url, headers=AUTH).status_code == 204


@pytest.mark.parametrize("action", ACTIONS)
def test_unreadable_artifact_is_never_overwritten(client, executor, action):
    phase, qa, path, body = ACTIONS[action]
    sid = _audit(phase, qa=qa)
    data = session_manager._load()
    data[sid]["state_snapshot"]["racm_plan"] = {"risks": "newer format"}
    session_manager._save(data)
    remove_flow(sid)
    raw = Path(session_manager.SESSIONS_PATH).read_text()
    r = _act(client, sid, path, **body)
    assert r.status_code == 409 and "racm_plan" in r.json()["detail"]
    assert Path(session_manager.SESSIONS_PATH).read_text() == raw
    assert _detail(client, sid)["racm_plan"] == {"risks": "newer format"}


def test_field_dropped_since_does_not_block_an_old_audit(client, executor, caplog):
    sid = _audit(1)
    data = json.loads(Path(session_manager.SESSIONS_PATH).read_text())
    data[sid]["state_snapshot"]["evidence_log"] = {}  # stored before b0f9305
    session_manager._save(data)
    remove_flow(sid)
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert "does not know" in caplog.text and "evidence_log" in caplog.text


# ── Saves that overlap ───────────────────────────────────────────────────────

WAIT = 0.5  # how long a thread waits for one that the session lock holds back


def test_failed_job_does_not_undo_an_approval_being_stamped(
    client, executor, disk, monkeypatch
):
    sid = _audit(3, qa=REJECTED)
    assert _act(client, sid, "retry", phase=3).status_code == 200
    unsaved, stamping, stopped = (threading.Event() for _ in range(3))
    real_reason, real_stamp = sessions._safe_error_reason, AuditFlow._stamp_trail

    def reason(exc):  # the job's save failed; its error status is not set yet
        disk.full = False
        unsaved.set()
        assert stamping.wait(5)
        return real_reason(exc)

    def stamp(*args, **kwargs):  # the gate is approved but not in the trail yet
        stamping.set()
        stopped.wait(WAIT)
        real_stamp(*args, **kwargs)

    monkeypatch.setattr(sessions, "_safe_error_reason", reason)
    monkeypatch.setattr(AuditFlow, "_stamp_trail", stamp)
    disk.full = True
    job = threading.Thread(target=_run_job, args=(executor, 3, [_result(3)]))
    job.start()
    assert unsaved.wait(5)
    waiter = threading.Thread(target=lambda: (job.join(), stopped.set()))
    waiter.start()
    assert _act(client, sid, "approve", gate_number=3).status_code == 200
    job.join()
    waiter.join()
    _run_job(executor, 3, [])  # nor does a job that finds nothing to run
    assert _detail(client, sid)["status"] == _stored(sid)["status"] == "COMPLETED"
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


def test_job_does_not_save_an_approval_that_is_then_undone(
    client, executor, monkeypatch
):
    sid = _audit(1, qa=REJECTED)
    assert _act(client, sid, "retry", phase=1).status_code == 200
    job_saves, approving = threading.Event(), threading.Event()
    real = repository.FlowRepository.save

    def save(repo, session_id, flow):
        if threading.current_thread() is job:
            job_saves.set()
            approving.wait(WAIT)
        elif not approving.is_set():
            approving.set()
            job.join(5)
            raise OSError(28, "No space left on device")
        return real(repo, session_id, flow)

    monkeypatch.setattr(repository.FlowRepository, "save", save)
    job = threading.Thread(target=_run_job, args=(executor, 1, [_result(1)]))
    job.start()
    assert job_saves.wait(5)
    assert _act(client, sid, "approve", gate_number=1).status_code == 503
    assert "gate_approval" not in [e["action"] for e in _stored(sid)["approval_trail"]]
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


@pytest.mark.parametrize("fails", [False, True])
def test_export_waits_for_an_approval_being_saved(client, disk, monkeypatch, fails):
    sid, real, got = _audit(3), repository.FlowRepository.save, []
    url = f"/api/sessions/{sid}/export/report.md"
    export = threading.Thread(target=lambda: got.append(client.get(url, headers=AUTH)))

    def save(*args):
        disk.full = fails
        export.start()
        export.join(WAIT)
        try:
            return real(*args)
        finally:
            disk.full = False

    monkeypatch.setattr(repository.FlowRepository, "save", save)
    r = _act(client, sid, "approve", gate_number=3)
    export.join()
    assert (r.status_code, got[0].status_code) == (503 if fails else 200, 200)
    assert ("Approved at Gate 3" in got[0].text) is not fails


def test_export_reports_evidence_of_another_audit(client, monkeypatch):
    def papers():
        made = make_verified_papers()
        [finding] = made.findings
        finding.vault_id_reference = EvidenceAssuranceProtocol.register_evidence(
            finding.exact_quote_from_evidence, "test", session_id="another-audit"
        )["vault_id"]
        return made

    monkeypatch.setitem(PHASES[2], "make", papers)
    url = f"/api/sessions/{_audit(3)}/export/report.md"
    text = client.get(url, headers=AUTH).text
    assert "## Evidence Quotes Not Verified" in text


def test_export_does_not_show_changes_made_after_it_read_the_audit(client, monkeypatch):
    sid, real = _audit(3), exports.report_markdown

    def render(*args, **kwargs):
        get_flow(sid).state.final_report.executive_summary = "CHANGED SINCE"
        return real(*args, **kwargs)

    monkeypatch.setattr(exports, "report_markdown", render)
    r = client.get(f"/api/sessions/{sid}/export/report.md", headers=AUTH)
    assert r.status_code == 200 and "CHANGED SINCE" not in r.text


@pytest.mark.parametrize(
    "phase, results, status",
    [
        (1, [_result(1)], "WAITING_HUMAN_GATE_1"),
        (2, None, "WAITING_HUMAN_GATE_2"),
        (3, [_result(3)], "WAITING_HUMAN_GATE_3"),
        (1, [_result(1, REJECTED)] * 2, "QA_REJECTED_PHASE_1"),
        (1, [RuntimeError("429")], "ERROR_PHASE_1"),
    ],
)
def test_status_changes_after_everything_else(monkeypatch, phase, results, status):
    """An action is possible as soon as the status shows, so all must be there."""
    flow, real, seen = (
        get_flow(_audit(phase, running=True)),
        AuditFlow._commit_status,
        [],
    )

    def commit(self):
        real(self)
        seen.append(self.state.model_dump())

    monkeypatch.setattr(AuditFlow, "_commit_status", commit)
    run_phase(flow, phase, results or [_result(phase)])  # papers need the test's vault
    assert flow.state.status == status
    assert seen == [flow.state.model_dump()]


@pytest.mark.parametrize("chained", [True, False])
def test_stopped_process_does_not_overwrite_its_successor(client, executor, chained):
    """The old process finishes its phase after the new one recorded approvals."""
    sid = _audit(1, running=True)
    if not chained:  # stored before the trail was hash-chained
        data = session_manager._load()
        entry = {"gate": "Audit created", "human": "Pat", "action": "audit_created"}
        data[sid]["state_snapshot"]["approval_trail"] = [entry]
        session_manager._save(data)
        session_manager._save({}, session_manager._anchors_path())
        remove_flow(sid)
    old = repository.FlowRepository().load(sid).flow
    remove_flow(sid)
    sessions.recover_interrupted_sessions()  # the new process starts
    assert _act(client, sid, "retry", phase=1).status_code == 200
    job = executor.submit.call_args
    _run_job(executor, 1, [_result(1)])
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    before = Path(session_manager.SESSIONS_PATH).read_text()
    executor.submit.call_args = job
    with patch("api.routers.sessions._get_or_load_flow", return_value=old):
        result, _ = _run_job(executor, 1, [_result(1)])
    assert result["status"] == "failed" and "newer" in result["error"]
    assert Path(session_manager.SESSIONS_PATH).read_text() == before
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


def test_approval_stands_when_only_its_anchor_fails(client, executor, monkeypatch):
    sid, real = _audit(1), session_manager._save

    def save(data, path=None):
        if path:
            raise OSError(28, "No space left on device")
        real(data, path)

    monkeypatch.setattr(session_manager, "_save", save)
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert _stored(sid)["status"] == _detail(client, sid)["status"] == "RUNNING_PHASE_2"


@pytest.fixture(
    params=[
        "not JSON",
        "a list",
        "damaged entry",
        "bad count",
        "empty hash",
        "non-ASCII hash",
        "denied",
    ]
)
def damage_anchors(request, monkeypatch):
    """Make the anchor file unreadable; returns what it holds, or None (denied)."""

    def damage(sid: str) -> str | None:
        path = Path(session_manager._anchors_path())
        if request.param == "denied":  # chmod does not stop root, as in a container
            real = open

            def denied(file, *args, **kwargs):
                if str(file) == str(path):
                    raise PermissionError(13, "Permission denied", str(file))
                return real(file, *args, **kwargs)

            monkeypatch.setattr(session_manager, "open", denied, raising=False)
            return None
        text = {
            "not JSON": '{"cut',
            "a list": "[]",
            "damaged entry": json.dumps({sid: None}),
            "bad count": json.dumps({sid: {"count": "x", "head_hash": "a" * 64}}),
            "empty hash": json.dumps({sid: {"count": 1, "head_hash": ""}}),
            "non-ASCII hash": json.dumps({sid: {"count": 1, "head_hash": "é" * 64}}),
        }[request.param]
        path.write_text(text)
        return text

    return damage


def test_unreadable_anchor_stops_actions_and_exports(client, executor, damage_anchors):
    sid = _audit(1)
    sessions_file = Path(session_manager.SESSIONS_PATH)
    stored, state = sessions_file.read_text(), get_flow(sid).state.model_copy(deep=True)
    left = damage_anchors(sid)

    export = f"/api/sessions/{sid}/export/racm.xlsx"
    for response in (
        _act(client, sid, "approve", gate_number=1),
        _act(client, sid, "return", phase=1, notes="Again"),
        client.get(export, headers=AUTH),
    ):
        assert response.status_code == 503, response.text
        detail = response.json()["detail"]
        assert "trail_anchors.json" in detail and "TRAIL_ANCHORS_PATH" in detail
        assert "backup" in detail
        assert str(sessions_file.parent) not in detail
    executor.submit.assert_not_called()

    # The audit can still be viewed, but not as verified, live or from disk.
    for _ in range(2):
        verify = client.get(f"/api/sessions/{sid}/trail/verify", headers=AUTH).json()
        for result in (verify, _detail(client, sid)["trail_verification"]):
            assert result["ok"] is False and result["anchored"] is False
            assert result["status"] == "anchor_unreadable"
            assert "trail_anchors.json" in result["detail"]
        assert get_flow(sid) is None or get_flow(sid).state == state
        remove_flow(sid)

    # A save that is not a reviewer's action, as at startup, keeps the file too.
    flow = repository.FlowRepository().load(sid).flow
    assert sessions_file.read_text() == stored
    audit_trail.append_entry(flow.state.approval_trail, {"action": "x", "human": ""})
    assert repository.FlowRepository().save(sid, flow)
    if left is not None:
        assert Path(session_manager._anchors_path()).read_text() == left


def test_new_audit_is_anchored_from_the_start(client, executor):
    """The UI says so when an intact trail is not anchored."""
    body = {"theme": "S3", "business_context": "C", "prepared_by": "Pat"}
    body["scope_no_client_data_confirmed"] = True
    r = client.post("/api/sessions", headers=AUTH, json=body)
    result = _detail(client, r.json()["session_id"])["trail_verification"]
    assert result["status"] == "ok" and result["anchored"] is True


def test_unreadable_anchor_does_not_hide_a_changed_trail(client):
    sid = _audit(1)
    data = session_manager._load()
    data[sid]["state_snapshot"]["approval_trail"][0]["human"] = "Eve"
    session_manager._save(data)
    Path(session_manager._anchors_path()).write_text("{")
    result = client.get(f"/api/sessions/{sid}/trail/verify", headers=AUTH).json()
    assert result["status"] == "broken"


@pytest.mark.parametrize("text", ["{", "[]"])
def test_no_audit_is_created_beside_an_unreadable_anchor_file(client, executor, text):
    anchors = Path(session_manager._anchors_path())
    anchors.write_text(text)
    body = {"theme": "S3", "business_context": "C", "prepared_by": "Pat"}
    body["scope_no_client_data_confirmed"] = True
    r = client.post("/api/sessions", headers=AUTH, json=body)
    assert r.status_code == 503 and "trail_anchors.json" in r.json()["detail"]
    assert session_manager._load() == {} and anchors.read_text() == text
    executor.submit.assert_not_called()


def test_action_on_an_audit_no_longer_stored_fails(client, executor, monkeypatch):
    sid, real = _audit(1), AuditFlow.begin_phase_2

    def approve(*args, **kwargs):
        session_manager._save({})
        real(*args, **kwargs)

    monkeypatch.setattr(AuditFlow, "begin_phase_2", approve)
    assert _act(client, sid, "approve", gate_number=1).status_code == 503
    executor.submit.assert_not_called()


@pytest.mark.parametrize("result", [_result(1), RuntimeError("429")])
def test_phase_that_ends_after_its_audit_was_deleted(client, executor, caplog, result):
    sid = _audit(1, qa=REJECTED)
    assert _act(client, sid, "retry", phase=1).status_code == 200
    url = f"/api/sessions/{sid}?deleted_by=Pat"
    flow = get_flow(sid)
    assert client.delete(url, headers=AUTH).status_code == 204
    caplog.clear()
    with patch("api.routers.sessions._get_or_load_flow", return_value=flow):
        job, _ = _run_job(executor, 1, [result])
    assert job == {"status": "failed", "error": "the audit was deleted"}
    assert session_manager._load() == {} and get_flow(sid) is None
    assert peek_queue(sid) is None and sid not in _session_locks
    assert "api.routers.sessions" not in [r.name for r in caplog.records]


def test_result_is_kept_while_the_sessions_file_is_missing(client, executor):
    """For example while a backup is being restored."""
    sid = _audit(1, qa=REJECTED)
    assert _act(client, sid, "retry", phase=1).status_code == 200
    path = Path(session_manager.SESSIONS_PATH)
    away = path.rename(path.with_suffix(".away"))
    job, _ = _run_job(executor, 1, [_result(1)])
    assert job["status"] == "failed" and "not in the sessions file" in job["error"]
    away.rename(path)
    assert _detail(client, sid)["status"] == "WAITING_HUMAN_GATE_1"
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert _stored(sid)["status"] == "RUNNING_PHASE_2" and _stored(sid)["racm_plan"]
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


# ── Reading and writing around failures ──────────────────────────────────────


def test_delete_succeeds_when_only_the_anchor_stays(client, monkeypatch):
    sid, real = _audit(1), session_manager._save

    def save(data, path=None):
        if path:
            raise OSError(28, "No space left on device")
        real(data, path)

    monkeypatch.setattr(session_manager, "_save", save)
    url = f"/api/sessions/{sid}?deleted_by=Pat"
    assert client.delete(url, headers=AUTH).status_code == 204
    assert get_flow(sid) is None


def test_half_finished_create_is_recovered(app, executor, monkeypatch):
    real, calls = session_manager._save, []

    def save(data, path=None):
        calls.append(path)
        if len(calls) > 1:
            raise OSError(28, "No space left on device")
        real(data, path)

    monkeypatch.setattr(session_manager, "_save", save)
    body = {
        "theme": "S3",
        "business_context": "x",
        "prepared_by": "Pat",
        "scope_no_client_data_confirmed": True,
    }
    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/api/sessions", headers=AUTH, json=body).status_code == 503
    monkeypatch.setattr(session_manager, "_save", real)
    with TestClient(app) as client:
        [audit] = client.get("/api/sessions", headers=AUTH).json()
        assert audit["status"] == "ERROR_PHASE_1"
        r = _act(client, audit["session_id"], "retry", phase=1)
        assert r.status_code == 200


def test_create_fails_when_the_audit_is_not_stored(client, executor, monkeypatch):
    monkeypatch.setattr(repository.FlowRepository, "save", lambda *args: False)
    body = {
        "theme": "S3",
        "business_context": "x",
        "prepared_by": "Pat",
        "scope_no_client_data_confirmed": True,
    }
    assert client.post("/api/sessions", headers=AUTH, json=body).status_code == 503
    executor.submit.assert_not_called()


def test_unreadable_sessions_file_does_not_stop_startup(app, monkeypatch):
    def read():
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(session_manager, "_read_file", read)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200


# ── The trail and its key ────────────────────────────────────────────────────

KEY_1, KEY_2 = (base64.urlsafe_b64encode(c * 32).decode() for c in (b"1", b"2"))
ACCOUNT, OTHER_ACCOUNT = "111122223333", "444455556666"


def _set_key(monkeypatch, key: str | None) -> None:
    if key:
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
    else:
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)


@pytest.fixture
def aws(monkeypatch):
    """Fieldwork would read a real account: ``aws.Account``."""
    monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
    monkeypatch.delenv("PROWLER_FINDINGS_PATH", raising=False)
    identity = {"Account": ACCOUNT}
    sts = MagicMock()
    sts.get_caller_identity.return_value = identity
    with (
        patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
        patch("swarm.aws_identity.boto3.client", return_value=sts),
    ):
        yield identity


def _checks(sid: str) -> list[str]:
    return [
        e["result"]
        for e in _stored(sid)["approval_trail"]
        if e["action"] == "aws_account_checked"
    ]


TO_FIELDWORK = {
    "retry fieldwork": (2, REJECTED, "retry", {"phase": 2}),
    "return at gate 2": (2, APPROVED, "return", {"phase": 2, "notes": "Redo"}),
    "return at gate 3": (
        3,
        APPROVED,
        "return",
        {"phase": 2, "gate": 3, "notes": "Redo"},
    ),
}


@pytest.mark.parametrize("action", ACTIONS | TO_FIELDWORK)
def test_action_under_another_key_changes_nothing(
    client, executor, monkeypatch, action
):
    phase, qa, path, body = (ACTIONS | TO_FIELDWORK)[action]
    _set_key(monkeypatch, KEY_1)
    sid = _audit(phase, qa=qa)
    before = Path(session_manager.SESSIONS_PATH).read_text()
    _set_key(monkeypatch, KEY_2)
    for restart in (False, True):
        if restart:
            remove_flow(sid)
        refused = _act(client, sid, path, **body)
        assert refused.status_code == 409
        assert set(refused.json()) == {"detail"}
        assert "set the previous key again" in refused.json()["detail"]
    assert Path(session_manager.SESSIONS_PATH).read_text() == before
    executor.submit.assert_not_called()

    _set_key(monkeypatch, KEY_1)
    assert _act(client, sid, path, **body).status_code in (200, 201)
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


@pytest.mark.parametrize(
    "key, other, refused",
    [(KEY_1, KEY_2, True), (KEY_1, None, False), (None, KEY_1, False)],
    ids=["replaced", "removed", "added"],
)
def test_bound_audit_continues_once_the_key_is_restored(
    client, executor, monkeypatch, aws, key, other, refused
):
    _set_key(monkeypatch, key)
    sid = _audit(1, bound=account_fingerprint(ACCOUNT))
    _set_key(monkeypatch, other)
    first = _act(client, sid, "approve", gate_number=1)
    if refused:
        assert first.status_code == 409
        again: tuple = ("approve", {"gate_number": 1})
    else:
        assert first.status_code == 200
        _run_job(executor, 2, [_result(2)])
        assert _stored(sid)["status"] == "ERROR_PHASE_2"
        again = ("retry", {"phase": 2})

    _set_key(monkeypatch, key)
    assert _act(client, sid, again[0], **again[1]).status_code == 200
    _run_job(executor, 2, [_result(2)])
    assert _stored(sid)["status"] == "WAITING_HUMAN_GATE_2"
    assert _checks(sid)[-1] == "matched"


def _edit_stored(monkeypatch, sid: str, edit: str) -> None:
    """Unbind a stored audit without the key and without touching the anchor."""
    data = session_manager._load()
    snapshot = data[sid]["state_snapshot"]
    bare = [
        {k: v for k, v in e.items() if k not in audit_trail._HASH_FIELDS}
        for e in snapshot["approval_trail"]
    ]
    bare[0]["expected_account_fingerprint"] = ""
    snapshot["expected_account_fingerprint"] = ""
    if edit == "stripped":
        trail = bare
    elif edit == "emptied":
        trail = []
    else:
        trail = []
        with monkeypatch.context() as m:
            m.delenv("VAULT_ENCRYPTION_KEY", raising=False)
            for entry in bare:
                audit_trail.append_entry(trail, entry)
    snapshot["approval_trail"] = trail
    session_manager._save(data)
    remove_flow(sid)  # the API restarts


@pytest.mark.parametrize("key", [KEY_1, None], ids=["keyed", "unkeyed"])
@pytest.mark.parametrize("edit", ["stripped", "recomputed", "emptied"])
def test_edited_trail_cannot_unbind_an_audit(
    client, executor, monkeypatch, aws, key, edit
):
    _set_key(monkeypatch, key)
    bound = account_fingerprint(ACCOUNT)
    aws["Account"] = OTHER_ACCOUNT

    sid = _audit(1, bound=bound)
    _edit_stored(monkeypatch, sid, edit)
    before = _stored(sid)
    assert _act(client, sid, "approve", gate_number=1).status_code == 409
    assert _stored(sid) == before
    executor.submit.assert_not_called()

    # Edited after the approval: the check before the crew finds it.
    sid = _audit(2, running=True, bound=bound)
    _edit_stored(monkeypatch, sid, edit)
    flow = repository.FlowRepository().load(sid).flow
    crew, _ = run_phase(flow, 2, [_result(2)])
    crew.kickoff.assert_not_called()
    assert flow.state.status == "ERROR_PHASE_2"
    # Without all its hashes a trail is "broken"; the key is not the cause.
    reason = flow.state.qa_rejection_reason
    assert ("does not verify" if edit == "stripped" else "match its anchor") in reason
    assert "VAULT_ENCRYPTION_KEY" not in reason
    assert flow.state.approval_trail == _stored(sid)["approval_trail"]


@pytest.mark.parametrize(
    "case", ["old trail", "key added", "key removed", "anchor behind", "no anchor"]
)
def test_healthy_trail_is_not_refused(client, executor, monkeypatch, aws, case):
    _set_key(monkeypatch, KEY_1 if case == "key removed" else None)
    sid = _audit(1)
    old_anchors = session_manager._load_anchors()
    if case == "old trail":  # from before hash chaining and anchors
        _edit_stored(monkeypatch, sid, "stripped")
    if case in ("old trail", "no anchor"):
        session_manager._save({}, session_manager._anchors_path())
    if case in ("key added", "key removed"):
        _set_key(monkeypatch, KEY_1 if case == "key added" else None)

    def step(path, job, **body):
        assert _act(client, sid, path, **body).status_code == 200
        if case == "anchor behind":  # stopped between the two writes
            session_manager._save(old_anchors, session_manager._anchors_path())
        _run_job(executor, job, [_result(job)])

    step("approve", 2, gate_number=1)
    assert _checks(sid) == ["observed"]
    step("return", 2, phase=2, notes="Redo")
    assert _checks(sid) == ["observed", "observed"]
    assert _stored(sid)["status"] == "WAITING_HUMAN_GATE_2"
    step("approve", 3, gate_number=2)
    assert _stored(sid)["status"] == "WAITING_HUMAN_GATE_3"


def test_restored_sessions_file_needs_its_own_anchor_file(client, executor):
    sid = _audit(1)
    files = [Path(session_manager.SESSIONS_PATH), Path(session_manager._anchors_path())]
    backup = [f.read_text() for f in files]
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    executor.submit.reset_mock()

    files[0].write_text(backup[0])
    remove_flow(sid)  # the API restarts
    refused = _act(client, sid, "approve", gate_number=1)
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert "does not match its anchor (truncated)" in detail
    assert "restore the anchor file (TRAIL_ANCHORS_PATH) from the same backup" in detail
    assert "VAULT_ENCRYPTION_KEY" not in detail
    assert files[0].read_text() == backup[0]
    executor.submit.assert_not_called()

    files[1].write_text(backup[1])
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert _detail(client, sid)["trail_verification"]["status"] == "ok"


@pytest.mark.parametrize("purge", [False, True], ids=["record", "purge"])
def test_evidence_is_not_deleted_under_another_key(client, monkeypatch, purge):
    _set_key(monkeypatch, KEY_1)
    sid = _audit(1)
    before = _stored(sid)
    vault_id = EvidenceAssuranceProtocol.register_evidence(
        "BlockPublicAcls: true", "test", session_id=sid
    )["vault_id"]
    _set_key(monkeypatch, KEY_2)
    url = f"/api/sessions/{sid}/evidence" + ("" if purge else f"/{vault_id}")
    body = {"deleted_by": "Mona", "reason": "Retention"}
    refused = client.request("DELETE", url, headers=AUTH, json=body)
    assert refused.status_code == 409
    assert "set the previous key again" in refused.json()["detail"]
    _set_key(monkeypatch, KEY_1)
    assert EvidenceAssuranceProtocol._verified_record(vault_id, sid) is not None
    assert _stored(sid) == before
    assert get_flow(sid).state.approval_trail == before["approval_trail"]
