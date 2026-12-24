"""An audit stays usable after a restart, a failed job, a failed save or bad stored data."""

import json
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    PHASES,
    crew_result,
    run_phase,
)

from api.job_store import get_flow, get_job, remove_flow, set_flow
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.schema import QA_PushbackSchema
from swarm.state import repository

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


def _audit(phase: int, *, qa=APPROVED, running: bool = False) -> str:
    """A stored audit at gate ``phase``, QA-rejected there, or still running it."""
    flow = AuditFlow()
    flow.state.theme = "AWS S3"
    flow.record_preparer("Pat")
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
    for name in ("OLLAMA_MODEL", "NVIDIA_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("GEMINI_API_KEY", "GROQ_API_KEY", "QA_LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "not-a-real-key")
    monkeypatch.setenv("AUDIT_ENFORCE_CROSS_FAMILY", "1")
    for full in (False, True):  # True: the error status cannot be saved either
        assert _act(client, sid, "retry", phase=1).status_code == 200
        disk.full = full
        job, _ = _run_job(executor, 1, [])
        disk.full = False
        assert job["status"] == "failed"
        detail = _detail(client, sid)
        assert detail["status"] == "ERROR_PHASE_1"
        assert "same model family" in detail["qa_rejection_reason"]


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


def test_failed_save_on_create_and_delete(client, executor, disk):
    body = {"theme": "S3", "business_context": "x", "prepared_by": "Pat"}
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


def test_field_dropped_since_does_not_block_an_old_audit(client, executor):
    sid = _audit(1)
    data = json.loads(Path(session_manager.SESSIONS_PATH).read_text())
    data[sid]["state_snapshot"]["evidence_log"] = {}  # stored before b0f9305
    session_manager._save(data)
    remove_flow(sid)
    assert _act(client, sid, "approve", gate_number=1).status_code == 200


def test_export_during_a_save_returns_200(client, executor, monkeypatch):
    sid, real, codes = _audit(1), repository.save_trail_anchor, []

    def save_anchor(*args):
        for _ in range(2):  # before and after the anchor moves
            r = client.get(f"/api/sessions/{sid}/export/racm.xlsx", headers=AUTH)
            codes.append(r.status_code)
            saved = real(*args)
        return saved

    monkeypatch.setattr(repository, "save_trail_anchor", save_anchor)
    assert _act(client, sid, "approve", gate_number=1).status_code == 200
    assert codes == [200, 200]
