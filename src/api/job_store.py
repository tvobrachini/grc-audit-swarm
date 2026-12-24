"""
In-memory store for active AuditFlow instances and per-session SSE event queues.
Intentionally simple: no persistence. A restart loses in-flight jobs; their audits are
moved to ERROR_PHASE_n at startup (sessions.recover_interrupted_sessions).
"""

import asyncio
import threading
from typing import Any

_main_loop: asyncio.AbstractEventLoop | None = None


def set_main_loop(loop: asyncio.AbstractEventLoop) -> None:
    global _main_loop
    _main_loop = loop


# session_id → AuditFlow instance
_flows: dict[str, Any] = {}
_flows_lock = threading.Lock()

# session_id → Queue of SSE event dicts
_event_queues: dict[str, asyncio.Queue] = {}
_queues_lock = threading.Lock()

# session_id → Lock serialising state-changing actions (approve / retry /
# override): check-transition-submit must be atomic per session so a double
# request cannot start two crews on one flow. A phase job takes it too, but only
# to save, never while a crew runs. Re-entrant: an executor may run jobs inline.
_session_locks: dict[str, threading.RLock] = {}
_session_locks_guard = threading.Lock()


def session_lock(session_id: str) -> threading.RLock:
    """Return the per-session action lock (created on first use)."""
    with _session_locks_guard:
        lock = _session_locks.get(session_id)
        if lock is None:
            lock = _session_locks[session_id] = threading.RLock()
        return lock


def discard_session_lock(session_id: str) -> None:
    """Forget the session's action lock (on delete), so the map cannot grow
    without bound. A thread already holding or waiting on the old lock keeps
    its reference; a later request gets a fresh lock and finds the session
    gone."""
    with _session_locks_guard:
        _session_locks.pop(session_id, None)


# job_id → {status: running|completed|failed, error: str|None}
_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def get_flow(session_id: str) -> Any | None:
    with _flows_lock:
        return _flows.get(session_id)


def set_flow(session_id: str, flow: Any) -> None:
    # Bind the flow to its session: evidence it registers is tagged with it
    # and its Gate 2 quote check only accepts evidence of this session.
    if hasattr(flow, "session_id"):
        flow.session_id = session_id
    with _flows_lock:
        _flows[session_id] = flow


def remove_flow(session_id: str) -> None:
    """Drop everything held in memory for a session (flow, event queue and
    action lock). Called by the session delete path."""
    with _flows_lock:
        _flows.pop(session_id, None)
    with _queues_lock:
        _event_queues.pop(session_id, None)
    discard_session_lock(session_id)


def peek_queue(session_id: str) -> asyncio.Queue | None:
    """Return the session's event queue if one exists, without creating it."""
    with _queues_lock:
        return _event_queues.get(session_id)


def get_queue(session_id: str) -> asyncio.Queue:
    # First, try to get the queue without holding the lock for long if we need to create it safely
    with _queues_lock:
        if session_id in _event_queues:
            return _event_queues[session_id]

    # Queue does not exist. We need to create it.
    # To prevent deadlocks, we must not hold the lock while waiting on the event loop.
    new_q = None
    if _main_loop and not _main_loop.is_closed():
        try:
            asyncio.get_running_loop()
            new_q = asyncio.Queue()
        except RuntimeError:
            future = asyncio.run_coroutine_threadsafe(_create_queue(), _main_loop)
            new_q = future.result()
    else:
        new_q = asyncio.Queue()

    # Now acquire the lock again to safely store it
    with _queues_lock:
        if session_id not in _event_queues:
            _event_queues[session_id] = new_q
        return _event_queues[session_id]


async def _create_queue() -> asyncio.Queue:
    return asyncio.Queue()


def push_event(session_id: str, event: dict) -> None:
    q = get_queue(session_id)
    if _main_loop and not _main_loop.is_closed():
        _main_loop.call_soon_threadsafe(q.put_nowait, event)
    else:
        q.put_nowait(event)


def set_job(job_id: str, status: str, error: str | None = None) -> None:
    with _jobs_lock:
        _jobs[job_id] = {"status": status, "error": error}


def get_job(job_id: str) -> dict | None:
    with _jobs_lock:
        return _jobs.get(job_id)
