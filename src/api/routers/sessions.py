import logging
import re
import traceback
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from functools import partial
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse

from api.auth import ReviewerIdentity, reviewer_identity
from api.executor import get_executor
from api.job_store import (
    get_flow,
    push_event,
    remove_flow,
    session_lock,
    set_flow,
    set_job,
)
from api.models import (
    DEFAULT_FRAMEWORKS,
    ApproveGateRequest,
    CreateSessionRequest,
    GenerationRunSummary,
    QAOverrideRequest,
    RecordDecisionRequest,
    RetryPhaseRequest,
    ReturnForReworkRequest,
    ReviewDecisionRecord,
    ReviewDecisionsResponse,
    SessionDetail,
    SessionSummary,
    TrailVerification,
    _needs_input,
    _phase_from_status,
    replace_surrogates,
)
from api.scope_document import (
    MAX_UPLOAD_BYTES,
    ScopeDocumentError,
    extract_scope_document,
    merge_business_context,
)
from swarm import aws_identity
from swarm.audit_flow import (
    AuditFlow,
    DecisionValidationError,
    InvalidTransitionError,
    MissingReviewDecisionsError,
    PhaseArtifactMissingError,
    ReviewBlockedError,
)
from swarm.client_evidence import client_evidence_allowed
from swarm.demo import demo_mode_enabled
from swarm.evidence import EvidenceAssuranceProtocol, redact_error_text
from swarm.masking import normalize_mask_terms
from swarm.plan_notes import plan_notes
from swarm.review_decisions import (
    DecisionContext,
    EffectiveView,
    decision_states,
    effective_view,
)
from swarm.review_policy import MAX_SELF_REVIEW_REASON, has_identity_content
from swarm.schema import (
    FinalReportSchema,
    ReviewDecision,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.session_manager import (
    TrailAnchorError,
    delete_session,
    get_session,
    get_trail_anchor,
    list_sessions,
    save_session,
)
from swarm.state.repository import FlowRepository
from swarm.tools.scope import normalize_aws_regions, normalize_selected_tools
from swarm.trail import (
    STATUS_ANCHOR_UNREADABLE,
    SYSTEM_IDENTITY_SOURCE,
    TAMPER_STATUSES,
    verify_trail,
)

logger = logging.getLogger(__name__)

router = APIRouter()
_repo = FlowRepository()


def _make_event_callback(session_id: str):
    """Returns a step_callback for the crew runtime that pushes agent_step events to SSE queue."""

    def callback(step_output) -> None:
        try:
            agent = getattr(step_output, "agent", "") or ""
            if hasattr(step_output, "output"):
                preview = str(step_output.output)[:300]
                push_event(
                    session_id,
                    {"type": "agent_step", "agent": agent, "preview": preview},
                )
            elif hasattr(step_output, "tool"):
                push_event(
                    session_id,
                    {
                        "type": "agent_log",
                        "agent": agent,
                        "raw": str(step_output)[:300],
                    },
                )
        except Exception:  # nosec B110 — event callback must never crash the crew thread
            pass

    return callback


def _get_or_load_flow(session_id: str) -> AuditFlow | None:
    """Return in-memory flow, or load and cache from disk on miss.

    409 if part of the stored audit cannot be read: the flow would lack it, and
    saving that flow would erase it.
    """
    flow = get_flow(session_id)
    if flow:
        return flow
    result = _repo.load(session_id)
    if result is None:
        return None
    if not result.is_clean:
        raise HTTPException(
            status_code=409,
            detail=(
                "This audit can only be viewed: its stored "
                f"{', '.join(result.skipped_fields)} cannot be read."
            ),
        )
    set_flow(session_id, result.flow)
    return result.flow


def _migrated_snapshot_artifact(schema: type, raw: Any) -> dict[str, Any] | None:
    """Pass a stored artifact through its schema, as FlowRepository.load does.

    Older snapshots hold previous-schema artifacts (e.g. a free-text
    ``severity``); validating maps them to the current fields. If an artifact
    no longer validates at all, it is returned unchanged rather than dropped,
    so the reviewer still sees what was stored.
    """
    if raw is None:
        return None
    try:
        return schema.model_validate(raw).model_dump()
    except Exception:
        logger.warning(
            "Stored %s did not validate; returning it as stored", schema.__name__
        )
        return raw


def _artifact_dict(artifact) -> dict[str, Any] | None:
    """Serialize a typed Pydantic artifact to dict for the API response."""
    if artifact is None:
        return None
    if hasattr(artifact, "model_dump"):
        return artifact.model_dump()
    return artifact  # already a dict (snapshot path)


def _self_review(data: dict[str, Any], flow: AuditFlow | None) -> tuple[bool, str]:
    """Self-review mode and its creation reason (ADR-015).

    Like ``_prepared_by``: from the live flow when there is one, else from the
    stored snapshot (including its chained ``audit_created`` entry). Older
    snapshots without the fields default to two-person mode.
    """
    if flow is not None:
        return flow.self_review_enabled(), flow.self_review_reason()
    snapshot = data.get("state_snapshot") or {}
    trail = snapshot.get("approval_trail") or []
    created = [e for e in trail if e.get("action") == "audit_created"]
    if created:
        first = created[0]
        if first.get("self_review") != "true":
            return False, ""
        return True, str(first.get("self_review_reason") or "")
    if trail:
        return False, ""
    if snapshot.get("self_review") is True:
        return True, str(snapshot.get("self_review_reason") or "")
    return False, ""


def _audit_period(data: dict[str, Any], flow: AuditFlow | None) -> str:
    """Audit period from the live flow or the stored snapshot ("" if not recorded).

    Prefers the first ``audit_created`` trail entry when it carries an
    ``audit_period`` key so tampering with ``state_snapshot.audit_period``
    cannot alter the sealed scope.
    """
    if flow is not None:
        return flow.audit_period()
    snapshot = data.get("state_snapshot") or {}
    trail = snapshot.get("approval_trail") or []
    created = [e for e in trail if e.get("action") == "audit_created"]
    if created and "audit_period" in created[0]:
        return str(created[0].get("audit_period") or "")
    return str(snapshot.get("audit_period") or "")


def _sealed_list(
    data: dict[str, Any], flow: AuditFlow | None, field_name: str
) -> list[str]:
    if flow is not None:
        return getattr(flow, field_name)()
    snapshot = data.get("state_snapshot") or {}
    trail = snapshot.get("approval_trail") or []
    created = [e for e in trail if e.get("action") == "audit_created"]
    if created:  # without the key: from before the scope existed, so none
        raw = str(created[0].get(field_name) or "")
        return [item for item in (x.strip() for x in raw.split(",")) if item]
    raw_list = snapshot.get(field_name)
    return list(raw_list) if isinstance(raw_list, list) else []


def _expected_account_fingerprint(data: dict[str, Any], flow: AuditFlow | None) -> str:
    """Expected AWS account fingerprint from the live flow or snapshot.

    Prefers the first ``audit_created`` trail entry when it carries
    ``expected_account_fingerprint``.
    """
    if flow is not None:
        return flow.expected_account_fingerprint()
    snapshot = data.get("state_snapshot") or {}
    trail = snapshot.get("approval_trail") or []
    created = [e for e in trail if e.get("action") == "audit_created"]
    if created and "expected_account_fingerprint" in created[0]:
        return str(created[0].get("expected_account_fingerprint") or "")
    return str(snapshot.get("expected_account_fingerprint") or "")


def _aws_account_fingerprint(data: dict[str, Any], flow: AuditFlow | None) -> str:
    """Observed AWS account fingerprint, from the trail and never from the
    editable ``aws_account_fingerprint`` beside it."""
    if flow is not None:
        return aws_identity.observed_account_fingerprint(flow.state.approval_trail)
    snapshot = data.get("state_snapshot") or {}
    return aws_identity.observed_account_fingerprint(
        snapshot.get("approval_trail") or []
    )


def _build_summary(session_id: str, data: dict[str, Any]) -> SessionSummary:
    flow = get_flow(session_id)
    status = flow.state.status if flow else data.get("status", "WAITING_FOR_SCOPE")
    self_review, self_review_reason = _self_review(data, flow)
    return SessionSummary(
        session_id=session_id,
        name=data.get("name", session_id),
        status=status,
        phase=_phase_from_status(status),
        needs_input=_needs_input(status),
        created_at=data.get("created_at", ""),
        audit_period=_audit_period(data, flow),
        prepared_by=_prepared_by(data, flow),
        self_review=self_review,
        self_review_reason=self_review_reason,
        expected_account_fingerprint=_expected_account_fingerprint(data, flow),
        aws_account_fingerprint=_aws_account_fingerprint(data, flow),
    )


def _prepared_by(data: dict[str, Any], flow: AuditFlow | None) -> str:
    """Preparer from the flow, the snapshot, or the session metadata ("" if legacy)."""
    if flow is not None and flow.state.prepared_by:
        return flow.state.prepared_by
    snapshot = data.get("state_snapshot") or {}
    return str(snapshot.get("prepared_by") or data.get("prepared_by") or "")


def _verification(
    session_id: str, verify: Callable[..., dict[str, Any]]
) -> TrailVerification:
    """``verify`` against the session's anchor, to show it. An unreadable anchor
    does not hide the audit, but its trail is then never ``ok``."""
    try:
        return TrailVerification(**verify(anchor=get_trail_anchor(session_id)))
    except TrailAnchorError as exc:
        result = verify(anchor=None)
        if result["status"] not in TAMPER_STATUSES:
            result |= {
                "ok": False,
                "status": STATUS_ANCHOR_UNREADABLE,
                "detail": str(exc),
            }
        return TrailVerification(**result)


def _snapshot_verification(session_id: str, data: dict[str, Any]) -> TrailVerification:
    snapshot = data.get("state_snapshot") or {}
    return _verification(
        session_id,
        partial(
            verify_trail,
            snapshot.get("approval_trail") or [],
            artifacts={
                f: snapshot.get(f)
                for f in ("racm_plan", "working_papers", "final_report")
            },
            decisions=snapshot.get("review_decisions") or [],
            status=snapshot.get("status") or data.get("status"),
        ),
    )


def _decision_records(
    decisions: list[ReviewDecision], states: dict[str, str]
) -> list[ReviewDecisionRecord]:
    return [
        ReviewDecisionRecord(
            **d.model_dump(mode="json"), state=states.get(d.decision_id, "active")
        )
        for d in decisions
    ]


def _flow_review(
    flow: AuditFlow,
) -> tuple[list[ReviewDecisionRecord], EffectiveView | None]:
    return (
        _decision_records(flow.state.review_decisions, flow.decision_states()),
        flow.effective_view(),
    )


def _typed(schema: type, raw: Any) -> Any:
    if raw is None:
        return None
    try:
        return schema.model_validate(raw)
    except Exception:
        return None


def _snapshot_review(
    snapshot: dict[str, Any],
) -> tuple[list[ReviewDecisionRecord], EffectiveView | None, bool]:
    """Decisions and effective view from a persisted snapshot.

    Tolerant of a snapshot from before decisions existed (no decisions, an
    effective view of the drafts). A decision that no longer validates is
    skipped rather than 500ing the session detail.
    """
    decisions: list[ReviewDecision] = []
    for raw in snapshot.get("review_decisions") or []:
        try:
            decisions.append(ReviewDecision.model_validate(raw))
        except Exception:
            logger.warning("Skipping unparseable review decision: %r", raw)
    required = bool(snapshot.get("review_decisions_required")) or any(
        e.get("action") == "audit_created"
        and e.get("review_decisions_required") == "true"
        for e in snapshot.get("approval_trail") or []
    )
    ctx = DecisionContext(
        racm=_typed(RiskControlMatrixSchema, snapshot.get("racm_plan")),
        papers=_typed(WorkingPaperSchema, snapshot.get("working_papers")),
        report=_typed(FinalReportSchema, snapshot.get("final_report")),
    )
    try:
        states = dict(decision_states(ctx, decisions))
        view: EffectiveView | None = effective_view(
            ctx, decisions, decisions_required=required
        )
    except Exception:
        logger.exception("Effective view could not be built from the snapshot")
        states, view = {}, None
    return _decision_records(decisions, states), view, required


def _snapshot_generation_runs(snapshot: dict[str, Any]) -> list[GenerationRunSummary]:
    """Generation-run rows from a persisted snapshot, tolerant of an older
    snapshot with no such field (empty list) or a row missing a field added
    since (validated defensively; a row that still fails to validate is
    skipped rather than 500ing the whole session detail)."""
    runs: list[GenerationRunSummary] = []
    for raw in snapshot.get("generation_runs") or []:
        try:
            runs.append(GenerationRunSummary(**raw))
        except Exception:
            logger.warning("Skipping unparseable generation_runs entry: %r", raw)
    return runs


def _build_detail(session_id: str, data: dict[str, Any]) -> SessionDetail:
    flow = get_flow(session_id)
    if flow:
        s = flow.state
        status = s.status
        records, view = _flow_review(flow)
        self_review, self_review_reason = _self_review(data, flow)
        return SessionDetail(
            session_id=session_id,
            name=data.get("name", session_id),
            status=status,
            phase=_phase_from_status(status),
            needs_input=_needs_input(status),
            created_at=data.get("created_at", ""),
            theme=s.theme,
            business_context=s.business_context,
            audit_period=_audit_period(data, flow),
            frameworks=s.frameworks,
            current_human_dossier=s.current_human_dossier,
            racm_plan=_artifact_dict(s.racm_plan),
            plan_notes=plan_notes(s.racm_plan, s.listed_risks),
            working_papers=_artifact_dict(s.working_papers),
            final_report=_artifact_dict(s.final_report),
            approval_trail=s.approval_trail,
            qa_rejection_reason=s.qa_rejection_reason,
            prepared_by=_prepared_by(data, flow),
            self_review=self_review,
            self_review_reason=self_review_reason,
            trail_verification=_verification(session_id, flow.verify_trail),
            generation_runs=[
                GenerationRunSummary(**r.model_dump()) for r in s.generation_runs
            ],
            review_decisions=records,
            effective=view,
            review_decisions_required=flow.review_decisions_required(),
            scope_no_client_data_confirmed=s.scope_no_client_data_confirmed,
            mask_terms=list(s.mask_terms),
            expected_account_fingerprint=_expected_account_fingerprint(data, flow),
            aws_account_fingerprint=_aws_account_fingerprint(data, flow),
            selected_tools=_sealed_list(data, flow, "selected_tools"),
            aws_regions=_sealed_list(data, flow, "aws_regions"),
        )
    # flow not in memory — return stored snapshot
    snapshot = data.get("state_snapshot", {})
    status = snapshot.get("status", "WAITING_FOR_SCOPE")
    records, view, required = _snapshot_review(snapshot)
    self_review, self_review_reason = _self_review(data, None)
    return SessionDetail(
        session_id=session_id,
        name=data.get("name", session_id),
        status=status,
        phase=_phase_from_status(status),
        needs_input=_needs_input(status),
        created_at=data.get("created_at", ""),
        theme=snapshot.get("theme", ""),
        business_context=snapshot.get("business_context", ""),
        audit_period=_audit_period(data, None),
        frameworks=snapshot.get("frameworks", []),
        current_human_dossier=snapshot.get("current_human_dossier", ""),
        racm_plan=_migrated_snapshot_artifact(
            RiskControlMatrixSchema, snapshot.get("racm_plan")
        ),
        plan_notes=plan_notes(
            _typed(RiskControlMatrixSchema, snapshot.get("racm_plan")),
            snapshot.get("listed_risks"),
        ),
        working_papers=_migrated_snapshot_artifact(
            WorkingPaperSchema, snapshot.get("working_papers")
        ),
        final_report=_migrated_snapshot_artifact(
            FinalReportSchema, snapshot.get("final_report")
        ),
        approval_trail=snapshot.get("approval_trail", []),
        qa_rejection_reason=snapshot.get("qa_rejection_reason"),
        prepared_by=_prepared_by(data, None),
        self_review=self_review,
        self_review_reason=self_review_reason,
        trail_verification=_snapshot_verification(session_id, data),
        generation_runs=_snapshot_generation_runs(snapshot),
        review_decisions=records,
        effective=view,
        review_decisions_required=required,
        scope_no_client_data_confirmed=bool(
            snapshot.get("scope_no_client_data_confirmed", False)
        ),
        mask_terms=list(snapshot.get("mask_terms") or []),
        expected_account_fingerprint=_expected_account_fingerprint(data, None),
        aws_account_fingerprint=_aws_account_fingerprint(data, None),
        selected_tools=_sealed_list(data, None, "selected_tools"),
        aws_regions=_sealed_list(data, None, "aws_regions"),
    )


_UNIX_PATH_RE = re.compile(r"(?<![:\w])/(?:[\w.-]+/)+[\w.-]*")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\s'\"]+")
_MAX_ERROR_REASON_LEN = 200

_PHASE_SPEC: dict[int, tuple[str, str, str]] = {
    1: ("RUNNING_PHASE_1", "generate_planning", "racm_plan"),
    2: ("RUNNING_PHASE_2", "generate_fieldwork", "working_papers"),
    3: ("RUNNING_PHASE_3", "generate_reporting", "final_report"),
}


def _safe_error_reason(exc: Exception) -> str:
    """Concise, sanitized error message safe for SSE events and job status."""
    text = redact_error_text(str(exc))
    text = _UNIX_PATH_RE.sub("<path>", text)
    text = _WIN_PATH_RE.sub("<path>", text)
    text = " ".join(text.split())
    if len(text) > _MAX_ERROR_REASON_LEN:
        text = text[: _MAX_ERROR_REASON_LEN - 3].rstrip() + "..."
    name = type(exc).__name__
    return f"{name}: {text}" if text else name


def _run_phase(session_id: str, job_id: str, phase: int) -> None:
    flow = _get_or_load_flow(session_id)
    if not flow:
        set_job(job_id, "failed", "flow not found")
        return
    running_status, method_name, artifact = _PHASE_SPEC[phase]
    started = flow.state.status == running_status
    entries = _reviewer_entries(flow)
    try:
        push_event(session_id, {"type": "status", "status": running_status})
        flow.save_running = lambda: _save_running(session_id, flow)
        getattr(flow, method_name)(event_callback=_make_event_callback(session_id))
        with session_lock(session_id):
            saved = _repo.save(session_id, flow)
    except Exception as exc:
        logger.error(
            "Phase %d failed for session %s\n%s",
            phase,
            session_id,
            redact_error_text(traceback.format_exc()),
        )
        reason = _safe_error_reason(exc)
        try:
            if started:
                _stop_phase(session_id, flow, phase, reason, entries)
        except Exception:
            logger.error(
                "Error status of session %s not saved\n%s",
                session_id,
                redact_error_text(traceback.format_exc()),
            )
        set_job(job_id, "failed", reason)
        push_event(session_id, {"type": "error", "reason": reason})
        return
    if not saved:
        if get_flow(session_id) is None:  # deleted while the phase ran
            set_job(job_id, "failed", "the audit was deleted")
            remove_flow(session_id)  # the event queue and lock this job made
            return
        # Memory has the only copy of the result. The next action saves it.
        reason = "The result is not saved: the audit is not in the sessions file."
        logger.error("Session %s: %s", session_id, reason)
        set_job(job_id, "failed", reason)
        push_event(session_id, {"type": "error", "reason": reason})
        return
    set_job(job_id, "completed")
    push_event(session_id, {"type": "status", "status": flow.state.status})
    push_event(
        session_id,
        {"type": "complete", "status": flow.state.status, "artifact": artifact},
    )


def _save_running(session_id: str, flow: AuditFlow) -> None:
    """Save an audit whose phase is still running, or raise."""
    with session_lock(session_id):
        if not _repo.save(session_id, flow):
            raise LookupError("the audit is no longer stored")


def _reviewer_entries(flow: AuditFlow) -> int:
    """Trail entries not written by the phase job itself."""
    return sum(
        e.get("identity_source") != SYSTEM_IDENTITY_SOURCE
        for e in flow.state.approval_trail
    )


def _stop_phase(
    session_id: str, flow: AuditFlow, phase: int, reason: str, entries: int
) -> None:
    """Move a phase whose job failed to ERROR_PHASE_n and save it.

    ``entries`` is ``_reviewer_entries`` when the job started. More of them means
    a reviewer already acted on the result, which saved it: nothing to stop.
    """
    with session_lock(session_id):
        if _reviewer_entries(flow) != entries:
            return
        if flow.state.status != f"ERROR_PHASE_{phase}":
            # The run may have finished; unsaved, it counts as still running.
            running = {"status": _PHASE_SPEC[phase][0]}
            flow.restore(flow.state.model_copy(update=running))
            flow.fail_phase(phase, reason)
        _repo.save(session_id, flow)


def recover_interrupted_sessions() -> None:
    """At startup no phase job exists, so an audit stored as running was
    interrupted: move it to ERROR_PHASE_n, from where it can be retried."""
    phases = {spec[0]: phase for phase, spec in _PHASE_SPEC.items()}
    try:
        stored = list_sessions()
    except Exception:
        logger.exception("Stored sessions could not be read; none recovered")
        return
    for session_id, data in stored.items():
        try:
            phase = phases.get((data.get("state_snapshot") or {}).get("status"))
            if phase is None or get_flow(session_id) is not None:
                continue
            flow = _get_or_load_flow(session_id)
            if flow:
                flow.fail_phase(phase, "The API stopped while it was running.")
                _repo.save(session_id, flow)
        except Exception:
            logger.exception("Session %s could not be recovered", session_id)


def _not_saved() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail="The change could not be saved. Try again.",
    )


@contextmanager
def _action(session_id: str) -> Iterator[AuditFlow]:
    """The flow, locked for one human action, which is undone if anything raises.

    409 if the trail does not verify: every action adds to it, and an entry on a
    broken chain (for example under another key) would break it for good. 503
    (``TrailAnchorError``) if its anchor cannot be read.

    Submit a phase only after this block: by then the action is saved, so an
    error must not undo it, and the job takes the lock itself.
    """
    with session_lock(session_id):
        flow = _require_flow(session_id)
        status = flow.state.status
        if status.startswith("RUNNING_PHASE"):  # the crew is writing to the state
            raise HTTPException(
                status_code=409,
                detail=f"Cannot change the audit while a phase runs (status={status})",
            )
        if problem := flow.trail_problem():
            raise HTTPException(
                status_code=409, detail=f"Nothing was changed. {problem}"
            )
        before = flow.state.model_copy(deep=True)
        try:
            yield flow
        except Exception:
            flow.restore(before)
            raise


def _save_action(session_id: str, flow: AuditFlow) -> None:
    """Save a human action, or fail with 503."""
    try:
        if not _repo.save(session_id, flow):
            raise LookupError("the session is no longer stored")
    except Exception as exc:
        logger.exception("Session %s could not be saved", session_id)
        raise _not_saved() from exc


def _run_phase_1(session_id: str, job_id: str) -> None:
    _run_phase(session_id, job_id, 1)


def _run_phase_2(session_id: str, job_id: str) -> None:
    _run_phase(session_id, job_id, 2)


def _run_phase_3(session_id: str, job_id: str) -> None:
    _run_phase(session_id, job_id, 3)


def _scope_confirmation_required() -> bool:
    try:
        is_demo = demo_mode_enabled()
    except Exception:
        is_demo = False
    return not is_demo and not client_evidence_allowed()


@router.post("", response_model=SessionSummary, status_code=201)
def create_session(
    req: CreateSessionRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    prepared_by, source = who.resolve(req.prepared_by, "prepared_by")
    return _create_and_launch(
        req.theme,
        req.business_context,
        req.frameworks,
        req.name,
        prepared_by,
        source,
        audit_period=req.audit_period,
        self_review=req.self_review,
        self_review_reason=req.self_review_reason,
        scope_no_client_data_confirmed=req.scope_no_client_data_confirmed,
        mask_terms=req.mask_terms,
        expected_account_id=req.expected_account_id,
        expected_account_fingerprint=req.expected_account_fingerprint,
        selected_tools=req.selected_tools,
        aws_regions=req.aws_regions,
    )


@router.post("/with-document", response_model=SessionSummary, status_code=201)
def create_session_with_document(
    theme: str = Form(..., min_length=1),
    business_context: str = Form(""),
    audit_period: str = Form("", max_length=200),
    frameworks: list[str] = Form(default_factory=lambda: list(DEFAULT_FRAMEWORKS)),
    name: str | None = Form(None),
    prepared_by: str = Form("", max_length=200),
    self_review: bool = Form(False),
    self_review_reason: str = Form("", max_length=MAX_SELF_REVIEW_REASON),
    scope_no_client_data_confirmed: bool = Form(False),
    mask_terms: list[str] = Form(default_factory=list),
    expected_account_id: str = Form("", max_length=64),
    expected_account_fingerprint: str = Form("", max_length=64),
    selected_tools: list[str] = Form(default_factory=list),
    aws_regions: list[str] = Form(default_factory=list),
    document: UploadFile = File(...),
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    """Create an audit with a scope document (PDF, .txt or .md, ≤ 5 MB).

    The extracted text is appended to the business context inside delimiters
    that label it as untrusted, user-supplied document content.
    """
    prepared_by, source = who.resolve(prepared_by, "prepared_by")
    if not prepared_by.strip():
        raise HTTPException(status_code=422, detail="prepared_by must not be blank")
    if not has_identity_content(prepared_by):
        raise HTTPException(
            status_code=422,
            detail="prepared_by must contain a letter or digit",
        )
    if _scope_confirmation_required() and not scope_no_client_data_confirmed:
        raise HTTPException(
            status_code=422,
            detail=(
                "Confirm scope_no_client_data_confirmed=true before creating an "
                "audit when DEMO_MODE and ALLOW_CLIENT_EVIDENCE_TO_LLM are off: "
                "scope text and uploaded documents are sent to the Planning model."
            ),
        )
    try:
        normalized_terms = normalize_mask_terms(replace_surrogates(mask_terms))
        normalized_tools = normalize_selected_tools(replace_surrogates(selected_tools))
        normalized_regions = normalize_aws_regions(replace_surrogates(aws_regions))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    data = document.file.read(MAX_UPLOAD_BYTES + 1)
    try:
        doc = extract_scope_document(document.filename, data)
    except ScopeDocumentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _create_and_launch(
        theme,
        merge_business_context(business_context, doc),
        [f for f in frameworks if f.strip()],
        name or None,
        prepared_by,
        source,
        audit_period=audit_period,
        self_review=self_review,
        self_review_reason=self_review_reason,
        scope_no_client_data_confirmed=scope_no_client_data_confirmed,
        mask_terms=normalized_terms,
        expected_account_id=expected_account_id,
        expected_account_fingerprint=expected_account_fingerprint,
        selected_tools=normalized_tools,
        aws_regions=normalized_regions,
    )


def _create_and_launch(
    theme: str,
    business_context: str,
    frameworks: list[str],
    name: str | None,
    prepared_by: str,
    identity_source: str = "declared",
    audit_period: str = "",
    self_review: bool = False,
    self_review_reason: str = "",
    scope_no_client_data_confirmed: bool = False,
    mask_terms: list[str] | None = None,
    expected_account_id: str = "",
    expected_account_fingerprint: str = "",
    selected_tools: list[str] | None = None,
    aws_regions: list[str] | None = None,
) -> SessionSummary:
    if _scope_confirmation_required() and not scope_no_client_data_confirmed:
        raise HTTPException(
            status_code=422,
            detail=(
                "Confirm scope_no_client_data_confirmed=true before creating an "
                "audit when DEMO_MODE and ALLOW_CLIENT_EVIDENCE_TO_LLM are off: "
                "scope text and uploaded documents are sent to the Planning model."
            ),
        )
    session_id = str(uuid.uuid4())
    (
        theme,
        business_context,
        audit_period,
        frameworks,
        name,
        prepared_by,
        self_review_reason,
    ) = map(
        replace_surrogates,
        (
            theme,
            business_context,
            audit_period,
            frameworks,
            name,
            prepared_by,
            self_review_reason,
        ),
    )
    audit_period = audit_period.strip()
    try:
        normalized_terms = normalize_mask_terms(replace_surrogates(mask_terms or []))
        normalized_tools = normalize_selected_tools(
            replace_surrogates(selected_tools or [])
        )
        normalized_regions = normalize_aws_regions(
            replace_surrogates(aws_regions or [])
        )
        resolved_account_fp = aws_identity.resolve_expected_account_fingerprint(
            expected_account_id=replace_surrogates(expected_account_id),
            expected_account_fingerprint=replace_surrogates(
                expected_account_fingerprint
            ),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    name = name or f"{theme[:40]} audit"
    created_at = datetime.now(UTC).replace(tzinfo=None).isoformat(timespec="seconds")

    flow = AuditFlow()
    flow.state.theme = theme
    flow.state.business_context = business_context
    flow.state.audit_period = audit_period
    flow.state.frameworks = frameworks
    try:
        # Audits created through the API require reviewer decisions at
        # Gates 2 and 3 (ADR-011).
        flow.record_preparer(
            prepared_by,
            require_review_decisions=True,
            identity_source=identity_source,
            self_review=self_review,
            self_review_reason=self_review_reason,
            audit_period=audit_period,
            scope_no_client_data_confirmed=scope_no_client_data_confirmed,
            mask_terms=normalized_terms,
            expected_account_fingerprint=resolved_account_fp,
            selected_tools=normalized_tools,
            aws_regions=normalized_regions,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    get_trail_anchor(session_id)  # raises, before anything is stored, if unreadable
    # Stamp RUNNING_PHASE_1 synchronously so polls see correct state immediately
    flow.begin_phase_1()
    set_flow(session_id, flow)

    try:
        save_session(
            thread_id=session_id,
            name=name,
            scope_text=business_context,
            status=flow.state.status,
            created_at=created_at,
            prepared_by=flow.state.prepared_by,
            state_snapshot=flow.state.model_dump(mode="json"),
        )
        # Anchor the trail's first entry right away.
        if not _repo.save(session_id, flow):
            raise LookupError("the session is no longer stored")
    except Exception as exc:
        logger.exception("New session %s could not be saved", session_id)
        remove_flow(session_id)
        with suppress(Exception):
            delete_session(session_id)
        raise _not_saved() from exc

    job_id = str(uuid.uuid4())
    set_job(job_id, "running")
    get_executor().submit(session_id, _run_phase_1, session_id, job_id)

    return SessionSummary(
        session_id=session_id,
        name=name,
        status="RUNNING_PHASE_1",
        phase=1,
        needs_input=False,
        created_at=created_at,
        audit_period=flow.audit_period(),
        prepared_by=flow.state.prepared_by,
        self_review=flow.self_review_enabled(),
        self_review_reason=flow.self_review_reason(),
        expected_account_fingerprint=flow.expected_account_fingerprint(),
        aws_account_fingerprint=_aws_account_fingerprint({}, flow),
    )


@router.get("", response_model=list[SessionSummary])
def list_all_sessions() -> list[SessionSummary]:
    summaries = []
    for sid, data in list_sessions().items():
        try:
            summary = _build_summary(sid, data)
            summary.model_dump_json()  # text that is not UTF-8 fails here, alone
            summaries.append(summary)
        except Exception:
            logger.exception("Stored session %s is malformed; not listed", sid)
    return summaries


@router.get("/{session_id}", response_model=SessionDetail)
def get_session_detail(session_id: str) -> SessionDetail:
    data = get_session(session_id)
    if not data:
        raise HTTPException(status_code=404, detail="Session not found")
    return _build_detail(session_id, data)


def _has_sign_off(session_id: str, data: dict[str, Any]) -> bool:
    """True once any gate was approved or the audit completed.

    Checks the in-memory flow and the persisted snapshot, by trail and by
    status (every status past Planning implies Gate 1 was approved).
    """
    states: list[tuple[str, list[dict[str, str]]]] = []
    flow = get_flow(session_id)
    if flow is not None:
        states.append((flow.state.status, flow.state.approval_trail))
    snapshot = data.get("state_snapshot") or {}
    states.append(
        (
            str(snapshot.get("status") or data.get("status") or ""),
            snapshot.get("approval_trail") or [],
        )
    )
    for status, trail in states:
        if status == "COMPLETED" or _phase_from_status(status) >= 2:
            return True
        if any(e.get("action") == "gate_approval" for e in trail):
            return True
    return False


@router.delete("/{session_id}", status_code=204)
def remove_session(
    session_id: str,
    deleted_by: str = Query("", max_length=200),
    delete_evidence: bool = Query(True),
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> None:
    """Delete an unapproved draft audit.

    409 once any gate has been approved or the audit completed: signed-off
    work and its approval trail are retained. Who deletes it is required
    (the ``deleted_by`` query parameter, or the authenticated reviewer when
    reviewer tokens are configured; 422 when blank or without a letter or
    digit) and logged. By default (``delete_evidence=true``), vault records
    explicitly bound to this draft are deleted as well.
    """
    deleted_by, identity_source = who.resolve(deleted_by, "deleted_by")
    deleted_by = " ".join(deleted_by.split())
    if not deleted_by:
        raise HTTPException(
            status_code=422,
            detail="deleted_by must not be blank: say who is deleting this audit.",
        )
    if not has_identity_content(deleted_by):
        raise HTTPException(
            status_code=422,
            detail="deleted_by must contain a letter or digit: say who is deleting this audit.",
        )
    # Serialise with approve/retry/override so an action racing a delete
    # cannot re-cache the flow after it was removed.
    deleted_evidence_count = 0
    failed_evidence: list[dict[str, str]] = []
    evidence_cleanup_error = False
    with session_lock(session_id):
        data = get_session(session_id)
        if data and _has_sign_off(session_id, data):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot delete this audit: a gate has been approved or the "
                    "audit is completed, so its work and approval trail are kept."
                ),
            )
        try:
            delete_session(session_id)
        except Exception as exc:
            logger.exception("Session %s could not be deleted", session_id)
            raise _not_saved() from exc
        try:
            if data is not None and delete_evidence:
                try:
                    deleted_evidence_count = len(
                        EvidenceAssuranceProtocol.delete_session_records(
                            session_id, failed=failed_evidence
                        )
                    )
                except Exception:
                    evidence_cleanup_error = True
                    logger.exception(
                        "Could not delete bound vault records for draft audit %s",
                        session_id,
                    )
        finally:
            remove_flow(session_id)
    logger.info(
        "Draft audit %s deleted by %r (%s); deleted %d bound vault record(s)%s%s",
        session_id,
        deleted_by,
        identity_source,
        deleted_evidence_count,
        "" if delete_evidence else " (delete_evidence=false)",
        f"; failed {len(failed_evidence)}" if failed_evidence else "",
    )
    if evidence_cleanup_error:
        raise HTTPException(
            status_code=500,
            detail=(
                "Session deleted, but failed to delete bound vault records; "
                "check logs and run offline cleanup."
            ),
        )
    if failed_evidence:
        raise HTTPException(
            status_code=500,
            detail=(
                f"Session deleted, but failed to delete {len(failed_evidence)} "
                "bound vault record(s); check logs and run offline cleanup."
            ),
        )


_PHASE_RUNNERS = {1: _run_phase_1, 2: _run_phase_2, 3: _run_phase_3}


def _require_session(session_id: str) -> dict[str, Any]:
    data = get_session(session_id)
    if not data:
        raise HTTPException(status_code=404, detail="Session not found")
    return data


def _require_flow(session_id: str) -> AuditFlow:
    flow = _get_or_load_flow(session_id)
    if not flow:
        raise HTTPException(status_code=404, detail="flow not found")
    return flow


def _conflict(action: str, flow: AuditFlow, exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail=f"Cannot {action} (status={flow.state.status}): {exc}",
    )


def _submit_phase(session_id: str, phase: int) -> str:
    job_id = str(uuid.uuid4())
    set_job(job_id, "running")
    get_executor().submit(session_id, _PHASE_RUNNERS[phase], session_id, job_id)
    return job_id


def _summary(
    session_id: str, data: dict[str, Any], status: str, needs_input: bool = False
) -> SessionSummary:
    flow = get_flow(session_id)
    self_review, self_review_reason = _self_review(data, flow)
    return SessionSummary(
        session_id=session_id,
        name=data.get("name", session_id),
        status=status,
        phase=_phase_from_status(status),
        needs_input=needs_input,
        created_at=data.get("created_at", ""),
        audit_period=_audit_period(data, flow),
        prepared_by=_prepared_by(data, flow),
        self_review=self_review,
        self_review_reason=self_review_reason,
        expected_account_fingerprint=_expected_account_fingerprint(data, flow),
        aws_account_fingerprint=_aws_account_fingerprint(data, flow),
    )


def _blocked(action: str, exc: Exception) -> HTTPException:
    return HTTPException(status_code=409, detail=f"Cannot {action}: {exc}")


@router.patch("/{session_id}/approve", response_model=SessionSummary)
def approve_gate(
    session_id: str,
    req: ApproveGateRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    """Approve human gate 1, 2 or 3.

    Gates 1/2 start the next phase crew; gate 3 completes the audit. Returns
    409 when the session is not waiting at that gate (e.g. a double click),
    in which case no crew is started.
    """
    if req.gate_number not in (1, 2, 3):
        raise HTTPException(status_code=400, detail="gate_number must be 1, 2, or 3")
    human_id, source = who.resolve(req.human_id, "human_id")
    data = _require_session(session_id)

    # check-transition-save is atomic per session: a concurrent duplicate
    # request blocks here, then sees the new status and gets a 409.
    with _action(session_id) as flow:
        approve = {
            1: flow.begin_phase_2,
            2: flow.begin_phase_3,
            3: flow.finalize_audit,
        }[req.gate_number]
        try:
            approve(human_id, identity_source=source)
        except InvalidTransitionError as exc:
            raise _conflict(f"approve gate {req.gate_number}", flow, exc) from exc
        except MissingReviewDecisionsError as exc:
            # detail stays a string for existing clients; the structured
            # list is alongside it. Both are built from the missing list,
            # not from the exception text.
            missing = [
                {
                    k: m.get(k)
                    for k in (
                        "gate",
                        "subject_type",
                        "subject_id",
                        "required",
                        "reason",
                    )
                }
                for m in exc.missing
            ]
            listed = "; ".join(
                f"{m['subject_type']} {m['subject_id']}: "
                f"{' or '.join(m['required'] or [])}"
                + (f" ({m['reason']})" if m["subject_type"] == "engagement" else "")
                for m in missing
            )
            return JSONResponse(  # type: ignore[return-value]
                status_code=409,
                content={
                    "detail": (
                        f"Cannot approve gate {req.gate_number}: reviewer "
                        f"decisions needed first: {listed}."
                    ),
                    "missing_decisions": missing,
                },
            )
        except (ReviewBlockedError, PhaseArtifactMissingError) as exc:
            raise _blocked(f"approve gate {req.gate_number}", exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        # Persist the sign-off before any crew runs.
        _save_action(session_id, flow)

    if req.gate_number == 3:
        next_status = flow.state.status
    else:
        _submit_phase(session_id, req.gate_number + 1)
        next_status = f"RUNNING_PHASE_{req.gate_number + 1}"
    return _summary(session_id, data, next_status)


@router.post("/{session_id}/retry", response_model=SessionSummary)
def retry_phase(
    session_id: str,
    req: RetryPhaseRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    """Re-run a phase that ended QA_REJECTED_PHASE_n or ERROR_PHASE_n.

    The retry is stamped in the approval trail. 409 if the phase is not in a
    retryable state.
    """
    human_id, source = who.resolve(req.human_id, "human_id")
    data = _require_session(session_id)
    with _action(session_id) as flow:
        try:
            flow.retry_phase(req.phase, human_id, identity_source=source)
        except InvalidTransitionError as exc:
            raise _conflict(f"retry phase {req.phase}", flow, exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _save_action(session_id, flow)

    _submit_phase(session_id, req.phase)
    next_status = flow.state.status
    return _summary(session_id, data, next_status)


@router.post("/{session_id}/qa-override", response_model=SessionSummary)
def override_qa_rejection(
    session_id: str,
    req: QAOverrideRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    """Supervisor override: accept a QA-rejected artifact with a justification.

    Moves QA_REJECTED_PHASE_n → WAITING_HUMAN_GATE_n (the normal gate approval
    still follows) and records approver + reason in the approval trail.
    409 if the phase is not QA-rejected or produced no artifact.
    """
    human_id, source = who.resolve(req.human_id, "human_id")
    data = _require_session(session_id)
    with _action(session_id) as flow:
        try:
            flow.override_qa_rejection(
                req.phase, human_id, req.reason, identity_source=source
            )
        except (InvalidTransitionError, PhaseArtifactMissingError) as exc:
            raise _conflict(
                f"override QA rejection for phase {req.phase}", flow, exc
            ) from exc
        except ReviewBlockedError as exc:
            raise _blocked(f"override QA rejection for phase {req.phase}", exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _save_action(session_id, flow)
        next_status = flow.state.status

    return _summary(session_id, data, next_status, needs_input=True)


@router.post("/{session_id}/return", response_model=SessionSummary)
def return_for_rework(
    session_id: str,
    req: ReturnForReworkRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> SessionSummary:
    """Reviewer returns a phase waiting at its gate for rework.

    WAITING_HUMAN_GATE_n → RUNNING_PHASE_n: the phase crew re-runs with the
    review notes as feedback, and the return (reviewer, notes) is recorded in
    the approval trail. ``phase`` 2 with ``gate`` 3 sends the audit back from
    Gate 3 to Fieldwork: the report draft is dropped and Gate 2 must be
    approved again. 409 if the session is not waiting at the gate named (by
    default the phase's own) or the reviewer is the preparer; 422 for blank
    notes or a phase that cannot be returned from that gate.
    """
    human_id, source = who.resolve(req.human_id, "human_id")
    data = _require_session(session_id)
    with _action(session_id) as flow:
        try:
            flow.return_for_rework(
                req.phase,
                human_id,
                req.notes,
                identity_source=source,
                gate=req.gate,
            )
        except InvalidTransitionError as exc:
            raise _conflict(f"return phase {req.phase}", flow, exc) from exc
        except ReviewBlockedError as exc:
            raise _blocked(f"return phase {req.phase}", exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _save_action(session_id, flow)

    _submit_phase(session_id, req.phase)
    next_status = flow.state.status
    return _summary(session_id, data, next_status)


@router.post(
    "/{session_id}/decisions", response_model=ReviewDecisionRecord, status_code=201
)
def record_decision(
    session_id: str,
    req: RecordDecisionRequest,
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> ReviewDecisionRecord:
    """Append one reviewer decision (append-only; see DECISIONS.md, ADR-011).

    The AI drafts are not changed: the decision is added to the session's
    ``review_decisions`` and stamped in the approval trail, and the effective
    view (``GET /sessions/{id}`` → ``effective``) renders it.

    409: the decision cannot be recorded in the current status, the
    preparer may not record this type, a conclusion change needs rework, or
    the subject already has an active decision (correct it with
    ``supersedes``) / the superseded decision is not the active one.
    422: unknown decision type or subject, invalid values, a required
    rationale is missing.
    """
    decided_by, source = who.resolve(req.decided_by, "decided_by")
    _require_session(session_id)
    with _action(session_id) as flow:
        try:
            decision = flow.record_decision(
                decision_type=req.decision_type,
                subject_id=req.subject_id,
                subject_type=req.subject_type,
                values=req.values,
                rationale=req.rationale,
                decided_by=decided_by,
                supersedes=req.supersedes,
                identity_source=source,
            )
        except DecisionValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ReviewBlockedError as exc:
            raise _blocked(f"record a {req.decision_type} decision", exc) from exc
        _save_action(session_id, flow)
    return ReviewDecisionRecord(**decision.model_dump(mode="json"), state="active")


@router.get("/{session_id}/decisions", response_model=ReviewDecisionsResponse)
def list_decisions(session_id: str) -> ReviewDecisionsResponse:
    """Every reviewer decision on the session, oldest first, with its state
    (active / superseded / stale), and the effective view."""
    data = _require_session(session_id)
    flow = get_flow(session_id)
    if flow is not None:
        records, view = _flow_review(flow)
    else:
        records, view, _ = _snapshot_review(data.get("state_snapshot") or {})
    return ReviewDecisionsResponse(decisions=records, effective=view)


@router.get("/{session_id}/trail/verify", response_model=TrailVerification)
def verify_session_trail(session_id: str) -> TrailVerification:
    """Recompute the persisted approval trail's hash chain.

    Verifies the trail as stored on disk (the record), against the separately
    stored anchor; falls back to the in-memory flow if nothing is persisted.
    """
    data = _require_session(session_id)
    flow = get_flow(session_id)
    if data.get("state_snapshot") or flow is None:
        return _snapshot_verification(session_id, data)
    return _verification(session_id, flow.verify_trail)
