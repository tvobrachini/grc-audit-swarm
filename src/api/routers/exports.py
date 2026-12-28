"""Artifact downloads: /api/sessions/{id}/export/…

404 until the artifact exists. Served same-origin under /api so the nginx
proxy adds the API token (the browser never holds it).

Every export first verifies the approval trail (hash chain, anchor, approved
artifacts and reviewer decisions; see :mod:`swarm.trail`). A trail that
shows a change (``broken``, ``truncated``, ``anchor_mismatch``,
``artifact_changed``, ``decision_changed``, ``approval_missing``) gets 409
instead of a clean-looking export. Other statuses (``ok``, ``legacy_unchained``,
``unkeyed``, ``key_unavailable``) export, and the status is written into the
report (a line under "Approval Trail") and the OSCAL document (a
``trail-verification-status`` prop on each result). A stored plan that cannot
be read gets 409 as well.
"""

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from api.evidence_export import evidence_zip
from api.exports import (
    XLSX_MEDIA_TYPE,
    ExportContext,
    export_filename,
    oscal_json,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from api.job_store import get_flow, session_lock
from api.routers.sessions import _repo, _require_session
from swarm import aws_identity
from swarm.audit_flow import AuditFlow
from swarm.session_manager import get_trail_anchor
from swarm.trail import TAMPER_STATUSES

router = APIRouter()


def _verified_trail(session_id: str, flow: AuditFlow) -> dict[str, Any]:
    """Verify the exported flow's trail; 409 if it shows a change."""
    verification = flow.verify_trail(anchor=get_trail_anchor(session_id))
    if verification["status"] in TAMPER_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=(
                "Export refused: approval trail verification failed "
                f"({verification['status']}). {verification['detail']}"
            ),
        )
    return verification


def _load(session_id: str) -> tuple[AuditFlow, ExportContext, dict[str, Any]]:
    data = _require_session(session_id)
    # Read-only: use the live flow if cached, else load from disk *without*
    # caching it (a download must not re-cache a session being deleted).
    # Under the lock no action is half saved; the copy keeps it that way.
    with session_lock(session_id):
        live = get_flow(session_id)
        if live is not None:
            flow = AuditFlow()
            flow.restore(live.state.model_copy(deep=True))
            flow.session_id = live.session_id  # evidence is checked against it
        else:
            loaded = _repo.load(session_id)
            if loaded is None:
                raise HTTPException(
                    status_code=404, detail="No artifacts for this session"
                )
            flow = loaded.flow
        verification = _verified_trail(session_id, flow)
    if "racm_plan" in flow.unreadable_artifacts:
        raise HTTPException(
            status_code=409,
            detail=(
                "Export refused: the stored plan (racm_plan) cannot be read, so "
                "controls without a working paper could not be reported."
            ),
        )
    ctx = ExportContext(
        session_id=session_id,
        session_name=str(data.get("name", session_id)),
        status=flow.state.status,
        approvals=flow.approvals_in_force(),
        audit_period=flow.audit_period(),
        expected_account_fingerprint=flow.expected_account_fingerprint(),
        aws_account_fingerprint=aws_identity.observed_account_fingerprint(
            flow.state.approval_trail
        ),
        account_check_result=str(
            aws_identity.latest_account_check(flow.state.approval_trail).get("result")
            or ""
        ),
        selected_tools=tuple(flow.selected_tools()),
        aws_regions=tuple(flow.aws_regions()),
        self_review=flow.self_review_enabled(),
        self_review_reason=flow.self_review_reason(),
    )
    return flow, ctx, verification


def _missing(what: str) -> HTTPException:
    return HTTPException(status_code=404, detail=f"{what} is not available yet")


def _download(body: bytes, media_type: str, filename: str) -> Response:
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{session_id}/export/racm.xlsx")
def export_racm(session_id: str) -> Response:
    flow, ctx, verification = _load(session_id)
    racm = flow.state.racm_plan
    if racm is None:
        raise _missing("RACM")
    return _download(
        racm_xlsx(racm, ctx), XLSX_MEDIA_TYPE, export_filename(ctx, "racm", "xlsx")
    )


@router.get("/{session_id}/export/working-papers.xlsx")
def export_working_papers(session_id: str) -> Response:
    flow, ctx, verification = _load(session_id)
    papers = flow.state.working_papers
    if papers is None:
        raise _missing("Working papers")
    return _download(
        working_papers_xlsx(
            papers, ctx, flow.effective_view(), racm=flow.state.racm_plan
        ),
        XLSX_MEDIA_TYPE,
        export_filename(ctx, "working-papers", "xlsx"),
    )


@router.get("/{session_id}/export/report.md")
def export_report(session_id: str) -> Response:
    flow, ctx, verification = _load(session_id)
    report = flow.state.final_report
    if report is None:
        raise _missing("Final report")
    papers = flow.state.working_papers
    body = report_markdown(
        report,
        flow.state.approval_trail,
        ctx,
        flow.effective_view(),
        trail_verification=verification,
        unverified=flow.unverified_evidence() if flow.state.working_papers else None,
        accepted=flow._accepted_by_override("unverified_controls"),
        unsupported=flow.unsupported_passes(),
        accepted_passes=flow._accepted_by_override("unsupported_passes"),
        collections=flow.incomplete_collections(),
        pass_notes=flow.pass_notes(),
        cites_evidence=any(
            f.vault_id_reference for f in getattr(papers, "findings", [])
        ),
    ).encode("utf-8")
    return _download(
        body, "text/markdown; charset=utf-8", export_filename(ctx, "report", "md")
    )


@router.get("/{session_id}/export/oscal.json")
def export_oscal(session_id: str) -> Response:
    flow, ctx, verification = _load(session_id)
    state = flow.state
    if state.final_report is None:
        raise _missing("Final report")
    if state.working_papers is None:
        raise _missing("Working papers")
    try:
        body = oscal_json(
            state.final_report,
            state.working_papers,
            state.racm_plan,
            state.approval_trail,
            ctx,
            theme=state.theme,
            prepared_by=state.prepared_by,
            view=flow.effective_view(),
            decisions=state.review_decisions,
            trail_verification=verification,
        )
    except ValueError:
        raise _missing("OSCAL assessment results") from None
    return _download(
        body,
        "application/json",
        export_filename(ctx, "oscal-sar", "json"),
    )


@router.get("/{session_id}/export/evidence.zip")
def export_evidence(session_id: str) -> Response:
    flow, ctx, verification = _load(session_id)
    papers = flow.state.working_papers
    if papers is None:
        raise _missing("Working papers")
    return _download(
        evidence_zip(papers, ctx, flow.state.racm_plan, verification),
        "application/zip",
        export_filename(ctx, "evidence", "zip"),
    )
