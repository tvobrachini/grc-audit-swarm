import logging

from fastapi import APIRouter, HTTPException, Response

from api.job_store import get_flow
from api.models import EvidenceCitation, EvidenceRecord, VerifyEvidenceRequest
from api.routers.sessions import (
    _artifact_dict,
    _migrated_snapshot_artifact,
    _require_session,
)
from swarm.evidence import read_evidence
from swarm.schema import WorkingPaperSchema

router = APIRouter()
session_router = APIRouter()
logger = logging.getLogger(__name__)


@router.post("/verify")
def verify_evidence(req: VerifyEvidenceRequest) -> dict:
    try:
        from swarm.evidence import (
            EvidenceAssuranceProtocol,
            collection_status,
            pass_objection,
        )

        result = EvidenceAssuranceProtocol.verify_exact_quote(
            req.vault_id, req.exact_quote, session_id=req.session_id
        )
        extra = {
            "collection_status": collection_status(
                req.vault_id, session_id=req.session_id
            ),
            "pass_objection": pass_objection(
                req.vault_id, req.exact_quote, session_id=req.session_id
            ),
        }
        return {
            "vault_id": req.vault_id,
            "verified": result,
            **{key: value for key, value in extra.items() if value},
        }
    except Exception:
        logger.exception("Evidence verification failed")
        raise HTTPException(
            status_code=500, detail="Internal server error during evidence verification"
        )


def _findings(session_id: str) -> list[dict]:
    """The audit's findings as the session detail shows them, also when the
    stored working papers no longer fit the schema. 404 for an unknown audit."""
    data = _require_session(session_id)
    flow = get_flow(session_id)
    papers = (
        _artifact_dict(flow.state.working_papers)
        if flow
        else _migrated_snapshot_artifact(
            WorkingPaperSchema, data.get("state_snapshot", {}).get("working_papers")
        )
    )
    findings = papers.get("findings") if isinstance(papers, dict) else None
    if not isinstance(findings, list):
        return []
    return [f for f in findings if isinstance(f, dict)]


# ``:path`` so that a malformed ID with a slash gets this route's 404 as well.
@session_router.get(
    "/{session_id}/evidence/{vault_id:path}", response_model=EvidenceRecord
)
def get_evidence_record(
    session_id: str, vault_id: str, response: Response
) -> EvidenceRecord:
    """One evidence record of this audit, read-only.

    The same 404 for an unknown ID, a malformed one and a record of another
    audit, so that the answer does not tell whether another audit has it.
    """
    citing = [
        f for f in _findings(session_id) if f.get("vault_id_reference") == vault_id
    ]
    view = read_evidence(vault_id, session_id=session_id, cited=bool(citing))
    if view is None:
        raise HTTPException(status_code=404, detail="Evidence record not found")
    response.headers["Cache-Control"] = "no-store"
    fields = {k: v for k, v in vars(view).items() if k in EvidenceRecord.model_fields}
    quotes = [
        (str(f.get("control_id")), str(f.get("exact_quote_from_evidence") or ""))
        for f in citing
    ]
    return EvidenceRecord(
        **fields,
        verified=view.verified,
        citations=[
            EvidenceCitation(
                control_id=control_id, quote=quote, quote_lines=view.quote_lines(quote)
            )
            for control_id, quote in quotes
        ],
    )
