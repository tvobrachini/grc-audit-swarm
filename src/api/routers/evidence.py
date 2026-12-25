import logging

from fastapi import APIRouter, HTTPException

from api.models import VerifyEvidenceRequest

router = APIRouter()
logger = logging.getLogger(__name__)


@router.post("/verify")
def verify_evidence(req: VerifyEvidenceRequest) -> dict:
    try:
        from swarm.evidence import EvidenceAssuranceProtocol, vault_metadata

        result = EvidenceAssuranceProtocol.verify_exact_quote(
            req.vault_id, req.exact_quote, session_id=req.session_id
        )
        body = {"vault_id": req.vault_id, "verified": result}
        meta = vault_metadata(req.vault_id)
        if meta and meta.collection_status:
            body["collection_status"] = meta.collection_status
        return body
    except Exception:
        logger.exception("Evidence verification failed")
        raise HTTPException(
            status_code=500, detail="Internal server error during evidence verification"
        )
