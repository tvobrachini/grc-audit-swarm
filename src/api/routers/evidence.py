import logging

from fastapi import APIRouter, HTTPException

from api.models import VerifyEvidenceRequest

router = APIRouter()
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
