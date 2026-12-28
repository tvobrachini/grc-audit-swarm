import hashlib
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Body, Depends, HTTPException, Response

from api.auth import ReviewerIdentity, reviewer_identity
from api.job_store import get_flow
from api.models import (
    DeleteEvidenceRequest,
    EvidenceCitation,
    EvidenceRecord,
    VerifyEvidenceRequest,
    _phase_from_status,
    replace_surrogates,
)
from api.routers.sessions import (
    _action,
    _artifact_dict,
    _migrated_snapshot_artifact,
    _require_session,
    _save_action,
)
from swarm import trail as audit_trail
from swarm.evidence import EvidenceAssuranceProtocol, read_evidence, redact_error_text
from swarm.review_policy import has_identity_content
from swarm.schema import WorkingPaperSchema

router = APIRouter()
session_router = APIRouter()
logger = logging.getLogger(__name__)


def _resolve_deleted_by(deleted_by: str, who: ReviewerIdentity) -> tuple[str, str]:
    resolved, source = who.resolve(deleted_by, "deleted_by")
    resolved = " ".join(replace_surrogates(resolved).split())
    if not resolved:
        raise HTTPException(
            status_code=422,
            detail="deleted_by must not be blank: say who is deleting evidence.",
        )
    if not has_identity_content(resolved):
        raise HTTPException(
            status_code=422,
            detail="deleted_by must contain a letter or digit: say who is deleting evidence.",
        )
    return resolved, source


def _sanitize_reason(reason: str) -> str:
    return redact_error_text(" ".join(replace_surrogates(reason).split()))


@router.post("/verify")
def verify_evidence(req: VerifyEvidenceRequest) -> dict:
    try:
        from swarm.evidence import (
            collection_status,
            failing_members,
            pass_objection,
            quoted_check_failures,
        )

        result = EvidenceAssuranceProtocol.verify_exact_quote(
            req.vault_id, req.exact_quote, session_id=req.session_id
        )
        extra: dict[str, str | bool | None] = {
            "collection_status": collection_status(
                req.vault_id, session_id=req.session_id
            ),
            "pass_objection": pass_objection(
                req.vault_id, req.exact_quote, session_id=req.session_id
            ),
        }
        if req.session_id:  # counts are for a reader of the audit
            failing = failing_members(req.vault_id, session_id=req.session_id)
            check = quoted_check_failures(
                req.vault_id, req.exact_quote, session_id=req.session_id
            )
            extra["failing_members"] = failing
            extra["quoted_check_failures"] = check
            extra["failures_not_counted"] = failing is None or check is None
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
            WorkingPaperSchema, (data.get("state_snapshot") or {}).get("working_papers")
        )
    )
    findings = papers.get("findings") if isinstance(papers, dict) else None
    if not isinstance(findings, list):
        return []
    return [f for f in findings if isinstance(f, dict)]


@session_router.get("/{session_id}/evidence/{vault_id}", response_model=EvidenceRecord)
def get_evidence_record(
    session_id: str, vault_id: str, response: Response
) -> EvidenceRecord:
    """One evidence record of this audit, read-only.

    The same 404 for an unknown ID, a malformed one and a record of another
    audit, so that the answer does not tell whether another audit has it. It has
    no detail of its own: an ID with a slash or a line break never gets here.
    """
    citing = [
        f for f in _findings(session_id) if f.get("vault_id_reference") == vault_id
    ]
    view = read_evidence(vault_id, session_id=session_id, cited=bool(citing))
    if view is None:
        raise HTTPException(status_code=404)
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


@session_router.delete("/{session_id}/evidence/{vault_id}", status_code=204)
def delete_evidence_record(
    session_id: str,
    vault_id: str,
    req: DeleteEvidenceRequest | None = Body(default=None),
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> None:
    """Delete one evidence record bound to this audit before Gate 2 approval.

    Accepts ``deleted_by`` and ``reason`` in a JSON request body (not URL query
    parameters, so reason text does not land in HTTP access logs). Returns 409
    while a phase runs or once Gate 2/3 is approved or the audit is COMPLETED.
    Returns the same empty 404 for a missing, malformed, unreadable, unbound,
    or cross-session record. Stamps an ``evidence_deleted`` entry into the
    hash-chained approval trail.
    """
    body = req or DeleteEvidenceRequest()
    actor, source = _resolve_deleted_by(body.deleted_by, who)
    clean_reason = _sanitize_reason(body.reason)

    with _action(session_id) as flow:
        status = flow.state.status
        in_force = flow.approvals_in_force()
        if (
            2 in in_force
            or 3 in in_force
            or status == "COMPLETED"
            or _phase_from_status(status) >= 3
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot delete an individual evidence record after Gate 2 "
                    f"approval or completion (status={status})."
                ),
            )
        deleted = EvidenceAssuranceProtocol.delete_record(
            vault_id, session_id=session_id
        )
        if deleted is None:
            raise HTTPException(status_code=404)
        entry = {
            "gate": "Evidence Vault",
            "human": actor,
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "action": "evidence_deleted",
            "vault_id": deleted["vault_id"],
            "digest": deleted["digest"],
            "identity_source": source,
        }
        if clean_reason:
            entry["reason"] = clean_reason
        audit_trail.append_entry(flow.state.approval_trail, entry)
        try:
            _save_action(session_id, flow)
        except Exception as exc:
            logger.error(
                "Vault record %s (digest=%s) for session %s was unlinked by %r (%s), "
                "but saving the approval trail failed",
                deleted["vault_id"],
                deleted["digest"],
                session_id,
                actor,
                source,
            )
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Vault record {deleted['vault_id']} was already deleted, "
                    "but saving the approval trail failed. Do not retry expecting "
                    "the trail to record it; check server logs."
                ),
            ) from exc
    logger.info(
        "Evidence record %s (digest=%s) for session %s deleted by %r (%s)",
        deleted["vault_id"],
        deleted["digest"],
        session_id,
        actor,
        source,
    )


@session_router.delete("/{session_id}/evidence")
def purge_session_evidence(
    session_id: str,
    req: DeleteEvidenceRequest | None = Body(default=None),
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> dict[str, object]:
    """Purge all vault records bound to this audit (draft cleanup or retention).

    Accepts ``deleted_by`` and ``reason`` in a JSON request body (not URL query
    parameters, so reason text does not land in HTTP access logs). Allowed only
    before Gate 1 approval or after the audit is ``COMPLETED``; refused with
    409 while a phase runs or mid-review (past Gate 1 and not COMPLETED).
    Requires both ``deleted_by`` and ``reason`` (422 otherwise) and stamps an
    ``evidence_purged`` entry into the hash-chained approval trail when at
    least one record is deleted.
    """
    body = req or DeleteEvidenceRequest()
    actor, source = _resolve_deleted_by(body.deleted_by, who)
    clean_reason = _sanitize_reason(body.reason)
    if not clean_reason:
        raise HTTPException(
            status_code=422,
            detail="reason must not be blank: explain why session evidence is being purged.",
        )
    if not has_identity_content(clean_reason):
        raise HTTPException(
            status_code=422,
            detail="reason must contain a letter or digit: explain why session evidence is being purged.",
        )

    with _action(session_id) as flow:
        status = flow.state.status
        in_force = flow.approvals_in_force()
        if status == "COMPLETED" and 3 not in in_force:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot purge a legacy COMPLETED audit without a recorded "
                    "Gate 3 approval: appending a purge entry would invalidate "
                    "its legacy trail."
                ),
            )
        if status != "COMPLETED" and (
            _phase_from_status(status) >= 2 or bool(in_force)
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot purge session evidence while the audit is in review "
                    f"(status={status}). Purge is allowed before Gate 1 approval "
                    "or after the audit is COMPLETED."
                ),
            )
        failed: list[dict[str, str]] = []
        skipped_unreadable: list[str] = []
        deleted = EvidenceAssuranceProtocol.delete_session_records(
            session_id, failed=failed, skipped_unreadable=skipped_unreadable
        )
        if not deleted and not failed:
            empty_result: dict[str, object] = {"deleted_count": 0, "vault_ids": []}
            if skipped_unreadable:
                empty_result["skipped_unreadable_count"] = len(skipped_unreadable)
            return empty_result
        if not deleted and failed:
            raise HTTPException(
                status_code=500,
                detail=(
                    f"Failed to delete {len(failed)} bound vault record(s); check logs."
                ),
            )
        vault_ids = [d["vault_id"] for d in deleted]
        vault_ids_sha256 = hashlib.sha256(
            "\n".join(vault_ids).encode("utf-8")
        ).hexdigest()
        entry = {
            "gate": "Evidence Vault",
            "human": actor,
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "action": "evidence_purged",
            "deleted_count": str(len(deleted)),
            "vault_ids_sha256": vault_ids_sha256,
            "reason": clean_reason,
            "identity_source": source,
        }
        if failed:
            entry["failed_count"] = str(len(failed))
        audit_trail.append_entry(flow.state.approval_trail, entry)
        try:
            _save_action(session_id, flow)
        except Exception as exc:
            logger.error(
                "Purged %d vault record(s) (ids_sha256=%s, failed=%d) for session %s "
                "by %r (%s), but saving the approval trail failed; unlinked records: %s",
                len(deleted),
                vault_ids_sha256,
                len(failed),
                session_id,
                actor,
                source,
                ", ".join(f"{d['vault_id']} (digest={d['digest']})" for d in deleted),
            )
            raise HTTPException(
                status_code=503,
                detail=(
                    f"{len(deleted)} vault record(s) were already deleted, "
                    "but saving the approval trail failed. Do not retry expecting "
                    "the trail to record them; check server logs."
                ),
            ) from exc
    logger.info(
        "Purged %d vault record(s) (ids_sha256=%s, failed=%d, skipped_unreadable=%d) "
        "for session %s by %r (%s)",
        len(deleted),
        vault_ids_sha256,
        len(failed),
        len(skipped_unreadable),
        session_id,
        actor,
        source,
    )
    result: dict[str, object] = {"deleted_count": len(deleted), "vault_ids": vault_ids}
    if failed:
        result["failed_count"] = len(failed)
    if skipped_unreadable:
        result["skipped_unreadable_count"] = len(skipped_unreadable)
    return result
