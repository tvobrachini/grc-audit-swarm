from fastapi import APIRouter, Depends

from api import reviewer_tokens
from api.auth import ReviewerIdentity, reviewer_identity
from swarm.client_evidence import client_evidence_allowed
from swarm.demo import demo_mode_enabled
from swarm.masking import masking_mode
from swarm.tools.scope import available_fieldwork_tools

router = APIRouter()


@router.get("/config")
def get_config() -> dict:
    """UI-relevant runtime flags (no secrets).

    ``reviewer_tokens``: whether reviewer actions need an ``X-Reviewer-Token``
    (``REVIEWER_TOKENS_FILE`` is set; ADR-012).
    """
    demo = demo_mode_enabled()
    allow_client = client_evidence_allowed()
    return {
        "demo_mode": demo,
        "reviewer_tokens": reviewer_tokens.configured_path() is not None,
        "allow_client_evidence": allow_client,
        "scope_confirmation_required": not demo and not allow_client,
        "mask_llm_prompts": masking_mode(),
        "available_tools": available_fieldwork_tools(),
    }


@router.get("/reviewer")
def get_reviewer(
    who: ReviewerIdentity = Depends(reviewer_identity),
) -> dict[str, str | None]:
    """Who the ``X-Reviewer-Token`` belongs to, so a client can check a token
    before using it.

    Without reviewer tokens: ``{"name": null, "identity_source": "declared"}``.
    With them: the token's name and ``"authenticated"``, or the same 401 / 429
    / 503 refusals as any reviewer action.
    """
    return {"name": who.name, "identity_source": who.source}
