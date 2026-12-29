import re
from typing import Any

from pydantic import BaseModel, Field, field_validator

from swarm.masking import normalize_mask_terms
from swarm.plan_notes import PlanNotes
from swarm.review_decisions import EffectiveView
from swarm.review_policy import MAX_SELF_REVIEW_REASON
from swarm.tools.scope import normalize_aws_regions, normalize_selected_tools

# Control frameworks the RACM maps to. Auditing standards (PCAOB, IIA) are not
# control frameworks, so they are not defaults here.
DEFAULT_FRAMEWORKS = ("COSO 2013", "NIST SP 800-53", "CIS Controls")


_MAX_IDENTITY = 200
_MAX_NOTES = 4000


def _strip(value: str) -> str:
    return value.strip()


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def replace_surrogates(value: Any) -> Any:
    """Replace lone surrogates, which JSON can carry but UTF-8 cannot encode.

    Applied to new audits (``_create_and_launch``), and to the text fields of
    stored ones on the way out: a single such character makes the whole
    response fail. Text inside a nested artifact is not touched.
    """
    if isinstance(value, str):
        return _SURROGATE_RE.sub("\ufffd", value)
    if isinstance(value, list):
        return [replace_surrogates(v) for v in value]
    return value


# Identity fields (prepared_by, human_id, decided_by) may be omitted: with
# per-reviewer tokens configured (REVIEWER_TOKENS_FILE, ADR-012) the API takes
# the identity from the X-Reviewer-Token header and refuses (403) a typed name
# that differs. Without tokens the typed name is the declared identity and a
# blank one is refused with 422, as before.
def _identity_field() -> Any:
    return Field(default="", max_length=_MAX_IDENTITY)


class CreateSessionRequest(BaseModel):
    theme: str
    business_context: str
    audit_period: str = Field(default="", max_length=200)
    frameworks: list[str] = list(DEFAULT_FRAMEWORKS)
    name: str | None = None
    # Identity of the preparer (declared, or from the reviewer token); the
    # preparer may not approve gates, override QA or return work on this audit.
    prepared_by: str = _identity_field()
    # Explicit self-review mode (ADR-015): off by default (two-person rule);
    # when on, a written reason is required. Never toggled after creation.
    self_review: bool = False
    self_review_reason: str = Field(default="", max_length=MAX_SELF_REVIEW_REASON)
    # Preparer confirmation that scope/document text carries no unmasked client
    # data (required when DEMO_MODE and ALLOW_CLIENT_EVIDENCE_TO_LLM are off).
    scope_no_client_data_confirmed: bool = False
    # Optional client/project terms to mask before outbound LLM calls.
    mask_terms: list[str] = Field(default_factory=list)
    # Optional AWS account binding: raw 12-digit ID is converted immediately
    # to a fingerprint and never stored, logged, or returned. Specify at most one.
    expected_account_id: str = Field(default="", max_length=64)
    expected_account_fingerprint: str = Field(default="", max_length=64)
    # Optional per-audit fieldwork tool allowlist and AWS region scope.
    selected_tools: list[str] = Field(default_factory=list)
    aws_regions: list[str] = Field(default_factory=list)

    # Before the length check, which fails on such a character.
    _surrogates = field_validator("*", mode="before")(replace_surrogates)
    _prepared_by_strip = field_validator("prepared_by")(_strip)
    _self_review_reason_strip = field_validator("self_review_reason")(_strip)
    _mask_terms_norm = field_validator("mask_terms")(normalize_mask_terms)
    _selected_tools_norm = field_validator("selected_tools")(normalize_selected_tools)
    _aws_regions_norm = field_validator("aws_regions")(normalize_aws_regions)

    @field_validator("audit_period", mode="before")
    @classmethod
    def _normalize_audit_period(cls, value: Any) -> Any:
        cleaned = replace_surrogates(value)
        return cleaned.strip() if isinstance(cleaned, str) else cleaned


class ApproveGateRequest(BaseModel):
    human_id: str = _identity_field()
    gate_number: int  # 1, 2, or 3


class RetryPhaseRequest(BaseModel):
    """Re-run a phase that is QA_REJECTED_PHASE_n or ERROR_PHASE_n."""

    human_id: str = _identity_field()
    phase: int = Field(ge=1, le=3)


class QAOverrideRequest(BaseModel):
    """Supervisor accepts a QA-rejected artifact (→ WAITING_HUMAN_GATE_n)."""

    human_id: str = _identity_field()
    phase: int = Field(ge=1, le=3)
    reason: str = Field(min_length=1)


class ReturnForReworkRequest(BaseModel):
    """Reviewer returns WAITING_HUMAN_GATE_n → RUNNING_PHASE_n with notes.

    ``gate`` is the gate the return is made at, by default the phase's own.
    At Gate 3, ``phase`` 3 reworks the report; ``phase`` 2 with ``gate`` 3 goes
    back to Fieldwork."""

    human_id: str = _identity_field()
    phase: int = Field(ge=1, le=3)
    gate: int | None = Field(default=None, ge=1, le=3)
    notes: str = Field(min_length=1, max_length=_MAX_NOTES)


class TrailVerification(BaseModel):
    """Result of recomputing the approval trail's hash chain.

    ``status``: ok | legacy_unchained | broken | truncated | anchor_mismatch |
    anchor_unreadable | unkeyed |
    key_unavailable | artifact_changed | decision_changed | approval_missing.
    ``ok`` is true only for ``ok``.
    """

    ok: bool
    status: str
    entries: int
    legacy_entries: int = 0
    first_broken_index: int | None = None
    keyed: bool = False
    anchored: bool = False
    head_hash: str | None = None
    changed_since_approval: list[str] = Field(default_factory=list)
    # Reviewer decisions that no longer match their trail entry (status
    # ``decision_changed``; see ADR-011).
    decisions_changed: list[str] = Field(default_factory=list)
    detail: str = ""


class SessionSummary(BaseModel):
    session_id: str
    name: str
    status: str
    phase: int
    needs_input: bool
    created_at: str
    audit_period: str = ""
    prepared_by: str = ""
    self_review: bool = False
    self_review_reason: str = ""
    expected_account_fingerprint: str = ""
    aws_account_fingerprint: str = ""

    _surrogates = field_validator("*", mode="before")(replace_surrogates)


class GenerationRunSummary(BaseModel):
    """Generation provenance for one phase run — see DECISIONS.md, ADR-010.

    Never carries an API key, base URL or token: only provider/model names,
    a deterministic prompt fingerprint, timing and outcome.
    """

    run_id: str
    phase: int
    provider: str
    model: str
    qa_provider: str
    qa_model: str
    # None: no temperature was sent (the model takes none, or no model was called)
    temperature: float | None
    qa_temperature: float | None
    crewai_version: str  # legacy name; holds the agent-runtime version label
    app_version: str
    prompt_fingerprint: str
    started_at: str
    ended_at: str | None = None
    attempts: int = 0
    demo_mode: bool = False
    # Empty / None: the run was recorded before these fields existed.
    evidence_source: str = ""
    client_evidence_allowed: bool | None = None
    prompts_masked: bool = False
    outcome: str = "running"
    drafter_family: str = ""
    qa_family: str = ""
    cross_family_verified: bool = False
    linter_passed: bool | None = None  # None: the linter did not run
    linter_violations: list[str] = Field(default_factory=list)
    cascade_tier: str = "tier_0_deterministic"


_MAX_DECISION_VALUE = 8000
_MAX_DECISION_VALUES = 12


class RecordDecisionRequest(BaseModel):
    """Append one reviewer decision (see DECISIONS.md, ADR-011).

    ``values`` depends on ``decision_type``:

    * ``sign_off`` / ``scope_limitation``: none.
    * ``challenge``: optional ``tod_conclusion`` / ``toe_conclusion`` (only
      "Effective" → "Not tested" is allowed without rework).
    * ``classify``: ``classification`` and optional ``likelihood`` /
      ``magnitude`` (default: the AI draft's).
    * ``writeup``: ``criteria``, ``condition``, ``cause``, ``effect``,
      ``recommendation``.
    * ``management_response``: ``text``, ``agreement`` (agree | partial |
      disagree), ``received_from``, ``received_on`` (YYYY-MM-DD), and for
      agree / partial ``action_owner_role`` and ``target_date``.
    * ``engagement_conclusion``: ``conclusion`` (Satisfactory | Needs
      improvement | Unsatisfactory).
    """

    decision_type: str = Field(min_length=1, max_length=64)
    subject_id: str = Field(default="", max_length=_MAX_IDENTITY)
    # Optional: derived from decision_type; checked when given.
    subject_type: str | None = Field(default=None, max_length=32)
    values: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="", max_length=_MAX_NOTES)
    # Identity of the reviewer (declared, or from the reviewer token).
    decided_by: str = _identity_field()
    # decision_id of the active decision this one corrects.
    supersedes: str | None = Field(default=None, max_length=64)

    _decided_by_strip = field_validator("decided_by")(_strip)

    @field_validator("values")
    @classmethod
    def _scalar_values(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > _MAX_DECISION_VALUES:
            raise ValueError(f"at most {_MAX_DECISION_VALUES} values")
        for key, item in value.items():
            if item is not None and not isinstance(item, str):
                raise ValueError(f"values.{key} must be a string")
            if isinstance(item, str) and len(item) > _MAX_DECISION_VALUE:
                raise ValueError(
                    f"values.{key} is longer than {_MAX_DECISION_VALUE} characters"
                )
        return {k: v for k, v in value.items() if v is not None}


class ReviewDecisionRecord(BaseModel):
    """A stored reviewer decision plus its current state.

    ``state``: active (counts in the effective view) | superseded (a later
    decision replaced it) | stale (its artifact was re-drafted since).
    """

    decision_id: str
    phase: int
    artifact: str
    draft_digest: str
    subject_type: str
    subject_id: str
    decision_type: str
    values: dict[str, str] = Field(default_factory=dict)
    rationale: str = ""
    decided_by: str
    identity_source: str
    decided_at: str
    supersedes: str | None = None
    state: str = "active"


class ReviewDecisionsResponse(BaseModel):
    decisions: list[ReviewDecisionRecord] = Field(default_factory=list)
    effective: EffectiveView | None = None


class SessionDetail(BaseModel):
    session_id: str
    name: str
    status: str
    phase: int
    needs_input: bool
    created_at: str
    theme: str
    business_context: str
    audit_period: str = ""
    frameworks: list[str]
    current_human_dossier: str
    racm_plan: dict[str, Any] | None
    plan_notes: PlanNotes | None = None
    working_papers: dict[str, Any] | None
    final_report: dict[str, Any] | None
    approval_trail: list[dict[str, str]]
    qa_rejection_reason: str | None
    prepared_by: str = ""
    # Explicit self-review mode and the reason recorded at creation (ADR-015).
    self_review: bool = False
    self_review_reason: str = ""
    trail_verification: TrailVerification | None = None
    generation_runs: list[GenerationRunSummary] = Field(default_factory=list)
    # Reviewer decisions (ADR-011): every decision as recorded, with its
    # state, and the effective view (AI draft + active decisions) that the
    # report and exports render. ``review_decisions_required`` says whether
    # gate approvals on this audit need them.
    review_decisions: list[ReviewDecisionRecord] = Field(default_factory=list)
    effective: EffectiveView | None = None
    review_decisions_required: bool = False
    scope_no_client_data_confirmed: bool = False
    mask_terms: list[str] = Field(default_factory=list)
    expected_account_fingerprint: str = ""
    aws_account_fingerprint: str = ""
    selected_tools: list[str] = Field(default_factory=list)
    aws_regions: list[str] = Field(default_factory=list)

    _surrogates = field_validator("*", mode="before")(replace_surrogates)


class VerifyEvidenceRequest(BaseModel):
    vault_id: str
    exact_quote: str
    # When given, a record bound to a different audit session does not verify.
    session_id: str | None = None


class DeleteEvidenceRequest(BaseModel):
    deleted_by: str = _identity_field()
    reason: str = Field(default="", max_length=1000)

    _surrogates = field_validator("*", mode="before")(replace_surrogates)


class EvidenceCitation(BaseModel):
    """A finding that cites the record. ``quote_lines``: the [first, last] lines
    of each place that supports its quote; empty if the quote does not verify."""

    control_id: str
    quote: str
    quote_lines: list[tuple[int, int]]

    _surrogates = field_validator("*", mode="before")(replace_surrogates)


class EvidenceRecord(BaseModel):
    """One vault record of an audit. ``problem`` says why it does not verify
    now; ``text`` is then null. ``failed_lines``: [first, last] lines of the text
    that rest on a failed read and are not evidence."""

    vault_id: str
    verified: bool
    problem: str | None
    text: str | None
    source: str | None
    operation: str | None
    region: str | None
    collected_at: str | None
    caller_identity: str | None
    collection_status: str | None
    failed_lines: list[tuple[int, int]]
    digest: str | None
    digest_algorithm: str
    citations: list[EvidenceCitation]

    _surrogates = field_validator("*", mode="before")(replace_surrogates)


def _phase_from_status(status: str) -> int:
    if "1" in status:
        return 1
    if "2" in status:
        return 2
    if "3" in status or status == "COMPLETED":
        return 3
    return 0


def _needs_input(status: str) -> bool:
    return status.startswith("WAITING_HUMAN_GATE")
