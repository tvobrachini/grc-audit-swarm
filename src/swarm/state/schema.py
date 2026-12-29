"""
Shared Pydantic state models used across agents, workers, and the flow orchestrator.
"""

from pydantic import BaseModel, ConfigDict, Field

from swarm.schema import (
    FinalReportSchema,
    ReviewDecision,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)


class GenerationRun(BaseModel):
    """Generation provenance for one phase run (see DECISIONS.md, ADR-010).

    One entry is recorded per attempted phase run (``AuditFlow.generate_*``),
    whether it QA-approves, is QA-rejected, or errors. Never holds an API key,
    base URL or token — only the provider/model *names* (see
    ``swarm.llm_factory.describe_crew_llm`` / ``describe_qa_llm``).
    """

    model_config = ConfigDict(validate_assignment=True)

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
    # SHA-256 over the phase's agent/task YAML config and any skill text
    # injected into an agent's backstory (see
    # ``swarm.audit_flow.prompt_fingerprint``); deterministic for the same
    # config + skills.
    prompt_fingerprint: str
    started_at: str
    ended_at: str | None = None
    # Crew attempts made in this run (auto-retry: 1 or 2 — see
    # AuditFlow._MAX_QA_ATTEMPTS).
    attempts: int = 0
    demo_mode: bool = False
    # Where the evidence in the run's prompts came from (swarm.client_evidence
    # .EvidenceSource) and whether ALLOW_CLIENT_EVIDENCE_TO_LLM was on. Empty and
    # None for runs recorded before these fields existed.
    evidence_source: str = ""
    client_evidence_allowed: bool | None = None
    prompts_masked: bool = False
    # "running" | "qa_approved" | "qa_rejected" | "error"
    outcome: str = "running"
    # Audit Factory telemetry (Model SoD, Deterministic Linters D1-D14, Cascade Tier)
    drafter_family: str = ""
    qa_family: str = ""
    cross_family_verified: bool = False
    # None: the linter did not run (it crashed, or the crew failed before it).
    linter_passed: bool | None = None
    linter_violations: list[str] = Field(default_factory=list)
    cascade_tier: str = "tier_0_deterministic"


class AuditState(BaseModel):
    """
    Full state for a GRC audit run.
    Shared by AuditFlow and agent utilities (specialist, worker).
    """

    model_config = ConfigDict(validate_assignment=True)

    theme: str = ""
    business_context: str = ""
    audit_period: str = ""
    frameworks: list[str] = Field(default_factory=list)

    # Artifact payloads saved after each phase — typed for schema validation on load
    racm_plan: RiskControlMatrixSchema | None = None
    # Risk ID -> title in the list that racm_plan was drafted from (swarm.plan_notes).
    # Empty: it could not be read. None: a plan from before this field existed.
    listed_risks: dict[str, str] | None = None
    working_papers: WorkingPaperSchema | None = None
    final_report: FinalReportSchema | None = None

    # Source of the evidence the working papers rest on (swarm.client_evidence
    # .EvidenceSource). Gate 1 sets "none". Empty after Gate 1: an older version
    # started Fieldwork.
    evidence_source: str = ""

    # Human review routing and dossier state
    current_human_dossier: str = ""
    status: str = "WAITING_FOR_SCOPE"
    qa_rejection_reason: str | None = None

    # Skill system (used by specialist + worker)
    active_skill_ids: list[str] = Field(default_factory=list)

    # Declared identity of the person who prepared (created) the audit. The
    # preparer may not review their own work (swarm.review_policy). Empty for
    # sessions created before this field existed.
    prepared_by: str = ""

    # Audit trail log (see Standard 12.3, formerly IIA 2340). Append-only and
    # hash-chained: only swarm.trail.append_entry (via AuditFlow._stamp_trail)
    # may add entries; swarm.trail.verify_trail checks the chain.
    approval_trail: list[dict[str, str]] = Field(default_factory=list)

    # Generation provenance: one entry per attempted phase run (see
    # GenerationRun and DECISIONS.md, ADR-010). Never mutated in place after
    # its owning run finishes; a retry appends a new entry instead.
    generation_runs: list[GenerationRun] = Field(default_factory=list)

    # Reviewer decisions (see swarm.review_decisions and DECISIONS.md,
    # ADR-011). Append-only: only AuditFlow.record_decision adds to it, and
    # each addition is also a chained ``review_decision`` trail entry. The AI
    # drafts above never change because of a decision.
    review_decisions: list[ReviewDecision] = Field(default_factory=list)

    # Whether gate approvals on this audit require reviewer decisions
    # (review_policy gate preconditions). Set when the audit is created
    # through the API, and recorded in its ``audit_created`` trail entry.
    # False for audits created before decisions existed.
    review_decisions_required: bool = False

    # Explicit self-review mode (review_policy; DECISIONS.md ADR-015). Chosen
    # at audit creation with a written reason and recorded in the chained
    # ``audit_created`` trail entry; never toggled later. False (two-person
    # rule) for every audit created before this field existed.
    self_review: bool = False
    self_review_reason: str = ""

    # Outbound LLM prompt masking terms (normalized, never placed in trail entries)
    # and preparer confirmation that scope/documents hold no unmasked client data.
    mask_terms: list[str] = Field(default_factory=list)
    scope_no_client_data_confirmed: bool = False

    # AWS account binding (only fingerprints — never raw 12-digit account IDs).
    expected_account_fingerprint: str = ""
    aws_account_fingerprint: str = ""
    # Per-audit fieldwork tool allowlist and AWS region scope (empty = default:
    # all enabled tools / environment default region). Sealed in audit_created.
    selected_tools: list[str] = Field(default_factory=list)
    aws_regions: list[str] = Field(default_factory=list)
