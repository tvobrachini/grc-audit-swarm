import json
import logging
import os
import traceback
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Any

from swarm import aws_identity, linters
from swarm import trail as audit_trail
from swarm.client_evidence import (
    EvidenceSource,
    collected_evidence_source,
    is_free_of_client_data,
    may_go_to_a_model,
    prompts_hold,
)
from swarm.crews._compat import previous_drafts
from swarm.crews.fieldwork_crew import FieldworkCrew
from swarm.crews.planning_crew import PlanningCrew
from swarm.crews.reporting_crew import ReportingCrew, assemble_final_report
from swarm.crews.result_adapter import CrewResultAdapter
from swarm.demo import (
    DemoCrew,
    demo_mode_enabled,
    demo_mode_requested,
    demo_reject_phase,
)
from swarm.evidence import (
    derive_labelled_key,
    incomplete_collections,
    pass_notes,
    redact_error_text,
    unsupported_passes,
    unverified_findings,
)
from swarm.linters import LintReport, LintViolation
from swarm.masking import (
    MaskingSession,
    masking_context,
    normalize_mask_terms,
    should_mask,
)
from swarm.plan_notes import listed_risks
from swarm.prompt_inputs import (  # noqa: F401 (re-exported for backwards compat)
    deficiency_scale_for_scope,
    deficiency_scale_guidance,
    effective_working_papers,
    fieldwork_inputs,
    findings_index,
    planning_inputs,
    previous_draft_texts,
    racm_summary,
    racm_test_plan,
    reporting_inputs,
    scope_string,
    without_app_mark,
)
from swarm.provenance import (  # noqa: F401 (re-exported for backwards compat)
    enforce_cross_family,
    latest_run_for_phase,
    prompt_fingerprint,
    run_provenance_extra,
    runtime_version,
    start_generation_run,
)
from swarm.provenance import (  # noqa: F401 (re-exported for backwards compat)
    runtime_version as _runtime_version,
)
from swarm.review_decisions import (
    DecisionConflictError,
    DecisionContext,
    DecisionValidationError,
    EffectiveView,
    build_decision,
    decision_states,
    effective_view,
    with_missing_findings,
)
from swarm.review_policy import (
    SELF_REVIEWED_FIELD,
    ApprovalMissingError,
    IncompleteAuditError,
    MissingReviewDecisionsError,
    ReviewBlockedError,
    SegregationOfDutiesError,
    UnverifiedEvidenceError,
    has_identity_content,
    same_person,
    self_review_reason_problem,
    sod_violation,
)
from swarm.schema import (
    FindingResult,
    IdentitySource,
    ReviewDecision,
    Tolerance,
    WorkingPaperSchema,
)
from swarm.session_manager import get_trail_anchor
from swarm.state.machine import (
    AuditStateMachine,
    AuditStatus,
    InvalidTransitionError,
)
from swarm.state.schema import (  # noqa: F401 (re-exported for backwards compat)
    AuditState,
    GenerationRun,
)
from swarm.tolerance import (
    check_tolerances,
    counted_failures,
    proven_tolerances,
    with_counted_failures,
)
from swarm.tools.findings_checks import read_prowler_file
from swarm.tools.scope import (
    aws_regions_context,
    normalize_aws_regions,
    normalize_selected_tools,
)

logger = logging.getLogger(__name__)

__all__ = [
    "AuditFlow",
    "AuditState",
    "DecisionConflictError",
    "DecisionValidationError",
    "IncompleteAuditError",
    "InvalidTransitionError",
    "MissingReviewDecisionsError",
    "PhaseArtifactMissingError",
    "QA_UNPARSEABLE_REASON",
    "ReviewBlockedError",
    "SegregationOfDutiesError",
    "UnverifiedEvidenceError",
]

# One automatic QA-driven retry per phase run (i.e. two crew attempts in total).
_MAX_QA_ATTEMPTS = 2

QA_UNPARSEABLE_REASON = (
    "QA output could not be parsed into the QA schema — treated as a rejection "
    "(QA gates fail closed)."
)
_QA_NO_REASON = "QA rejected the artifact without giving a reason."

_PHASE_LABELS = {1: "Planning", 2: "Fieldwork", 3: "Reporting"}
_GATE_LABELS = {
    1: "Gate 1 (Planning)",
    2: "Gate 2 (Fieldwork)",
    3: "Gate 3 (Reporting)",
}
_ARTIFACT_FIELDS = {1: "racm_plan", 2: "working_papers", 3: "final_report"}

# Review actions stamped ``self_reviewed: "true"`` when the preparer acts on
# their own audit in self-review mode. Retry re-runs the preparation and is
# not a review action; ``audit_created`` records the mode and its reason.
_SELF_REVIEW_MARKED_ACTIONS = frozenset(
    {"gate_approval", "qa_override", "return_for_rework", "review_decision"}
)

# Per phase: how a task must use the feedback it gets, added once after all of
# it. Only Reporting sends it to several tasks. In the other phases one task
# gets it, so it must not leave any item out.
_NO_MENTION = (
    "Never mention this feedback, the rework or earlier drafts in your output."
)
_FEEDBACK_RULES = {
    1: f"\n{_NO_MENTION}",
    2: f"\n{_NO_MENTION}",
    3: "\nApply the items that concern the document you are writing and ignore "
    f"items about other documents. {_NO_MENTION}",
}

# Per phase: the crew input that carries QA feedback into the drafting prompt,
# and the text used to fill it (auto-retry and human-initiated retry alike).
_QA_FEEDBACK = {
    1: (
        "qa_feedback",
        " IMPORTANT: A previous draft was rejected for the following "
        "reason — fix all issues before re-drafting: {reason}",
    ),
    2: (
        "qa_feedback",
        " IMPORTANT: A previous evaluation was rejected — fix the ToD/ToE "
        "conclusions and evidence issues: {reason}",
    ),
    3: (
        "tone_qa_feedback",
        " IMPORTANT: A previous draft was rejected — fix all issues: {reason}",
    ),
}

# Too little room for a second copy of the draft: Ollama cuts a prompt that is too
# long without an error, and Groq's free tier refuses it.
_NO_ROOM_FOR_DRAFT = frozenset({"ollama", "groq"})


# Text carrying a reviewer's return-for-rework notes into the same per-phase
# feedback input the QA retries use.
_REWORK_FEEDBACK = (
    " IMPORTANT: The human reviewer returned the previous draft for rework. "
    "Address every review note before re-drafting: {notes}"
)

_EVIDENCE_REJECTION = (
    "Deterministic evidence check failed for {controls}: the quoted evidence "
    "could not be accepted from the evidence vault record it cites. The quote "
    "must appear verbatim in that record and be at least 15 characters long, and "
    "the record must pass its integrity check. If part of a read failed, quote only values that were read, not "
    "totals, reasons or notes that depend on the failed read. From scanner "
    "records, quote whole lines. Every tested finding needs a verifiable quote; "
    "a finding without a quote must be concluded 'Not tested'."
)

_UNSUPPORTED_PASS_REJECTION = (
    "Deterministic evidence check failed: {reasons}. If part of the collection "
    "failed, or the record or scanner finding does not pass, no other quote from "
    "it helps: conclude 'Not tested', or 'Exception' if what was read fails the "
    "control. Otherwise quote a tested value or a scanner finding that passed. If "
    "another user or bucket fails and is in the control's scope, conclude "
    "'Exception', unless the expected result states a numeric limit that the totals "
    "meet: then keep the quote of the totals, and a supervisor decides. If the "
    "control is about one that passes, quote that one from its name to the value, "
    "with the line breaks and indentation of the record. "
    "From a root account summary that does not pass, only the value that does can "
    "be quoted."
)


class PhaseArtifactMissingError(RuntimeError):
    """Raised when an action needs a phase artifact that does not exist."""


def _qa_rejection(qa_output: Any) -> str | None:
    """Return None if QA approved, else the rejection reason.

    Fails closed: a missing/unparseable QA result (the crew runtime sets ``.pydantic`` to
    None when the LLM output can't be parsed) is a rejection, never a pass.
    """
    if qa_output is None:
        return QA_UNPARSEABLE_REASON
    approved = getattr(qa_output, "approved", None)
    if not isinstance(approved, bool):
        return QA_UNPARSEABLE_REASON
    if approved:
        return None
    reason = getattr(qa_output, "rejection_reason", None)
    if isinstance(reason, str) and reason.strip():
        return reason
    return _QA_NO_REASON


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _require_text(value: str, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} is required")
    return value.strip()


def _require_identity(value: str, what: str) -> str:
    cleaned = _require_text(value, what)
    if not has_identity_content(cleaned):
        raise ValueError(f"{what} must contain a letter or digit")
    return cleaned


def _split_ids(raw: str) -> set[str]:
    """Control IDs from a trail value: comma-joined, or JSON (`_join_ids`)."""
    try:
        ids = json.loads(raw)
    except ValueError:
        ids = None
    return set(ids) if isinstance(ids, list) else {c for c in raw.split(",") if c}


def _join_ids(ids: list[str]) -> str:
    """Control IDs as one trail value: comma-joined, or a JSON list when an ID
    (in a RACM approved before Gate 1 checked them) would not survive that."""
    joined = ",".join(ids)
    return joined if _split_ids(joined) == set(ids) else json.dumps(ids)


def _identity_source(value: str) -> str:
    """Validated ``identity_source`` (declared | authenticated; ADR-012)."""
    try:
        return IdentitySource(value).value
    except ValueError as exc:
        raise ValueError(
            "identity_source must be one of: "
            + ", ".join(s.value for s in IdentitySource)
        ) from exc


class AuditFlow:
    """
    Orchestrates the three-phase GRC audit: Planning → Fieldwork → Reporting.
    Each phase is gated by a human approval step enforced by AuditStateMachine.

    Every status change goes through ``self.machine``; ``state.status`` is only
    ever written by ``_commit_status`` as a mirror of the machine.
    """

    def __init__(self, initial_status: str = "WAITING_FOR_SCOPE") -> None:
        self.state = AuditState()
        self.machine = AuditStateMachine(AuditStatus(initial_status))
        self.state.status = self.machine.status.value
        self._skill_context: list[Any] = []
        # Session this flow belongs to (set by the API when the flow is cached
        # or loaded). Evidence registered during its crews is bound to it, and
        # the Gate 2 quote check only accepts evidence bound to it (or
        # unbound legacy records). None outside the API: no session check.
        self.session_id: str | None = None
        # Writes this audit to disk while a phase runs, or raises. Set by the API's
        # phase job. None outside the API, where nothing is stored.
        self.save_running: Callable[[], None] | None = None
        # Stored artifacts this version cannot read, by field: absent from the
        # state, but the trail is still verified against them.
        self.unreadable_artifacts: dict[str, Any] = {}
        # Shared within-audit placeholder table when outbound LLM masking is active.
        self._masking_session: MaskingSession | None = None

    def _commit_status(self) -> None:
        """When a phase ends, its last step: actions are possible from here on."""
        self.state.status = self.machine.status.value

    def restore(self, state: AuditState) -> None:
        """Go back to ``state``, because a later change could not be saved."""
        self.state = state
        self.machine = AuditStateMachine(AuditStatus(state.status))

    # ── Skill context ────────────────────────────────────────────────────────

    def _detect_skills(self) -> None:
        from swarm.skill_loader import detect_skills_from_scope

        scope = f"{self.state.theme} {self.state.business_context}"
        self._skill_context = detect_skills_from_scope(
            scope, frameworks=self.state.frameworks
        )
        # Persist the ids so a reloaded flow runs later phases with the same
        # domain skills (the skill dicts themselves are not serialised).
        self.state.active_skill_ids = [
            s["id"] for s in self._skill_context if isinstance(s.get("id"), str)
        ]

    def restore_skill_context(self) -> None:
        """Rebuild the in-memory skill context from persisted state.

        Uses ``state.active_skill_ids`` when present; snapshots from before the
        ids were persisted fall back to deterministic re-detection from the
        persisted theme and business context.
        """
        from swarm.skill_loader import get_skill_by_id

        resolved: list[Any] = []
        for skill_id in self.state.active_skill_ids:
            skill = get_skill_by_id(skill_id)
            if skill is None:
                logger.warning(
                    "Persisted skill %r no longer exists — skipped", skill_id
                )
                continue
            resolved.append(skill)
        if resolved:
            self._skill_context = resolved
            return
        if self.state.theme or self.state.business_context:
            self._detect_skills()

    def _ensure_skill_context(self) -> None:
        if not self._skill_context:
            self.restore_skill_context()

    # ── Gate helpers (call synchronously before the phase thread) ────────────

    def _stamp_trail(
        self,
        gate: str,
        human_id: str,
        action: str,
        *,
        identity_source: str = IdentitySource.DECLARED.value,
        **extra: str,
    ) -> None:
        """Append a hash-chained entry to the approval trail (append-only).

        ``identity_source`` says whether ``human`` was typed by the caller
        (``declared``) or taken from a reviewer token (``authenticated``,
        ADR-012); like every field, it is covered by the entry's hash.
        """
        if (
            action in _SELF_REVIEW_MARKED_ACTIONS
            and self.self_review_enabled()
            and any(same_person(human_id, p) for p in self._preparers())
        ):
            extra.setdefault(SELF_REVIEWED_FIELD, "true")
        entry = {
            "gate": gate,
            "human": human_id,
            "timestamp": _now(),
            "action": action,
            "identity_source": _identity_source(identity_source),
        }
        entry.update(extra)
        audit_trail.append_entry(self.state.approval_trail, entry)

    # ── Generation provenance ────────────────────────────────────────────────

    def _start_generation_run(self, phase: int) -> GenerationRun:
        """Begin recording generation provenance for one phase run."""
        run = start_generation_run(phase, self._skill_context)
        self.state.generation_runs.append(run)
        return run

    def _held_evidence_source(self) -> str:
        """Source of the evidence this audit already holds (ADR-014).

        Gate 1 sets "none", so an empty value means that an older version
        started Fieldwork: demo if it recorded only demo runs, else unknown.
        """
        if self.state.evidence_source:
            return self.state.evidence_source
        demo_runs = [
            r.demo_mode
            for r in self.state.generation_runs
            if r.phase == 2 and r.client_evidence_allowed is None
        ]
        if demo_runs and all(demo_runs):
            return EvidenceSource.DEMO
        return EvidenceSource.UNKNOWN

    def _evidence_source(self, phase: int) -> str:
        """Where the evidence in this phase's prompts comes from (ADR-014).

        Reporting works on the papers in state, so what the environment points
        to now says nothing about them. A source that is not known to be free
        of client data stays for the rest of the audit: review feedback can
        quote that evidence in a re-run against the emulator.
        """
        if demo_mode_requested():
            return EvidenceSource.DEMO
        if phase == 1:
            return EvidenceSource.NONE
        held = self._held_evidence_source()
        if phase == 3 or not is_free_of_client_data(held):
            return held
        return collected_evidence_source()

    def _keep_evidence_source(self, source: str) -> None:
        """Record what a Fieldwork crew is about to collect, if it may run.

        Possible client data is also recorded on disk, so that a process killed
        during the run does not lose it. If that fails, the crew must not run.
        """
        if not may_go_to_a_model(source):
            return
        before, held = self.state.evidence_source, self._held_evidence_source()
        kept = source if is_free_of_client_data(held) else held
        self.state.evidence_source = kept
        if self.save_running is None or is_free_of_client_data(kept):
            return
        try:
            self.save_running()
        except Exception:
            self.state.evidence_source = before
            raise

    def _latest_run_for_phase(self, phase: int) -> GenerationRun | None:
        return latest_run_for_phase(self.state.generation_runs, phase)

    def _run_provenance_extra(self, phase: int) -> dict[str, str]:
        return run_provenance_extra(self.state.generation_runs, phase)

    def verify_trail(self, anchor: dict[str, Any] | None = None) -> dict[str, Any]:
        """Verify the approval trail's hash chain (see :mod:`swarm.trail`).

        Also reports gate-approved artifacts that changed after approval, and a
        report without the approvals of Gates 1 and 2, or a COMPLETED audit
        without that of Gate 3.
        """
        return audit_trail.verify_trail(
            self.state.approval_trail,
            anchor=anchor,
            artifacts=self._artifacts(),
            decisions=self.state.review_decisions,
            status=self.state.status,
        )

    def trail_problem(self) -> str | None:
        """Why nothing may be added to the trail, or None if it may be extended.

        Checks the chain against the session's anchor. Without the key a keyed
        trail cannot be checked, which is not a problem here.
        """
        trail = self.state.approval_trail
        anchor = get_trail_anchor(self.session_id) if self.session_id else None
        chain = audit_trail.verify_trail(trail, anchor=anchor)
        status, detail = chain["status"], chain["detail"]
        if status not in audit_trail.CHANGED_CHAIN_STATUSES:
            return None
        if status != audit_trail.STATUS_BROKEN:
            return (
                f"The stored audit does not match its anchor ({status}), recorded "
                f"entries are missing or differ: {detail} If another API process was "
                "running, restart the API. If the sessions file was restored from a "
                "backup, restore the anchor file (TRAIL_ANCHORS_PATH) from the same "
                "backup too. Otherwise the audit was edited."
            )
        # Only a keyed entry can fail because of the key.
        entry = trail[chain["first_broken_index"]]
        key_advice = (
            "If VAULT_ENCRYPTION_KEY was changed, set the previous key again and "
            "restart the API. Otherwise the "
            if entry.get("hash_alg") == audit_trail.ALG_KEYED
            else "The "
        )
        return (
            f"The approval trail does not verify ({status}): {detail} {key_advice}"
            "stored audit was edited or damaged: restore the sessions file and the "
            "anchor file (TRAIL_ANCHORS_PATH) from the same backup."
        )

    def record_preparer(
        self,
        prepared_by: str,
        *,
        require_review_decisions: bool = False,
        identity_source: str = IdentitySource.DECLARED.value,
        self_review: bool = False,
        self_review_reason: str = "",
        audit_period: str = "",
        scope_no_client_data_confirmed: bool = False,
        mask_terms: Sequence[str] = (),
        expected_account_fingerprint: str = "",
        selected_tools: Sequence[str] = (),
        aws_regions: Sequence[str] = (),
    ) -> None:
        """Set the audit's preparer and record it as the trail's first entry.

        Call once, when the audit is created (before ``begin_phase_1``).
        ``require_review_decisions`` turns on the reviewer-decision gate
        preconditions for this audit (ADR-011); the API always sets it. It
        is recorded in the chained ``audit_created`` entry, so editing the
        stored flag does not lift it. ``identity_source`` records whether
        the preparer's name was typed or taken from a reviewer token.

        ``self_review`` explicitly turns on self-review mode for this audit
        (ADR-015) and needs a written ``self_review_reason``; both are stored
        on the state and in the chained ``audit_created`` entry. It is chosen
        at creation and cannot be toggled later. With it off a reason is
        refused rather than silently ignored, and the two-person rule applies
        unchanged.

        ``scope_no_client_data_confirmed`` and ``mask_terms`` record the
        preparer's scope declaration and custom outbound masking terms; only
        the confirmation flag and ``mask_terms_count`` enter the trail (raw
        client terms are never placed in the approval trail).

        Raises:
            ValueError: if ``prepared_by`` is blank, a preparer is already set,
                the self-review flag/reason combination is not acceptable, or
                ``scope_no_client_data_confirmed`` / ``mask_terms`` is invalid.
        """
        prepared_by = _require_identity(prepared_by, "prepared_by")
        identity_source = _identity_source(identity_source)
        if self.state.prepared_by or any(
            e.get("action") == "audit_created" for e in self.state.approval_trail
        ):
            raise ValueError("prepared_by is already set for this audit")
        if not isinstance(self_review, bool):
            raise ValueError("self_review must be a boolean")
        if not isinstance(scope_no_client_data_confirmed, bool):
            raise ValueError("scope_no_client_data_confirmed must be a boolean")
        problem = self_review_reason_problem(self_review_reason, self_review)
        if problem:
            raise ValueError(problem)
        normalized_terms = normalize_mask_terms(mask_terms)
        expected_fp_clean = aws_identity.validate_account_fingerprint(
            expected_account_fingerprint
        )
        normalized_tools = normalize_selected_tools(selected_tools)
        normalized_regions = normalize_aws_regions(aws_regions)
        reason_clean = self_review_reason.strip() if self_review else ""
        period_clean = audit_period.strip()
        self.state.prepared_by = prepared_by
        if period_clean:
            self.state.audit_period = period_clean
        self.state.self_review = self_review
        self.state.self_review_reason = reason_clean
        self.state.scope_no_client_data_confirmed = scope_no_client_data_confirmed
        self.state.mask_terms = normalized_terms
        self.state.expected_account_fingerprint = expected_fp_clean
        self.state.selected_tools = normalized_tools
        self.state.aws_regions = normalized_regions
        extra: dict[str, str] = (
            {"review_decisions_required": "true"} if require_review_decisions else {}
        )
        # Always seal audit_period (even "") so editing state later cannot invent one.
        extra["audit_period"] = period_clean
        # Always seal expected_account_fingerprint (even "") so editing state later cannot alter it.
        extra["expected_account_fingerprint"] = expected_fp_clean
        # Always seal selected_tools and aws_regions (even "") so editing state
        # later cannot alter or invent scope constraints.
        extra["selected_tools"] = ",".join(normalized_tools)
        extra["aws_regions"] = ",".join(normalized_regions)
        if self_review:
            extra["self_review"] = "true"
            extra["self_review_reason"] = reason_clean
        extra["scope_no_client_data_confirmed"] = (
            "true" if scope_no_client_data_confirmed else "false"
        )
        extra["mask_terms_count"] = str(len(normalized_terms))
        self.state.review_decisions_required = require_review_decisions
        self._stamp_trail(
            "Audit created",
            prepared_by,
            "audit_created",
            identity_source=identity_source,
            **extra,
        )

    # ── Reviewer decisions (ADR-011) ─────────────────────────────────────────

    def review_decisions_required(self) -> bool:
        """Whether gate approvals need reviewer decisions on this audit.

        True if the stored flag or the chained ``audit_created`` entry says
        so (either is enough, like the preparer check).
        """
        return self.state.review_decisions_required or any(
            e.get("action") == "audit_created"
            and e.get("review_decisions_required") == "true"
            for e in self.state.approval_trail
        )

    def self_review_enabled(self) -> bool:
        """Whether this audit was created in explicit self-review mode (ADR-015).

        The first ``audit_created`` entry is authoritative when present, so
        neither editing the stored flag nor appending a second ``audit_created``
        entry can turn self-review on for a two-person audit (or off for a
        self-review one). Legacy trails with entries but no ``audit_created``
        entry stay two-person even if ``state.self_review`` is edited. Only
        hand-built state with an empty trail falls back to the stored flag.
        """
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created:
            return created[0].get("self_review") == "true"
        if self.state.approval_trail:
            return False
        return self.state.self_review is True

    def self_review_reason(self) -> str:
        """The self-review reason recorded at creation ("" when off)."""
        if not self.self_review_enabled():
            return ""
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created:
            return str(created[0].get("self_review_reason") or "")
        return self.state.self_review_reason

    def audit_period(self) -> str:
        """The audit period recorded at creation ("" when not recorded).

        The first ``audit_created`` trail entry is authoritative when it
        carries an ``audit_period`` key, so editing ``state.audit_period``
        later cannot alter the sealed scope. Legacy audits whose
        ``audit_created`` entry has no ``audit_period`` key fall back to
        ``state.audit_period``.
        """
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created and "audit_period" in created[0]:
            return str(created[0].get("audit_period") or "")
        return self.state.audit_period

    def expected_account_fingerprint(self) -> str:
        """The expected AWS account fingerprint recorded at creation ("" if unset).

        The first ``audit_created`` trail entry is authoritative when it carries
        an ``expected_account_fingerprint`` key, so editing stored state later
        cannot remove or alter the account binding. Legacy audits whose
        ``audit_created`` entry lacks that key fall back to
        ``state.expected_account_fingerprint``.
        """
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created and "expected_account_fingerprint" in created[0]:
            return str(created[0].get("expected_account_fingerprint") or "")
        return self.state.expected_account_fingerprint

    def selected_tools(self) -> list[str]:
        """Fieldwork tool allowlist sealed at creation (empty = all tools).

        An ``audit_created`` entry without the key is from before the scope
        existed: the audit had none, whatever the editable state says.
        """
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created:
            raw = str(created[0].get("selected_tools") or "")
            return [t for t in (x.strip() for x in raw.split(",")) if t]
        return list(self.state.selected_tools)

    def aws_regions(self) -> list[str]:
        """AWS region scope sealed at creation (empty = environment default).

        An entry without the key means none, as in :meth:`selected_tools`.
        """
        created = [
            e for e in self.state.approval_trail if e.get("action") == "audit_created"
        ]
        if created:
            raw = str(created[0].get("aws_regions") or "")
            return [r for r in (x.strip() for x in raw.split(",")) if r]
        return list(self.state.aws_regions)

    def decision_context(self) -> DecisionContext:
        return DecisionContext(
            racm=self.state.racm_plan,
            papers=self.state.working_papers,
            report=self.state.final_report,
        )

    def effective_view(self) -> EffectiveView:
        """AI drafts plus the active reviewer decisions (the conclusion of record)."""
        return effective_view(
            self.decision_context(),
            self.state.review_decisions,
            decisions_required=self.review_decisions_required(),
        )

    def decision_states(self) -> dict[str, str]:
        """``decision_id`` -> active / superseded / stale."""
        return dict(
            decision_states(self.decision_context(), self.state.review_decisions)
        )

    def record_decision(
        self,
        *,
        decision_type: str,
        subject_id: str,
        decided_by: str,
        values: dict[str, Any] | None = None,
        rationale: str = "",
        subject_type: str | None = None,
        supersedes: str | None = None,
        identity_source: str = IdentitySource.DECLARED.value,
    ) -> ReviewDecision:
        """Append one reviewer decision and stamp it in the trail.

        Validation and policy are in
        :func:`swarm.review_decisions.build_decision`; nothing is stored or
        stamped when it raises. The AI drafts are never changed.
        ``identity_source`` (declared | authenticated) is stored on the
        decision and on its trail entry.

        Raises:
            DecisionValidationError: bad input (HTTP 422).
            DecisionConflictError: wrong status / policy / supersede conflict
                (HTTP 409).
            SegregationOfDutiesError: the preparer may not record this type.
        """
        decision = build_decision(
            self.decision_context(),
            status=self.machine.status.value,
            preparers=self._preparers(),
            decisions=self.state.review_decisions,
            decision_type=decision_type,
            subject_id=subject_id,
            decided_by=decided_by,
            values=values,
            rationale=rationale,
            subject_type=subject_type,
            supersedes=supersedes,
            identity_source=identity_source,
            self_review=self.self_review_enabled(),
            now=_now(),
        )
        self.state.review_decisions.append(decision)
        extra = {
            "phase": str(decision.phase),
            "decision_id": decision.decision_id,
            "decision_digest": audit_trail.decision_digest(decision),
            "decision_type": str(decision.decision_type),
            "subject": f"{decision.subject_type}:{decision.subject_id}",
            "artifact": decision.artifact,
        }
        if decision.supersedes:
            extra["supersedes"] = decision.supersedes
        self._stamp_trail(
            f"Review decision ({_PHASE_LABELS[decision.phase]})",
            decision.decided_by,
            "review_decision",
            identity_source=str(decision.identity_source),
            **extra,
        )
        return decision

    def _phase_decisions(self, phase: int) -> list[ReviewDecision]:
        return [d for d in self.state.review_decisions if d.phase == phase]

    def _check_review_decisions(self, gate: int) -> None:
        if gate not in (2, 3):
            return
        view = self.effective_view()
        missing = view.missing_for_gate.get(str(gate), [])
        if not self.review_decisions_required():
            # Older audits need no decisions, except to report a RACM control
            # that has no working paper and to correct a recorded conclusion
            # that contradicts a classification.
            no_paper = {f.control_id for f in view.findings if not f.has_working_paper}
            missing = [
                m
                for m in missing
                if (m.required == ["scope_limitation"] and m.subject_id in no_paper)
                or (m.subject_type == "engagement" and view.engagement_conclusion)
            ]
        if missing:
            listed = "; ".join(
                f"{m.subject_type} {m.subject_id}: {' or '.join(m.required)}"
                + (f" ({m.reason})" if m.subject_type == "engagement" else "")
                for m in missing
            )
            raise MissingReviewDecisionsError(
                f"{_GATE_LABELS[gate]} needs reviewer decisions first: {listed}.",
                [m.model_dump() for m in missing],
            )

    def _preparers(self) -> list[str]:
        """The declared preparer, from state and from the chained trail entry.

        Both are checked, so editing ``prepared_by`` in a stored snapshot does
        not lift the preparer restriction while the trail still records them.
        """
        names = [self.state.prepared_by]
        names += [
            e.get("human", "")
            for e in self.state.approval_trail
            if e.get("action") == "audit_created"
        ]
        return [n for n in names if n] or [""]

    def _check_sod(self, action: str, human_id: str, gate: int | None = None):
        self_review = self.self_review_enabled()
        for preparer in self._preparers():
            violation = sod_violation(
                action,
                human_id,
                preparer,
                self.state.approval_trail,
                gate=gate,
                self_review=self_review,
            )
            if violation:
                raise SegregationOfDutiesError(violation)

    def _require_transition(self, target: AuditStatus, source: AuditStatus) -> None:
        if not self.machine.can(target, source):
            raise InvalidTransitionError(self.machine.status, target)

    def unverified_evidence(self) -> list[str]:
        """Control IDs of working-paper findings whose quote does not verify."""
        papers = self.state.working_papers
        if papers is None:
            return []
        return unverified_findings(
            getattr(papers, "findings", None) or [], session_id=self.session_id
        )

    def unsupported_passes(self) -> dict[str, str]:
        """Control IDs whose conclusion of record is a "No exception" that the
        evidence cannot support -> why."""
        papers = self.effective_working_papers()
        if papers is None:
            return {}
        return unsupported_passes(papers.findings, session_id=self.session_id)

    def pass_notes(self) -> dict[str, str]:
        """Control IDs whose conclusion of record is a "No exception" -> what
        fails in the record it cites, if anything does or it cannot be told."""
        papers = self.effective_working_papers()
        if papers is None:
            return {}
        return pass_notes(papers.findings, session_id=self.session_id)

    def incomplete_collections(self) -> dict[str, str]:
        """Control IDs whose cited record is partial or failed -> which."""
        papers = self.state.working_papers
        if papers is None:
            return {}
        return incomplete_collections(papers.findings, session_id=self.session_id)

    def _accepted_by_override(self, field: str) -> set[str]:
        """Controls a supervisor accepted for the *current* papers, as listed in
        the override's ``field`` (unverified_controls | unsupported_passes |
        missing_findings). Each field waives only its own check.

        Only a Fieldwork QA override whose recorded artifact digest matches
        the working papers as they are now counts, so an override can never
        carry over to a re-run or edited set of working papers.
        """
        papers = self.state.working_papers
        if papers is None:
            return set()
        digest = audit_trail.artifact_digest(papers)
        for e in reversed(self.state.approval_trail):
            if (
                e.get("action") == "qa_override"
                and e.get("gate") == f"QA Override ({_PHASE_LABELS[2]})"
                and e.get("artifact_digest") == digest
            ):
                return _split_ids(e.get(field, ""))
        return set()

    def _proven_tolerances(self) -> dict[str, Tolerance]:
        if self.state.racm_plan is None:
            return {}
        return proven_tolerances(
            self.state.racm_plan,
            self.state.theme,
            self.state.business_context,
            self.state.approval_trail,
        )

    def _check_evidence_for_gate_2(self) -> None:
        # Counted again from the records, also for a pass without counted failures;
        # no override waives it.
        papers = self.effective_working_papers()
        tolerances = self._proven_tolerances()
        wrong = [
            f
            for f in (papers.findings if papers else [])
            if (f.counted_failures or f.result == FindingResult.NO_EXCEPTION)
            and f.counted_failures
            != counted_failures(f, tolerances.get(f.control_id), self.session_id)
        ]
        if wrong:
            ids = ", ".join(f.control_id for f in wrong)
            # Rework writes a number that is missing; a withdrawal would leave none.
            withdraw = all(f.counted_failures for f in wrong)
            raise UnverifiedEvidenceError(
                f"Gate 2 cannot be approved: the failures of {ids} do not "
                "match the evidence and the tolerance of the control any more. Return "
                "the fieldwork for rework"
                + (", or withdraw the pass with a challenge." if withdraw else ".")
            )
        unverified = self.unverified_evidence()
        accepted = self._accepted_by_override("unverified_controls")
        not_accepted = [c for c in unverified if c not in accepted]
        if not_accepted:
            raise UnverifiedEvidenceError(
                "Gate 2 cannot be approved: evidence quotes for "
                + ", ".join(not_accepted)
                + " do not verify against the evidence vault. Return the "
                "fieldwork for rework, or have the evidence restored."
            )
        accepted = self._accepted_by_override("unsupported_passes")
        unsupported = [
            f"{c}: {reason}"
            for c, reason in self.unsupported_passes().items()
            if c not in accepted
        ]
        if unsupported:
            raise UnverifiedEvidenceError(
                f"Gate 2 cannot be approved: {'; '.join(unsupported)}. Return the "
                "fieldwork for rework, or withdraw the pass with a challenge."
            )

    def _completeness_violations(
        self, phase: int, artifact: Any, *, approved: bool = False
    ) -> list[LintViolation]:
        """What is missing or contradictory in a phase's artifact.

        Exact ID checks (:mod:`swarm.linters`) that hold whatever
        ``AUDIT_STRICT_LINTER`` says. Exceptions are judged on the effective
        working papers. ``approved``: the artifact already passed its gate.
        Fails closed: an error while checking is a violation.
        """
        try:
            if phase == 1:
                return linters.racm_completeness(artifact, approved=approved)
            if phase == 2:
                if self.state.racm_plan is None:
                    raise ValueError("there is no approved RACM")
                return linters.papers_completeness(artifact, self.state.racm_plan)
            papers = self.effective_working_papers()
            if papers is None:
                raise ValueError("there are no working papers")
            return linters.deficiency_completeness(
                artifact.deficiency_evaluations, papers
            )
        except Exception as exc:
            logger.error(
                "Completeness check failed to run\n%s",
                redact_error_text(traceback.format_exc()),
            )
            return [
                LintViolation(
                    "LINTER_ERROR",
                    f"PHASE_{phase}",
                    f"The completeness check could not run ({redact_error_text(str(exc))}); fails closed.",
                )
            ]

    def _check_completeness(self, gate: int) -> None:
        """Refuse a gate while this or an earlier artifact is incomplete.

        A RACM control without a finding passes Gate 2 only if an override of
        these exact papers accepted it. At Gate 3 the scope limitation it needs
        is checked with the other reviewer decisions.
        """
        accepted = self._accepted_by_override("missing_findings")
        current: list[str] = []
        earlier: list[str] = []
        fieldwork: list[str] = []
        for phase in range(1, gate + 1):
            for v in self._completeness_violations(
                phase,
                getattr(self.state, _ARTIFACT_FIELDS[phase]),
                approved=phase < gate,
            ):
                if v.overridable and (gate == 3 or v.subject_id in accepted):
                    continue
                if phase == gate:
                    current.append(v.message)
                else:
                    (fieldwork if phase == 2 else earlier).append(v.message)
        if current:
            current.append("Return the phase for rework.")
        if fieldwork:
            fieldwork.append("Send the audit back to fieldwork.")
        if earlier:
            earlier.append(
                "This is in the plan already approved at Gate 1, so it needs a "
                "new audit."
            )
        if current or fieldwork or earlier:
            raise IncompleteAuditError(
                f"{_GATE_LABELS[gate]} cannot be approved: "
                + " ".join(current + fieldwork + earlier)
            )

    def _artifacts(self) -> dict[str, Any]:
        return {
            f: getattr(self.state, f) or self.unreadable_artifacts.get(f)
            for f in _ARTIFACT_FIELDS.values()
        }

    def approvals_in_force(self) -> frozenset[int]:
        """Numbers of the gates approved for the current artifacts."""
        return audit_trail.approvals_in_force(
            self.state.approval_trail, self._artifacts()
        )

    def _check_earlier_approvals(self, gate: int) -> None:
        """Refuse a gate unless every earlier one was approved for the current
        artifacts, the rule :meth:`verify_trail` applies to a report."""
        missing = audit_trail.missing_approvals(
            self.state.approval_trail, self._artifacts(), gate
        )
        if missing:
            raise ApprovalMissingError(
                f"{_GATE_LABELS[gate]} cannot be approved: there is no approval in "
                f"force for the current artifact at {', '.join(missing)}."
            )

    def _approve_gate(
        self,
        gate: int,
        human_id: str,
        identity_source: str = IdentitySource.DECLARED.value,
    ) -> None:
        """Validate, apply policy, stamp, then transition — in that order.

        Nothing is transitioned or stamped when any check fails, and nothing
        is transitioned when the stamp fails.
        """
        human_id = _require_identity(human_id, "human_id")
        identity_source = _identity_source(identity_source)
        target = {
            1: AuditStatus.RUNNING_PHASE_2,
            2: AuditStatus.RUNNING_PHASE_3,
            3: AuditStatus.COMPLETED,
        }[gate]
        self._require_transition(target, AuditStatus(f"WAITING_HUMAN_GATE_{gate}"))
        self._check_sod("gate_approval", human_id, gate=gate)
        if gate == 2:
            self._check_evidence_for_gate_2()
        field = _ARTIFACT_FIELDS[gate]
        artifact = getattr(self.state, field)
        if artifact is None:
            raise PhaseArtifactMissingError(
                f"{_GATE_LABELS[gate]} has no {field} to approve."
            )
        self._check_completeness(gate)
        self._check_earlier_approvals(gate)
        self._check_review_decisions(gate)

        # The approval seals the artifact and the decisions of this phase
        # recorded so far (a later change to either is reported by
        # verify_trail as a change since approval).
        sealed: dict[str, str] = {}
        if gate in (2, 3):
            phase_decisions = self._phase_decisions(gate)
            sealed = {
                "decisions_digest": audit_trail.decisions_digest(phase_decisions),
                "decisions_count": str(len(phase_decisions)),
            }

        self._stamp_trail(
            _GATE_LABELS[gate],
            human_id,
            "gate_approval",
            identity_source=identity_source,
            artifact=field,
            artifact_digest=audit_trail.artifact_digest(artifact),
            **sealed,
            **self._run_provenance_extra(gate),
        )
        # After the stamp: a status read meanwhile must not say COMPLETED
        # without its approval.
        transition = {
            1: self.machine.approve_gate_1,
            2: self.machine.approve_gate_2,
            3: self.machine.approve_gate_3,
        }[gate]
        transition()
        if gate == 1 and not self.state.evidence_source:
            self.state.evidence_source = EvidenceSource.NONE
        self._commit_status()
        if gate == 3:
            self.state.current_human_dossier = (
                f"Audit completed: the final report was approved at "
                f"{_GATE_LABELS[3]} by {human_id}."
            )
        else:
            self.state.current_human_dossier = (
                f"{_GATE_LABELS[gate]} approved by {human_id}. "
                f"{_PHASE_LABELS[gate + 1]} is running."
            )

    def begin_phase_1(self) -> None:
        """Transition to RUNNING_PHASE_1 — call before spawning the phase 1 thread."""
        self.machine.start_phase_1()
        self._commit_status()
        self.state.current_human_dossier = "Planning is running."

    def begin_phase_2(
        self, human_id: str, identity_source: str = IdentitySource.DECLARED.value
    ) -> None:
        """Gate 1 approval: stamp the trail, then transition to RUNNING_PHASE_2.

        Raises:
            InvalidTransitionError: if the flow is not at WAITING_HUMAN_GATE_1
                (nothing is transitioned or stamped).
            SegregationOfDutiesError: if ``human_id`` prepared the audit.
            PhaseArtifactMissingError: if there is no RACM to approve.
            ValueError: if ``human_id`` is blank.
        """
        self._approve_gate(1, human_id, identity_source)

    def begin_phase_3(
        self, human_id: str, identity_source: str = IdentitySource.DECLARED.value
    ) -> None:
        """Gate 2 approval: stamp the trail, then transition to RUNNING_PHASE_3.

        Re-runs the deterministic evidence check first, then (when the audit
        requires them) checks the reviewer decisions Gate 2 needs.

        Raises:
            InvalidTransitionError: if the flow is not at WAITING_HUMAN_GATE_2.
            SegregationOfDutiesError: if ``human_id`` prepared the audit.
            UnverifiedEvidenceError: if a finding's quote no longer verifies
                or cannot support its "No exception" (and was not accepted by a
                supervisor override of these exact working papers).
            MissingReviewDecisionsError: if required sign-offs are missing.
            ValueError: if ``human_id`` is blank.
        """
        self._approve_gate(2, human_id, identity_source)

    def finalize_audit(
        self, human_id: str, identity_source: str = IdentitySource.DECLARED.value
    ) -> None:
        """Gate 3 approval: stamp the trail, then mark the audit COMPLETED.

        Raises:
            InvalidTransitionError: if the flow is not at WAITING_HUMAN_GATE_3.
            SegregationOfDutiesError: if ``human_id`` prepared the audit or
                approved Gate 2 (see ``review_policy.DISTINCT_APPROVER_GATES``).
            MissingReviewDecisionsError: if required classifications, scope
                limitations or the engagement conclusion are missing.
            ValueError: if ``human_id`` is blank.
        """
        self._approve_gate(3, human_id, identity_source)

    def retry_phase(
        self,
        phase: int,
        human_id: str,
        identity_source: str = IdentitySource.DECLARED.value,
    ) -> None:
        """Re-open a QA-rejected or errored phase: → RUNNING_PHASE_n.

        The caller then runs the matching ``generate_*`` method. The retry is
        recorded in the approval trail. Anyone, including the preparer, may
        retry: a retry re-runs the preparation, it does not review it.

        Raises:
            InvalidTransitionError: unless the flow is in QA_REJECTED_PHASE_n
                or ERROR_PHASE_n.
            ValueError: if ``human_id`` is blank or ``phase`` is not 1-3.
        """
        if phase not in _PHASE_LABELS:
            raise ValueError("phase must be 1, 2, or 3")
        human_id = _require_identity(human_id, "human_id")
        identity_source = _identity_source(identity_source)
        previous = self.machine.status.value
        self.machine.retry_phase(phase)
        self._commit_status()
        self._stamp_trail(
            f"Retry ({_PHASE_LABELS[phase]})",
            human_id,
            "retry",
            identity_source=identity_source,
            previous_status=previous,
            previous_reason=redact_error_text(self.state.qa_rejection_reason or ""),
            **self._run_provenance_extra(phase),
        )
        self.state.current_human_dossier = (
            f"{_PHASE_LABELS[phase]} retry requested by {human_id}; the phase is "
            "running again."
        )

    def return_for_rework(
        self,
        phase: int,
        human_id: str,
        notes: str,
        identity_source: str = IdentitySource.DECLARED.value,
        gate: int | None = None,
    ) -> None:
        """Reviewer returns the phase at its gate: WAITING_HUMAN_GATE_n → RUNNING_PHASE_n.

        ``gate`` is the gate the reviewer acts at, by default the phase's own.
        ``phase=2, gate=3`` sends the audit back to Fieldwork: the report draft
        is dropped (the trail keeps its digest) and the Gate 2 approval no
        longer counts (``trail.cancelled_approvals``). Without ``gate=3`` it is
        refused at Gate 3, so a Gate 2 return that arrives late drops nothing.

        The review notes are recorded in the approval trail and fed to the
        re-run as feedback (same crew input the QA retries use). The caller
        then runs the matching ``generate_*`` method.

        Raises:
            InvalidTransitionError: unless the flow is waiting at ``gate``.
            SegregationOfDutiesError: if ``human_id`` prepared the audit.
            ValueError: if ``human_id``/``notes`` are blank, ``phase`` is
                invalid or cannot be returned from ``gate``.
        """
        if phase not in _PHASE_LABELS:
            raise ValueError("phase must be 1, 2, or 3")
        gate = phase if gate is None else gate
        to_fieldwork = (phase, gate) == (2, 3)
        if gate != phase and not to_fieldwork:
            raise ValueError(f"phase {phase} cannot be returned from gate {gate}")
        human_id = _require_identity(human_id, "human_id")
        notes = _require_text(notes, "notes")
        identity_source = _identity_source(identity_source)
        self._require_transition(
            AuditStatus(f"RUNNING_PHASE_{phase}"),
            AuditStatus(f"WAITING_HUMAN_GATE_{gate}"),
        )
        self._check_sod("return_for_rework", human_id)
        field = _ARTIFACT_FIELDS[phase]
        artifact = getattr(self.state, field)
        if to_fieldwork:
            self.machine.return_to_fieldwork()
        else:
            self.machine.return_for_rework(phase)
        self._commit_status()
        extra = {"notes": notes, "artifact": field}
        if artifact is not None:
            extra["artifact_digest"] = audit_trail.artifact_digest(artifact)
        if to_fieldwork:
            extra["returned_from"] = _GATE_LABELS[3]
            if self.state.final_report is not None:
                extra["discarded_report_digest"] = audit_trail.artifact_digest(
                    self.state.final_report
                )
        extra.update(self._run_provenance_extra(phase))
        self._stamp_trail(
            f"Return for rework ({_PHASE_LABELS[phase]})",
            human_id,
            "return_for_rework",
            identity_source=identity_source,
            **extra,
        )
        self.state.qa_rejection_reason = None
        self.state.current_human_dossier = (
            f"{_PHASE_LABELS[phase]} returned for rework by {human_id}: {notes} "
            "The phase is re-running with these review notes."
        )
        if to_fieldwork:
            self.state.final_report = None
            self.state.current_human_dossier += (
                " The report draft was dropped and Gate 2 must be approved again."
            )

    def override_qa_rejection(
        self,
        phase: int,
        human_id: str,
        reason: str,
        identity_source: str = IdentitySource.DECLARED.value,
    ) -> None:
        """Supervisor override: accept a QA-rejected artifact as-is.

        Moves QA_REJECTED_PHASE_n → WAITING_HUMAN_GATE_n, so the normal human
        gate approval still follows. The override, the approver and the
        justification are recorded in the approval trail together with the QA
        rejection being overridden, the digest of the accepted artifact and
        (Fieldwork) the controls whose evidence quotes did not verify, those whose
        evidence cannot support their "No exception", and the RACM controls
        without a finding, which the reviewer decisions then still ask for. Any other completeness
        failure cannot be overridden: no reviewer decision could resolve it
        (ADR-011), so the phase is retried.

        Raises:
            InvalidTransitionError: unless the flow is in QA_REJECTED_PHASE_n.
            SegregationOfDutiesError: if ``human_id`` prepared the audit.
            PhaseArtifactMissingError: if the phase produced no artifact to accept.
            IncompleteAuditError: if the artifact contradicts itself or another.
            ValueError: if ``human_id``/``reason`` are blank or ``phase`` invalid.
        """
        if phase not in _PHASE_LABELS:
            raise ValueError("phase must be 1, 2, or 3")
        human_id = _require_identity(human_id, "human_id")
        reason = _require_text(reason, "reason")
        identity_source = _identity_source(identity_source)
        target = AuditStatus(f"WAITING_HUMAN_GATE_{phase}")
        self._require_transition(target, AuditStatus(f"QA_REJECTED_PHASE_{phase}"))
        self._check_sod("qa_override", human_id)
        artifact = getattr(self.state, _ARTIFACT_FIELDS[phase])
        if artifact is None:
            raise PhaseArtifactMissingError(
                f"Phase {phase} has no {_ARTIFACT_FIELDS[phase]} to accept — "
                "retry the phase instead."
            )
        violations = self._completeness_violations(phase, artifact)
        blocking = [v.message for v in violations if not v.overridable]
        if blocking:
            raise IncompleteAuditError(
                f"{' '.join(blocking)} No reviewer decision can resolve this — "
                "retry the phase instead."
            )
        missing = [v.subject_id for v in violations]
        tolerances = self._check_tolerances() if phase == 1 else ""
        overridden = redact_error_text(self.state.qa_rejection_reason or "")
        extra = {
            "reason": reason,
            "qa_rejection_reason": overridden,
            "artifact": _ARTIFACT_FIELDS[phase],
            "artifact_digest": audit_trail.artifact_digest(artifact),
        }
        unverified = self.unverified_evidence() if phase == 2 else []
        if unverified:
            extra["unverified_controls"] = _join_ids(unverified)
        unsupported = list(self.unsupported_passes()) if phase == 2 else []
        if unsupported:
            extra["unsupported_passes"] = _join_ids(unsupported)
        if missing:
            extra["missing_findings"] = _join_ids(missing)
        extra.update(self._run_provenance_extra(phase))
        self.machine.override_qa(phase)
        self._commit_status()
        self._stamp_trail(
            f"QA Override ({_PHASE_LABELS[phase]})",
            human_id,
            "qa_override",
            identity_source=identity_source,
            **extra,
        )
        self.state.qa_rejection_reason = None
        note = (
            f" Accepted with unverified evidence for: {', '.join(unverified)}."
            if unverified
            else ""
        )
        if unsupported:
            note += (
                " Accepted 'No exception' against the evidence check for: "
                f"{', '.join(unsupported)}."
            )
            above = [
                f"{f.control_id}: {block.failed} of {block.total} failures, above the "
                f"limit of {block.limit}"
                for f in getattr(artifact, "findings", [])
                if (block := f.counted_failures) and block.above_limit
            ]
            if above:
                note += f" {'; '.join(above)}."
        if missing:
            note += (
                f" Accepted without a working paper for: {', '.join(missing)}; "
                "record each as a scope limitation before Gate 3."
            )
        self.state.current_human_dossier = (
            f"{_PHASE_LABELS[phase]} QA rejection overridden by {human_id}: {reason}."
            f"{note}{tolerances} Review the artifact before approving the gate."
        )

    def _check_tolerances(self) -> str:
        """Drop unproven tolerances on the way to Gate 1; the note about them."""
        if self.state.racm_plan is None:
            return ""
        return check_tolerances(
            self.state.racm_plan,
            self.state.theme,
            self.state.business_context,
            self.state.approval_trail,
        )

    # ── Shared phase runner ──────────────────────────────────────────────────

    def _carried_feedback(self, phase: int) -> str | None:
        """Feedback text a human-initiated re-run of ``phase`` starts with.

        * the reviewer's notes, if this round began with a return for rework;
        * the latest QA rejection reason retried since (a retry after an error
          carries an error message, not feedback).

        Reads the trail back through this phase's retries to the return they
        repeat; any other entry ends the round, so older notes never leak into
        a later run. The trail is persisted, so this also survives an API
        restart.
        """
        label = _PHASE_LABELS[phase]
        notes = reason = ""
        for e in reversed(self.state.approval_trail):
            step = (e.get("action"), e.get("gate"))
            if step[0] == "aws_account_checked":
                continue
            if step == ("return_for_rework", f"Return for rework ({label})"):
                notes = (e.get("notes") or "").strip()
                break
            if step != ("retry", f"Retry ({label})"):
                break
            if not reason and e.get("previous_status") == f"QA_REJECTED_PHASE_{phase}":
                reason = redact_error_text((e.get("previous_reason") or "").strip())
        feedback = _REWORK_FEEDBACK.format(notes=notes) if notes else ""
        if reason:
            feedback += _QA_FEEDBACK[phase][1].format(reason=reason)
        return feedback or None

    def _seed_feedback(self, phase: int, inputs: dict[str, Any]) -> None:
        feedback = self._carried_feedback(phase)
        if feedback:
            inputs[_QA_FEEDBACK[phase][0]] = feedback

    def fail_phase(self, phase: int, reason: str) -> None:
        """RUNNING_PHASE_n → ERROR_PHASE_n, from where the phase can be retried."""
        reason = redact_error_text(reason)
        run = self._latest_run_for_phase(phase)
        if run is not None and run.outcome == "running":
            run.ended_at = _now()
            run.outcome = "error"
        self.state.qa_rejection_reason = reason
        self.state.current_human_dossier = (
            f"{_PHASE_LABELS[phase]} stopped with an error: {reason} "
            "Retry the phase once the cause is fixed."
        )
        self.machine.error_phase(phase)
        self._commit_status()

    def _evidence_rejection(self, phase: int, artifact: Any) -> str | None:
        """Deterministic check of the Fieldwork artifact's evidence quotes, and
        of whether each quoted record can support a "No exception".

        None when it passes (or does not apply). Fails closed: an unexpected
        error while checking is a rejection.
        """
        if phase != 2 or artifact is None:
            return None
        try:
            findings = getattr(artifact, "findings", None) or []
            unverified = unverified_findings(findings, session_id=self.session_id)
            unsupported = unsupported_passes(findings, session_id=self.session_id)
        except Exception as exc:
            logger.error(
                "Evidence check failed to run\n%s",
                redact_error_text(traceback.format_exc()),
            )
            return (
                "Deterministic evidence check could not run "
                f"({redact_error_text(str(exc))}); fails closed."
            )
        rejections = []
        if unverified:
            rejections.append(
                _EVIDENCE_REJECTION.format(controls=", ".join(unverified))
            )
        if unsupported:
            reasons = "; ".join(f"{c}: {reason}" for c, reason in unsupported.items())
            rejections.append(_UNSUPPORTED_PASS_REJECTION.format(reasons=reasons))
        return " ".join(rejections) or None

    def lint_phase_artifact(self, phase: int, artifact: Any = None) -> Any:
        """Run the deterministic Audit Factory linters (`D1`–`D14` + `TRAP-1`–`TRAP-5`)
        on the phase artifact (`racm_plan`, `working_papers`, or `final_report`).
        """
        target = (
            artifact
            if artifact is not None
            else getattr(self.state, _ARTIFACT_FIELDS[phase], None)
        )
        if target is None:
            return LintReport(ran=False)
        try:
            if phase == 1:
                return linters.lint_racm(target)
            if phase == 2 and self.state.racm_plan is not None:
                return linters.lint_working_papers(
                    target,
                    racm=self.state.racm_plan,
                    session_id=self.session_id,
                    verify_vault_quotes=False,
                )
            if phase == 3 and self.state.racm_plan is not None:
                papers = self.effective_working_papers()
                if papers is not None:
                    expected_scale = deficiency_scale_for_scope(
                        self.state.theme,
                        self.state.business_context,
                        self.state.frameworks,
                    )
                    return linters.lint_report(
                        target,
                        papers=papers,
                        racm=self.state.racm_plan,
                        expected_scale=expected_scale,
                    )
        except Exception as exc:
            if os.environ.get("AUDIT_STRICT_LINTER", "").strip() == "1":
                logger.error(
                    "Deterministic linter failed for phase %d (strict mode — failing closed)\n%s",
                    phase,
                    redact_error_text(traceback.format_exc()),
                )
                return LintReport(
                    violations=[
                        LintViolation(
                            rule_id="LINTER_ERROR",
                            subject_id=f"PHASE_{phase}",
                            message=(
                                "Deterministic linter raised an unexpected error "
                                f"({type(exc).__name__}: {redact_error_text(str(exc))}); "
                                "strict mode fails closed."
                            ),
                            severity="error",
                        )
                    ]
                )
            logger.error(
                "Deterministic linter did not run for phase %d\n%s",
                phase,
                redact_error_text(traceback.format_exc()),
            )
        return LintReport(ran=False)

    def _phase_masking_session(self, source: str) -> MaskingSession | None:
        if not should_mask(source=source, mask_terms=self.state.mask_terms):
            return None
        terms = tuple(normalize_mask_terms(self.state.mask_terms))
        if self._masking_session is None or self._masking_session.mask_terms != terms:
            self._masking_session = MaskingSession(mask_terms=terms)
        return self._masking_session

    def _stamp_account_check(
        self, result: str, observed: str = "", *, attempt: int
    ) -> None:
        """Record an account check, unless the automatic retry only repeats it."""
        trail = self.state.approval_trail
        last = aws_identity.latest_account_check(trail)
        if attempt == 1 or (result, observed) != (
            last.get("result"),
            last.get("aws_account_fingerprint", ""),
        ):
            entry = {
                "gate": "AWS account check (Fieldwork)",
                "human": "",
                "timestamp": _now(),
                "action": "aws_account_checked",
                "identity_source": audit_trail.SYSTEM_IDENTITY_SOURCE,
                "result": result,
            }
            expected = self.expected_account_fingerprint()
            if expected:
                entry["expected_account_fingerprint"] = expected
            if observed:
                entry["aws_account_fingerprint"] = observed
            audit_trail.append_entry(trail, entry)
        self.state.aws_account_fingerprint = aws_identity.observed_account_fingerprint(
            trail
        )

    def _check_aws_account_identity(self, source: str, *, attempt: int) -> None:
        """Verify the caller AWS account fingerprint before Phase 2 fieldwork.

        When an expected fingerprint is sealed on the audit, anything but a match
        raises, so the phase fails closed into ``ERROR_PHASE_2`` before evidence
        collection or any LLM call: an STS error, a missing
        ``VAULT_ENCRYPTION_KEY`` for ``hmac-sha256:``, another account, or a
        Prowler file that cannot be read or holds another account's findings. So
        does a trail that was changed, because it holds the expected fingerprint;
        nothing is added to it.
        Without an expected fingerprint, an STS failure logs a warning and the
        run goes on.

        Every other outcome is stamped, so that an earlier run's account is never read
        as this run's. ``DEMO_MODE`` calls nothing, and is stamped (``skipped``)
        only if there is such an earlier check.
        """
        previous = (
            aws_identity.observed_account_fingerprint(self.state.approval_trail)
            if attempt > 1
            else ""
        )
        self.state.aws_account_fingerprint = ""
        problem = self.trail_problem()
        if problem:
            raise aws_identity.AccountFingerprintError(problem)
        if source == EvidenceSource.DEMO or demo_mode_enabled():
            if aws_identity.latest_account_check(self.state.approval_trail):
                self._stamp_account_check("skipped", attempt=attempt)
            return
        expected = self.expected_account_fingerprint()
        prowler_path = os.environ.get("PROWLER_FINDINGS_PATH")
        if not expected and (
            prowler_path
            or (source == EvidenceSource.CLIENT and not may_go_to_a_model(source))
        ):
            self._stamp_account_check("skipped", attempt=attempt)
            return
        try:
            if (
                expected.startswith("hmac-sha256:")
                and derive_labelled_key(aws_identity.ACCOUNT_FINGERPRINT_KEY_LABEL)
                is None
            ):
                raise aws_identity.AccountFingerprintError(
                    "Expected AWS account fingerprint uses hmac-sha256, but "
                    "VAULT_ENCRYPTION_KEY is not set so the caller account cannot "
                    "be verified."
                )
            observed = aws_identity.fetch_caller_account_fingerprint()
        except Exception as exc:
            redacted = redact_error_text(str(exc))
            if expected:
                self._stamp_account_check("error", attempt=attempt)
                raise aws_identity.AccountFingerprintError(
                    f"AWS account verification failed: {redacted}"
                ) from exc
            self._stamp_account_check("unavailable", attempt=attempt)
            logger.warning("AWS account fingerprint check skipped: %s", redacted)
            return

        if not expected:
            if previous and observed != previous:
                self._stamp_account_check("mismatch", observed, attempt=attempt)
                raise aws_identity.AccountFingerprintError(
                    f"AWS account fingerprint changed during Phase 2 retry: "
                    f"expected {previous}, observed {observed}."
                )
            self._stamp_account_check("observed", observed, attempt=attempt)
            return

        try:
            aws_identity.verify_account_fingerprint(expected, observed)
        except Exception:
            self._stamp_account_check("mismatch", observed, attempt=attempt)
            raise
        result = "matched"
        if prowler_path:
            try:
                scan = read_prowler_file(prowler_path)
            except Exception as exc:
                self._stamp_account_check("error", observed, attempt=attempt)
                reason = getattr(exc, "strerror", None) or exc
                raise aws_identity.AccountFingerprintError(
                    "The account of the Prowler file (PROWLER_FINDINGS_PATH) cannot "
                    f"be verified: {reason}"
                ) from exc
            try:
                result = aws_identity.check_scanner_accounts(expected, scan)
            except Exception:
                self._stamp_account_check(
                    "scanner_file_mismatch", observed, attempt=attempt
                )
                raise
        self._stamp_account_check(result, observed, attempt=attempt)

    def _run_crew_with_qa(
        self,
        phase: int,
        build_crew: Callable[[], Any],
        inputs: dict[str, Any],
        *,
        qa_task: str,
        artifact_from: Callable[[CrewResultAdapter], Any],
    ) -> bool:
        """Run a phase crew with one automatic QA-driven retry.

        After the QA agent, Fieldwork artifacts also go through the
        deterministic evidence check, and every artifact through the
        completeness check; a failure there counts as a QA rejection (same
        retry-once path; see ``override_qa_rejection`` for what a supervisor
        may accept).

        On success stores the artifact in state and returns True, leaving the
        machine in RUNNING_PHASE_n for the caller to complete. On failure it
        has already transitioned to QA_REJECTED_PHASE_n / ERROR_PHASE_n and
        returns False.
        """
        label = _PHASE_LABELS[phase]
        field = _ARTIFACT_FIELDS[phase]
        feedback_key, feedback_template = _QA_FEEDBACK[phase]
        # Feedback the run started with (reviewer notes / earlier QA reason)
        # is kept when an auto-retry adds the new QA reason.
        seeded_feedback = str(inputs.get(feedback_key, "") or "")
        if seeded_feedback:
            inputs[feedback_key] = seeded_feedback + _FEEDBACK_RULES[phase]
        rejection: str | None = None
        qa_rejected = False
        evidence_rejected = False
        incomplete = False
        linter_rejected = False
        artifact: Any = None
        drafts: dict[str, str] = {}
        risks: dict[str, str] | None = None
        # Generation provenance for this attempted run (ADR-010): started
        # now, filled in as the run progresses, and never removed even if
        # every attempt fails.
        gen_run = self._start_generation_run(phase)

        for attempt in range(1, _MAX_QA_ATTEMPTS + 1):
            gen_run.attempts = attempt
            run = "crew" if attempt == 1 else "crew retry"
            try:
                source = self._evidence_source(phase)
                if attempt > 1 and source != gen_run.evidence_source:
                    raise RuntimeError(
                        "the evidence source changed from "
                        f"{gen_run.evidence_source!s} to {source!s} since the first "
                        "attempt"
                    )
                gen_run.evidence_source = source
                enforce_cross_family()
                if phase == 2:
                    # Before recording evidence source or building/running the
                    # fieldwork crew (zero evidence/LLM calls on mismatch).
                    self._check_aws_account_identity(source, attempt=attempt)
                    for key, text in inputs.items():
                        inputs[key] = without_app_mark(str(text))
                    inputs["aws_account_check"] = aws_identity.account_check_line(
                        self.state.approval_trail
                    )
                if phase == 2 and attempt == 1:
                    # Before the crew runs: it can fail after it has read AWS.
                    self._keep_evidence_source(source)
                mask_session = self._phase_masking_session(source)
                gen_run.prompts_masked = (
                    mask_session is not None and not gen_run.demo_mode
                )
                regions_ctx = (
                    aws_regions_context(self.aws_regions())
                    if phase == 2
                    else nullcontext()
                )
                with (
                    prompts_hold(source),
                    masking_context(mask_session),
                    previous_drafts(drafts),
                    regions_ctx,
                ):
                    result = build_crew().kickoff(inputs=inputs)
                adapter = CrewResultAdapter(result)
                qa_output = adapter.get(qa_task).pydantic
                artifact = artifact_from(adapter)
                if phase == 2 and artifact is not None:
                    artifact = with_counted_failures(
                        artifact, self._proven_tolerances(), self.session_id
                    )
                # A retry that is shown its draft keeps that draft's risks and IDs,
                # not those of the new list, where an ID can be another risk.
                if phase == 1 and not drafts:
                    # Shown only, so a crew without the list (a replay) may go on.
                    lists = [
                        t for t in result.tasks_output if t.name == "weighting_task"
                    ]
                    risks = listed_risks(lists[-1].raw) if lists else {}
            except Exception as exc:
                logger.error(
                    "%s %s failed\n%s",
                    label,
                    run,
                    redact_error_text(traceback.format_exc()),
                )
                self.fail_phase(phase, f"{label} {run} error: {exc}")
                return False

            qa_reason = _qa_rejection(qa_output)
            evidence_reason = self._evidence_rejection(phase, artifact)
            violations: list[LintViolation] = []
            lint_result = LintReport(ran=False)
            if artifact is not None:
                violations = self._completeness_violations(phase, artifact)
                lint_result = self.lint_phase_artifact(phase, artifact)
            completeness_reason = LintReport(violations).to_feedback()
            gen_run.linter_passed = lint_result.passed if lint_result.ran else None
            gen_run.linter_violations = [v.rule_id for v in lint_result.errors]

            linter_reason = (
                LintReport(
                    [v for v in lint_result.errors if v not in violations]
                ).to_feedback()
                if os.environ.get("AUDIT_STRICT_LINTER", "").strip() == "1"
                else ""
            )
            qa_rejected = qa_reason is not None
            evidence_rejected = evidence_reason is not None
            incomplete = bool(completeness_reason)
            linter_rejected = bool(linter_reason)
            reasons = [
                r
                for r in (
                    qa_reason,
                    evidence_reason,
                    completeness_reason,
                    linter_reason,
                )
                if r
            ]
            rejection = redact_error_text(" ".join(reasons)) if reasons else None
            if rejection is None:
                break
            if attempt < _MAX_QA_ATTEMPTS:
                logger.warning(
                    "%s QA rejected (attempt %d) — auto-retrying with feedback: %s",
                    label,
                    attempt,
                    rejection,
                )
                inputs[feedback_key] = (
                    seeded_feedback
                    + feedback_template.format(reason=rejection)
                    + _FEEDBACK_RULES[phase]
                )
                # Only this run's draft: a retry or rework by a person starts anew.
                if gen_run.provider in _NO_ROOM_FOR_DRAFT:
                    logger.info(
                        "%s retry does not get its previous draft: %s may not have "
                        "room for it",
                        label,
                        gen_run.provider,
                    )
                elif not gen_run.demo_mode:
                    drafts = previous_draft_texts(phase, artifact)
        else:
            logger.error(
                "%s QA rejected again after auto-retry — no further retries; "
                "phase %d halted in QA_REJECTED_PHASE_%d: %s",
                label,
                phase,
                phase,
                rejection,
            )
            # Keep the rejected draft so a supervisor can review / override it.
            # Replace (or clear) any older draft so an override can never
            # accept an artifact from a previous run of this phase.
            try:
                setattr(self.state, field, artifact)
                if phase == 1:
                    self.state.listed_risks = risks
            except Exception:
                logger.warning("Rejected %s draft failed validation", field)
                setattr(self.state, field, None)
            gen_run.ended_at = _now()
            gen_run.outcome = "qa_rejected"
            self.state.qa_rejection_reason = rejection
            by_parts: list[str] = []
            if qa_rejected:
                by_parts.append("rejected by the QA reviewer")
            if evidence_rejected:
                by_parts.append("failed the deterministic evidence check")
            if incomplete:
                by_parts.append("failed the completeness check")
            if linter_rejected:
                by_parts.append("failed the deterministic audit linter")
            by = (
                " and ".join(by_parts)
                if by_parts
                else "rejected by the phase quality gate"
            )
            self.state.current_human_dossier = (
                f"{label} draft {by} after one automatic retry: {rejection} "
                "Review the draft, then retry the phase or approve it with a "
                "written justification."
            )
            self.machine.reject_phase(phase)
            self._commit_status()
            return False

        if artifact is None:
            self.fail_phase(
                phase,
                f"{label} crew produced no {field}: the output could not be "
                "parsed into the required schema.",
            )
            return False
        try:
            setattr(self.state, field, artifact)
            if phase == 1:
                self.state.listed_risks = risks
        except Exception as exc:
            logger.error(
                "%s artifact failed validation\n%s",
                label,
                redact_error_text(traceback.format_exc()),
            )
            self.fail_phase(phase, f"{label} crew produced an invalid {field}: {exc}")
            return False
        gen_run.ended_at = _now()
        gen_run.outcome = "qa_approved"
        return True

    # ── Crew construction ────────────────────────────────────────────────────

    def _build_crew(self, phase: int, event_callback: Any = None) -> Any:
        """The phase crew, or its fixed-output stand-in when DEMO_MODE is on.

        Only the crew is swapped in demo mode; QA gating, the state machine
        and the approval trail run exactly as for a real crew.
        """
        if demo_mode_enabled():  # raises in production/staging
            return DemoCrew(
                phase,
                event_callback=event_callback,
                reject=demo_reject_phase() == phase and not self._was_retried(phase),
                session_id=self.session_id,
            )
        if phase == 2:
            return FieldworkCrew(
                self.session_id,
                event_callback=event_callback,
                skill_context=self._skill_context,
                selected_tools=self.selected_tools(),
            ).crew()
        crew_cls = {1: PlanningCrew, 3: ReportingCrew}[phase]
        return crew_cls(
            self.session_id,
            event_callback=event_callback,
            skill_context=self._skill_context,
        ).crew()

    def _was_retried(self, phase: int) -> bool:
        gate = f"Retry ({_PHASE_LABELS[phase]})"
        return any(
            e.get("action") == "retry" and e.get("gate") == gate
            for e in self.state.approval_trail
        )

    # ── Crew inputs ──────────────────────────────────────────────────────────
    # Every ``{placeholder}`` in the crews' YAML task/agent configs must be a
    # key here (the crew runtime raises on a missing one; tests/test_prompt_inputs.py
    # checks all three crews).

    def _planning_inputs(self) -> dict[str, Any]:
        return planning_inputs(
            self.state.theme,
            self.state.business_context,
            self.state.frameworks,
            self.audit_period(),
            selected_tools=self.selected_tools(),
            aws_regions=self.aws_regions(),
        )

    def _fieldwork_inputs(self) -> dict[str, Any]:
        return fieldwork_inputs(
            self.state.theme,
            self.state.racm_plan,
            selected_tools=self.selected_tools(),
            aws_regions=self.aws_regions(),
        )

    def effective_working_papers(self) -> WorkingPaperSchema | None:
        """Working papers overlaid with active Gate 2 reviewer decisions (`D5`),
        with a "Not tested" finding for each RACM control they leave out."""
        papers = self.state.working_papers
        if papers is not None:
            papers = with_missing_findings(papers, self.state.racm_plan)
        if papers is None or not self.state.review_decisions:
            return papers
        return effective_working_papers(papers, self.effective_view())

    def _reporting_inputs(self) -> dict[str, Any]:
        return reporting_inputs(
            self.state.theme,
            self.state.business_context,
            self.state.frameworks,
            self.state.racm_plan,
            self.effective_working_papers(),
            self.audit_period(),
        )

    # ── Phase runners ────────────────────────────────────────────────────────

    def generate_planning(self, event_callback=None):
        """Phase 1 — Run the Planning Crew to produce a RACM."""
        # Handle a direct call where begin_phase_1 wasn't called first
        if self.machine.status == AuditStatus.WAITING_FOR_SCOPE:
            self.machine.start_phase_1()
            self._commit_status()
        if self.machine.status != AuditStatus.RUNNING_PHASE_1:
            raise RuntimeError(
                f"Cannot start Planning (status={self.machine.status.value})"
            )

        self._detect_skills()
        logger.info("Starting Planning Phase...")
        self.state.qa_rejection_reason = None

        inputs = self._planning_inputs()
        # A human retry of a QA-rejected run starts with that rejection as
        # feedback, so the crew does not repeat the same mistake.
        self._seed_feedback(1, inputs)

        ok = self._run_crew_with_qa(
            1,
            lambda: self._build_crew(1, event_callback),
            inputs,
            qa_task="qa_gate_task",
            artifact_from=lambda out: out.get("racm_drafting_task").pydantic,
        )
        if not ok:
            return

        self.state.current_human_dossier = (
            "Planning QA Loop complete. No major structural flaws found. "
            "Please review the RACM below for final Standard 12.3 (formerly IIA 2340) approval."
            f"{self._check_tolerances()}"
        )
        self.machine.complete_phase_1()
        self._commit_status()

    def generate_fieldwork(self, event_callback=None):
        """Phase 2 — Run the Fieldwork Crew to produce Working Papers.

        Requires begin_phase_2(human_id) (or retry_phase(2, …)) to have already
        transitioned the machine to RUNNING_PHASE_2 — this method does not
        auto-approve the gate itself.
        """
        if self.machine.status != AuditStatus.RUNNING_PHASE_2:
            raise RuntimeError(
                f"Cannot start Fieldwork: Gate 1 not approved "
                f"(status={self.machine.status.value})"
            )

        self._ensure_skill_context()
        logger.info("Starting Fieldwork Execution Phase...")
        self.state.qa_rejection_reason = None

        if self.state.racm_plan is None:
            self.fail_phase(2, "Cannot run Fieldwork: no Phase 1 RACM in state.")
            return
        inputs = self._fieldwork_inputs()
        # A human retry of a QA-rejected run starts with that rejection as
        # feedback, so the crew does not repeat the same mistake.
        self._seed_feedback(2, inputs)

        ok = self._run_crew_with_qa(
            2,
            lambda: self._build_crew(2, event_callback),
            inputs,
            qa_task="eval_qa_gate_task",
            artifact_from=lambda out: out.get("execution_evaluation_task").pydantic,
        )
        if not ok:
            return

        papers = self.state.working_papers
        count = len(getattr(papers, "findings", None) or [])
        self.state.current_human_dossier = (
            f"Fieldwork complete: ToD/ToE conclusions recorded for {count} "
            "finding(s), and every cited evidence quote was verified against the "
            "evidence vault. Review the working papers before approving Gate 2 "
            "(supervision step inspired by IIA Standard 12.3, formerly 2340)."
        )
        if self.review_decisions_required():
            self.state.current_human_dossier += (
                " Record a sign-off or a challenge for every exception and every "
                "key-control finding before approving."
            )
        self.machine.complete_phase_2()
        self._commit_status()

    def generate_reporting(self, event_callback=None):
        """Phase 3 — Run the Reporting Crew to produce the Final Report.

        Requires begin_phase_3(human_id) (or retry_phase(3, …)) to have already
        transitioned the machine to RUNNING_PHASE_3 — this method does not
        auto-approve the gate itself. On success the machine moves to
        WAITING_HUMAN_GATE_3; call finalize_audit(human_id) to complete the
        audit (Gate 3).
        """
        if self.machine.status != AuditStatus.RUNNING_PHASE_3:
            raise RuntimeError(
                f"Cannot start Reporting: Gate 2 not approved "
                f"(status={self.machine.status.value})"
            )

        self._ensure_skill_context()
        logger.info("Starting Reporting Phase...")
        self.state.qa_rejection_reason = None

        if self.state.working_papers is None:
            self.fail_phase(
                3, "Cannot run Reporting: no Phase 2 working papers in state."
            )
            return
        inputs = self._reporting_inputs()
        # A human retry of a QA-rejected run starts with that rejection as
        # feedback, so the crew does not repeat the same mistake.
        self._seed_feedback(3, inputs)

        ok = self._run_crew_with_qa(
            3,
            lambda: self._build_crew(3, event_callback),
            inputs,
            qa_task="tone_qa_task",
            artifact_from=assemble_final_report,
        )
        if not ok:
            return

        sod_note = (
            "Self-review mode is enabled for this audit; any self-reviewed "
            "action is marked in the trail and disclosed under IIA 15.1."
            if self.self_review_enabled()
            else "Gate 3 must be approved by someone other than the Gate 2 approver."
        )
        self.state.current_human_dossier = (
            "Reporting complete: the final report passed the tone QA review. "
            "Review the report and the proposed deficiency classifications (a "
            "draft for your judgement), then approve Gate 3 to complete the "
            f"audit. {sod_note}"
        )
        if self.review_decisions_required():
            self.state.current_human_dossier += (
                " Before approving, record your classification of each "
                "deficiency, a scope limitation for each untested key control, "
                "and the engagement conclusion."
            )
        self.machine.complete_phase_3()
        self._commit_status()
