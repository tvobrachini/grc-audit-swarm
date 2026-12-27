"""
Review policy: segregation of duties (SoD) between preparer and reviewers.

By default identities here are *declared* by the caller (the API has one
shared bearer token, so it cannot tell users apart). These checks then stop
honest mistakes and make a self-review visible; they do not stop someone who
types a different name. With per-reviewer tokens configured
(``REVIEWER_TOKENS_FILE``, ADR-012) the API passes the name a reviewer's
token belongs to instead, so the same name comparisons stop a reviewer from
acting under another reviewer's name — but not someone who can issue
tokens. Adjust the policy by editing the constants below; every check goes
through :func:`sod_violation`.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

# Reviewer actions the preparer of the audit may not perform on their own work.
PREPARER_EXCLUDED_ACTIONS = frozenset(
    {"gate_approval", "qa_override", "return_for_rework"}
)

# gate → gates whose approver must be a different person. Default: the final
# report (Gate 3) is signed off by someone other than whoever approved the
# fieldwork (Gate 2) — manager / in-charge separation.
DISTINCT_APPROVER_GATES: dict[int, tuple[int, ...]] = {3: (2,)}

GATE_LABELS = {
    1: "Gate 1 (Planning)",
    2: "Gate 2 (Fieldwork)",
    3: "Gate 3 (Reporting)",
}

# Longest accepted self-review reason (the same limit is enforced by the API
# and mirrored in the New Audit form).
MAX_SELF_REVIEW_REASON = 4000

# Marker the trail uses for an action the preparer took on their own audit in
# self-review mode.
SELF_REVIEWED_FIELD = "self_reviewed"


class ReviewBlockedError(Exception):
    """A review action is refused by policy (maps to HTTP 409)."""


class SegregationOfDutiesError(ReviewBlockedError):
    """The declared identity may not perform this review action."""


class UnverifiedEvidenceError(ReviewBlockedError):
    """Gate 2 cannot be approved while evidence quotes are unverified."""


class IncompleteAuditError(ReviewBlockedError):
    """An artifact is incomplete or contradicts another (ADR-013 note)."""


class ApprovalMissingError(ReviewBlockedError):
    """A gate cannot be approved without the approvals of the earlier gates."""


# Mapped before NFKD because NFKD turns Greek lunate sigma into final/capital
# sigma, losing the Latin "c" lookalike before _CONFUSABLES runs.
_PRE_NFKD_CONFUSABLES = str.maketrans({"ϲ": "c", "Ϲ": "c"})

# Single-letter visual homoglyphs mapped to ASCII Latin after NFKD, mark
# stripping, and casefold. Within Cyrillic and Greek each source letter maps
# to a distinct target, so distinct non-decomposing names in either script do
# not collide (NFKD-decomposing Cyrillic letters such as й/и, ї/і, ў/у, ё/е,
# ѓ/г, ќ/к fold with their base letter because their combining diacritics are
# in _IGNORED_MARK_RANGES). Latin/IPA entries fold lookalike letters into their
# Latin base. Distinct Latin Extended letters (ø, ł, đ, …) are deliberately not
# folded: they are real letters in their languages, not compatibility lookalikes.
_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "а": "a",
        "в": "b",
        "с": "c",
        "ԁ": "d",
        "е": "e",
        "н": "h",
        "і": "i",
        "ј": "j",
        "к": "k",
        "ӏ": "l",
        "м": "m",
        "о": "o",
        "р": "p",
        "ԛ": "q",
        "ѕ": "s",
        "т": "t",
        "ѵ": "v",
        "ԝ": "w",
        "х": "x",
        "у": "y",
        # Greek
        "α": "a",
        "β": "b",
        "ϲ": "c",
        "ε": "e",
        "η": "h",
        "ι": "i",
        "ϳ": "j",
        "κ": "k",
        "μ": "m",
        "ν": "n",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "y",
        "χ": "x",
        "ζ": "z",
        # Latin / IPA lookalikes not decomposed by NFKD
        "ɑ": "a",
        "ɡ": "g",
        "ı": "i",
        "ɩ": "i",
    }
)

_IGNORED_CATEGORIES = frozenset({"Cf", "Cc"})
# Invisible fillers, variation selectors, and blank characters outside Cf/Cc
# (Hangul/Braille fillers are Lo/So; variation selectors are Mn).
_IGNORED_INVISIBLE_RANGES = (
    (0x115F, 0x1160),  # Hangul Choseong/Jungseong Filler
    (0x17B4, 0x17B5),  # Khmer Vowel Inherent Aq/Aa
    (0x180B, 0x180D),  # Mongolian Free Variation Selectors 1-3
    (0x180F, 0x180F),  # Mongolian Free Variation Selector 4
    (0x2800, 0x2800),  # Braille Pattern Blank
    (0x3164, 0x3164),  # Hangul Filler
    (0xFE00, 0xFE0F),  # Variation Selectors
    (0xFFA0, 0xFFA0),  # Halfwidth Hangul Filler
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
# Combining marks are ignored only where they are diacritics layered on a
# Latin/Greek/Cyrillic letter and the accent is not identity. Kana voicing
# marks (U+3099/U+309A), Arabic hamza/marks, Hebrew points and Indic nukta or
# vowel signs are outside these ranges and stay significant.
_IGNORED_MARK_RANGES = (
    (0x0300, 0x036F),  # Combining Diacritical Marks
    (0x1AB0, 0x1AFF),  # Combining Diacritical Marks Extended
    (0x1DC0, 0x1DFF),  # Combining Diacritical Marks Supplement
    (0xFE20, 0xFE2F),  # Combining Half Marks
)


def _in_ranges(ch: str, ranges: tuple[tuple[int, int], ...]) -> bool:
    codepoint = ord(ch)
    return any(lo <= codepoint <= hi for lo, hi in ranges)


def normalise_identity(value: str | None) -> str:
    """Canonical form of a declared or authenticated identity for comparison.

    Ignores case, extra whitespace, punctuation (such as trailing dots),
    invisible format/control characters (zero-width spaces, BOM, soft hyphen),
    invisible fillers and variation selectors (Hangul/Braille blanks, Khmer
    inherent vowels, Mongolian/Unicode variation selectors),
    Latin/Greek/Cyrillic combining diacritics, compatibility variants (NFKD),
    and single-letter lookalikes from Cyrillic, Greek, Latin/IPA. Non-decomposing
    distinct Cyrillic letters (such as ``ү``/``у`` and ``һ``/``н``) and distinct
    Latin Extended letters (``ø``, ``ł``, ``đ``, …) are preserved; NFKD-decomposing
    Cyrillic letters with combining diacritics (such as ``й``/``и``, ``ї``/``і``,
    ``ў``/``у``, ``ё``/``е``, ``ѓ``/``г``, ``ќ``/``к``) fold with their base
    letter. Combining marks that distinguish names in other scripts (kana
    voicing, Arabic hamza, Hebrew points, Indic nukta and vowel signs) are
    also preserved.
    """
    if not isinstance(value, str):
        return ""
    # Map Greek lunate sigma before NFKD so it is not decomposed away; do not
    # casefold until after combining marks are stripped (otherwise U+0345 turns
    # into Greek iota before the Mn filter runs).
    pre_mapped = value.translate(_PRE_NFKD_CONFUSABLES)
    decomposed = unicodedata.normalize("NFKD", pre_mapped)
    chars: list[str] = []
    for ch in decomposed:
        if ch.isspace():
            chars.append(" ")
            continue
        if _in_ranges(ch, _IGNORED_INVISIBLE_RANGES):
            continue
        cat = unicodedata.category(ch)
        if cat in _IGNORED_CATEGORIES:
            continue
        if cat == "Mn" and _in_ranges(ch, _IGNORED_MARK_RANGES):
            continue
        if cat.startswith("P"):
            chars.append(" ")
            continue
        chars.append(ch)
    return " ".join("".join(chars).split()).casefold().translate(_CONFUSABLES)


def has_identity_content(value: str | None) -> bool:
    """Whether an identity contains a letter or digit after normalisation."""
    return any(ch.isalnum() for ch in normalise_identity(value))


def same_person(a: str | None, b: str | None) -> bool:
    na, nb = normalise_identity(a), normalise_identity(b)
    return bool(na) and na == nb


def approved_gate(entry: Mapping[str, Any]) -> int | None:
    """Number of the gate a trail entry approves, else None.

    Told by the gate label: old approvals have no artifact or digest, and the
    oldest no ``action`` either.
    """
    if (entry.get("action") or "gate_approval") != "gate_approval":
        return None
    return next((n for n, x in GATE_LABELS.items() if x == entry.get("gate")), None)


def gate_approver(trail: Iterable[Mapping[str, Any]], gate: int) -> str | None:
    """Declared identity of the most recent approval of ``gate``, if any."""
    approver = None
    for e in trail:
        if approved_gate(e) == gate:
            approver = e.get("human")
    return approver


def sod_violation(
    action: str,
    human_id: str,
    prepared_by: str | None,
    trail: Iterable[Mapping[str, Any]],
    gate: int | None = None,
    *,
    self_review: bool = False,
) -> str | None:
    """Return why ``human_id`` may not perform ``action``, or None if allowed.

    Rules:
      1. The preparer may not approve a gate, override a QA rejection or
         return work for rework (``PREPARER_EXCLUDED_ACTIONS``). Sessions
         created before ``prepared_by`` existed have no preparer, so this
         rule cannot apply to them.
      2. For a gate approval, the approver must differ from the approver of
         each gate listed in ``DISTINCT_APPROVER_GATES[gate]``.

    ``self_review`` skips both rules for an audit that was explicitly created
    in self-review mode with a recorded reason (``AuditFlow.record_preparer``);
    every action so taken is marked ``self_reviewed`` in the trail and the
    report carries the IIA 15.1 disclosure. The default remains two-person.
    """
    if self_review:
        return None
    if action in PREPARER_EXCLUDED_ACTIONS and same_person(human_id, prepared_by):
        return (
            f"Segregation of duties: '{human_id}' prepared this audit and cannot "
            f"perform '{action}' on it. A different reviewer must act."
        )
    if action == "gate_approval" and gate is not None:
        trail = list(trail)
        for other in DISTINCT_APPROVER_GATES.get(gate, ()):
            if same_person(human_id, gate_approver(trail, other)):
                return (
                    f"Segregation of duties: '{human_id}' approved "
                    f"{GATE_LABELS[other]}, so {GATE_LABELS[gate]} must be "
                    "approved by someone else."
                )
    return None


# ── Reviewer decisions (DECISIONS.md, ADR-011) ──────────────────────────────
#
# Every value below is a policy default the owner confirmed on 2026-10-17;
# ADR-011 lists each one with its alternative. Decision types
# and statuses are plain strings here so this module stays free of schema
# imports.


class MissingReviewDecisionsError(ReviewBlockedError):
    """A gate cannot be approved until required reviewer decisions exist.

    ``missing`` lists what is outstanding, one dict per subject:
    ``{"gate", "subject_type", "subject_id", "required", "reason"}``.
    """

    def __init__(self, message: str, missing: list[dict[str, Any]]):
        super().__init__(message)
        self.missing = missing


# Default 12: a decision records the identity as typed by the caller and says
# so, unless per-reviewer tokens are configured (ADR-012), in which case the
# API records the token's name as "authenticated".
DEFAULT_IDENTITY_SOURCE = "declared"

# Decision types the preparer of the audit may not record on it: they are the
# reviewer's judgement. The preparer may transcribe a management response and
# draft a five-part write-up (the reviewer reviews it; it does not by itself
# satisfy any gate precondition).
PREPARER_EXCLUDED_DECISIONS = frozenset(
    {
        "sign_off",
        "challenge",
        "classify",
        "scope_limitation",
        "engagement_conclusion",
        "remediation_verification",
    }
)

# Statuses in which each decision type may be recorded (defaults 5, 7, 11).
# A decision belongs to the gate that is open when it is recorded, so a gate
# approval seals that phase's decisions; after COMPLETED only management
# responses and remediation verifications may be added (they arrive after the
# report is issued).
DECISION_RECORDABLE_STATUSES: dict[str, frozenset[str]] = {
    "sign_off": frozenset({"WAITING_HUMAN_GATE_2"}),
    "challenge": frozenset({"WAITING_HUMAN_GATE_2"}),
    "classify": frozenset({"WAITING_HUMAN_GATE_3"}),
    "scope_limitation": frozenset({"WAITING_HUMAN_GATE_3"}),
    "engagement_conclusion": frozenset({"WAITING_HUMAN_GATE_3"}),
    "writeup": frozenset({"WAITING_HUMAN_GATE_3"}),
    "management_response": frozenset({"WAITING_HUMAN_GATE_3", "COMPLETED"}),
    "remediation_verification": frozenset({"COMPLETED"}),
}

# Decision types that always need a rationale: a challenge says why the
# reviewer disagrees, a scope limitation is reported in the rationale's words,
# and an engagement conclusion is a judgement that must be explained. Others
# need one only when they differ from the draft (classify) or record a
# disagreement (management_response, default 8).
RATIONALE_ALWAYS_REQUIRED = frozenset(
    {
        "challenge",
        "scope_limitation",
        "engagement_conclusion",
        "remediation_verification",
    }
)

# Default 3: the only change to a ToD / ToE conclusion a reviewer may make
# without returning the phase for rework is withdrawing a positive
# conclusion ("Effective" -> "Not tested"). A negative conclusion
# ("Ineffective", "Exceptions noted") can never be withdrawn this way: that
# would remove an exception without new work.
CONCLUSION_DOWNGRADE_TARGET = "Not tested"
CONCLUSION_DOWNGRADE_FROM = frozenset({"Effective"})

# Default 4: findings that need a sign-off or challenge before Gate 2.
GATE_2_REVIEW_EXCEPTIONS = True
GATE_2_REVIEW_KEY_CONTROLS = True

# Default 5: every deficiency evaluation needs a classification decision
# before Gate 3.
GATE_3_CLASSIFY_EVERY_DEFICIENCY = True
# Default 6: an engagement conclusion is required before Gate 3.
GATE_3_ENGAGEMENT_CONCLUSION = True
# Scale of the engagement conclusion (values of schema.EngagementRating).
ENGAGEMENT_CONCLUSION_SCALE = ("Satisfactory", "Needs improvement", "Unsatisfactory")
# The most severe classification of each scale (schema.SCALE_CLASSIFICATIONS).
# "Satisfactory" cannot stand beside one at Gate 3; which conclusion fits the
# levels between is the reviewer's judgement.
MOST_SEVERE_CLASSIFICATIONS = frozenset({"Material Weakness", "High"})
# A key control left "Not tested", or without an exception but tested for design
# or operation only, must be reported as a scope limitation before Gate 3 (the
# only alternative, extending testing, means returning Fieldwork for rework,
# from Gate 2 or from Gate 3).
GATE_3_SCOPE_LIMITATION_FOR_UNTESTED_KEY_CONTROLS = True

# Default 10: renderers show the AI draft next to the conclusion of record
# when they differ.
SHOW_AI_DRAFT_WHEN_DIFFERENT = True

# Default 13: the reviewer change rate is computed and exposed per session,
# but it is not a published metric.
REVIEWER_CHANGE_RATE_PUBLISHED = False


def decision_sod_violation(
    decision_type: str,
    human_id: str,
    prepared_by: str | None,
    *,
    self_review: bool = False,
) -> str | None:
    """Why ``human_id`` may not record ``decision_type``, or None.

    ``self_review`` skips the preparer exclusion for an audit explicitly in
    self-review mode; the decision's trail entry is then marked
    ``self_reviewed``. The default remains two-person.
    """
    if self_review:
        return None
    if decision_type in PREPARER_EXCLUDED_DECISIONS and same_person(
        human_id, prepared_by
    ):
        return (
            f"Segregation of duties: '{human_id}' prepared this audit and cannot "
            f"record a '{decision_type}' decision on it. A reviewer must."
        )
    return None


_INVISIBLE_FILLERS = frozenset({"\u115f", "\u1160", "\u3164", "\uffa0"})


def self_review_reason_problem(reason: Any, self_review: bool = True) -> str | None:
    """Why ``reason`` is not acceptable for a creation request, or None.

    A self-review audit needs a written reason: not blank, within
    ``MAX_SELF_REVIEW_REASON``, with at least one letter or digit (not
    punctuation or invisible characters only), and no control/format
    characters or invisible Hangul fillers other than ordinary whitespace.
    With self-review off a reason is refused rather than silently ignored.
    """
    if not isinstance(reason, str):
        return "self_review_reason must be a string"
    if not self_review:
        if reason.strip():
            return (
                "self_review_reason is only allowed when self_review is true; "
                "omit it or turn self-review mode on."
            )
        return None
    text = reason.strip()
    if not text:
        return "self_review_reason is required when self-review mode is on"
    if len(text) > MAX_SELF_REVIEW_REASON:
        return f"self_review_reason must be at most {MAX_SELF_REVIEW_REASON} characters"
    for ch in text:
        if ch in "\n\r\t ":
            continue
        if ch in _INVISIBLE_FILLERS or unicodedata.category(ch).startswith("C"):
            return "self_review_reason must not contain invisible or control characters"
    if not any(ch.isalnum() for ch in text):
        return (
            "self_review_reason must say, in words, why self-review mode is "
            "used — punctuation alone is not a reason"
        )
    return None


def self_review_disclosure(reason: str) -> str:
    """Factual IIA 15.1 disclosure carried by reports of self-review audits.

    The wording was signed off by the audit owner on 2026-12-26 (see ADR-015).
    """
    text = " ".join(str(reason or "").split())
    return (
        "Self-review mode was enabled when this audit was created, allowing "
        "the preparer to review and approve work and the same person to "
        "approve Gates 2 and 3. Reason recorded at creation: "
        f"{text or '(not recorded)'}. This is disclosed under IIA Global "
        "Internal Audit Standards 15.1."
    )


def decision_status_violation(decision_type: str, status: str) -> str | None:
    """Why a ``decision_type`` decision cannot be recorded at ``status``."""
    allowed = DECISION_RECORDABLE_STATUSES.get(decision_type)
    if allowed is None:
        return f"Unknown decision type '{decision_type}'."
    if status in allowed:
        return None
    return (
        f"A '{decision_type}' decision can only be recorded while the audit is "
        f"{' or '.join(sorted(allowed))}; it is {status}."
    )


def conclusion_change_allowed(draft: str, new: str) -> bool:
    """Whether a reviewer may change a ToD / ToE conclusion without rework."""
    if new == draft:
        return True
    return new == CONCLUSION_DOWNGRADE_TARGET and draft in CONCLUSION_DOWNGRADE_FROM


def conclusion_contradicts(conclusion: str | None, classification: str) -> bool:
    """Whether the engagement conclusion cannot stand beside a deficiency of
    this classification."""
    return (
        conclusion == ENGAGEMENT_CONCLUSION_SCALE[0]
        and classification in MOST_SEVERE_CLASSIFICATIONS
    )


def finding_needs_review(result: str | None, key_control: bool | None) -> bool:
    """Whether a finding needs a sign-off or challenge before Gate 2."""
    return (GATE_2_REVIEW_EXCEPTIONS and result == "Exception") or bool(
        GATE_2_REVIEW_KEY_CONTROLS and key_control
    )


def untested_part(
    result: str | None, tod_conclusion: str | None, toe_conclusion: str | None
) -> str:
    """What "No exception" leaves out ("" if nothing): it can rest on the design
    or on the operation alone."""
    if result != "No exception":
        return ""
    if toe_conclusion == "Not tested":
        return "design only; operation not tested"
    if tod_conclusion == "Not tested":
        return "operation only; design not tested"
    return ""


def result_text(result: str, tod_conclusion: str, toe_conclusion: str) -> str:
    """The result as shown to people; the stored value does not change."""
    part = untested_part(result, tod_conclusion, toe_conclusion)
    return f"{result} ({part})" if part else result


def scope_limitation_allowed(
    result: str | None, tod_conclusion: str | None, toe_conclusion: str | None
) -> bool:
    """Whether a finding leaves something untested to report. An exception does
    not: it is reported as a deficiency."""
    return result == "Not tested" or bool(
        untested_part(result, tod_conclusion, toe_conclusion)
    )


def finding_needs_scope_limitation(
    effective_result: str | None,
    key_control: bool | None,
    has_working_paper: bool = True,
    tod_conclusion: str | None = None,
    toe_conclusion: str | None = None,
) -> bool:
    """Whether a finding needs a scope-limitation decision before Gate 3.

    A RACM control nobody wrote a working paper for always does, key or not:
    there is no conclusion to rely on, only a gap to report.
    """
    return not has_working_paper or bool(
        GATE_3_SCOPE_LIMITATION_FOR_UNTESTED_KEY_CONTROLS
        and key_control
        and scope_limitation_allowed(effective_result, tod_conclusion, toe_conclusion)
    )


def classification_differs(draft: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    """Default 2: a classification needs a rationale when it differs from the
    AI draft in classification, likelihood or magnitude."""
    return any(
        str(new.get(k) or "") != str(draft.get(k) or "")
        for k in ("classification", "likelihood", "magnitude")
    )


def management_response_needs_rebuttal(agreement: str) -> bool:
    """Default 8: management disagreement needs the auditor's rebuttal."""
    return agreement == "disagree"


def management_response_needs_action_plan(agreement: str) -> bool:
    """An agreed (or partly agreed) response needs an owner and a date
    (GIAS 15.1: the person responsible and a planned completion date)."""
    return agreement in ("agree", "partial")
