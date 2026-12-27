"""Deterministic text cleanup for approved audit report exports."""

from __future__ import annotations

import re

# Ordered from most specific phrase to broadest token so surrounding prose is
# preserved cleanly without leaving dangling punctuation or mangling words like
# "drafted" / "drafting" / "withdrawn".
_DRAFT_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bDraft Audit Report\b", re.IGNORECASE), "Audit Report"),
    (re.compile(r"\bDraft Report\b", re.IGNORECASE), "Audit Report"),
    (
        re.compile(
            r",?\s*\blabelled\s+as\s+proposed\s+and\s+subject\s+to\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r",?\s*\blabeled\s+as\s+proposed\s+and\s+subject\s+to\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r",?\s*\bproposed\s+and\s+subject\s+to\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\ba\s+draft\s+for\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "approved with the report",
    ),
    (
        re.compile(
            r",?\s*\bfor\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r",?\s*\bpending\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(r",?\s*\bpending\s+Gate\s+3(?:\s+approval)?\b", re.IGNORECASE),
        "",
    ),
    (
        re.compile(
            r"\bProposed\s+deficiency\s+evaluation\s*\(\s*draft\s+for\s+Gate\s+3\s*\)",
            re.IGNORECASE,
        ),
        "Deficiency evaluation",
    ),
    (
        re.compile(r"\s*\(\s*draft\s+for\s+Gate\s+3\s*\)", re.IGNORECASE),
        "",
    ),
    (
        re.compile(
            r"\bproposed\s+(on\s+the\s+[^,.\n]+?\s+scale),?\s*subject\s+to\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        r"recorded \1",
    ),
    (
        re.compile(
            r",?\s*\bsubject\s+to\s+the\s+auditor['\u2019]s\s+judg(?:e)?ment\s+at\s+Gate\s+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (re.compile(r"\bProposed\s+rating\b"), "Rating"),
    (re.compile(r"\bproposed\s+rating\b"), "rating"),
    (
        re.compile(r"\bproposed\s+(?=(?:Critical|High|Medium|Low|Not a deficiency)\b)"),
        "",
    ),
    (re.compile(r"\bNone\s+proposed\."), "None recorded."),
    (re.compile(r"\s*\(\s*proposed\s*\)", re.IGNORECASE), ""),
    (re.compile(r"\s*\[\s*DRAFT\s*\]"), ""),
    (re.compile(r"\s*\(\s*DRAFT\s*\)"), ""),
    (re.compile(r"\bDRAFT\b"), ""),
)


def strip_draft_wording(text: str) -> str:
    """Remove draft / pending-Gate-3 wording from approved report text.

    Pure string transform applied at export time so stored artifacts stay
    immutable (ADR-011). Preserves line breaks and markdown structure.
    """
    out_lines: list[str] = []
    for line in text.splitlines():
        cleaned = line
        for pattern, replacement in _DRAFT_REPLACEMENTS:
            cleaned = pattern.sub(replacement, cleaned)
        cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
        cleaned = re.sub(r"[ \t]+([.,;:!?])", r"\1", cleaned)
        cleaned = cleaned.rstrip()
        if line.strip() and cleaned.strip() == "":
            continue
        out_lines.append(cleaned)
    return "\n".join(out_lines)
