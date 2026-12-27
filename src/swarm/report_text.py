"""Deterministic text cleanup for approved audit report exports."""

from __future__ import annotations

import re
from collections import deque

_LEADING_WS_RE = re.compile(r"^[ \t]*")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_BLOCKQUOTE_RE = re.compile(r"^[ \t]{0,3}>")
_LIST_ITEM_RE = re.compile(r"^[ \t]+(?:[-*+]|\d+[.)])[ \t]+")
_BARE_STUB_RE = re.compile(r"^(?:#{1,6}|[-*+]|\d+[.)])$")
_MULTI_WS_RE = re.compile(r"[ \t]{2,}")
_WS_BEFORE_PUNCT_RE = re.compile(r"[ \t]+([.,;:!?])")
_COMMA_BEFORE_PUNCT_MID_RE = re.compile(r",[ \t]*(?=[.,;:!?])")
_COMMA_BEFORE_PUNCT_RE = re.compile(r",[ \t]*(?=[.,;:!?]|$)")
_DUP_COMMA_RE = re.compile(r",[ \t]*,")


def _collapse_md_image_gaps(body: str) -> str:
    """Close spaces left between `![alt]` and `(` / `[` after token stripping."""
    out: list[str] = []
    pos = 0
    while True:
        start = body.find("![", pos)
        if start == -1:
            out.append(body[pos:])
            break
        end = body.find("]", start + 2)
        if end == -1:
            out.append(body[pos:])
            break
        out.append(body[pos : end + 1])
        ws_end = end + 1
        while ws_end < len(body) and body[ws_end] in " \t":
            ws_end += 1
        if ws_end < len(body) and body[ws_end] in "([":
            pos = ws_end
        else:
            pos = end + 1
    return "".join(out)


def _split_inline_code(text: str) -> list[tuple[bool, str]]:
    """Split a line into alternating `(is_code, segment)` chunks in O(n) time."""
    if "`" not in text:
        return [(False, text)]
    runs: list[tuple[int, int]] = []
    positions_by_len: dict[int, deque[int]] = {}
    n = len(text)
    i = 0
    while i < n:
        if text[i] != "`":
            i += 1
            continue
        end = i
        while end < n and text[end] == "`":
            end += 1
        length = end - i
        runs.append((i, length))
        positions_by_len.setdefault(length, deque()).append(i)
        i = end

    segments: list[tuple[bool, str]] = []
    plain_start = 0
    for start, length in runs:
        if start < plain_start:
            continue
        # Per CommonMark section 6.1, a backslash escapes only the single
        # backtick immediately after it outside a code span.
        bs = 0
        k = start - 1
        while k >= plain_start and text[k] == "\\":
            bs += 1
            k -= 1
        if bs % 2 == 1:
            if length == 1:
                continue
            start += 1
            length -= 1
        tick_end = start + length
        q = positions_by_len.get(length)
        if not q:
            continue
        while q and q[0] < tick_end:
            q.popleft()
        if not q:
            continue
        close_start = q.popleft()
        close_end = close_start + length
        if start > plain_start:
            segments.append((False, text[plain_start:start]))
        segments.append((True, text[start:close_end]))
        plain_start = close_end
    if plain_start < n:
        segments.append((False, text[plain_start:]))
    return segments


def _evaluated_as(match: re.Match[str]) -> str:
    prefix = "Evaluated as " if match.group(1)[0].isupper() else "evaluated as "
    return prefix + match.group(2)


# Patterns applied only at the start of a line's body (segment 0) so mid-sentence
# factual prose like "the vendor's draft report" or "The policy is still DRAFT"
# is preserved verbatim.
_LINE_START_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"^((?:#{1,6}[ \t]+)?)Draft[ \t]+Audit[ \t]+Report\b"),
        r"\1Audit Report",
    ),
    (
        re.compile(r"^((?:#{1,6}[ \t]+)?)Draft[ \t]+Report\b"),
        r"\1Audit Report",
    ),
    (
        re.compile(
            r"^(#{1,6}[ \t]+[^(\n]{1,200}?)[ \t]{0,4}\([ \t]{0,4}proposed[ \t]{0,4}\)",
            re.IGNORECASE,
        ),
        r"\1",
    ),
)

_LINE_START_DRAFT_RE = re.compile(
    r"^((?:(?:#{1,6}|[-*+])[ \t]+)?(?:Status:[ \t]+)?)DRAFT(?![\w\-/.=*])(?::[ \t]*)?"
)

# Ordered from most specific phrase to broadest token so surrounding prose is
# preserved cleanly without leaving dangling punctuation or mangling words like
# "drafted" / "drafting" / "withdrawn". Patterns avoid unanchored leading `\s*`
# and unbounded wildcards to guarantee linear-time matching on untrusted text.
_INLINE_REPLACEMENTS: tuple[tuple[re.Pattern[str], str | object], ...] = (
    (
        re.compile(
            r"\b(is|are)[ \t]+(?:(?:labelled|labeled)[ \t]+as[ \t]+)?proposed[ \t]+"
            r"and[ \t]+subject[ \t]+to[ \t]+the[ \t]+auditor['\u2019]s[ \t]+"
            r"judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        r"\1 included in this report",
    ),
    (
        re.compile(
            r"\b(is|are)[ \t]+subject[ \t]+to[ \t]+the[ \t]+auditor['\u2019]s[ \t]+"
            r"judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        r"\1 included in this report",
    ),
    (
        re.compile(
            r"\b(is|are)[ \t]+for[ \t]+the[ \t]+auditor['\u2019]s[ \t]+"
            r"judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3"
            r"(?:[ \t]+and[ \t]+pending[ \t]+Gate[ \t]+3(?:[ \t]+approval)?)?\b",
            re.IGNORECASE,
        ),
        r"\1 included in this report",
    ),
    (
        re.compile(
            r"\b(is|are)[ \t]+pending[ \t]+Gate[ \t]+3(?:[ \t]+approval)?\b",
            re.IGNORECASE,
        ),
        r"\1 approved",
    ),
    (
        re.compile(
            r"\blabelled[ \t]+as[ \t]+proposed[ \t]+and[ \t]+subject[ \t]+to[ \t]+"
            r"the[ \t]+auditor['\u2019]s[ \t]+judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\blabeled[ \t]+as[ \t]+proposed[ \t]+and[ \t]+subject[ \t]+to[ \t]+"
            r"the[ \t]+auditor['\u2019]s[ \t]+judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\bproposed[ \t]+and[ \t]+subject[ \t]+to[ \t]+the[ \t]+auditor['\u2019]s"
            r"[ \t]+judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\ba[ \t]+draft[ \t]+for[ \t]+the[ \t]+auditor['\u2019]s[ \t]+"
            r"judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "approved with the report",
    ),
    (
        re.compile(
            r"\bfor[ \t]+the[ \t]+auditor['\u2019]s[ \t]+judg(?:e)?ment[ \t]+"
            r"at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\bpending[ \t]+the[ \t]+auditor['\u2019]s[ \t]+judg(?:e)?ment[ \t]+"
            r"at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\band[ \t]+pending[ \t]+Gate[ \t]+3(?:[ \t]+approval)?\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\bpending[ \t]+Gate[ \t]+3(?:[ \t]+approval)?\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\bProposed[ \t]+deficiency[ \t]+evaluation[ \t]*\([ \t]{0,4}draft[ \t]+"
            r"for[ \t]+Gate[ \t]+3[ \t]{0,4}\)",
            re.IGNORECASE,
        ),
        "Deficiency evaluation",
    ),
    (
        re.compile(
            r"\([ \t]{0,4}draft[ \t]+for[ \t]+Gate[ \t]+3[ \t]{0,4}\)",
            re.IGNORECASE,
        ),
        "",
    ),
    (re.compile(r"\[[ \t]{0,4}DRAFT[ \t]{0,4}\]"), ""),
    (re.compile(r"\([ \t]{0,4}DRAFT[ \t]{0,4}\)"), ""),
    (
        re.compile(
            r"\bproposed[ \t]+(on[ \t]+the[ \t]+[^,.\n\s]+(?:[ \t]+[^,.\n\s]+){0,8}"
            r"[ \t]+scale),?[ \t]*subject[ \t]+to[ \t]+the[ \t]+auditor['\u2019]s"
            r"[ \t]+judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        r"recorded \1",
    ),
    (
        re.compile(
            r"\bsubject[ \t]+to[ \t]+the[ \t]+auditor['\u2019]s[ \t]+"
            r"judg(?:e)?ment[ \t]+at[ \t]+Gate[ \t]+3\b",
            re.IGNORECASE,
        ),
        "",
    ),
    (
        re.compile(
            r"\b(proposed)[ \t]+as[ \t]+(a[ \t]+(?:Control[ \t]+Deficiency|"
            r"Significant[ \t]+Deficiency|Material[ \t]+Weakness))\b",
            re.IGNORECASE,
        ),
        _evaluated_as,
    ),
    (re.compile(r"\bProposed[ \t]+rating\b"), "Rating"),
    (re.compile(r"\bproposed[ \t]+rating\b"), "rating"),
    (
        re.compile(
            r"\bproposed[ \t]+(?=(?:Critical|High|Medium|Low|Not[ \t]+a[ \t]+deficiency|"
            r"Control[ \t]+Deficiency|Significant[ \t]+Deficiency|Material[ \t]+Weakness)"
            r"(?![-\w])[ \t]*(?:[.,;:)\n]|$))",
            re.IGNORECASE,
        ),
        "",
    ),
    (re.compile(r"\bNone[ \t]+proposed\."), "None recorded."),
    (
        re.compile(
            r"(\b(?:deficiency|rating|evaluation|classification|finding|"
            r"Critical|High|Medium|Low|Control[ \t]+Deficiency|"
            r"Significant[ \t]+Deficiency|Material[ \t]+Weakness))[ \t]{0,4}"
            r"\([ \t]{0,4}proposed[ \t]{0,4}\)",
            re.IGNORECASE,
        ),
        r"\1",
    ),
    (
        re.compile(
            r"\([ \t]{0,4}proposed[ \t]{0,4}\)(?=[ \t]{0,4}[(\[])",
            re.IGNORECASE,
        ),
        "",
    ),
    (re.compile(r"(?<=!)DRAFT(?=\[)"), ""),
)


def strip_draft_wording(text: str) -> str:
    """Remove draft / pending-Gate-3 wording from approved report text.

    Pure string transform applied at export time so stored artifacts stay
    immutable (ADR-011). Preserves line breaks, indentation, fenced/indented
    code blocks, inline code spans, blockquotes, unchanged lines, and markdown
    structure.
    """
    out_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for line in text.splitlines():
        if fence_char is not None:
            out_lines.append(line)
            stripped = line.lstrip(" ")
            if (
                len(line) - len(stripped) <= 3
                and stripped.startswith(fence_char * fence_len)
                and stripped.rstrip(" \t").strip(fence_char) == ""
            ):
                fence_char = None
                fence_len = 0
            continue

        fence_match = _FENCE_OPEN_RE.match(line)
        if fence_match is not None:
            marker, info = fence_match.group(1), fence_match.group(2)
            if marker[0] != "`" or "`" not in info:
                fence_char = marker[0]
                fence_len = len(marker)
                out_lines.append(line)
                continue

        if _BLOCKQUOTE_RE.match(line):
            out_lines.append(line)
            continue

        if line.startswith(("    ", "\t")) and not _LIST_ITEM_RE.match(line):
            out_lines.append(line)
            continue

        indent_match = _LEADING_WS_RE.match(line)
        indent = indent_match.group(0) if indent_match else ""
        orig_body = line[len(indent) :]
        segments = _split_inline_code(orig_body)
        parts: list[tuple[bool, str]] = []
        changed = False
        for idx, (is_code, seg) in enumerate(segments):
            if is_code:
                parts.append((True, seg))
                continue
            cleaned_seg = seg
            if idx == 0:
                for pattern, replacement in _LINE_START_REPLACEMENTS:
                    cleaned_seg = pattern.sub(replacement, cleaned_seg)
            for pattern, replacement in _INLINE_REPLACEMENTS:
                cleaned_seg = pattern.sub(replacement, cleaned_seg)  # type: ignore[arg-type]
            if idx == 0:
                cleaned_seg = _LINE_START_DRAFT_RE.sub(r"\1", cleaned_seg)
            if cleaned_seg != seg:
                changed = True
            parts.append((False, cleaned_seg))

        if not changed:
            out_lines.append(line)
            continue

        last_idx = len(parts) - 1
        norm_parts: list[str] = []
        for idx, (is_code, seg) in enumerate(parts):
            if is_code:
                norm_parts.append(seg)
                continue
            seg = _MULTI_WS_RE.sub(" ", seg)
            seg = _WS_BEFORE_PUNCT_RE.sub(r"\1", seg)
            seg = _DUP_COMMA_RE.sub(",", seg)
            comma_re = (
                _COMMA_BEFORE_PUNCT_RE
                if idx == last_idx
                else _COMMA_BEFORE_PUNCT_MID_RE
            )
            seg = comma_re.sub("", seg)
            seg = _collapse_md_image_gaps(seg)
            norm_parts.append(seg)

        body = "".join(norm_parts).strip(" \t")
        if not body or _BARE_STUB_RE.match(body):
            continue
        out_lines.append((indent + body).rstrip())
    return "\n".join(out_lines)
