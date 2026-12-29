"""The tolerance of a control ("at most 5% of all IAM users may be without
MFA"): its text, the check that its basis was written by a person and not by a
model, and the failures in the evidence that it covers.

It accepts nothing: ``evidence.unsupported_passes`` names every pass with such
failures, so it needs a supervisor's override.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from decimal import Decimal
from typing import Any

from swarm.evidence import population_counts
from swarm.schema import (
    AuditFindingSchema,
    CountedFailures,
    FindingResult,
    OperatingConclusion,
    RiskControlMatrixSchema,
    Tolerance,
    WorkingPaperSchema,
)

_MEASURES = {
    "iam_users_without_mfa": ("IAM users", "without MFA"),
    "public_s3_buckets": ("S3 buckets", "public"),
}
_MIN_BASIS_LENGTH = 15
# How api.scope_document marks an uploaded document in the business context. No
# text of the document can hold these markers.
_DOCUMENT_RE = re.compile(
    r"<<<BEGIN UNTRUSTED USER-SUPPLIED DOCUMENT[^\n]*\n(.*)<<<END UNTRUSTED", re.DOTALL
)
_PERCENT = r"[\s-]*(?i:%|per ?cent)"
# A number and, if it has one, its percent sign. Three digits after a separator are
# thousands (first group), so "0.050" is no number at all.
_NUMBER_RE = re.compile(
    r"(?<![\w.,])(?:([1-9]\d{0,2}(?:[., ]\d{3})+)|(\d+(?:[.,](?!\d{3}(?!\d))\d+)?))"
    rf"(?!\d|[.,]\d)({_PERCENT})?"
)

# A plain count: the number, directly followed by what is counted or at the end of
# its sentence.
_JOINED = "[-\u2010-\u2015\u2212/'’]"
_COUNTED = {
    "iam_users_without_mfa": r"(?:(?:IAM )?users?|accounts?|exceptions?|failures?)",
    "public_s3_buckets": r"(?:(?:S3 )?buckets?|exceptions?|failures?)",
}
# Words that make it a share even so, and numbers in words.
_SHARE_WORDS = """
pct per every each ratio out half third quarter fifth sixth seventh eighth ninth tenth
one two three four five six seven eight nine ten eleven twelve thirteen fourteen
fifteen sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy
eighty ninety twentieth dozen hundred hundredth thousand thousandth million
"""
_SHARE_RE = re.compile(
    rf"[%％‰]|per[ -]?cent|\b(?:{'|'.join(_SHARE_WORDS.split())})s?\b", re.IGNORECASE
)
_SENTENCE_END_RE = re.compile(r"[.;!?](?= \W*[A-Z\d]|$)")


def _limit_text(tolerance: Tolerance) -> str:
    percent = tolerance.max_failed_percent
    if percent is None:
        return str(tolerance.max_failed_count)
    return f"{Decimal(str(percent)).normalize():f}%"


def tolerance_text(tolerance: Tolerance) -> str:
    members, failure = _MEASURES[tolerance.measure]
    return f"At most {_limit_text(tolerance)} of all {members} may be {failure}"


def _states_percent(percent: float, basis: str) -> bool:
    """Whether the basis has the percentage that may fail, or that must pass."""
    wanted = {Decimal(str(percent)), 100 - Decimal(str(percent))}
    return any(
        sign and not whole and Decimal(number.replace(",", ".")) in wanted
        for whole, number, sign in _NUMBER_RE.findall(basis)
    )


def _states_count(tolerance: Tolerance, sentence: str) -> bool:
    """Whether the sentence has the count, and no other number or share: "5 users
    per 100" is not 5. A correct one can be refused, a wrong one must not pass."""
    counted = _COUNTED[tolerance.measure]
    sentence = re.sub(r"\bS3 (?=buckets?\b)", "", sentence)
    found = re.search(
        rf"(?<![\w.,])(?<!{_JOINED})([1-9]\d{{0,2}}(?:[., ]\d{{3}})+|\d+)"
        rf"(?= (?i:{counted})\b|[.;!?]?$)",
        sentence,
    )
    if not found or _SHARE_RE.search(sentence):
        return False
    others = sentence[: found.start()] + sentence[found.end() :]
    return not re.search(r"\d", others) and (
        int(re.sub("[., ]", "", found[1])) == tolerance.max_failed_count
    )


def _places(text: str, basis: str) -> Iterable[str]:
    """The sentence around each place where the text has the basis, not cut out of
    a word or a number."""
    ends = [0, *(m.end() for m in _SENTENCE_END_RE.finditer(text)), len(text)]
    for place in re.finditer(
        r"(?<!\w)(?<!\d[.,])(?!(?<=\d )\d{3}(?!\d))"
        + rf"(?!(?<={_JOINED})\d)"
        + re.escape(basis)
        + r"(?!\w|[.,]\d)",
        text,
    ):
        first = max(end for end in ends if end <= place.start())
        last = min(end for end in ends if end >= place.end())
        yield text[first:last].strip()


def _proves(tolerance: Tolerance, text: str, basis: str) -> bool:
    if tolerance.max_failed_percent is not None:
        return _states_percent(tolerance.max_failed_percent, basis)
    # The number has to be in the quote; what it means can be next to it.
    return bool(re.search(r"\d", re.sub("S3", "", basis))) and any(
        _states_count(tolerance, sentence) for sentence in _places(text, basis)
    )


_NOTE = "the rework note of"


def _sources(
    theme: str, business_context: str, trail: Sequence[Mapping[str, Any]]
) -> list[tuple[str, str]]:
    """(name, text) of everything a person wrote that can allow a tolerance, the
    rework notes last and in their order."""
    document = _DOCUMENT_RE.search(business_context)
    typed = business_context[: document.start()] if document else business_context
    sources = [("the scope", theme), ("the scope", typed)]
    if document:
        sources.append(("the uploaded document", document[1]))
    for entry in trail:
        if (
            entry.get("action") == "return_for_rework"
            and entry.get("artifact") == "racm_plan"
            and entry.get("human")
        ):
            date = entry.get("timestamp", "")[:10]
            name = f"{_NOTE} {entry['human']} of {date}"
            sources.append((name, entry.get("notes", "")))
    return sources


def check_tolerances(
    racm: RiskControlMatrixSchema,
    theme: str,
    business_context: str,
    trail: Sequence[Mapping[str, Any]],
) -> str:
    """Remove each tolerance without a proven basis from ``racm``, and return what
    the reviewer at Gate 1 has to know ("" without a tolerance).

    Code cannot tell whether the basis is about this control, nor whether the
    control covers all users or buckets: that is the reviewer's judgement.
    """
    sources = [
        (name, " ".join(text.split()))
        for name, text in _sources(theme, business_context, trail)
    ]
    kept, dropped = [], []
    for control in (c for risk in racm.risks for c in risk.controls):
        tolerance = control.tolerance
        if tolerance is None:
            if control._unreadable_tolerance:
                dropped.append(f"{control.control_id} (it cannot be read)")
            continue
        basis = " ".join(tolerance.basis.split())
        found = [i for i, (_, text) in enumerate(sources) if any(_places(text, basis))]
        proven = [i for i in found if _proves(tolerance, sources[i][1], basis)]
        if len(basis) < _MIN_BASIS_LENGTH or not found:
            reason = (
                "its basis was not found in the scope, the uploaded document or a "
                "reviewer's rework note"
            )
        elif not proven:
            reason = "its basis does not state the limit"
        elif (tolerance.max_failed_percent or 0) > 50:
            # "at least 95% must have MFA" drafted as "95% may fail".
            reason = "more than 50% may fail"
        else:
            name = sources[proven[-1]][0]
            if any(n.startswith(_NOTE) for n, _ in sources[proven[-1] + 1 :]):
                name += (
                    ". A later Gate 1 note exists: check that it does not withdraw it"
                )
            kept.append(f"{control.control_id} (basis in {name})")
            continue
        control.tolerance = None
        dropped.append(f"{control.control_id} ({reason})")
    note = ""
    if kept:
        note += (
            f" Tolerance to review: {'; '.join(kept)}. Check that the basis is about "
            "this control. Counted failures within the limit still need a supervisor's "
            "override; more than the limit make a pass an Exception."
        )
    if dropped:
        note += f" Tolerance dropped by code: {'; '.join(dropped)}."
    return note


def proven_tolerances(
    racm: RiskControlMatrixSchema,
    theme: str,
    business_context: str,
    trail: Sequence[Mapping[str, Any]],
) -> dict[str, Tolerance]:
    """Control ID -> its tolerance, if :func:`check_tolerances` keeps it now. That
    the plan was approved does not prove one."""
    racm = racm.model_copy(deep=True)
    check_tolerances(racm, theme, business_context, trail)
    return {
        c.control_id: c.tolerance for r in racm.risks for c in r.controls if c.tolerance
    }


def within_limit(tolerance: Tolerance, failed: int, total: int) -> bool:
    if tolerance.max_failed_percent is None:
        return failed <= (tolerance.max_failed_count or 0)
    return failed * 100 <= Decimal(str(tolerance.max_failed_percent)) * total


def _failures(
    finding: AuditFindingSchema, tolerance: Tolerance | None, session_id: str | None
) -> tuple[int, int] | None:
    """(failed, total) of the cited record, or None without a failure."""
    if tolerance is None:
        return None
    counts = population_counts(
        finding.vault_id_reference, tolerance.measure, session_id=session_id
    )
    return counts if counts and counts[0] else None


def counted_failures(
    finding: AuditFindingSchema, tolerance: Tolerance | None, session_id: str | None
) -> CountedFailures | None:
    """The failures in the cited record, if there are any and the limit covers them."""
    counts = _failures(finding, tolerance, session_id)
    if tolerance is None or counts is None or not within_limit(tolerance, *counts):
        return None
    failed, total = counts
    return CountedFailures(failed=failed, total=total, limit=_limit_text(tolerance))


def with_counted_failures(
    papers: WorkingPaperSchema,
    tolerances: Mapping[str, Tolerance],
    session_id: str | None,
) -> WorkingPaperSchema:
    """``papers`` with the block of each "No exception" written from its record,
    and none from the model. With more failures than the limit it is an Exception.
    """
    findings = []
    for f in papers.findings:
        counts = block = None
        if f.result == FindingResult.NO_EXCEPTION:
            tolerance = tolerances.get(f.control_id)
            counts = _failures(f, tolerance, session_id)
            block = counted_failures(f, tolerance, session_id)
        if f.counted_failures is None and counts is None:
            findings.append(f)
            continue
        update: dict[str, Any] = {"counted_failures": block}
        if counts:
            update |= {"exceptions_noted": counts[0], "items_tested": counts[1]}
        if block is None and f.result == FindingResult.NO_EXCEPTION:
            # Its exceptions are not covered, or not any more.
            update |= {
                "result": FindingResult.EXCEPTION,
                "preliminary_deficiency": True,
            }
            if f.toe_conclusion == OperatingConclusion.EFFECTIVE:
                update["toe_conclusion"] = OperatingConclusion.EXCEPTIONS_NOTED
        findings.append(f.model_copy(update=update))
    return papers.model_copy(update={"findings": findings})
