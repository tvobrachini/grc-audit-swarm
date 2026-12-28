"""The tolerance of a control ("at most 5% of all IAM users may fail"): its text,
the check that its basis was written by a person and not by a model, and the
failures in the evidence that it covers.

It accepts nothing: ``evidence.pass_objection`` refuses a pass with such failures.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

from swarm.evidence import population_counts
from swarm.schema import (
    AuditFindingSchema,
    FindingResult,
    OperatingConclusion,
    RiskControlMatrixSchema,
    Tolerance,
    Tolerated,
    WorkingPaperSchema,
)

_POPULATION_NAMES = {"all_iam_users": "IAM users", "all_s3_buckets": "S3 buckets"}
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

# What makes a number something else than a plain count: a percentage, a range, a
# fraction, an ID or thousands. For a count, a doubt drops the tolerance.
_SHARE = r"(?i:[%％‰]|per[ -]?cent|pct)"
_JOINED = "[-\u2010-\u2015\u2212/'’]"
_NOT_COUNT_AFTER = (
    rf"(?: ?\([^)]*\))? ?(?:{_JOINED}|{_SHARE}|(?i:k\b|thousand|hundred|million))"
)


def _limit_text(tolerance: Tolerance) -> str:
    percent = tolerance.max_failed_percent
    return str(tolerance.max_failed_count) if percent is None else f"{percent:g}%"


def tolerance_text(tolerance: Tolerance) -> str:
    limit = _limit_text(tolerance)
    name = _POPULATION_NAMES.get(tolerance.population, "part of a population")
    return f"At most {limit} of all {name} may fail"


def _states_limit(tolerance: Tolerance) -> bool:
    """Whether the basis has the number: of a percentage, also what must pass."""
    percent = tolerance.max_failed_percent
    basis = " ".join(tolerance.basis.split())
    if percent is None:
        if re.search(_SHARE, basis):
            return False
        wanted = {Decimal(tolerance.max_failed_count or 0)}
    else:
        wanted = {Decimal(str(percent)), 100 - Decimal(str(percent))}
    for found in _NUMBER_RE.finditer(basis):
        whole, number, sign = found.groups(default="")
        if percent is None:
            before, after = basis[: found.start()], basis[found.end() :]
            if re.search(_JOINED + "$", before) or re.match(_NOT_COUNT_AFTER, after):
                continue
        elif not sign:
            continue
        if Decimal(re.sub("[., ]", "", whole) or number.replace(",", ".")) in wanted:
            return True
    return False


def _holds(text: str, basis: str) -> bool:
    """Whether the text has the basis, not cut out of a word or a number."""
    return bool(
        re.search(
            r"(?<!\w)(?<!\d[.,])(?!(?<=\d )\d{3}(?!\d))"
            + rf"(?!(?<={_JOINED})\d)"
            + re.escape(basis)
            + r"(?!\w|[.,]\d)"
            + rf"(?!(?<=\d)(?: \d{{3}}(?!\d)|{_NOT_COUNT_AFTER}))",
            text,
        )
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
    control covers the whole population: that is the reviewer's judgement.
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
        found = [i for i, (_, text) in enumerate(sources) if _holds(text, basis)]
        if tolerance.population not in _POPULATION_NAMES:
            reason = "it covers only part of a population"
        elif len(basis) < _MIN_BASIS_LENGTH or not found:
            reason = (
                "its basis was not found in the scope, the uploaded document or a "
                "reviewer's rework note"
            )
        elif not _states_limit(tolerance):
            reason = "its basis does not state the limit"
        elif (tolerance.max_failed_percent or 0) > 50:
            # "at least 95% must have MFA" drafted as "95% may fail".
            reason = "more than 50% may fail"
        else:
            name = sources[found[-1]][0]
            if any(n.startswith(_NOTE) for n, _ in sources[found[-1] + 1 :]):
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
            "this control. It is shown only and changes no conclusion."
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


def tolerated_failures(
    finding: AuditFindingSchema, tolerance: Tolerance | None, session_id: str | None
) -> Tolerated | None:
    """The failures in the cited record, if there are any and the limit covers them."""
    if tolerance is None:
        return None
    counts = population_counts(
        finding.vault_id_reference, tolerance.population, session_id=session_id
    )
    if counts is None or counts[0] == 0 or not within_limit(tolerance, *counts):
        return None
    failed, total = counts
    return Tolerated(failed=failed, total=total, limit=_limit_text(tolerance))


def with_tolerated(
    papers: WorkingPaperSchema,
    tolerances: Mapping[str, Tolerance],
    session_id: str | None,
) -> WorkingPaperSchema:
    """``papers`` with the block of each "No exception" written from its record,
    and none from the model."""
    findings = []
    for f in papers.findings:
        block = None
        if f.result == FindingResult.NO_EXCEPTION:
            block = tolerated_failures(f, tolerances.get(f.control_id), session_id)
        update: dict[str, Any] = {"tolerated": block}
        if block:
            update |= {"exceptions_noted": block.failed, "items_tested": block.total}
        elif f.tolerated is None:
            findings.append(f)
            continue
        elif f.result == FindingResult.NO_EXCEPTION:
            # Its exceptions are no longer covered.
            update |= {
                "result": FindingResult.EXCEPTION,
                "preliminary_deficiency": True,
            }
            if f.toe_conclusion == OperatingConclusion.EFFECTIVE:
                update["toe_conclusion"] = OperatingConclusion.EXCEPTIONS_NOTED
        findings.append(f.model_copy(update=update))
    return papers.model_copy(update={"findings": findings})
