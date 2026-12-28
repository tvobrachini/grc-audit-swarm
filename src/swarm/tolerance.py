"""The tolerance of a control ("at most 5% of all IAM users may fail"): its text,
and the check that its basis was written by a person and not by a model.

Shown only: nothing in Fieldwork, the gates or the exports applies it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

from swarm.schema import RiskControlMatrixSchema, Tolerance

_POPULATION_NAMES = {"all_iam_users": "IAM users", "all_s3_buckets": "S3 buckets"}
_MIN_BASIS_LENGTH = 15
# How api.scope_document marks an uploaded document in the business context. No
# text of the document can hold these markers.
_DOCUMENT_RE = re.compile(
    r"<<<BEGIN UNTRUSTED USER-SUPPLIED DOCUMENT[^\n]*\n(.*)<<<END UNTRUSTED", re.DOTALL
)
_NUMBER = r"(?<![\d.,])(\d+(?:[.,]\d+)?)"


def tolerance_text(tolerance: Tolerance) -> str:
    percent = tolerance.max_failed_percent
    limit = tolerance.max_failed_count if percent is None else f"{percent:g}%"
    name = _POPULATION_NAMES.get(tolerance.population, "part of a population")
    return f"At most {limit} of all {name} may fail"


def _states_limit(tolerance: Tolerance) -> bool:
    """Whether the basis has the number: of a percentage, also what must pass."""
    percent = tolerance.max_failed_percent
    if percent is None:
        wanted = {Decimal(tolerance.max_failed_count or 0)}
        pattern = _NUMBER
    else:
        wanted = {Decimal(str(percent)), 100 - Decimal(str(percent))}
        pattern = _NUMBER + r"\s*(?:%|per ?cent\b)"
    found = re.findall(pattern, tolerance.basis, re.IGNORECASE)
    return any(Decimal(number.replace(",", ".")) in wanted for number in found)


def _sources(
    theme: str, business_context: str, trail: Sequence[Mapping[str, Any]]
) -> list[tuple[str, str]]:
    """(name, text) of everything a person wrote that can allow a tolerance."""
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
            name = f"the rework note of {entry['human']}"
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
            continue
        basis = " ".join(tolerance.basis.split())
        found = [name for name, text in sources if basis in text]
        if tolerance.population not in _POPULATION_NAMES:
            reason = "it covers only part of a population"
        elif len(basis) < _MIN_BASIS_LENGTH or not found:
            reason = (
                "its basis was not found in the scope, the uploaded document or a "
                "reviewer's rework note"
            )
        elif not _states_limit(tolerance):
            reason = "its basis does not state the limit"
        else:
            kept.append(f"{control.control_id} (basis in {found[0]})")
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
