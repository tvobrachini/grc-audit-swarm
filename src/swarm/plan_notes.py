"""What the person at Gate 1 should know about a plan and cannot see in its matrix:
the listed risks that no control covers, and the suggestions made in its steps.

Shown only: it blocks no approval and is not part of what an approval seals.
"""

from __future__ import annotations

import re

from pydantic import BaseModel

from swarm.schema import RiskControlMatrixSchema

# One line of the Risk Specialist's list: "1. RISK-01 | Short title | Likelihood H | ...".
_LISTED_RE = re.compile(r"[\W\d]*(RISK-\d+)\W*\|\s*([^|]*[^|\s])\s*(?:\||$)", re.I)
_LISTED_ID_RE = re.compile(r"RISK-\d+\W*\|", re.I)
_SUGGESTION_RE = re.compile(r"[\W\d]*(?:step\b[\W\d]*)?suggestions?\b", re.I)
# The wording the planning prompt asks for. Any other is shown in full.
_USUAL_PREFIX_RE = re.compile(r"^\W*suggestion, not in the scope:[\s*]*", re.I)


class PlanNote(BaseModel):
    """``id``: the risk without a control, or the control that holds the suggestion."""

    id: str
    text: str


class PlanNotes(BaseModel):
    risks_without_control: list[PlanNote]
    # False: the list was not stored (an older plan) or could not be read, so only
    # a risk that is in the plan itself can be named.
    risk_list_known: bool
    suggestions: list[PlanNote]


def listed_risks(text: str) -> dict[str, str]:
    """Risk ID -> title. Empty if any line cannot be read: a risk may be in it."""
    risks: dict[str, str] = {}
    for line in text.splitlines():
        if not re.search(r"\w", line):
            continue
        match = _LISTED_RE.match(line)
        if (
            match is None
            or len(_LISTED_ID_RE.findall(line)) > 1
            or _key(match[1]) in map(_key, risks)
        ):
            return {}
        risks[match[1].upper()] = match[2]
    return risks


def _key(risk_id: str) -> str:
    """RISK-1, RISK-01 and risk-001 are one risk."""
    return re.sub(r"0+(?=\d+$)", "", risk_id.strip().upper())


def plan_notes(
    racm: RiskControlMatrixSchema | None, listed: dict[str, str] | None
) -> PlanNotes | None:
    """``listed``: the risks the plan was drafted from (``AuditState.listed_risks``)."""
    if racm is None:
        return None
    covered = {_key(r.risk_id) for r in racm.risks if r.controls}
    risks = {_key(r): PlanNote(id=r, text=t) for r, t in (listed or {}).items()}
    for risk in racm.risks:
        note = PlanNote(id=risk.risk_id, text=risk.description)
        risks.setdefault(_key(risk.risk_id), note)
    return PlanNotes(
        risks_without_control=[n for key, n in risks.items() if key not in covered],
        risk_list_known=bool(listed),
        suggestions=[
            PlanNote(
                id=control.control_id,
                text=_USUAL_PREFIX_RE.sub("", step.step_description, count=1),
            )
            for risk in racm.risks
            for control in risk.controls
            for steps in (
                control.testing_procedures.test_of_design,
                control.testing_procedures.test_of_effectiveness,
                control.testing_procedures.substantive_testing or [],
            )
            for step in steps
            if _SUGGESTION_RE.match(step.step_description)
        ],
    )
