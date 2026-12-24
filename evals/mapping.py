"""Map working-paper findings to answer-key control areas.

RACM control IDs are written by the model, so they cannot be keyed in
advance. Each finding is mapped to an area deterministically:

1. **Text.** Its RACM control's description is matched against every area's
   keyword patterns (case-insensitive); each pattern that matches adds its
   weight once. The test-of-design steps are added only when the description
   reaches ``MIN_SCORE`` in no area and the steps name one (``REVIEW_SCORE``):
   they mention many things in passing. If the control ID is not in the RACM, the
   finding's own test_conclusion is used instead.
2. **One area.** If the text names one area (``REVIEW_SCORE`` or more), the
   finding is scored there, whatever evidence it cites.
3. **Weak text.** If the text names none, an area whose evidence source the
   finding cites gets ``EVIDENCE_BONUS``, and the highest score wins if it
   reaches ``MIN_SCORE``. Below that the finding is *unmatched*.
   ``evidence_only`` marks a match that the text alone does not make.
4. **Several areas.** If the text names several, or several tie for the top
   score, the finding is not scored: ``area`` is empty and ``other_areas`` lists
   them for a check by hand. The one exception is when the key expects every
   one of them to be an Exception, or every one to be No exception. The result
   is then right or wrong whichever part it is about, so the finding is scored
   under the first of the highest scores.
5. A matched area that the scenario's key does not list, and that has no
   default expectation, is reported as unmatched (``area_not_in_key``).

Unmatched findings are reported in the results, never silently dropped. The
full mapping record (text used, per-area score and hits) is saved with every
run so each mapping can be audited and challenged.
"""

from __future__ import annotations

import re
from typing import Any

from evals.answer_key import AnswerKey, Scenario

EVIDENCE_BONUS = 3.0
MIN_SCORE = 2.0
# One specific keyword; single generic words ("monitor", "deploy") weigh less.
REVIEW_SCORE = 3.0


def racm_controls(racm: Any) -> dict[str, dict[str, Any]]:
    """control_id -> {description, tod, risk_id} from a RACM (model or dict)."""
    out: dict[str, dict[str, Any]] = {}
    if racm is None:
        return out
    data = racm if isinstance(racm, dict) else racm.model_dump(mode="json")
    for risk in data.get("risks") or []:
        for c in risk.get("controls") or []:
            tod = " ".join(
                f"{s.get('step_description', '')} {s.get('expected_result', '')}"
                for s in (c.get("testing_procedures") or {}).get("test_of_design") or []
            )
            out[str(c.get("control_id"))] = {
                "description": c.get("description", ""),
                "tod": tod,
                "risk_id": risk.get("risk_id"),
            }
    return out


def _keyword_hits(text: str, key: AnswerKey) -> dict[str, tuple[float, list[str]]]:
    """Per area: the summed weight and the patterns of the keywords in a text."""
    text = " ".join(text.lower().split())
    out: dict[str, tuple[float, list[str]]] = {}
    for name, area in key.areas.items():
        found = [k for k in area.keywords if re.search(k.pattern, text)]
        out[name] = (sum(k.weight for k in found), [k.pattern for k in found])
    return out


def map_finding(
    finding: dict[str, Any],
    controls: dict[str, dict[str, Any]],
    vault: dict[str, dict[str, Any]],
    key: AnswerKey,
    scenario: Scenario,
) -> dict[str, Any]:
    control_id = str(finding.get("control_id", ""))
    control = controls.get(control_id)
    if control is not None:
        text, text_source = control["description"], "racm_control"
        hits = _keyword_hits(text, key)
        if max(score for score, _ in hits.values()) < MIN_SCORE:
            with_steps = f"{text} {control['tod']}"
            step_hits = _keyword_hits(with_steps, key)
            if max(score for score, _ in step_hits.values()) >= REVIEW_SCORE:
                text, hits = with_steps, step_hits
    else:
        text = str(finding.get("test_conclusion", ""))
        text_source = "finding_test_conclusion (control not in RACM)"
        hits = _keyword_hits(text, key)

    cited_source: str | None = None
    vault_id = str(finding.get("vault_id_reference") or "")
    if vault_id and vault_id in vault:
        cited_source = vault[vault_id].get("source")

    scores: dict[str, dict[str, Any]] = {}
    for name, area in key.areas.items():
        score, patterns = hits[name]
        evidence = bool(cited_source and cited_source in area.evidence_sources)
        if evidence:
            score += EVIDENCE_BONUS
        if score > 0:
            scores[name] = {
                "score": score,
                "hits": patterns,
                "evidence_match": evidence,
            }

    record: dict[str, Any] = {
        "control_id": control_id,
        "text_source": text_source,
        "text": text[:500],
        "cited_evidence_source": cited_source,
        "scores": scores,
        "area": None,
        "ambiguous": False,
        "evidence_only": False,
        "other_areas": [],
        "unmatched_reason": None,
    }
    if not scores:
        record["unmatched_reason"] = "no_keyword_or_evidence_match"
        return record
    top = max(v["score"] for v in scores.values())
    if top < MIN_SCORE:
        record["unmatched_reason"] = f"best score {top} below {MIN_SCORE}"
        return record
    best = [name for name in key.areas if scores.get(name, {}).get("score") == top]
    if len(best) > 1:
        record["ambiguous"], record["tied_areas"] = True, best
    named = [name for name, (score, _) in hits.items() if score >= REVIEW_SCORE]
    covered = named or best
    expected = {name: key.expectation(scenario, name) for name in covered}
    if not any(expected.values()):
        record["unmatched_reason"] = f"area_not_in_key ({', '.join(covered)})"
        return record
    area = max(covered, key=lambda name: scores[name]["score"])
    if len(covered) > 1:
        results = {exp and exp.expected_result.value for exp in expected.values()}
        same = results in ({"Exception"}, {"No exception"})
        record["other_areas"] = [n for n in covered if not (same and n == area)]
        if not same:
            return record
    record["area"] = area
    record["evidence_only"] = hits[area][0] < MIN_SCORE
    return record
