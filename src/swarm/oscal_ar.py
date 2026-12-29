"""
Convert an audit session into an OSCAL Assessment Results (AR) document.

The reporting crew's ``oscal_sar`` object (``swarm.schema.OSCAL_SAR_Schema``)
is LLM output in Python-style field names. It is not OSCAL. This module builds
a real OSCAL AR document (JSON, ``oscal-version`` :data:`OSCAL_VERSION`) from
the session's gate-reviewed artifacts: the RACM, the working papers, the final
report's deficiency evaluation and the approval trail. From ``oscal_sar`` it
takes only the document title and the per-observation narrative, so model
output can never add controls, evidence IDs or conclusions to the export.

Mapping (see DECISIONS.md, ADR-005):

* ``metadata`` — title, last-modified (the latest approval-trail entry, so
  exports are reproducible), version (derived from the artifacts' digests),
  roles / parties / responsible-parties for the declared preparer, the gate
  approvers and the Gate 3 (report) approver.
* ``import-ap`` — there is no OSCAL assessment plan. ``href`` points at a
  back-matter resource describing the RACM, which served as the plan.
* ``results[0]`` —
  ``reviewed-controls`` (the RACM control IDs),
  ``observations`` (one per working-paper finding; ToD / ToE conclusions as
  namespaced props; evidence as back-matter resources),
  ``findings`` (one per *tested* control: satisfied / not-satisfied),
  ``risks`` (one per deficiency evaluation; the classification prop is the
  conclusion of record — the reviewer's ``classify`` decision with
  ``decided-by`` / ``decided-at`` / ``identity-source`` props, or the AI
  draft marked as such — and the AI draft is always kept in
  ``ai-draft-classification``; the reviewer's five-part write-up and
  recommendation, and management's response as a planned remediation, a
  deadline and a risk-log entry),
  ``attestations`` (the reviewer's engagement conclusion),
  ``assessment-log`` (the approval trail, entry by entry, including each
  reviewer decision's id and digest).

Observations and findings carry the reviewer's per-finding sign-off status
(``reviewer-sign-off``, ``reviewed-by``) and use the conclusions of record; a
conclusion a reviewer withdrew keeps the draft in an ``ai-draft-*`` prop
(ADR-011).

All UUIDs are version-5 UUIDs derived from the session ID and the element, so
exporting the same session twice gives the same document.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from swarm.evidence import (
    EvidenceMeta as EvidenceMeta,
)
from swarm.evidence import (
    vault_metadata as vault_metadata,
)
from swarm.report_text import strip_draft_wording
from swarm.review_decisions import (
    DecisionRef,
    EffectiveView,
    FindingView,
    with_missing_findings,
)
from swarm.review_policy import approved_gate, result_text, self_review_disclosure
from swarm.schema import (
    AuditFindingSchema,
    DesignConclusion,
    FinalReportSchema,
    FindingResult,
    OperatingConclusion,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.trail import SYSTEM_IDENTITY_SOURCE, cancelled_approvals

OSCAL_VERSION = "1.2.1"
PROJECT_NS = "https://github.com/tvobrachini/grc-audit-swarm/ns/oscal"
# Root of every UUID in the export (uuid5 under the URL namespace).
_UUID_ROOT = uuid.uuid5(uuid.NAMESPACE_URL, PROJECT_NS)

_METHOD_DESIGN = "EXAMINE"
_METHOD_OPERATING = "TEST"

_XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_NOT_TOKEN_CHAR = re.compile(r"[^A-Za-z0-9._-]")

_NIST_800_53_FAMILIES = frozenset(
    {
        "AC",
        "AT",
        "AU",
        "CA",
        "CM",
        "CP",
        "IA",
        "IR",
        "MA",
        "MP",
        "PE",
        "PL",
        "PM",
        "PS",
        "PT",
        "RA",
        "SA",
        "SC",
        "SI",
        "SR",
    }
)
_NIST_CONTROL_RE = re.compile(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", re.IGNORECASE)


# ── Small value helpers ──────────────────────────────────────────────────────


def element_uuid(session_id: str, *parts: str) -> str:
    """Deterministic RFC 4122 version-5 UUID for one element of a session."""
    return str(uuid.uuid5(_UUID_ROOT, "/".join((session_id, *parts))))


def _line(value: Any) -> str:
    """Single line, no edge whitespace (OSCAL string / markup-line)."""
    return "" if value is None else " ".join(str(value).split())


def token(value: str) -> str:
    """Map an identifier onto an OSCAL token (an XML NCName).

    Characters outside ``[A-Za-z0-9._-]`` become ``_``, and a leading
    character that cannot start a token gets a ``_`` prefix.
    """
    text = _NOT_TOKEN_CHAR.sub("_", _line(value)) or "_"
    if not (text[0].isalpha() or text[0] == "_"):
        text = "_" + text
    return text


def _prop(name: str, value: Any, *, remarks: str | None = None) -> dict:
    prop = {"name": name, "ns": PROJECT_NS, "value": _line(value)}
    if remarks:
        prop["remarks"] = remarks
    return prop


def _props(*pairs: tuple[str, Any]) -> list[dict]:
    """Namespaced props for the pairs whose value is not empty."""
    return [_prop(n, v) for n, v in pairs if _line(v)]


def _yes_no(value: bool | None) -> str:
    return "" if value is None else ("true" if value else "false")


def oscal_datetime(value: Any) -> str | None:
    """ISO 8601 with a timezone (UTC assumed when missing), or None."""
    text = _line(value)
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    # UTC throughout: OSCAL's date-time pattern allows only real-world offsets.
    return parsed.astimezone(UTC).isoformat()


def _digest(obj: Any) -> str:
    if hasattr(obj, "model_dump"):
        obj = obj.model_dump(mode="json")
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# ── Builder ──────────────────────────────────────────────────────────────────


class _Parties:
    """metadata.parties keyed by declared name, in order of appearance."""

    def __init__(self, session_id: str):
        self._sid = session_id
        self.by_name: dict[str, str] = {}

    def uuid_for(self, name: str) -> str:
        name = _line(name)
        if name not in self.by_name:
            self.by_name[name] = element_uuid(self._sid, "party", name)
        return self.by_name[name]

    def as_oscal(self, sources: Mapping[str, set[str]] | None = None) -> list[dict]:
        """``sources``: name -> identity sources of that party's trail entries."""
        return [
            {
                "uuid": party_uuid,
                "type": "person",
                "name": name,
                "remarks": _party_remarks((sources or {}).get(name, set())),
            }
            for name, party_uuid in self.by_name.items()
        ]


def _party_remarks(sources: set[str]) -> str:
    log = " See the hash-chained assessment log for what this party did."
    if sources == {"authenticated"}:
        return (
            "Identity authenticated by a per-reviewer token issued for this "
            "application (not single sign-on, no MFA)." + log
        )
    if "authenticated" in sources:
        return (
            "Some of this party's actions were authenticated by a per-reviewer "
            "token (not single sign-on, no MFA), others used a declared name; "
            "each assessment-log entry says which." + log
        )
    return (
        "Declared identity as entered in the application. The API did not "
        "authenticate this reviewer." + log
    )


def _identity_sources_by_name(
    trail: Sequence[Mapping[str, Any]],
) -> dict[str, set[str]]:
    """Name -> identity sources of their trail entries (missing = declared)."""
    out: dict[str, set[str]] = {}
    for e in trail:
        name = _line(e.get("human"))
        if name:
            out.setdefault(name, set()).add(
                _line(e.get("identity_source")) or "declared"
            )
    return out


def _occurrence_keys(findings: Sequence[AuditFindingSchema]) -> list[str]:
    """``CTRL-01#1``-style keys, stable per control even if order changes."""
    seen: dict[str, int] = {}
    keys = []
    for f in findings:
        seen[f.control_id] = seen.get(f.control_id, 0) + 1
        keys.append(f"{f.control_id}#{seen[f.control_id]}")
    return keys


def _llm_narratives(report: FinalReportSchema) -> dict[str, str]:
    """Reporting-crew observation text per control ID (first one wins)."""
    out: dict[str, str] = {}
    sar = report.oscal_sar
    for result in sar.results if sar else []:
        for obs in result.observations:
            for subject in obs.subjects:
                if subject not in out and _line(obs.description):
                    out[subject] = obs.description
    return out


def _methods(tod: str, toe: str) -> list[str]:
    methods = []
    if tod != DesignConclusion.NOT_TESTED:
        methods.append(_METHOD_DESIGN)
    if toe != OperatingConclusion.NOT_TESTED:
        methods.append(_METHOD_OPERATING)
    # Not tested at all: the auditor examined what evidence was available and
    # found none covering the control (recorded as a scope limitation).
    return methods or [_METHOD_DESIGN]


@dataclass
class _OscalBuildContext:
    """Shared context passed across OSCAL AR section builders."""

    sid: str
    session_name: str
    session_status: str
    report_state: str
    theme: str
    approved: bool
    report: FinalReportSchema
    papers: WorkingPaperSchema
    racm: RiskControlMatrixSchema | None
    trail: Sequence[Mapping[str, Any]]
    prepared_by: str
    markup: Callable[[str], str]
    verify_quote: Callable[[str, str], bool] | None
    collection_status: Callable[[str], str | None] | None
    failure_note: Callable[[str, str], str] | None
    text_exported: Callable[[str], bool] | None
    evidence_lookup: Callable[[str], EvidenceMeta | None]
    view: EffectiveView | None
    decisions: Sequence[Any]
    trail_verification: Mapping[str, Any] | None
    parties: _Parties
    trail_times: list[str | None]
    known_times: list[str]
    last_modified: str
    gate2_time: str | None
    self_review: bool
    self_review_reason: str
    audit_period: str
    expected_account_fingerprint: str
    aws_account_fingerprint: str
    selected_tools: Sequence[str]
    aws_regions: Sequence[str]
    component_uuid: str
    platform_uuid: str
    keys: list[str]
    obs_uuid: list[str]
    obs_by_control: dict[str, list[str]]
    reviewers: list[str] = field(default_factory=list)

    def decided_props(self, ref: DecisionRef | None, prefix: str = "") -> list[dict]:
        if ref is None:
            return []
        self.reviewers.append(_line(ref.decided_by))
        return _props(
            (f"{prefix}decided-by", ref.decided_by),
            (f"{prefix}decided-at", oscal_datetime(ref.decided_at) or ""),
            (f"{prefix}identity-source", ref.identity_source),
            (f"{prefix}decision-id", ref.decision_id),
        )

    def reviewer_origin(self, ref: DecisionRef | None) -> list[dict]:
        if ref is None:
            return []
        return [
            {
                "actors": [
                    {
                        "type": "party",
                        "actor-uuid": self.parties.uuid_for(ref.decided_by),
                        "role-id": "reviewer",
                    }
                ]
            }
        ]


def _build_resources(
    ctx: _OscalBuildContext,
) -> tuple[
    list[dict],
    str,
    dict[str, str],
    dict[str, EvidenceMeta | None],
    list[str],
]:
    """Build back-matter resources for cited vault records and the RACM stand-in."""
    resources: list[dict] = []
    evidence_uuid: dict[str, str] = {}
    evidence_meta: dict[str, EvidenceMeta | None] = {}
    for f in ctx.papers.findings:
        vid = _line(f.vault_id_reference)
        if not vid or vid in evidence_uuid:
            continue
        meta = ctx.evidence_lookup(vid)
        evidence_meta[vid] = meta
        evidence_uuid[vid] = element_uuid(ctx.sid, "evidence", vid)
        exported = ctx.text_exported and ctx.text_exported(f.vault_id_reference)
        resources.append(
            {
                "uuid": evidence_uuid[vid],
                "title": ctx.markup(f"Evidence vault record {vid}"),
                "description": ctx.markup(
                    "Raw evidence collected by a read-only tool and stored in "
                    "the project's evidence vault with an integrity digest. "
                    "The payload is not embedded in this document"
                    + ("; the linked evidence export has it." if exported else ".")
                    if meta
                    else "The working paper cites this vault ID, but no such "
                    "record was found in the evidence vault at export time."
                ),
                "props": _props(
                    ("vault-id", vid),
                    ("evidence-source", meta.source if meta else ""),
                    ("collected", meta.collected if meta else ""),
                    ("vault-record-found", _yes_no(meta is not None)),
                ),
            }
            | (
                {
                    "rlinks": [
                        {
                            "href": f"/api/sessions/{ctx.sid}/export/evidence.zip",
                            "media-type": "application/zip",
                        }
                    ]
                }
                if exported
                else {}
            )
        )
    evidence_times = sorted(
        (m.collected for m in evidence_meta.values() if m and m.collected),
        key=datetime.fromisoformat,
    )

    plan_uuid = element_uuid(ctx.sid, "assessment-plan-reference")
    resources.insert(
        0,
        {
            "uuid": plan_uuid,
            "title": ctx.markup(
                f"Audit programme (RACM) — {_line(ctx.theme) or 'audit'}"
            ),
            "description": ctx.markup(
                "No OSCAL assessment plan exists for this engagement. The Risk "
                "and Control Matrix approved at Gate 1 (Planning) served as "
                "the plan: the risks, the controls in scope and their test "
                "procedures. It is available as an .xlsx export, not as OSCAL."
            ),
            "rlinks": [
                {
                    "href": f"/api/sessions/{ctx.sid}/export/racm.xlsx",
                    "media-type": _XLSX,
                }
            ],
        },
    )
    return resources, plan_uuid, evidence_uuid, evidence_meta, evidence_times


def _build_local_definitions(ctx: _OscalBuildContext) -> dict[str, Any]:
    """Build result-local component and assessment-platform definitions."""
    return {
        "components": [
            {
                "uuid": ctx.component_uuid,
                "type": "this-system",
                "title": ctx.markup(f"Audit scope: {_line(ctx.theme) or 'not stated'}"),
                "description": ctx.markup(
                    "The environment in scope for this audit, as described by "
                    "the audit theme. No system security plan was imported, so "
                    "the component is described only by the audit scope."
                ),
                "status": {
                    "state": "other",
                    "remarks": "Operational status was not recorded by the audit.",
                },
            }
        ],
        "assessment-assets": {
            "assessment-platforms": [
                {
                    "uuid": ctx.platform_uuid,
                    "title": ctx.markup("GRC Audit Swarm"),
                    "props": _props(
                        (
                            "platform-description",
                            "LLM agent crews prepare the RACM, working papers and "
                            "report; a human approves each phase at a gate"
                            if ctx.approved
                            else "LLM agent crews draft the RACM, working papers and "
                            "report; a human approves each phase at a gate",
                        ),
                    ),
                }
            ]
        },
    }


def _build_objectives(ctx: _OscalBuildContext) -> list[dict[str, Any]]:
    """Build document-level objectives-and-methods from RACM controls."""
    objectives_and_methods: list[dict[str, Any]] = []
    seen_obj_ctrl: set[str] = set()
    for r in ctx.racm.risks if ctx.racm else []:
        for c in getattr(r, "controls", []) or []:
            cid = getattr(c, "control_id", "")
            if not cid or cid in seen_obj_ctrl:
                continue
            seen_obj_ctrl.add(cid)
            desc_text = (
                _line(getattr(c, "description", "")) or f"RACM control {_line(cid)}"
            )
            obj_entry: dict[str, Any] = {
                "control-id": token(cid),
                "description": ctx.markup(desc_text),
                "parts": [
                    {
                        "id": token(cid),
                        "name": "assessment-objective",
                        "ns": PROJECT_NS,
                        "prose": ctx.markup(desc_text),
                    }
                ],
            }
            reg_map = getattr(r, "regulatory_mapping", None) or []
            obj_props = _props(
                ("racm-control-id", cid),
                ("racm-risk-id", getattr(r, "risk_id", "")),
                ("control-nature", getattr(c, "nature", "")),
                ("control-frequency", getattr(c, "frequency", "")),
                (
                    "framework-mapping",
                    "; ".join(str(m) for m in reg_map if _line(m)),
                ),
            )
            if obj_props:
                obj_entry["props"] = obj_props
            objectives_and_methods.append(obj_entry)
    return objectives_and_methods


def _build_risks(
    ctx: _OscalBuildContext,
) -> tuple[list[dict], dict[str, list[str]]]:
    """Build OSCAL risks from deficiency evaluations and reviewer decisions."""
    scale = _line(ctx.report.deficiency_scale)
    risks: list[dict] = []
    risks_by_control: dict[str, list[str]] = {}
    seen_def: dict[str, int] = {}
    for e in ctx.report.deficiency_evaluations:
        seen_def[e.deficiency_id] = seen_def.get(e.deficiency_id, 0) + 1
        risk_uuid = element_uuid(
            ctx.sid, "risk", f"{e.deficiency_id}#{seen_def[e.deficiency_id]}"
        )
        dv = ctx.view.deficiency(e.deficiency_id) if ctx.view else None
        ref = dv.classification_decision if dv else None
        classification = dv.effective.classification if dv else str(e.classification)
        likelihood = dv.effective.likelihood if dv else str(e.likelihood)
        magnitude = dv.effective.magnitude if dv else str(e.magnitude)
        if ref is not None:
            state = (
                f"Classification of record: decided by {_line(ref.decided_by)} "
                f"({ref.identity_source} identity) on {_line(ref.decided_at)[:10]}"
                + (
                    "; the report was approved at Gate 3."
                    if ctx.approved
                    else "; the report awaits Gate 3 approval."
                )
            )
            if dv is not None and dv.differs_from_draft:
                orig_label = "Original AI evaluation" if ctx.approved else "AI draft"
                state += (
                    f" {orig_label}: {e.classification} (likelihood {e.likelihood}, "
                    f"magnitude {e.magnitude})."
                )
            orig_rationale_label = (
                "Original AI evaluation" if ctx.approved else "AI draft"
            )
            agrees_text = (
                "agrees with the original AI evaluation."
                if ctx.approved
                else "agrees with the AI draft."
            )
            # ADR-011: preserve historical AI rationale verbatim when overridden.
            differs = dv is not None and dv.differs_from_draft
            ev_rationale = (
                strip_draft_wording(e.rationale)
                if ctx.approved and not differs
                else e.rationale
            )
            statement = (
                f"Likelihood {likelihood}, magnitude {magnitude}. Classification "
                f"of record: {classification} ({scale or 'scale not stated'}), "
                f"reviewer decision. Reviewer rationale: "
                f"{ref.rationale or agrees_text} {orig_rationale_label} "
                f"({e.classification}) rationale: {ev_rationale}"
            )
            classification_state = "reviewer-decision"
        else:
            state = (
                "Approved with the report at Gate 3; see the assessment log."
                if ctx.approved
                else "DRAFT proposed by the reporting crew for the auditor's "
                "judgement at Gate 3 — not a final conclusion."
            )
            class_label = (
                "Classification" if ctx.approved else "Proposed classification"
            )
            # ADR-011: preserve historical AI rationale verbatim when overridden.
            differs = dv is not None and dv.differs_from_draft
            ev_rationale = (
                strip_draft_wording(e.rationale)
                if ctx.approved and not differs
                else e.rationale
            )
            statement = (
                f"Likelihood {e.likelihood}, magnitude {e.magnitude}. "
                f"{class_label}: {e.classification} ({scale or 'scale not stated'}). "
                f"Rationale: {ev_rationale}"
            )
            classification_state = "approved-with-report" if ctx.approved else "draft"
        related_obs = [
            u for c in e.related_findings for u in ctx.obs_by_control.get(c, [])
        ]
        for c in e.related_findings:
            risks_by_control.setdefault(c, []).append(risk_uuid)
        title_text = strip_draft_wording(e.title) if ctx.approved else e.title
        compensating_text = (
            strip_draft_wording(e.compensating_controls)
            if ctx.approved
            else e.compensating_controls
        )
        description = (
            f"{state}\n\nFindings evaluated together: "
            f"{', '.join(e.related_findings)}. RACM risks affected: "
            f"{', '.join(e.related_risks) or 'none listed'}.\n\n"
            f"Compensating controls considered: {compensating_text}"
        )
        writeup = dv.writeup if dv else None
        if writeup is not None:
            part_lines = [
                f"- {k.capitalize()}: {_line(writeup.values.get(k)) or 'Not recorded'}"
                for k in ("criteria", "condition", "cause", "effect")
            ]
            if not _line(writeup.values.get("recommendation")):
                part_lines.append("- Recommendation: Not recorded")
            parts = "\n".join(part_lines)
            description += (
                f"\n\nFinding write-up by {_line(writeup.decided_by)} "
                f"({writeup.identity_source} identity):\n\n{parts}"
            )
        props = _props(
            ("deficiency-id", e.deficiency_id),
            ("classification", classification),
            ("deficiency-scale", scale),
            ("classification-state", classification_state),
            ("likelihood", likelihood),
            ("magnitude", magnitude),
        )
        if dv is not None:
            props += _props(
                (
                    "classification-source",
                    "reviewer" if ref is not None else "ai-draft",
                ),
                ("ai-draft-classification", e.classification),
            )
            if dv.differs_from_draft:
                props += _props(
                    ("ai-draft-likelihood", e.likelihood),
                    ("ai-draft-magnitude", e.magnitude),
                )
            props += ctx.decided_props(ref)
        risk: dict[str, Any] = {
            "uuid": risk_uuid,
            "title": ctx.markup(_line(title_text) or e.deficiency_id),
            "description": ctx.markup(description),
            "statement": ctx.markup(statement),
            "props": props
            + [_prop("racm-risk-id", r) for r in e.related_risks if _line(r)],
            "status": "open",
        }
        if dv is not None:
            risk["origins"] = [
                {
                    "actors": [
                        {
                            "type": "assessment-platform",
                            "actor-uuid": ctx.platform_uuid,
                        }
                    ]
                }
            ] + ctx.reviewer_origin(ref)
        response = dv.management_response if dv else None
        if response is not None and response.values.get("target_date"):
            deadline = oscal_datetime(response.values["target_date"])
            if deadline:
                risk["deadline"] = deadline
        remediations: list[dict] = []
        if writeup is not None and _line(writeup.values.get("recommendation")):
            remediations.append(
                {
                    "uuid": element_uuid(ctx.sid, "recommendation", risk_uuid),
                    "lifecycle": "recommendation",
                    "title": ctx.markup("Auditor's recommendation"),
                    "description": ctx.markup(writeup.values["recommendation"]),
                    "props": ctx.decided_props(writeup),
                    "origins": ctx.reviewer_origin(writeup),
                }
            )
        if response is not None:
            v = response.values
            response_props = _props(
                ("management-agreement", v.get("agreement")),
                ("action-owner-role", v.get("action_owner_role")),
                ("target-date", v.get("target_date")),
                ("received-from", v.get("received_from")),
                ("received-on", v.get("received_on")),
            ) + _props(
                ("transcribed-by", response.decided_by),
                ("transcribed-at", oscal_datetime(response.decided_at) or ""),
                ("identity-source", response.identity_source),
                ("decision-id", response.decision_id),
            )
            if v.get("agreement") in ("agree", "partial"):
                remediations.append(
                    {
                        "uuid": element_uuid(ctx.sid, "action-plan", risk_uuid),
                        "lifecycle": "planned",
                        "title": ctx.markup("Management action plan"),
                        "description": ctx.markup(v.get("text", "")),
                        "props": response_props,
                    }
                )
            log_description = (
                f"Management response ({v.get('agreement')}), received from "
                f"{_line(v.get('received_from')) or 'Not recorded'} on "
                f"{_line(v.get('received_on')) or 'Not recorded'} "
                f"and transcribed by {_line(response.decided_by)} "
                f"({response.identity_source} identity):\n\n{v.get('text', '')}"
            )
            if response.rationale:
                log_description += (
                    f"\n\nAuditor's {'rebuttal' if v.get('agreement') == 'disagree' else 'note'}: "
                    f"{response.rationale}"
                )
            risk["risk-log"] = {
                "entries": [
                    {
                        "uuid": element_uuid(ctx.sid, "management-response", risk_uuid),
                        "title": ctx.markup("Management response"),
                        "description": ctx.markup(log_description),
                        "start": oscal_datetime(v.get("received_on"))
                        or oscal_datetime(response.decided_at)
                        or ctx.last_modified,
                        "props": response_props,
                    }
                ]
            }
        remediation_ver = dv.remediation_verification if dv else None
        if remediation_ver is not None:
            rv = remediation_ver.values
            rem_status = _line(rv.get("status"))
            if rem_status == "remediated":
                risk["status"] = "closed"
            rem_props = _props(
                ("remediation-status", rem_status),
                ("remediation-verified-on", rv.get("verified_on")),
                ("remediation-evidence-vault-id", rv.get("evidence_vault_id")),
            ) + ctx.decided_props(remediation_ver, "remediation-")
            risk["props"] += rem_props
            rem_desc = (
                f"Remediation verification ({rem_status}), verified on "
                f"{_line(rv.get('verified_on'))} by {_line(remediation_ver.decided_by)} "
                f"({remediation_ver.identity_source} identity): "
                f"{remediation_ver.rationale}"
            )
            risk.setdefault("risk-log", {}).setdefault("entries", []).append(
                {
                    "uuid": element_uuid(
                        ctx.sid, "remediation-verification", risk_uuid
                    ),
                    "title": ctx.markup("Remediation verification"),
                    "description": ctx.markup(rem_desc),
                    "start": oscal_datetime(rv.get("verified_on"))
                    or oscal_datetime(remediation_ver.decided_at)
                    or ctx.last_modified,
                    "props": rem_props,
                }
            )
        if remediations:
            risk["remediations"] = [
                {k: val for k, val in r.items() if val} for r in remediations
            ]
        if related_obs:
            risk["related-observations"] = [
                {"observation-uuid": u} for u in dict.fromkeys(related_obs)
            ]
        risks.append(risk)
    return risks, risks_by_control


def _build_observations_and_findings(
    ctx: _OscalBuildContext,
    *,
    evidence_uuid: Mapping[str, str],
    evidence_meta: Mapping[str, EvidenceMeta | None],
    evidence_times: Sequence[str],
    risks_by_control: Mapping[str, list[str]],
) -> tuple[list[dict], list[dict]]:
    """Build OSCAL observations and findings from working-paper findings."""
    narratives = _llm_narratives(ctx.report)
    observations: list[dict] = []
    findings: list[dict] = []
    for f, key, o_uuid in zip(ctx.papers.findings, ctx.keys, ctx.obs_uuid):
        vid = _line(f.vault_id_reference)
        meta = evidence_meta.get(vid) if vid else None
        exact_collected = meta.collected if meta else None
        collected_is_fallback = False
        if exact_collected:
            collected = exact_collected
        else:
            collected = (
                ctx.gate2_time
                or (evidence_times[-1] if evidence_times else None)
                or ctx.last_modified
            )
            collected_is_fallback = True
        fv: FindingView | None = ctx.view.finding(f.control_id) if ctx.view else None
        tod = fv.effective.tod_conclusion if fv else str(f.tod_conclusion)
        toe = fv.effective.toe_conclusion if fv else str(f.toe_conclusion)
        result_of_record = fv.effective.result if fv else str(f.result)
        preliminary = (
            fv.effective.preliminary_deficiency if fv else f.preliminary_deficiency
        )
        props = _props(
            ("control-id", f.control_id),
            ("tod-conclusion", tod),
            ("toe-conclusion", toe),
            ("result", result_of_record),
            ("items-tested", f.items_tested),
            ("exceptions-noted", f.exceptions_noted),
            (
                "failures-and-tolerance",
                f.counted_failures and f.counted_failures.text,
            ),
            ("preliminary-deficiency", _yes_no(preliminary)),
            ("legacy-severity", f.legacy_severity),
        )
        if collected_is_fallback:
            props += _props(("collected-is-fallback", "true"))
        review_props: list[dict] = []
        remarks = []
        if fv is not None:
            if fv.differs_from_draft:
                withdrawn = []
                if f.tod_conclusion != tod:
                    withdrawn.append("ToD")
                if f.toe_conclusion != toe:
                    withdrawn.append("ToE")
                withdrawn_label = " and ".join(withdrawn) or "conclusion"
                props += _props(
                    ("ai-draft-tod-conclusion", f.tod_conclusion),
                    ("ai-draft-toe-conclusion", f.toe_conclusion),
                    ("ai-draft-result", f.result),
                    ("conclusion-withdrawn", "true"),
                    ("withdrawn-conclusions", ",".join(withdrawn)),
                )
                remarks.append(
                    f"[WITHDRAWN] Reviewer withdrew {withdrawn_label} — original "
                    f"conclusion was ToD {f.tod_conclusion}; ToE {f.toe_conclusion}; "
                    f"result {f.result}."
                )
            review_props = _props(
                ("reviewer-sign-off", fv.review_status.replace("_", "-"))
            )
            if fv.review is not None:
                review_props += _props(
                    ("reviewed-by", fv.review.decided_by),
                    ("reviewed-at", oscal_datetime(fv.review.decided_at) or ""),
                    ("reviewer-identity-source", fv.review.identity_source),
                )
                ctx.reviewers.append(_line(fv.review.decided_by))
            if fv.scope_limitation is not None:
                review_props += _props(("scope-limitation", "true"))
                ctx.reviewers.append(_line(fv.scope_limitation.decided_by))
            props += review_props
        if collected_is_fallback:
            remarks.append(
                "Notice: Evidence collection timestamp was not recorded in vault; "
                "observation 'collected' timestamp is a fallback to engagement "
                "gate/modification time."
            )
        if fv is not None and fv.review is not None and fv.review.rationale:
            label = (
                "Reviewer challenge"
                if fv.review_status == "challenged"
                else "Reviewer sign-off"
            )
            remarks.append(
                f"{label} by {_line(fv.review.decided_by)} "
                f"({fv.review.identity_source} identity): {fv.review.rationale}"
            )
        if fv is not None and fv.scope_limitation is not None:
            remarks.append(
                "Reported as a scope limitation by "
                f"{_line(fv.scope_limitation.decided_by)} "
                f"({fv.scope_limitation.identity_source} identity): "
                f"{fv.scope_limitation.rationale}"
            )
        toe_basis = _line(f.toe_basis)
        if toe_basis:
            remarks.append(f"Basis for the ToE conclusion: {toe_basis}")
        elif toe and toe != "Not tested":
            remarks.append("ToE basis: Not recorded")
        note = (
            ctx.failure_note(vid, f.exact_quote_from_evidence)
            if ctx.failure_note and result_of_record == FindingResult.NO_EXCEPTION
            else ""
        )
        if note:
            remarks.append(f"{note[0].upper()}{note[1:]}.")
        if result_of_record == FindingResult.NOT_TESTED:
            remarks.append(
                "Not tested: no evidence covered this control. OSCAL finding "
                "targets are only 'satisfied' or 'not-satisfied', so this "
                "observation has no finding; the result prop records it."
            )
        if f.control_id in narratives:
            differs_finding = fv is not None and fv.differs_from_draft
            # ADR-011: preserve withdrawn AI narrative verbatim.
            narrative_text = (
                strip_draft_wording(narratives[f.control_id])
                if ctx.approved and not differs_finding
                else narratives[f.control_id]
            )
            prefix = "[WITHDRAWN] " if differs_finding else ""
            label = (
                "Reporting-crew narrative: "
                if ctx.approved
                else "Reporting-crew narrative (model-drafted): "
            )
            remarks.append(prefix + label + narrative_text)
        obs: dict[str, Any] = {
            "uuid": o_uuid,
            "title": ctx.markup(f"{_line(f.control_id)} — ToD {tod}; ToE {toe}"),
            "description": ctx.markup(f.test_conclusion),
            "props": props,
            "methods": _methods(tod, toe),
            "types": ["control-objective"],
            "origins": [
                {
                    "actors": [
                        {
                            "type": "assessment-platform",
                            "actor-uuid": ctx.platform_uuid,
                        }
                    ]
                }
            ],
            "subjects": [{"subject-uuid": ctx.component_uuid, "type": "component"}],
            "collected": collected,
        }
        if vid:
            verified = (
                ctx.verify_quote(vid, f.exact_quote_from_evidence)
                if ctx.verify_quote and f.exact_quote_from_evidence
                else None
            )
            quote = _line(f.exact_quote_from_evidence)
            obs["relevant-evidence"] = [
                {
                    "href": f"#{evidence_uuid[vid]}",
                    "description": ctx.markup(
                        f"Evidence vault record {vid}"
                        + (f" ({meta.source})" if meta and meta.source else "")
                        + (f". Quoted in the working paper: “{quote}”" if quote else "")
                    ),
                    "props": _props(
                        ("vault-id", vid),
                        ("quote-verified-in-vault", _yes_no(verified)),
                        (
                            "evidence-collection-status",
                            ctx.collection_status(vid)
                            if ctx.collection_status
                            else None,
                        ),
                    ),
                }
            ]
        if remarks:
            obs["remarks"] = ctx.markup("\n\n".join(remarks))
        observations.append(obs)

        if result_of_record in (FindingResult.NOT_TESTED, "None", ""):
            continue
        satisfied = result_of_record == FindingResult.NO_EXCEPTION
        status: dict[str, Any] = {
            "state": "satisfied" if satisfied else "not-satisfied",
            "reason": "pass" if satisfied else "fail",
        }
        if satisfied and toe == OperatingConclusion.NOT_TESTED:
            status["remarks"] = ctx.markup(
                "Design and implementation only: operating effectiveness over "
                "the period was not tested."
            )
        elif satisfied and tod == DesignConclusion.NOT_TESTED:
            status["remarks"] = ctx.markup(
                "Operating effectiveness only: the design was not tested."
            )
        finding: dict[str, Any] = {
            "uuid": element_uuid(ctx.sid, "finding", key),
            "title": ctx.markup(
                f"{_line(f.control_id)}: {result_text(result_of_record, tod, toe)}"
            ),
            "description": ctx.markup(f.test_conclusion),
            "props": _props(
                ("result", result_of_record),
                ("preliminary-deficiency", _yes_no(preliminary)),
            )
            + review_props,
            "target": {
                "type": "objective-id",
                "target-id": token(f.control_id),
                "title": ctx.markup(f"RACM control {_line(f.control_id)}"),
                "status": status,
            },
            "related-observations": [{"observation-uuid": o_uuid}],
        }
        if risks_by_control.get(f.control_id):
            finding["related-risks"] = [
                {"risk-uuid": u} for u in dict.fromkeys(risks_by_control[f.control_id])
            ]
        findings.append(finding)
    return observations, findings


def _build_reviewed_controls(ctx: _OscalBuildContext) -> dict[str, Any]:
    """Build reviewed-controls with context-aware NIST SP 800-53 catalog links."""
    control_ids = [
        c.control_id for r in (ctx.racm.risks if ctx.racm else []) for c in r.controls
    ]
    control_ids += [f.control_id for f in ctx.papers.findings]
    include = []

    all_mappings = [
        str(m).lower()
        for r in (ctx.racm.risks if ctx.racm else [])
        for m in (r.regulatory_mapping or [])
    ]
    theme_text = ctx.racm.theme.lower() if ctx.racm and ctx.racm.theme else ""
    cites_nist_800_53 = (
        any("800-53" in m for m in all_mappings) or "800-53" in theme_text
    )

    for c in dict.fromkeys(control_ids):
        t = token(c)
        ctrl_ref: dict[str, Any] = {"control-id": t}
        c_explicit_nist = bool(re.search(r"800-53|nist", c, re.IGNORECASE))
        norm_c = re.sub(
            r"^(?:NIST\s+(?:SP\s+)?800-53(?:\s+r(?:ev)?\d+)?\s+|NIST[._-])",
            "",
            c.strip(),
            flags=re.IGNORECASE,
        )
        m = _NIST_CONTROL_RE.match(norm_c)
        if m:
            family = m.group(1).upper()
            if family in _NIST_800_53_FAMILIES and (
                cites_nist_800_53 or c_explicit_nist
            ):
                canonical_num = f"{family}-{m.group(2)}" + (
                    f"({m.group(3)})" if m.group(3) else ""
                )
                ctrl_ref["links"] = [
                    {
                        "href": f"https://csrc.nist.gov/Projects/risk-management/sp800-53-controls/release-search#!/control?version=5.1&number={canonical_num.upper()}",
                        "rel": "related",
                    }
                ]
        include.append(ctrl_ref)

    if not include:
        raise ValueError("no controls to report: the RACM and working papers are empty")
    return {
        "description": ctx.markup(
            "Controls in the engagement's Risk and Control Matrix (RACM). Where "
            "control IDs match verified NIST 800-53 families and the engagement cites "
            "NIST SP 800-53, standard framework catalog links are attached for interoperability."
        ),
        "control-selections": [{"include-controls": include}],
    }


def _build_assessment_log(
    ctx: _OscalBuildContext,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Build assessment-log entries, roles, and responsible-parties from the trail."""
    preparer = _line(ctx.prepared_by) or next(
        (
            _line(e.get("human"))
            for e in ctx.trail
            if e.get("action") == "audit_created"
        ),
        "",
    )
    if preparer:
        ctx.parties.uuid_for(preparer)
    log_entries: list[dict] = []
    gate_approvers: list[str] = []
    report_approvers: list[str] = []
    cancelled = cancelled_approvals(ctx.trail)
    superseded_ids = {
        e["supersedes"]
        for e in ctx.trail
        if e.get("action") == "review_decision" and e.get("supersedes")
    }
    for i, e in enumerate(ctx.trail):
        human = _line(e.get("human"))
        start = ctx.trail_times[i] or ctx.last_modified
        action = _line(e.get("action"))
        is_cancelled = i in cancelled
        is_superseded = (
            bool(e.get("decision_id")) and e["decision_id"] in superseded_ids
        )
        entry: dict[str, Any] = {
            "uuid": element_uuid(ctx.sid, "log", str(i)),
            "title": ctx.markup(_line(e.get("gate")) or action or "Trail entry"),
            "start": start,
            "props": _props(
                ("trail-action", action),
                ("artifact", e.get("artifact")),
                ("artifact-digest", e.get("artifact_digest")),
                ("trail-hash-alg", e.get("hash_alg")),
                ("trail-entry-hash", e.get("entry_hash")),
                ("trail-prev-hash", e.get("prev_hash")),
                ("decision-id", e.get("decision_id")),
                ("decision-digest", e.get("decision_digest")),
                ("decision-type", e.get("decision_type")),
                ("decision-subject", e.get("subject")),
                ("supersedes-decision", e.get("supersedes")),
                ("decision-superseded", "true" if is_superseded else None),
                ("decisions-digest", e.get("decisions_digest")),
                ("identity-source", e.get("identity_source")),
                (
                    "vault-id",
                    e.get("vault_id") if action == "evidence_deleted" else None,
                ),
                (
                    "digest",
                    e.get("digest") if action == "evidence_deleted" else None,
                ),
                (
                    "deleted-count",
                    e.get("deleted_count") if action == "evidence_purged" else None,
                ),
                (
                    "failed-count",
                    e.get("failed_count") if action == "evidence_purged" else None,
                ),
                (
                    "vault-ids-sha256",
                    e.get("vault_ids_sha256") if action == "evidence_purged" else None,
                ),
                (
                    "expected-account-fingerprint",
                    e.get("expected_account_fingerprint"),
                ),
                (
                    "aws-account-fingerprint",
                    e.get("aws_account_fingerprint"),
                ),
                (
                    "aws-account-check-result",
                    e.get("result") if action == "aws_account_checked" else None,
                ),
                ("discarded-report-digest", e.get("discarded_report_digest")),
                ("approval-cancelled", "true" if is_cancelled else None),
                (
                    "self-reviewed",
                    "true" if e.get("self_reviewed") == "true" else None,
                ),
                ("self-review", "true" if e.get("self_review") == "true" else None),
                ("self-review-reason", e.get("self_review_reason")),
            ),
        }
        details = [
            f"{label}: {e[k]}"
            for k, label in (
                ("returned_from", "Returned from"),
                ("notes", "Review notes"),
                ("reason", "Reason"),
                ("qa_rejection_reason", "QA rejection overridden"),
                ("previous_status", "Previous status"),
                ("unverified_controls", "Unverified controls accepted"),
                (
                    "unsupported_passes",
                    "Passes accepted against the evidence check",
                ),
                ("missing_findings", "Controls without a working paper accepted"),
                ("self_review_reason", "Self-review reason"),
            )
            if _line(e.get(k))
        ]
        if e.get("self_reviewed") == "true":
            details.append("Self-reviewed: the preparer also acted as reviewer")
        if is_superseded:
            details.append("Replaced by a later decision")
        if is_cancelled:
            details.append("No longer counts: the audit was sent back to fieldwork")
        prefixes = []
        if is_superseded:
            prefixes.append("[SUPERSEDED]")
        if is_cancelled:
            prefixes.append("[WITHDRAWN / CANCELLED]")
        automated = e.get("identity_source") == SYSTEM_IDENTITY_SOURCE
        actor = human or ("system" if automated else "unknown")
        header = f"{action or 'action'} by {actor}"
        if prefixes:
            header = f"{' '.join(prefixes)} {header}"
        entry["description"] = ctx.markup("\n\n".join([header, *details]))
        if human:
            entry["logged-by"] = [{"party-uuid": ctx.parties.uuid_for(human)}]
            if action == "gate_approval" and not is_cancelled:
                gate_approvers.append(human)
                if e.get("artifact") == "final_report" and ctx.approved:
                    report_approvers.append(human)
        log_entries.append(entry)

    roles: list[dict] = []
    responsible: list[dict] = []

    def _role(role_id: str, title: str, names: list[str]) -> None:
        names = list(dict.fromkeys(n for n in names if n))
        if not names:
            return
        roles.append({"id": role_id, "title": title})
        responsible.append(
            {
                "role-id": role_id,
                "party-uuids": [ctx.parties.uuid_for(n) for n in names],
            }
        )

    _role("prepared-by", "Preparer (created the audit)", [preparer])
    _role(
        "gate-approver",
        "Gate approver (Planning, Fieldwork or Reporting)",
        gate_approvers,
    )
    _role("content-approver", "Report approver (Gate 3)", report_approvers)
    conclusion = ctx.view.engagement_conclusion if ctx.view else None
    if conclusion is not None:
        ctx.reviewers.append(_line(conclusion.decided_by))
    _role(
        "reviewer",
        "Recorded reviewer decisions (or transcribed a management response)",
        ctx.reviewers,
    )
    return log_entries, roles, responsible


def _build_metadata(
    ctx: _OscalBuildContext,
    *,
    roles: list[dict],
    responsible: list[dict],
) -> dict[str, Any]:
    """Build top-level OSCAL AR metadata."""
    sar = ctx.report.oscal_sar
    title = _line(sar.metadata.title) if sar else ""
    metadata: dict[str, Any] = {
        "title": ctx.markup(title or f"Audit results — {_line(ctx.session_name)}"),
        "last-modified": ctx.last_modified,
        "version": "sha256-"
        + _digest(
            [ctx.report, ctx.papers, ctx.racm]
            + (
                [
                    d.model_dump(mode="json") if hasattr(d, "model_dump") else d
                    for d in ctx.decisions
                ]
                if ctx.decisions
                else []
            )
        )[:16],
        "oscal-version": OSCAL_VERSION,
        "props": _props(
            ("session-id", ctx.sid),
            ("session-status", ctx.session_status),
            ("report-state", ctx.report_state),
            ("audit-period", _line(ctx.audit_period) or "Not recorded"),
            ("expected-account-fingerprint", ctx.expected_account_fingerprint),
            ("aws-account-fingerprint", ctx.aws_account_fingerprint),
            ("selected-tools", ", ".join(ctx.selected_tools) or "Default (all)"),
            ("aws-regions", ", ".join(ctx.aws_regions) or "Default (environment)"),
            (
                "self-review",
                "true" if ctx.self_review else None,
            ),
            ("self-review-reason", ctx.self_review_reason if ctx.self_review else None),
        ),
    }
    if roles:
        metadata["roles"] = roles
    if ctx.parties.by_name:
        metadata["parties"] = ctx.parties.as_oscal(_identity_sources_by_name(ctx.trail))
    if responsible:
        metadata["responsible-parties"] = responsible
    prepared_verb = "prepared" if ctx.approved else "drafted"
    remarks = (
        f"Report state: {ctx.report_state}. Generated by GRC Audit Swarm from the "
        "gate-reviewed RACM, working papers and report of this session. The "
        f"content was {prepared_verb} by LLM agents and reviewed by the people recorded "
        "in the assessment log. last-modified is the time of the latest "
        "approval-trail entry, not the export time; version is a digest of the "
        "source artifacts."
    )
    if ctx.self_review:
        remarks += " " + self_review_disclosure(ctx.self_review_reason)
    metadata["remarks"] = ctx.markup(remarks)
    return metadata


def build_assessment_results(
    *,
    session_id: str,
    session_name: str,
    session_status: str,
    report_state: str,
    report_approved: bool,
    theme: str,
    report: FinalReportSchema,
    papers: WorkingPaperSchema,
    racm: RiskControlMatrixSchema | None,
    trail: Sequence[Mapping[str, Any]],
    prepared_by: str = "",
    markup: Callable[[str], str] = lambda s: s,
    verify_quote: Callable[[str, str], bool] | None = None,
    collection_status: Callable[[str], str | None] | None = None,
    failure_note: Callable[[str, str], str] | None = None,
    text_exported: Callable[[str], bool] | None = None,
    evidence_lookup: Callable[[str], EvidenceMeta | None] = vault_metadata,
    view: EffectiveView | None = None,
    decisions: Sequence[Any] = (),
    trail_verification: Mapping[str, Any] | None = None,
    self_review: bool = False,
    self_review_reason: str = "",
    audit_period: str = "",
    expected_account_fingerprint: str = "",
    aws_account_fingerprint: str = "",
    selected_tools: Sequence[str] = (),
    aws_regions: Sequence[str] = (),
) -> dict:
    """Build the OSCAL AR document (a JSON-ready dict).

    ``markup`` is applied to every Markdown (markup-line / markup-multiline)
    field; the API passes its image-stripping sanitiser. ``verify_quote``
    re-checks each cited quote against the vault, as the working-papers
    export does; ``collection_status`` tells how much of a cited record was
    collected, ``failure_note`` what else fails in the record a pass cites, and
    ``text_exported`` whether the evidence export has its text.
    ``view`` is the session's effective view (AI drafts plus
    active reviewer decisions); ``decisions`` are all recorded decisions,
    folded into the document version. ``trail_verification``, when provided
    (e.g. the dict returned by :func:`swarm.trail.verify_trail`), attaches a
    ``trail-verification-status`` prop directly to ``results[0]`` without
    requiring callers to re-parse the serialized JSON.
    """
    papers = with_missing_findings(papers, racm)
    trail_times = [oscal_datetime(e.get("timestamp")) for e in trail]
    known_times = [t for t in trail_times if t]
    sar = report.oscal_sar
    last_modified = (
        max(known_times, key=datetime.fromisoformat)
        if known_times
        else (oscal_datetime(sar.metadata.last_modified) if sar else None)
    ) or datetime.now(UTC).isoformat()
    cancelled = cancelled_approvals(trail)
    gate2_time = next(
        (
            trail_times[i]
            for i in reversed(range(len(trail)))
            if approved_gate(trail[i]) == 2 and i not in cancelled
        ),
        None,
    )
    keys = _occurrence_keys(papers.findings)
    obs_uuid = [element_uuid(session_id, "observation", k) for k in keys]
    obs_by_control: dict[str, list[str]] = {}
    for f, u in zip(papers.findings, obs_uuid):
        obs_by_control.setdefault(f.control_id, []).append(u)

    ctx = _OscalBuildContext(
        sid=session_id,
        session_name=session_name,
        session_status=session_status,
        report_state=report_state,
        theme=theme,
        approved=report_approved,
        report=report,
        papers=papers,
        racm=racm,
        trail=trail,
        prepared_by=prepared_by,
        markup=markup,
        verify_quote=verify_quote,
        collection_status=collection_status,
        failure_note=failure_note,
        text_exported=text_exported,
        evidence_lookup=evidence_lookup,
        view=view,
        decisions=decisions,
        trail_verification=trail_verification,
        self_review=self_review,
        self_review_reason=self_review_reason,
        audit_period=audit_period,
        expected_account_fingerprint=expected_account_fingerprint,
        aws_account_fingerprint=aws_account_fingerprint,
        selected_tools=tuple(selected_tools),
        aws_regions=tuple(aws_regions),
        parties=_Parties(session_id),
        trail_times=trail_times,
        known_times=known_times,
        last_modified=last_modified,
        gate2_time=gate2_time,
        component_uuid=element_uuid(session_id, "component", "audit-scope"),
        platform_uuid=element_uuid(session_id, "assessment-platform"),
        keys=keys,
        obs_uuid=obs_uuid,
        obs_by_control=obs_by_control,
    )

    resources, plan_uuid, evidence_uuid, evidence_meta, evidence_times = (
        _build_resources(ctx)
    )
    local_definitions = _build_local_definitions(ctx)
    objectives_and_methods = _build_objectives(ctx)
    risks, risks_by_control = _build_risks(ctx)
    observations, findings = _build_observations_and_findings(
        ctx,
        evidence_uuid=evidence_uuid,
        evidence_meta=evidence_meta,
        evidence_times=evidence_times,
        risks_by_control=risks_by_control,
    )
    reviewed_controls = _build_reviewed_controls(ctx)
    log_entries, roles, responsible = _build_assessment_log(ctx)

    # ── Result ───────────────────────────────────────────────────────────────
    scale = _line(report.deficiency_scale)
    conclusion = view.engagement_conclusion if view else None
    result_props = _props(("deficiency-scale", scale))
    if conclusion is not None:
        result_props += _props(
            ("engagement-conclusion", conclusion.values.get("conclusion"))
        ) + ctx.decided_props(conclusion, "engagement-conclusion-")
    if trail_verification is not None:
        tv_status = _line(trail_verification.get("status"))
        if tv_status:
            result_props.append(
                _prop(
                    "trail-verification-status",
                    tv_status,
                    remarks=_line(trail_verification.get("detail")) or tv_status,
                )
            )
    if ctx.self_review:
        result_props += _props(
            ("self-review", "true"),
            ("self-review-reason", ctx.self_review_reason),
        )
    result: dict[str, Any] = {
        "uuid": element_uuid(session_id, "result"),
        "title": markup(f"Audit results — {_line(theme) or _line(session_name)}"),
        "description": markup(
            strip_draft_wording(report.executive_summary)
            if ctx.approved
            else report.executive_summary
        ),
        "start": (evidence_times[0] if evidence_times else None)
        or next(iter(known_times), None)
        or last_modified,
    }
    if evidence_times:
        result["end"] = evidence_times[-1]
    if result_props:
        result["props"] = result_props
    result["local-definitions"] = local_definitions
    result["reviewed-controls"] = reviewed_controls
    if conclusion is not None:
        result["attestations"] = [
            {
                "responsible-parties": [
                    {
                        "role-id": "reviewer",
                        "party-uuids": [ctx.parties.uuid_for(conclusion.decided_by)],
                    }
                ],
                "parts": [
                    {
                        "uuid": element_uuid(session_id, "engagement-conclusion"),
                        "name": "engagement-conclusion",
                        "ns": PROJECT_NS,
                        "title": markup(
                            "Engagement conclusion: "
                            + _line(conclusion.values.get("conclusion"))
                        ),
                        "props": ctx.decided_props(conclusion),
                        "prose": markup(
                            f"{conclusion.values.get('conclusion')} — the "
                            f"reviewer's conclusion on the engagement, recorded "
                            f"by {_line(conclusion.decided_by)} "
                            f"({conclusion.identity_source} identity) on "
                            f"{_line(conclusion.decided_at)[:10]}.\n\n"
                            f"{conclusion.rationale}"
                        ),
                    }
                ],
            }
        ]
    if log_entries:
        result["assessment-log"] = {"entries": log_entries}
    result["observations"] = observations
    if risks:
        result["risks"] = risks
    if findings:
        result["findings"] = findings
    result["remarks"] = markup(
        "Observations: one per working-paper finding. Findings: one per "
        "tested control; a control concluded 'Not tested' has an observation "
        "but no finding. Test-of-design / operating-effectiveness conclusions "
        f"and deficiency classifications are props in the namespace {PROJECT_NS}. "
        "Methods: EXAMINE marks a design and implementation conclusion, TEST an "
        "operating-effectiveness conclusion over the period."
        + (
            (
                " Reviewer decisions: each risk's classification prop is the "
                "conclusion of record (classification-source records whether it "
                "is the reviewer's decision or the automated evaluation); "
                "observations and findings carry reviewer-sign-off."
                if ctx.approved
                else " Reviewer decisions: each risk's classification prop is the "
                "conclusion of record (classification-source says whether it is the "
                "reviewer's decision or the AI draft; ai-draft-classification keeps "
                "the draft); observations and findings carry reviewer-sign-off."
            )
            if view is not None
            else ""
        )
        + (
            " " + self_review_disclosure(ctx.self_review_reason)
            if ctx.self_review
            else ""
        )
    )

    metadata = _build_metadata(ctx, roles=roles, responsible=responsible)

    ar_body: dict[str, Any] = {
        "uuid": element_uuid(session_id, "assessment-results"),
        "metadata": metadata,
        "import-ap": {
            "href": f"#{plan_uuid}",
            "remarks": markup(
                "No OSCAL assessment plan document exists. This reference "
                "resolves to a back-matter resource describing the RACM, "
                "which served as the assessment plan."
            ),
        },
    }
    if objectives_and_methods:
        ar_body["local-definitions"] = {
            "objectives-and-methods": objectives_and_methods
        }
    ar_body["results"] = [result]
    ar_body["back-matter"] = {"resources": resources}
    return {"assessment-results": ar_body}


def evaluate_oscal_drift(
    baseline_doc: Mapping[str, Any],
    target_doc: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two OSCAL Assessment Results documents for longitudinal drift.

    Inspired by Defense Unicorns ``lula evaluate``: compares a baseline OSCAL AR
    against a target OSCAL AR and returns:
    - ``regressed_controls``: controls that were ``satisfied`` in baseline and are
      ``not-satisfied`` in target.
    - ``dropped_controls``: controls present in baseline findings that are absent
      in target findings (e.g., became ``Not tested``), surfacing coverage
      regressions instead of silently omitting them.
    - ``improved_controls``: controls that were ``not-satisfied`` in baseline and
      are ``satisfied`` in target.
    - ``remediated_risks``: deficiency IDs that were ``open`` in baseline and are
      ``closed`` in target.
    - ``new_open_risks``: deficiency IDs that are ``open`` in target and were not
      ``open`` in baseline.
    - ``passed``: True if and only if ``regressed_controls``,
      ``dropped_controls``, and ``new_open_risks`` are all empty.

    On duplicate ``target-id`` or ``deficiency-id`` entries within a document,
    worst-case aggregation is used (``not-satisfied`` beats ``satisfied``;
    ``open`` beats ``closed``).
    """

    def _findings_map(doc: Mapping[str, Any]) -> dict[str, str]:
        results = doc.get("assessment-results", {}).get("results", [])
        if not results:
            return {}
        out: dict[str, str] = {}
        for f in results[0].get("findings", []):
            tgt = f.get("target", {})
            tid = str(tgt.get("target-id", ""))
            state = str(tgt.get("status", {}).get("state", ""))
            if tid and state and out.get(tid) != "not-satisfied":
                out[tid] = state
        return out

    def _risks_map(doc: Mapping[str, Any]) -> dict[str, str]:
        results = doc.get("assessment-results", {}).get("results", [])
        if not results:
            return {}
        out: dict[str, str] = {}
        for r in results[0].get("risks", []):
            props = {p.get("name"): p.get("value") for p in r.get("props", [])}
            def_id = str(props.get("deficiency-id") or r.get("title") or "")
            status = str(r.get("status", "open"))
            if def_id and out.get(def_id) != "open":
                out[def_id] = status
        return out

    base_f = _findings_map(baseline_doc)
    targ_f = _findings_map(target_doc)

    regressed_controls = sorted(
        cid
        for cid, b_state in base_f.items()
        if b_state == "satisfied" and targ_f.get(cid) == "not-satisfied"
    )
    dropped_controls = sorted(cid for cid in base_f if cid not in targ_f)
    improved_controls = sorted(
        cid
        for cid, b_state in base_f.items()
        if b_state == "not-satisfied" and targ_f.get(cid) == "satisfied"
    )

    base_r = _risks_map(baseline_doc)
    targ_r = _risks_map(target_doc)

    remediated_risks = sorted(
        did
        for did, b_status in base_r.items()
        if b_status == "open" and targ_r.get(did) == "closed"
    )
    new_open_risks = sorted(
        did
        for did, t_status in targ_r.items()
        if t_status == "open" and base_r.get(did) != "open"
    )

    return {
        "passed": (
            len(regressed_controls) == 0
            and len(dropped_controls) == 0
            and len(new_open_risks) == 0
        ),
        "regressed_controls": regressed_controls,
        "dropped_controls": dropped_controls,
        "improved_controls": improved_controls,
        "remediated_risks": remediated_risks,
        "new_open_risks": new_open_risks,
    }
