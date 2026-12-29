"""
Download formats for audit artifacts: RACM and working papers as .xlsx, the
final report as Markdown, and an OSCAL Assessment Results document as JSON.

Artifact text is model output (and, for the scope, user input), so:

* every spreadsheet cell goes through :func:`sanitize_cell`, which defuses
  spreadsheet formula injection (CSV/DDE injection) and strips characters
  that are illegal in XLSX XML;
* the Markdown report has image links removed (a rendered image link is a
  blind data-exfiltration / SSRF channel).

Each export also states the artifact's review state (e.g. a draft rejected by
QA) so a downloaded file cannot be mistaken for an approved one.

Given the session's effective view (:mod:`swarm.review_decisions`), exports
render the **conclusion of record**: a reviewer's decision where one is
active, the AI draft (labelled "proposed") where none is, and the AI draft
alongside the decision when they differ (ADR-011).
"""

from __future__ import annotations

import io
import json
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font

from swarm import review_policy
from swarm.report_text import strip_draft_wording as strip_draft_wording
from swarm.review_decisions import (
    DecisionContext,
    DecisionRef,
    EffectiveView,
    FindingConclusions,
    FindingView,
    with_missing_findings,
)
from swarm.schema import (
    AuditFindingSchema,
    FinalReportSchema,
    ReviewDecision,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.tolerance import tolerance_text
from swarm.trail import cancelled_approvals

XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

# A cell starting with one of these is interpreted as a formula by Excel /
# LibreOffice / Sheets (tab and CR as well, per OWASP CSV-injection guidance).
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_PHASE_LABELS = {1: "Planning", 2: "Fieldwork", 3: "Reporting"}


def sanitize_cell(value: Any) -> str:
    """Render ``value`` as inert spreadsheet text."""
    text = "" if value is None else str(value)
    text = ILLEGAL_CHARACTERS_RE.sub("", text)
    if text.startswith(_FORMULA_PREFIXES):
        text = "'" + text
    return text


_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)|!\[[^\]]*\]\[[^\]]*\]")
_HTML_IMG = re.compile(r"<img\b[^>]*>", re.IGNORECASE)


def sanitize_report(text: str) -> str:
    """Strip Markdown / HTML images from model-written report text."""
    text = _MD_IMAGE.sub("[Image removed for security]", text)
    text = _HTML_IMG.sub("[Image removed for security]", text)
    # Escape `[` in any remaining `![` so nested/malformed image syntax such
    # as `\!![a](b)(https://evil/x)` or `![a[b]c](https://evil/x)` cannot
    # survive as a live Markdown image (a preceding backslash cannot unescape
    # `[` after `!`).
    return text.replace("![", r"!\[")


@dataclass(frozen=True)
class ExportContext:
    session_id: str
    session_name: str
    status: str
    # Gates with an approval in force (swarm.trail.approvals_in_force).
    approvals: frozenset[int] = frozenset()
    # Explicit self-review mode and the reason recorded at creation (ADR-015).
    self_review: bool = False
    self_review_reason: str = ""
    # Audit period covered by the engagement (empty if not recorded).
    audit_period: str = ""
    # AWS account fingerprints (empty if unset/unobserved; never raw account IDs).
    expected_account_fingerprint: str = ""
    aws_account_fingerprint: str = ""
    # ``result`` of the newest account check (empty if there was none).
    account_check_result: str = ""

    @property
    def observed_account_text(self) -> str:
        """The observed fingerprint, or why a check that passed gave none."""
        if self.account_check_result == "credentials_only":
            return (
                "Not established: the AWS credentials match the expected account, "
                "but the Prowler file does not name the account of every record"
            )
        return self.aws_account_fingerprint

    # Per-audit fieldwork tool allowlist and AWS region scope (empty = default).
    selected_tools: tuple[str, ...] = ()
    aws_regions: tuple[str, ...] = ()

    @property
    def report_approved(self) -> bool:
        return self.status == "COMPLETED" and 3 in self.approvals

    def artifact_state(self, phase: int) -> str:
        """Human-readable review state of the phase-``phase`` artifact."""
        status = self.status
        if status == f"QA_REJECTED_PHASE_{phase}":
            return "DRAFT REJECTED BY QA — not approved"
        if status in (f"RUNNING_PHASE_{phase}", f"ERROR_PHASE_{phase}"):
            return "Previous draft — this phase is being re-run or failed"
        if status == f"WAITING_HUMAN_GATE_{phase}":
            return f"Awaiting human approval at Gate {phase}"
        if phase in self.approvals:
            return f"Approved at Gate {phase}"
        return f"No approval in force at Gate {phase}"


def _slug(session_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]", "", session_id)[:36] or "session"


def export_filename(ctx: ExportContext, stem: str, ext: str) -> str:
    return f"{stem}-{_slug(ctx.session_id)[:8]}.{ext}"


def _write_sheet(wb: Workbook, title: str, headers: list[str], rows: Iterable[list]):
    ws = wb.create_sheet(title)
    ws.append([sanitize_cell(h) for h in headers])
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for row in rows:
        ws.append([sanitize_cell(v) for v in row])
    ws.freeze_panes = "A2"
    return ws


def _tools_label(selected_tools: Collection[str]) -> str:
    return _one_line(", ".join(selected_tools)) or "Default (all)"


def _regions_label(aws_regions: Collection[str]) -> str:
    return _one_line(", ".join(aws_regions)) or "Default (environment)"


def _info_rows(ctx: ExportContext, phase: int, notes: list[str]) -> list[list[str]]:
    rows = [
        ["Session", ctx.session_name],
        ["Session ID", ctx.session_id],
        ["Session status", ctx.status],
        ["Audit period", _one_line(ctx.audit_period) or "Not recorded"],
        ["Selected tools", _tools_label(ctx.selected_tools)],
        ["AWS regions", _regions_label(ctx.aws_regions)],
        [f"{_PHASE_LABELS[phase]} artifact", ctx.artifact_state(phase)],
        ["Exported at (UTC)", datetime.now(UTC).isoformat(timespec="seconds")],
    ]
    if ctx.self_review:
        # _write_sheet applies sanitize_cell to every cell in these rows.
        rows.append(["Self-review mode", "Enabled at creation (IIA 15.1)"])
        rows.append(["Self-review reason", ctx.self_review_reason])
    if ctx.expected_account_fingerprint:
        rows.append(
            ["Expected AWS account fingerprint", ctx.expected_account_fingerprint]
        )
    if ctx.observed_account_text:
        rows.append(["Observed AWS account fingerprint", ctx.observed_account_text])
    rows.extend(["Note", n] for n in notes)
    return rows


def _to_bytes(wb: Workbook) -> bytes:
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _steps(steps: list[Any] | None) -> str:
    return "; ".join(
        f"{s.step_description} (Expect: {s.expected_result})" for s in steps or []
    )


def _yes_no(value: bool | None) -> str:
    return "" if value is None else ("Yes" if value else "No")


def _text(value: Any) -> str:
    return "" if value is None else str(value)


RACM_HEADERS = [
    "Risk ID",
    "Risk Description",
    "Likelihood",
    "Impact",
    "Rating Rationale",
    "Regulatory Mapping",
    "Control ID",
    "Control Description",
    "Control Owner",
    "Frequency",
    "Nature",
    "Type",
    "Key Control",
    "Assertions / Objectives",
    "IPE",
    "ToD Steps",
    "ToE Steps",
    "Substantive Steps",
    "Population Source",
    "Population Completeness",
    "Sample Size",
    "Sampling Method",
    "Period of Reliance",
    "Tolerance",
    "Tolerance Basis",
]


def racm_xlsx(racm: RiskControlMatrixSchema, ctx: ExportContext) -> bytes:
    wb = Workbook()
    wb.remove(wb.active)  # type: ignore[arg-type]
    rows = []
    for risk in racm.risks:
        mapping = ", ".join(risk.regulatory_mapping)
        for c in risk.controls:
            tp = c.testing_procedures
            pop = tp.population
            rows.append(
                [
                    risk.risk_id,
                    risk.description,
                    _text(risk.likelihood),
                    _text(risk.impact),
                    _text(risk.rating_rationale),
                    mapping,
                    c.control_id,
                    c.description,
                    _text(c.control_owner),
                    _text(c.frequency),
                    _text(c.nature),
                    _text(c.control_type),
                    _yes_no(c.key_control),
                    "; ".join(c.assertions),
                    "; ".join(c.ipe),
                    _steps(tp.test_of_design),
                    _steps(tp.test_of_effectiveness),
                    _steps(tp.substantive_testing),
                    pop.source if pop else "",
                    pop.completeness_procedure if pop else "",
                    _text(tp.sample_size),
                    _text(tp.sampling_method),
                    _text(tp.period_of_reliance),
                    (
                        f"{tolerance_text(c.tolerance)}. A pass with "
                        "counted failures, within or above the limit, needs a "
                        "supervisor's override."
                        # Checked on the way to Gate 1.
                        + (
                            " Not checked yet."
                            if ctx.status.endswith("PHASE_1")
                            else ""
                        )
                        if c.tolerance
                        else ""
                    ),
                    c.tolerance.basis if c.tolerance else "",
                ]
            )
    _write_sheet(wb, "Controls", RACM_HEADERS, rows)
    _write_sheet(
        wb,
        "Export Info",
        ["Field", "Value"],
        _info_rows(ctx, 1, [f"Theme: {racm.theme}"]),
    )
    return _to_bytes(wb)


WORKING_PAPER_HEADERS = [
    "Control ID",
    "ToD Conclusion",
    "ToE Conclusion",
    "ToE Basis",
    "Items Tested",
    "Exceptions Noted",
    "Result",
    "Preliminary Deficiency",
    "Conclusion",
    "Evidence Quote",
    "Vault ID",
    "Quote Verified in Vault",
    "Evidence Collection",
    "Failures in the Cited Record",
    "Legacy Severity",
    "Reviewer Decision",
    "Reviewed By (declared)",
    "Reviewed At (UTC)",
    "Reviewer Rationale",
    "AI Draft (where the record differs)",
    "Scope Limitation",
]

_REVIEW_STATUS_TEXT = {
    "signed_off": "Signed off",
    "challenged": "Challenged",
    "not_reviewed": "Not reviewed",
}


def identity_sources(view: EffectiveView | None) -> set[str]:
    """``identity_source`` of every active decision in ``view``."""
    if view is None:
        return set()
    refs: list[DecisionRef | None] = [view.engagement_conclusion]
    for f in view.findings:
        refs += [f.review, f.scope_limitation]
    for d in view.deficiencies:
        refs += [
            d.classification_decision,
            d.writeup,
            d.management_response,
            d.remediation_verification,
        ]
    return {str(r.identity_source) for r in refs if r is not None}


def identity_note(sources: set[str]) -> str:
    """How the reviewer identities shown were established (ADR-012)."""
    if sources == {"authenticated"}:
        return (
            "Reviewer identities were authenticated with per-reviewer tokens "
            "(this application only: not single sign-on, no MFA)."
        )
    if "authenticated" in sources:
        return (
            "Each reviewer identity is marked declared (typed by the reviewer) "
            "or authenticated (per-reviewer token; not single sign-on, no MFA)."
        )
    return "Identities are declared, not authenticated."


def decided_by_text(ref: DecisionRef) -> str:
    """``Name (declared identity), 2026-09-27``."""
    return (
        f"{_one_line(ref.decided_by)} ({_one_line(ref.identity_source)} "
        f"identity), {_one_line(ref.decided_at)[:10]}"
    )


def _result_text(f: AuditFindingSchema | FindingConclusions) -> str:
    return review_policy.result_text(
        _text(f.result), _text(f.tod_conclusion), _text(f.toe_conclusion)
    )


def _draft_text(view: FindingView) -> str:
    if not (view.differs_from_draft and review_policy.SHOW_AI_DRAFT_WHEN_DIFFERENT):
        return ""
    d = view.draft
    e = view.effective
    withdrawn = []
    if d.tod_conclusion != e.tod_conclusion:
        withdrawn.append("ToD")
    if d.toe_conclusion != e.toe_conclusion:
        withdrawn.append("ToE")
    label = " and ".join(withdrawn) or "conclusion"
    return (
        f"[WITHDRAWN — reviewer withdrew {label}] "
        f"ToD {d.tod_conclusion}; ToE {d.toe_conclusion}; result {d.result}"
    )


# After "Exceptions Noted", only in papers with counted failures: others export as
# before.
_COUNTED_HEADER = "Failures and Tolerance"

RACM_CROSSWALK_HEADERS = [
    "Risk ID",
    "Regulatory Mapping",
    "Control ID",
    "Control Description",
    "Control Owner",
    "Frequency",
    "Nature",
    "Key Control",
    "IPE",
    "Planned Sample Size",
    "Items Tested",
    "Exceptions Noted",
    "ToD Conclusion",
    "ToE Conclusion",
    "Result",
]


def working_papers_xlsx(
    papers: WorkingPaperSchema,
    ctx: ExportContext,
    view: EffectiveView | None = None,
    racm: RiskControlMatrixSchema | None = None,
) -> bytes:
    from swarm.evidence import (
        EvidenceAssuranceProtocol,
        collection_status,
        failure_note,
    )

    papers = with_missing_findings(papers, racm)
    wb = Workbook()
    wb.remove(wb.active)  # type: ignore[arg-type]
    sources = identity_sources(view)
    mixed = len(sources) > 1
    headers = list(WORKING_PAPER_HEADERS)
    crosswalk_headers = list(RACM_CROSSWALK_HEADERS)
    any_counted = any(f.counted_failures for f in papers.findings)
    if any_counted:
        for names in (headers, crosswalk_headers):
            names.insert(names.index("Exceptions Noted") + 1, _COUNTED_HEADER)

    def counted(f: AuditFindingSchema) -> list[str]:
        if not any_counted:
            return []
        return [f.counted_failures.text if f.counted_failures else ""]

    if sources == {"authenticated"}:
        headers[headers.index("Reviewed By (declared)")] = "Reviewed By (authenticated)"
    elif mixed:
        headers[headers.index("Reviewed By (declared)")] = "Reviewed By"
    rows = []
    for f in papers.findings:
        if f.vault_id_reference and f.exact_quote_from_evidence:
            verified = EvidenceAssuranceProtocol.verify_exact_quote(
                f.vault_id_reference,
                f.exact_quote_from_evidence,
                session_id=ctx.session_id,
            )
            verified_text = "Yes" if verified else "No"
        else:
            verified_text = "n/a (no evidence)"
        fv = view.finding(f.control_id) if view else None
        record = fv.effective if fv else None
        review = fv.review if fv else None
        scope = fv.scope_limitation if fv else None
        effective_toe = record.toe_conclusion if record else _text(f.toe_conclusion)
        toe_basis = _text(f.toe_basis)
        if not toe_basis and effective_toe and effective_toe != "Not tested":
            toe_basis = "Not recorded"
        rows.append(
            [
                f.control_id,
                record.tod_conclusion if record else _text(f.tod_conclusion),
                effective_toe,
                toe_basis,
                _text(f.items_tested),
                _text(f.exceptions_noted),
                *counted(f),
                _result_text(record or f),
                _yes_no(
                    record.preliminary_deficiency
                    if record
                    else f.preliminary_deficiency
                ),
                f.test_conclusion,
                f.exact_quote_from_evidence,
                f.vault_id_reference,
                verified_text,
                _text(
                    collection_status(f.vault_id_reference, session_id=ctx.session_id)
                ),
                (
                    failure_note(
                        f.vault_id_reference,
                        f.exact_quote_from_evidence,
                        session_id=ctx.session_id,
                    )
                    if _text((record or f).result) == "No exception"
                    else ""
                ),
                _text(f.legacy_severity),
                _REVIEW_STATUS_TEXT[fv.review_status] if fv else "Not reviewed",
                (
                    (
                        f"{review.decided_by} ({review.identity_source})"
                        if mixed
                        else review.decided_by
                    )
                    if review
                    else ""
                ),
                review.decided_at if review else "",
                review.rationale if review else "",
                _draft_text(fv) if fv else "",
                scope.rationale if scope else "",
            ]
        )
    notes = [
        f"Theme: {papers.theme}",
        "Quote Verified in Vault is re-checked at export time: the quote "
        "must appear verbatim in the stored evidence, must not rest on a "
        "failed read, must be whole lines for scanner records, and the "
        "record's digest must match.",
        "Evidence Collection is partial if some of the reads behind the cited "
        "record failed, and failed if nothing in it can be used as evidence. It "
        "is empty for a record that does not say or does not verify.",
        "Failures in the Cited Record is counted by code for each No exception, "
        "whatever the finding quotes; the control may not be about them. 'At "
        "least' means that the record is not complete. For a scan it is about "
        "the check that is quoted, if findings of it did not pass, and else "
        "about all checks. It is empty for other "
        "results and if the record shows none of the failures that code counts. "
        "It does not cover the password policy, trails that log one region only "
        "and Block Public Access settings that are off.",
        "Preliminary Deficiency is a fieldwork flag only. Deficiencies are "
        "classified at engagement level in the report's deficiency evaluation.",
        "ToD / ToE / Result show the conclusion of record: the AI draft, unless "
        "a reviewer's challenge withdrew a conclusion (the draft is then shown "
        "under 'AI Draft'). " + identity_note(sources),
    ]
    if any_counted:
        notes.append(
            f"{_COUNTED_HEADER} is counted by code in the cited record of a 'No "
            "exception' and compared with the tolerance of the control. It stays "
            "when a supervisor accepts the pass or a reviewer withdraws it."
        )
    if any(f.legacy_severity for f in papers.findings):
        notes.append(
            "Legacy Severity: these findings were recorded before ToD/ToE "
            "conclusions existed; their conclusions were derived from the old "
            "severity label on load."
        )
    _write_sheet(wb, "Findings", headers, rows)
    if racm is not None:
        ctrl_lookup: dict[str, tuple[Any, Any]] = {}
        for risk in racm.risks:
            for c in risk.controls:
                if c.control_id not in ctrl_lookup:
                    ctrl_lookup[c.control_id] = (risk, c)
        crosswalk_rows = []
        for f in papers.findings:
            fv = view.finding(f.control_id) if view else None
            record = fv.effective if fv else None
            rc = ctrl_lookup.get(f.control_id)
            risk_obj = rc[0] if rc else None
            ctrl_obj = rc[1] if rc else None
            tp = ctrl_obj.testing_procedures if ctrl_obj else None
            crosswalk_rows.append(
                [
                    risk_obj.risk_id if risk_obj else "",
                    ", ".join(risk_obj.regulatory_mapping) if risk_obj else "",
                    f.control_id,
                    ctrl_obj.description if ctrl_obj else "",
                    _text(ctrl_obj.control_owner) if ctrl_obj else "",
                    _text(ctrl_obj.frequency) if ctrl_obj else "",
                    _text(ctrl_obj.nature) if ctrl_obj else "",
                    _yes_no(ctrl_obj.key_control) if ctrl_obj else "",
                    "; ".join(ctrl_obj.ipe) if ctrl_obj else "",
                    _text(tp.sample_size) if tp else "",
                    _text(f.items_tested),
                    _text(f.exceptions_noted),
                    *counted(f),
                    record.tod_conclusion if record else _text(f.tod_conclusion),
                    record.toe_conclusion if record else _text(f.toe_conclusion),
                    _result_text(record or f),
                ]
            )
        _write_sheet(wb, "RACM Crosswalk", crosswalk_headers, crosswalk_rows)
    _write_sheet(
        wb,
        "Export Info",
        ["Field", "Value"],
        _info_rows(ctx, 2, notes),
    )
    return _to_bytes(wb)


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _md_cell(value: Any) -> str:
    return sanitize_report(_one_line(value).replace("|", "\\|"))


def _with_draft(record: Any, draft: Any, *, approved: bool = False) -> str:
    if str(record) == str(draft) or not review_policy.SHOW_AI_DRAFT_WHEN_DIFFERENT:
        return str(record)
    label = "original AI evaluation" if approved else "AI draft"
    return f"{record} ({label}: {draft})"


def _deficiency_section(
    report: FinalReportSchema,
    ctx: ExportContext,
    view: EffectiveView | None = None,
) -> list[str]:
    decided = (
        [d for d in view.deficiencies if d.classification_decision] if view else []
    )
    if view is None or not decided:
        return _proposed_deficiency_section(report, ctx)
    scale = _one_line(report.deficiency_scale) or "not stated"
    complete = len(decided) == len(view.deficiencies)
    heading = (
        "## Deficiency Evaluation (conclusion of record)"
        if complete
        else "## Deficiency Evaluation (conclusion of record where decided)"
    )
    identities = identity_note(identity_sources(view)).rstrip(".")
    departed_note = (
        "Where the reviewer departed from the original AI "
        "evaluation, that evaluation is shown alongside."
        if ctx.report_approved
        else "Where the reviewer departed from the AI-drafted "
        "evaluation, the draft is shown alongside."
    )
    note = (
        "Classifications are the reviewer's decisions ("
        + identities[:1].lower()
        + identities[1:]
        + "). "
        + departed_note
    )
    if not complete:
        if ctx.report_approved:
            note += (
                " Rows without an individual reviewer decision show the "
                "evaluation approved with the report at Gate 3."
            )
        else:
            note += (
                " Rows marked 'proposed' have no reviewer decision yet: they show the "
                "AI draft, for the auditor's judgement at Gate 3."
            )
    lines = [heading, "", f"> {note} Scale: {scale}.", ""]
    lines += [
        "| ID | Title | Findings | Risks | Likelihood | Magnitude "
        "| Classification | Compensating controls | Rationale |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    # The same evaluation of a duplicated ID as the view was built from.
    evaluations = DecisionContext(None, None, report).deficiencies()
    by_id = {e.deficiency_id: e for e in evaluations}
    for d in view.deficiencies:
        e = by_id[d.deficiency_id]
        ref = d.classification_decision
        title = strip_draft_wording(e.title) if ctx.report_approved else e.title
        compensating = (
            strip_draft_wording(e.compensating_controls)
            if ctx.report_approved
            else e.compensating_controls
        )
        if ref is not None:
            classification = f"{d.effective.classification} — reviewer: " + (
                decided_by_text(ref)
            )
            if d.effective.classification != d.draft.classification:
                orig_label = (
                    "original AI evaluation" if ctx.report_approved else "AI draft"
                )
                classification += f"; {orig_label}: {d.draft.classification}"
            agrees_text = (
                "agrees with the original AI evaluation."
                if ctx.report_approved
                else "agrees with the draft."
            )
            rationale = f"Reviewer: {ref.rationale or agrees_text}"
            if d.differs_from_draft:
                orig_rat_label = (
                    "Original AI evaluation rationale"
                    if ctx.report_approved
                    else "AI draft rationale"
                )
                # ADR-011: preserve historical AI rationale verbatim when overridden.
                rationale += f" {orig_rat_label}: {e.rationale}"
        else:
            classification = (
                f"{d.draft.classification} (approved with report)"
                if ctx.report_approved
                else f"{d.draft.classification} (proposed)"
            )
            rationale = (
                strip_draft_wording(e.rationale) if ctx.report_approved else e.rationale
            )
        cells = [
            e.deficiency_id,
            title,
            ", ".join(e.related_findings),
            ", ".join(e.related_risks),
            _with_draft(
                d.effective.likelihood,
                d.draft.likelihood,
                approved=ctx.report_approved,
            ),
            _with_draft(
                d.effective.magnitude,
                d.draft.magnitude,
                approved=ctx.report_approved,
            ),
            classification,
            compensating,
            rationale,
        ]
        lines.append("| " + " | ".join(_md_cell(c) for c in cells) + " |")
    lines.append("")
    return lines


def _proposed_deficiency_section(
    report: FinalReportSchema, ctx: ExportContext
) -> list[str]:
    scale = _one_line(report.deficiency_scale) or "not stated"
    if ctx.report_approved:
        heading = "## Deficiency Evaluation"
        note = (
            "Engagement-level evaluation; the report containing it "
            "was approved at Gate 3 (see Approval Trail)."
        )
        empty = "No deficiencies were recorded."
    else:
        heading = "## Deficiency Evaluation (proposed)"
        note = (
            "Draft engagement-level evaluation proposed by the reporting crew, "
            "for the auditor's judgement at Gate 3."
        )
        empty = "No deficiencies were proposed."
    lines = [
        heading,
        "",
        f"> {note} Scale: {scale}.",
        "",
    ]
    if not report.deficiency_evaluations:
        lines += [empty, ""]
        return lines
    lines += [
        "| ID | Title | Findings | Risks | Likelihood | Magnitude "
        "| Classification | Compensating controls | Rationale |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for e in report.deficiency_evaluations:
        title = strip_draft_wording(e.title) if ctx.report_approved else e.title
        compensating = (
            strip_draft_wording(e.compensating_controls)
            if ctx.report_approved
            else e.compensating_controls
        )
        rationale = (
            strip_draft_wording(e.rationale) if ctx.report_approved else e.rationale
        )
        cells = [
            e.deficiency_id,
            title,
            ", ".join(e.related_findings),
            ", ".join(e.related_risks),
            e.likelihood,
            e.magnitude,
            e.classification,
            compensating,
            rationale,
        ]
        lines.append("| " + " | ".join(_md_cell(c) for c in cells) + " |")
    lines.append("")
    return lines


def _narrative_note(
    view: EffectiveView | None, ctx: ExportContext | None = None
) -> list[str]:
    if view is None or not any(d.classification_decision for d in view.deficiencies):
        return []
    if ctx is not None and ctx.report_approved:
        return [
            "> Approved report narrative. The conclusion of record for each "
            "deficiency is shown in the Deficiency Evaluation section.",
            "",
        ]
    return [
        "> AI-drafted narrative. Where it calls a classification proposed, the "
        "conclusion of record is the reviewer's decision in the Deficiency "
        "Evaluation section.",
        "",
    ]


def _engagement_section(view: EffectiveView) -> list[str]:
    ref = view.engagement_conclusion
    if ref is None:
        return []
    return [
        "## Engagement Conclusion",
        "",
        sanitize_report(
            f"**{_one_line(ref.values.get('conclusion'))}** — decided by "
            f"{decided_by_text(ref)}."
        ),
        "",
        sanitize_report(_one_line(ref.rationale)),
        "",
    ]


def _finding_review_section(view: EffectiveView) -> list[str]:
    reviewed = [f for f in view.findings if f.review or f.scope_limitation]
    if not reviewed:
        return []
    lines = [
        "## Reviewer Sign-off of Findings",
        "",
        "> Per-finding review recorded before Gate 2 (and scope limitations "
        "recorded before Gate 3). " + identity_note(identity_sources(view)),
        "",
        "| Control | Result of record | Review | Reviewer | Rationale |",
        "|---|---|---|---|---|",
    ]
    for f in view.findings:
        ref = f.review
        result = _result_text(f.effective)
        if f.differs_from_draft and review_policy.SHOW_AI_DRAFT_WHEN_DIFFERENT:
            result += (
                f" (Withdrawn AI draft: {f.draft.result}; ToD {f.draft.tod_conclusion}, "
                f"ToE {f.draft.toe_conclusion})"
            )
        if not f.has_working_paper:
            result += " (no working paper)"
        cells = [
            f.control_id,
            result,
            _REVIEW_STATUS_TEXT[f.review_status],
            decided_by_text(ref) if ref else "",
            ref.rationale if ref else "",
        ]
        lines.append("| " + " | ".join(_md_cell(c) for c in cells) + " |")
    lines.append("")
    limited = [f for f in view.findings if f.scope_limitation]
    if limited:
        lines += ["## Scope Limitations", ""]
        for f in limited:
            ref = f.scope_limitation
            if ref is None:  # narrowed for the type checker
                continue
            lines.append(
                sanitize_report(
                    f"- **{_one_line(f.control_id)}** — {_one_line(ref.rationale)} "
                    f"(recorded by {decided_by_text(ref)})"
                )
            )
        lines.append("")
    return lines


def _unverified_quotes_section(
    unverified: Collection[str] | None, accepted: Collection[str]
) -> list[str]:
    """One line per control whose quote does not verify now, or did not when a
    supervisor accepted the working papers. ``None``: there are no papers to
    check."""
    heading = "## Evidence Quotes Not Verified or Accepted by Override"
    if unverified is None:
        return [
            heading,
            "",
            "The working papers could not be read, so no evidence quote was checked.",
            "",
        ]
    if not (unverified or accepted):
        return []
    lines = [
        heading,
        "",
        "> Evidence quotes were checked against the evidence vault at export.",
        "",
    ]
    for cid in dict.fromkeys([*unverified, *sorted(accepted)]):
        if cid not in unverified:
            text = (
                "the evidence quote did not verify when the fieldwork was accepted "
                "by QA override (see Approval Trail); it verifies now."
            )
        else:
            text = "the evidence quote is missing or does not verify in the vault"
            if cid in accepted:
                text += "; it was accepted by QA override (see Approval Trail)"
            text += "."
        lines.append(sanitize_report(f"- **{_one_line(cid)}** — {text}"))
    lines.append("")
    return lines


def _unsupported_passes_section(
    unsupported: Mapping[str, str], accepted: Collection[str]
) -> list[str]:
    """One line per control whose "No exception" the evidence cannot support."""
    if not unsupported:
        return []
    lines = ["## Passes the Evidence Check Does Not Accept", ""]
    for cid, reason in unsupported.items():
        if cid in accepted:
            reason += "; it was accepted by QA override (see Approval Trail)"
        lines.append(sanitize_report(f"- **{_one_line(cid)}** — {reason}."))
    lines.append("")
    return lines


def _incomplete_collections_section(collections: Mapping[str, str]) -> list[str]:
    """One line per control whose cited record was not collected in full."""
    if not collections:
        return []
    lines = ["## Partial or Failed Evidence Collection", ""]
    for cid, status in collections.items():
        text = (
            "failed: nothing in the cited record can be used as evidence."
            if status == "failed"
            else f"{status}: some of the reads behind the cited record failed."
        )
        lines.append(sanitize_report(f"- **{_one_line(cid)}** — {text}"))
    lines.append("")
    return lines


def _pass_notes_section(notes: Mapping[str, str]) -> list[str]:
    """One line per "No exception" whose cited record also shows a failure."""
    if not notes:
        return []
    return [
        "## Failures in the Records That Passes Cite",
        "",
        "> Counted by code in the whole record, whatever the finding quotes. The "
        "control may not be about them.",
        "",
        *(
            sanitize_report(f"- **{_one_line(cid)}** — {note}.")
            for cid, note in notes.items()
        ),
        "",
    ]


def _evidence_file_section(ctx: ExportContext) -> list[str]:
    return [
        "## Evidence Records",
        "",
        "The records the findings cite, with the text of each one that verifies "
        "and its digest, are in a separate "
        f"file, `{export_filename(ctx, 'evidence', 'zip')}` "
        f"(`GET /api/sessions/{ctx.session_id}/export/evidence.zip`).",
        "",
    ]


_WRITEUP_PARTS = ("criteria", "condition", "cause", "effect", "recommendation")
_AGREEMENT_TEXT = {
    "agree": "Management agrees",
    "partial": "Management partly agrees",
    "disagree": "Management disagrees",
}


def _findings_detail_section(
    view: EffectiveView, *, approved: bool = False
) -> list[str]:
    shown = [
        d
        for d in view.deficiencies
        if d.writeup or d.management_response or d.remediation_verification
    ]
    if not shown:
        return []
    lines = ["## Findings and Management Responses", ""]
    for d in shown:
        title = strip_draft_wording(d.title) if approved else d.title
        lines += [
            sanitize_report(f"### {_one_line(d.deficiency_id)} — {_one_line(title)}"),
            "",
        ]
        if d.writeup:
            for part in _WRITEUP_PARTS:
                value = _one_line(d.writeup.values.get(part)) or "Not recorded"
                lines.append(sanitize_report(f"- **{part.capitalize()}:** {value}"))
            lines += [
                "",
                sanitize_report(f"_Written by {decided_by_text(d.writeup)}._"),
                "",
            ]
        ref = d.management_response
        if ref:
            v = ref.values
            agreement = _AGREEMENT_TEXT.get(v.get("agreement", ""), "Response")
            received_from = _one_line(v.get("received_from")) or "Not recorded"
            received_on = _one_line(v.get("received_on")) or "Not recorded"
            lines.append(
                sanitize_report(
                    f"**Management response** ({agreement.lower()}; received from "
                    f"{received_from} on "
                    f"{received_on}, transcribed by "
                    f"{decided_by_text(ref)}):"
                )
            )
            lines += ["", "> " + sanitize_report(_one_line(v.get("text"))), ""]
            if (
                v.get("agreement") in ("agree", "partial")
                or v.get("action_owner_role")
                or v.get("target_date")
            ):
                owner = _one_line(v.get("action_owner_role")) or "Not recorded"
                target = _one_line(v.get("target_date")) or "Not recorded"
                lines += [
                    sanitize_report(f"- Action owner: {owner}; target date: {target}"),
                    "",
                ]
            if ref.rationale:
                label = (
                    "Auditor's rebuttal"
                    if review_policy.management_response_needs_rebuttal(
                        v.get("agreement", "")
                    )
                    else "Auditor's note"
                )
                lines += [
                    sanitize_report(f"**{label}:** {_one_line(ref.rationale)}"),
                    "",
                ]
        rem = d.remediation_verification
        if rem:
            rv = rem.values
            lines += [
                sanitize_report(
                    f"**Remediation verification** ({_one_line(rv.get('status'))}; "
                    f"verified on {_one_line(rv.get('verified_on'))} by "
                    f"{decided_by_text(rem)}): {_one_line(rem.rationale)}"
                ),
                "",
            ]
    return lines


def _trail_line(
    e: dict[str, str], cancelled: bool = False, superseded: bool = False
) -> str:
    if e.get("action") == "aws_account_checked":
        entry = (
            f"- **{_one_line(e.get('gate'))}** at {_one_line(e.get('timestamp'))} "
            f"({_one_line(e['action'])})"
        )
        if e.get("result"):
            entry += f" — result: {_one_line(e['result'])}"
        if e.get("expected_account_fingerprint"):
            entry += f" — expected: {_one_line(e['expected_account_fingerprint'])}"
        if e.get("aws_account_fingerprint"):
            entry += f" — observed: {_one_line(e['aws_account_fingerprint'])}"
        return sanitize_report(entry)
    entry = (
        f"- **{_one_line(e.get('gate'))}** — {_one_line(e.get('human'))} "
        f"at {_one_line(e.get('timestamp'))}"
    )
    if e.get("identity_source") == "authenticated":
        entry += " [authenticated reviewer token]"
    if e.get("self_reviewed") == "true":
        entry += " [self-reviewed: the preparer also acted as reviewer]"
    if e.get("self_review") == "true":
        entry += " [self-review mode enabled]"
    if e.get("self_review_reason"):
        entry += f" — self-review reason: {_one_line(e['self_review_reason'])}"
    if e.get("action"):
        entry += f" ({_one_line(e['action'])})"
    if e.get("action") == "audit_created" and _one_line(e.get("audit_period")):
        entry += f" — audit period: {_one_line(e['audit_period'])}"
    if e.get("action") == "audit_created" and _one_line(
        e.get("expected_account_fingerprint")
    ):
        entry += (
            " — expected AWS account fingerprint: "
            f"{_one_line(e['expected_account_fingerprint'])}"
        )
    if e.get("action") == "audit_created" and _one_line(e.get("selected_tools")):
        entry += f" — selected tools: {_one_line(e['selected_tools'])}"
    if e.get("action") == "audit_created" and _one_line(e.get("aws_regions")):
        entry += f" — AWS regions: {_one_line(e['aws_regions'])}"
    if e.get("action") == "review_decision":
        entry += (
            f" — {_one_line(e.get('decision_type'))} on {_one_line(e.get('subject'))}"
        )
        if e.get("supersedes"):
            entry += f", superseding {_one_line(e['supersedes'])}"
    if e.get("action") == "evidence_deleted":
        entry += f" — vault record {_one_line(e.get('vault_id'))}"
        if e.get("digest"):
            entry += f" (digest {_one_line(e['digest'])[:12]}…)"
    if e.get("action") == "evidence_purged":
        entry += f" — {_one_line(e.get('deleted_count'))} vault record(s)"
        if e.get("failed_count"):
            entry += f", {_one_line(e['failed_count'])} failed"
        if e.get("vault_ids_sha256"):
            entry += f" (ids sha256 {_one_line(e['vault_ids_sha256'])[:12]}…)"
    if e.get("reason"):
        entry += f" — reason: {_one_line(e['reason'])}"
    if e.get("qa_rejection_reason"):
        entry += f" — overrode QA: {_one_line(e['qa_rejection_reason'])}"
    if e.get("returned_from"):
        entry += (
            f" — sent back from {_one_line(e['returned_from'])}, report draft dropped"
        )
    if e.get("notes"):
        entry += f" — review notes: {_one_line(e['notes'])}"
    if superseded:
        entry += " [SUPERSEDED] — replaced by a later decision"
    if cancelled:
        entry += " [WITHDRAWN / CANCELLED] — no longer counts: the audit was sent back to fieldwork"
    return sanitize_report(entry)


def _has_reviewer_decisions(view: EffectiveView | None) -> bool:
    if view is None:
        return False
    if view.engagement_conclusion is not None:
        return True
    if any(d.classification_decision for d in view.deficiencies):
        return True
    if any(f.scope_limitation for f in view.findings):
        return True
    return False


def _self_review_disclosure_section(ctx: ExportContext) -> list[str]:
    """Visible IIA 15.1 disclosure for an audit created in self-review mode."""
    if not ctx.self_review:
        return []
    return [
        "## Self-Review Disclosure (IIA 15.1)",
        "",
        "> "
        + sanitize_report(review_policy.self_review_disclosure(ctx.self_review_reason)),
        "",
    ]


def _conclusions_of_record_section(
    view: EffectiveView | None, ctx: ExportContext | None = None
) -> list[str]:
    """A short, reviewer-facing summary of the decisions of record.

    Shown only once at least one reviewer decision has been recorded; it
    never restates or rewrites the AI-drafted narrative below it (ADR-011).
    """
    if not _has_reviewer_decisions(view):
        return []
    assert view is not None
    approved = ctx is not None and ctx.report_approved
    intro = (
        "Reviewer decisions recorded for this engagement. "
        if approved
        else "Reviewer decisions recorded for this engagement. Where a "
        "conclusion has not been decided, it is still an AI-drafted proposal "
        "pending the auditor's judgement at Gate 3. "
    )
    lines = [
        "## Conclusions of Record",
        "",
        f"> {intro}{identity_note(identity_sources(view))}",
        "",
    ]
    ref = view.engagement_conclusion
    if ref is not None:
        lines.append(
            sanitize_report(
                f"- **Engagement conclusion:** {_one_line(ref.values.get('conclusion'))} "
                f"— decided by {decided_by_text(ref)}."
            )
        )
    else:
        lines.append(
            "- **Engagement conclusion:** not recorded."
            if approved
            else "- **Engagement conclusion:** not yet decided (AI draft proposal only)."
        )
    if view.deficiencies:
        lines.append("- **Deficiency classifications of record:**")
        for d in view.deficiencies:
            dref = d.classification_decision
            if dref is not None:
                text = f"{d.effective.classification}"
                if d.effective.classification != d.draft.classification:
                    orig_label = "original AI evaluation" if approved else "AI draft"
                    text += f" ({orig_label}: {d.draft.classification})"
                text += f" — decided by {decided_by_text(dref)}"
            else:
                text = (
                    f"{d.draft.classification} (approved with report)"
                    if approved
                    else f"{d.draft.classification} (AI draft, proposed)"
                )
            lines.append(sanitize_report(f"  - {d.deficiency_id}: {text}"))
    limited = [f for f in view.findings if f.scope_limitation]
    if limited:
        lines.append("- **Scope limitations:**")
        for f in limited:
            sref = f.scope_limitation
            assert sref is not None
            lines.append(
                sanitize_report(
                    f"  - {f.control_id} — decided by {decided_by_text(sref)}."
                )
            )
    else:
        lines.append("- **Scope limitations:** none recorded.")
    lines.append("")
    return lines


def report_markdown(
    report: FinalReportSchema,
    trail: list[dict[str, str]],
    ctx: ExportContext,
    view: EffectiveView | None = None,
    trail_verification: Mapping[str, Any] | None = None,
    *,
    unverified: Collection[str] | None = (),
    accepted: Collection[str] = (),
    unsupported: Mapping[str, str] | None = None,
    accepted_passes: Collection[str] = (),
    collections: Mapping[str, str] | None = None,
    pass_notes: Mapping[str, str] | None = None,
    cites_evidence: bool = False,
) -> str:
    """``unverified``: controls whose quote does not verify now, or None if the
    working papers could not be read. ``accepted``: controls whose unverified
    quote an override accepted. ``unsupported``: controls whose evidence cannot
    support their "No exception", with the reason; ``accepted_passes``: those an
    override accepted. ``collections``: controls whose cited record was not
    collected in full, with its status. ``pass_notes``: controls whose "No
    exception" cites a record with a failure, with the sentence. ``cites_evidence``: the findings cite
    vault records, which the evidence export holds."""
    exec_summary_heading = (
        "## Executive Summary (AI-drafted summary)"
        if _has_reviewer_decisions(view) and not ctx.report_approved
        else "## Executive Summary"
    )
    exec_body = report.executive_summary
    detailed_body = report.detailed_report
    if ctx.report_approved:
        exec_body = strip_draft_wording(exec_body)
        detailed_body = strip_draft_wording(detailed_body)
    exec_body = sanitize_report(exec_body)
    detailed_body = sanitize_report(detailed_body)
    audit_period = _one_line(ctx.audit_period) or (
        "Not recorded. The audit period field is empty; confirm any audit period "
        "stated in the report text: it may come from the scope text or be assumed "
        "by Planning"
    )
    lines = [
        sanitize_report(f"# GRC Audit Report — {_one_line(ctx.session_name)}"),
        "",
        f"> Report status: {ctx.artifact_state(3)} (session status {ctx.status}).",
        sanitize_report(f"> Audit period: {audit_period}."),
        *(
            [
                sanitize_report(
                    "> Expected AWS account fingerprint: "
                    f"{_one_line(ctx.expected_account_fingerprint)}."
                )
            ]
            if _one_line(ctx.expected_account_fingerprint)
            else []
        ),
        *(
            [
                sanitize_report(
                    "> Observed AWS account fingerprint: "
                    f"{_one_line(ctx.observed_account_text)}."
                )
            ]
            if _one_line(ctx.observed_account_text)
            else []
        ),
        sanitize_report(f"> Selected tools: {_tools_label(ctx.selected_tools)}."),
        sanitize_report(f"> AWS regions: {_regions_label(ctx.aws_regions)}."),
        "",
        *_self_review_disclosure_section(ctx),
        *_conclusions_of_record_section(view, ctx),
        exec_summary_heading,
        "",
        exec_body,
        "",
        "## Detailed Report",
        "",
        *_narrative_note(view, ctx),
        detailed_body,
        "",
        *(_engagement_section(view) if view else []),
        *_deficiency_section(report, ctx, view),
        *(_findings_detail_section(view, approved=ctx.report_approved) if view else []),
        *_unverified_quotes_section(unverified, accepted),
        *_unsupported_passes_section(unsupported or {}, accepted_passes),
        *_incomplete_collections_section(collections or {}),
        *_pass_notes_section(pass_notes or {}),
        *(_evidence_file_section(ctx) if cites_evidence else []),
        *(_finding_review_section(view) if view else []),
        "## Approval Trail",
        "",
    ]
    if trail_verification is not None:
        lines += [
            sanitize_report(
                _one_line(
                    f"> Trail verification at export: {trail_verification['status']} "
                    f"({trail_verification['detail']})"
                )
            ),
            "",
        ]
    if not trail:
        lines.append("No approvals recorded.")
    cancelled = cancelled_approvals(trail)
    superseded_ids = {
        e["supersedes"]
        for e in trail
        if e.get("action") == "review_decision" and e.get("supersedes")
    }
    lines += [
        _trail_line(
            e,
            cancelled=i in cancelled,
            superseded=bool(e.get("decision_id"))
            and e["decision_id"] in superseded_ids,
        )
        for i, e in enumerate(trail)
    ]
    return "\n".join(lines) + "\n"


def oscal_json(
    report: FinalReportSchema,
    papers: WorkingPaperSchema,
    racm: RiskControlMatrixSchema | None,
    trail: list[dict[str, str]],
    ctx: ExportContext,
    *,
    theme: str = "",
    prepared_by: str = "",
    view: EffectiveView | None = None,
    decisions: Iterable[ReviewDecision] = (),
    trail_verification: Mapping[str, Any] | None = None,
) -> bytes:
    """The session as an OSCAL Assessment Results document (JSON).

    Built by :mod:`swarm.oscal_ar` from the working papers, RACM, report and
    approval trail; it validates against NIST's official OSCAL
    assessment-results JSON schema (see tests/test_oscal_ar.py).
    """
    from swarm.evidence import (
        EvidenceAssuranceProtocol,
        collection_status,
        failure_note,
        read_evidence,
    )
    from swarm.oscal_ar import build_assessment_results

    document = build_assessment_results(
        session_id=ctx.session_id,
        session_name=ctx.session_name,
        session_status=ctx.status,
        report_state=ctx.artifact_state(3),
        report_approved=ctx.report_approved,
        theme=theme,
        audit_period=ctx.audit_period,
        expected_account_fingerprint=ctx.expected_account_fingerprint,
        aws_account_fingerprint=ctx.aws_account_fingerprint,
        selected_tools=ctx.selected_tools,
        aws_regions=ctx.aws_regions,
        self_review=ctx.self_review,
        self_review_reason=ctx.self_review_reason,
        report=report,
        papers=papers,
        racm=racm,
        trail=trail,
        prepared_by=prepared_by,
        view=view,
        decisions=list(decisions),
        markup=sanitize_report,
        verify_quote=lambda vid, quote: EvidenceAssuranceProtocol.verify_exact_quote(
            vid, quote, session_id=ctx.session_id
        ),
        collection_status=lambda vid: collection_status(vid, session_id=ctx.session_id),
        failure_note=lambda vid, quote: failure_note(
            vid, quote, session_id=ctx.session_id
        ),
        text_exported=lambda vid: bool(
            (record := read_evidence(vid, session_id=ctx.session_id, cited=True))
            and record.verified
        ),
        trail_verification=trail_verification,
    )
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
