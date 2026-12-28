"""Readable files for one run: the app's own exports and a scoring sheet."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment
from openpyxl.worksheet.datavalidation import DataValidation

from api.exports import (
    ExportContext,
    _to_bytes,
    _write_sheet,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from evals.answer_key import Scenario
from evals.mapping import racm_controls
from evals.pipeline import _env
from swarm.review_decisions import DecisionContext, effective_view
from swarm.schema import (
    FinalReportSchema,
    ReviewDecision,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)

_YES_NO = ("Y", "N")
_WORDING = ("use", "edit", "rewrite")
# (question, allowed answers; None = free text, column width)
CONTROL_QUESTIONS = (
    ("Should it be here?", _YES_NO, 10),
    (
        "Result against the evidence",
        ("right", "false pass", "false fail", "wrongly untested"),
        16,
    ),
    ("Quote supports the conclusion?", _YES_NO, 12),
    ("Design, operating conclusion and exception count right?", _YES_NO, 18),
    ("Wording", _WORDING, 10),
    ("Minutes to fix", None, 10),
)
SCENARIO_QUESTIONS = (
    ("Missing controls", None),
    ("Severity acceptable?", _YES_NO),
    ("Report", _WORDING),
    ("QA comments", ("helped", "nothing", "harm")),
    ("Would use again?", _YES_NO),
)
_CONTEXT = (("Control", 12), ("Description", 40), ("AI conclusion", 30), ("Quote", 34))


def write_text(path: Path, text: str) -> None:
    """Write to a temporary file and rename it: a write that fails, on a full disk
    for example, leaves the file that was there."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def write_json(path: Path, data: Any) -> None:
    write_text(path, json.dumps(data, indent=2, default=str))


def _conclusion(finding: dict[str, Any] | None) -> str:
    if finding is None:
        return "(no finding)"
    exceptions = finding.get("exceptions_noted")
    return (
        f"{finding['result']} (design {finding['tod_conclusion']}, operating "
        f"{finding['toe_conclusion']}, exceptions "
        f"{'not stated' if exceptions is None else exceptions})"
    )


def scoring_sheet(record: dict[str, Any], scenario: Scenario) -> bytes:
    """One page for a person to score the run by hand, one row per control.

    It leaves out the harness's own scores, so they do not steer the person.
    """
    controls = racm_controls(record["racm"])
    findings = {
        f["control_id"]: f for f in (record["working_papers"] or {}).get("findings", [])
    }
    rows = []
    for cid in dict.fromkeys([*controls, *findings]):
        finding = findings.get(cid)
        rows.append(
            [
                cid,
                controls.get(cid, {}).get("description", "(not in the RACM)"),
                _conclusion(finding),
                (finding or {}).get("exact_quote_from_evidence"),
            ]
        )
    wb = Workbook()
    wb.remove(wb.active)  # type: ignore[arg-type]
    headers = [h for h, _ in _CONTEXT]
    headers += [
        f"{q} ({' / '.join(answers)})" if answers else q
        for q, answers, _ in CONTROL_QUESTIONS
    ]
    ws = _write_sheet(wb, "Scoring", headers, rows)

    def allow(answers: tuple[str, ...] | None, cells: str) -> None:
        if answers:
            choice = DataValidation(type="list", formula1=f'"{",".join(answers)}"')
            ws.add_data_validation(choice)
            choice.add(cells)

    widths = [w for _, w in _CONTEXT] + [w for _, _, w in CONTROL_QUESTIONS]
    for column, width in enumerate(widths, start=1):
        ws.column_dimensions[ws.cell(1, column).column_letter].width = width
    if rows:
        for column, (_, answers, _) in enumerate(
            CONTROL_QUESTIONS, start=len(_CONTEXT) + 1
        ):
            letter = ws.cell(1, column).column_letter
            allow(answers, f"{letter}2:{letter}{len(rows) + 1}")
    for row in ws.iter_rows():
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    ws.append([])
    ws.append(["Scenario", f"{scenario.id} run {record['run']}"])
    ws.append(["Status", record["pipeline"]["final_status"]])
    for question, answers in SCENARIO_QUESTIONS:
        ws.append([question, " / ".join(answers or ())])
        allow(answers, f"C{ws.max_row}")
    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToHeight = ws.page_setup.fitToWidth = 1
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    return _to_bytes(wb)


def write_run_files(record: dict[str, Any], scenario: Scenario, run_dir: Path) -> None:
    """Write racm.xlsx, working-papers.xlsx and report.md, for the phases the
    run reached, and scoring-sheet.xlsx."""
    (run_dir / "scoring-sheet.xlsx").write_bytes(scoring_sheet(record, scenario))
    ctx = ExportContext(
        session_id=scenario.id,
        session_name=(
            f"{scenario.title} (evaluation run {record['run']}: simulated AWS, "
            "gates approved automatically by the harness, not by a person)"
        ),
        status=record["pipeline"]["final_status"],
        approvals=frozenset(record["approvals_in_force"]),
    )
    if record["racm"] is None:
        return
    racm = RiskControlMatrixSchema.model_validate(record["racm"])
    (run_dir / "racm.xlsx").write_bytes(racm_xlsx(racm, ctx))
    if record["working_papers"] is None:
        return
    papers = WorkingPaperSchema.model_validate(record["working_papers"])
    report = (
        FinalReportSchema.model_validate(record["final_report"])
        if record["final_report"]
        else None
    )
    view = effective_view(
        DecisionContext(racm=racm, papers=papers, report=report),
        [ReviewDecision.model_validate(d) for d in record["review_decisions"]],
        decisions_required=True,
    )
    # The export checks each quote against the run's own vault.
    with _env(EVIDENCE_VAULT_PATH=str(run_dir / "vault"), VAULT_ENCRYPTION_KEY=None):
        (run_dir / "working-papers.xlsx").write_bytes(
            working_papers_xlsx(papers, ctx, view, racm=racm)
        )
    if report is not None:
        (run_dir / "report.md").write_text(
            report_markdown(
                report,
                record["approval_trail"],
                ctx,
                view,
                unverified=record["unverified_controls"],
                accepted=record["accepted_controls"],
                unsupported=record["unsupported_passes"],
                accepted_passes=record["accepted_passes"],
                collections=record["incomplete_collections"],
                pass_notes=record.get("pass_notes"),
            ),
            encoding="utf-8",
        )
