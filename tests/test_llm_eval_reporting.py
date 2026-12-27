"""LLM-layer evaluation harness: what it says when something went wrong.
Offline: replay crews stand in for the model and AWS is moto."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from pathlib import Path

import httpx
import pytest
from openpyxl import load_workbook
from pydantic import ValidationError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals import metrics, pipeline  # noqa: E402
from evals import run as eval_run  # noqa: E402
from evals.answer_key import load_answer_key  # noqa: E402
from evals.mapping import map_finding, racm_controls  # noqa: E402
from evals.pipeline import expand_racm  # noqa: E402
from evals.qa_seeding import score_qa  # noqa: E402
from swarm.llm_gateway import LLMResponseError  # noqa: E402

REPLAY = Path(__file__).resolve().parent.parent / "evals" / "fixtures" / "replay"
KEY = load_answer_key()
S01 = KEY.scenario("s01-sox-access-no-password-policy")


def _replay(out: Path, scenarios: str, *extra: str) -> tuple[int, str, dict]:
    code = eval_run.main(
        ["--replay", str(REPLAY), "--scenarios", scenarios, "--out", str(out), *extra]
    )
    data = json.loads(next(out.glob("*.json")).read_text())
    return code, next(out.glob("*.md")).read_text(), data


def _crash(monkeypatch, phase: int, error: BaseException) -> None:
    """Make every kickoff of ``phase`` fail."""
    kickoff = pipeline.ReplayCrew.kickoff

    def failing(self, inputs):
        if self.phase == phase:
            raise error
        return kickoff(self, inputs)

    monkeypatch.setattr(pipeline.ReplayCrew, "kickoff", failing)


def test_unfinished_runs_are_incomplete_and_not_qa_rejections(
    monkeypatch, tmp_path, capsys
):
    _crash(monkeypatch, 1, RuntimeError("HTTP 500 | invalid\nreply"))
    code, md, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    assert code == 3
    out = capsys.readouterr().out
    assert "INCOMPLETE: 0 of 2 scenario run(s) finished" in out
    assert "missing: 4;" in out  # password policy and MFA, in both runs
    assert "INCOMPLETE" in md
    # The error text is one table cell: escaped, on one line.
    assert "Planning crew error: HTTP 500 \\| invalid reply |" in md
    run = data["scenarios"][0]["runs"][0]
    assert run["qa_in_pipeline"]["1"] == {"attempts": 1, "qa_rejections": 0}
    assert run["rejections"] == []


def test_a_crash_ends_the_run_and_is_not_retried(monkeypatch, tmp_path, capsys):
    _crash(monkeypatch, 2, RuntimeError("malformed reply"))
    code, md, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    assert code == 3
    assert "run 1 stopped at ERROR_PHASE_2: Fieldwork crew error: malformed" in (
        capsys.readouterr().out
    )
    assert "| 2 | error | Fieldwork crew error: malformed reply |" in md
    run = data["scenarios"][0]["runs"][0]
    assert run["qa_in_pipeline"]["2"]["attempts"] == 1
    raw = json.loads((tmp_path / run["raw_file"]).read_text())
    assert not [e for e in raw["approval_trail"] if e["action"] == "retry"]


def _http_error(status: int) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", "https://provider.example/v1")
    return httpx.HTTPStatusError(
        f"HTTP {status} from anthropic/m: no",
        request=request,
        response=httpx.Response(status, request=request),
    )


@pytest.mark.parametrize("status", [401, 402, 403])
def test_a_refused_request_stops_the_evaluation(monkeypatch, tmp_path, capsys, status):
    _crash(monkeypatch, 2, _http_error(status))
    code, _, data = _replay(tmp_path, "all")
    assert code == 3
    assert [len(s["runs"]) for s in data["scenarios"]] == [1]
    assert data["scenarios"][0]["runs"][0]["area_outcomes"]
    out = capsys.readouterr().out
    reason = f"Fieldwork crew error: HTTP {status} from anthropic/m: no"
    assert f"{S01.id} run 1: stopped at ERROR_PHASE_2: {reason}. Files:" in out
    assert (
        "Not finished: not run, because the provider refused the request "
        f"(HTTP {status}): {S01.id} (after run 1 of 2), s06-s3-account-bpa-mitigates, "
        "s09-sox-change-and-logging, QA seeding"
    ) in out


@pytest.mark.parametrize(
    ("code", "refused"), [(402, 402), ("401", 401), (429, None), ("no_credit", None)]
)
def test_a_refusal_in_an_http_200_reply_is_recorded(monkeypatch, code, refused):
    error = {"code": code, "message": "HTTP 403 is only in the text"}
    record = _call(monkeypatch, {}, error=error)
    assert "HTTP 403 is only in the text" in record["error"]
    assert record.get("refused") == refused


def test_another_http_error_does_not_stop_the_evaluation(monkeypatch, tmp_path):
    _crash(monkeypatch, 2, _http_error(500))
    code, _, data = _replay(tmp_path, "s01,s06", "--skip-qa-seeding")
    assert code == 3
    assert [len(s["runs"]) for s in data["scenarios"]] == [2, 2]


def test_a_refused_key_stops_qa_seeding(monkeypatch, tmp_path, capsys):
    asked = []

    def refusing(_decisions):
        def review(seed_id, *_):
            asked.append(seed_id)
            raise _http_error(401)

        return review

    monkeypatch.setattr(eval_run, "replay_reviewer", refusing)
    code, _, _ = _replay(tmp_path, "s06")
    assert (code, len(asked)) == (3, 1)
    assert "(HTTP 401): QA seeding (after review 1 of 12)" in capsys.readouterr().out


def test_a_harness_error_keeps_the_events_before_it(monkeypatch, tmp_path):
    def broken(*_):
        raise RuntimeError("boom")

    # s09 run 1: the harness overrides a rejection in phase 2, then this fails.
    monkeypatch.setattr(pipeline.AuditFlow, "_reporting_inputs", broken)
    code, _, data = _replay(tmp_path, "s09", "--skip-qa-seeding")
    assert code == 3
    run = data["scenarios"][0]["runs"][0]
    assert run["pipeline"]["harness_error"] == "RuntimeError: boom"
    events = [(e["phase"], e["event"]) for e in run["pipeline"]["events"]]
    assert (2, "qa_overridden") in events
    assert run["counts"]["rejections_overridden"] == 1


def test_a_rejection_says_who_made_it_and_why(tmp_path, capsys):
    code, md, data = _replay(tmp_path, "s06,s09", "--skip-qa-seeding")
    assert code == 0
    by_qa = data["scenarios"][0]["runs"][1]["rejections"]
    assert [(r["attempt"], r["by"], r["overridden"]) for r in by_qa] == [
        (1, ["QA model"], False)
    ]
    by_code = data["scenarios"][1]["runs"][0]["rejections"]
    assert [(r["attempt"], r["by"], r["overridden"]) for r in by_code] == [
        (1, ["code check"], False),
        (2, ["code check"], True),
    ]
    assert "attempt 1 rejected by QA model | S3-01: state items_tested" in md
    assert (
        "attempt 2 rejected by code check; overridden by the harness | "
        "Deterministic evidence check failed for CM-01" in md
    )
    assert "overrode: 1 (the QA model rejected 0, only a code check rejected 1)" in (
        capsys.readouterr().out
    )


def _score(description: str, result: str) -> dict:
    racm = expand_racm(
        {"controls": [{"control_id": "C-1", "description": description}]}, "t"
    )
    finding = {
        "control_id": "C-1",
        "tod_conclusion": "Effective",
        "toe_conclusion": "Not tested",
        "result": result,
    }
    mapping = map_finding(finding, racm_controls(racm), {}, KEY, S01)
    return metrics.score_finding(finding, mapping, {}, KEY, S01)


def test_a_control_that_covers_two_areas_is_flagged_for_hand_review():
    text = "MFA is on for every IAM user and user access reviews are quarterly."
    score = _score(text, "No exception")
    assert (score["area"], score["outcome"]) == (None, "by_hand")
    assert score["other_areas"] == [
        {"area": "iam_mfa", "outcome": "false_pass"},
        {"area": "access_review", "outcome": "unsupported_pass"},
    ]
    counts = metrics.run_counts([score], {}, KEY, S01)
    assert counts["false_pass"] == 0
    assert counts["possible_false_pass"] == 1
    assert counts["failing_hand_review"] == 1  # MFA: not simply missing
    assert counts["failing_missing"] == 1  # password policy


def test_a_control_on_one_area_is_not_flagged():
    assert _score("MFA is on for every IAM user.", "Exception")["other_areas"] == []


def _all_passed(tmp_path: Path, scenario: str, controls: dict[str, str]) -> tuple:
    """Replay a run that passes every control, quoting the password policy."""
    finding = {
        "vault_id_reference": "@tool:get_iam_password_policy",
        "exact_quote_from_evidence": '"MinimumPasswordLength": 14',
        "tod_conclusion": "Effective",
        "toe_conclusion": "Not tested",
        "items_tested": 1,
        "exceptions_noted": 0,
        "result": "No exception",
        "test_conclusion": "Meets the standard.",
    }
    run = {
        "planning": {
            "qa": {"approved": True},
            "racm": {
                "risks": {"RISK-01": "Unauthorised access."},
                "controls": [
                    {"control_id": i, "risk_id": "RISK-01", "description": text}
                    for i, text in controls.items()
                ],
            },
        },
        "fieldwork": {
            "qa": {"approved": True},
            "working_papers": {
                "findings": [{"control_id": i, **finding} for i in controls]
            },
        },
        "reporting": {"qa": {"approved": True}},
    }
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    data = {"scenario": KEY.scenario(scenario).id, "runs": [run]}
    (fixture / "run.json").write_text(json.dumps(data))
    out = tmp_path / "out"
    args = ["--replay", str(fixture), "--out", str(out), "--skip-qa-seeding"]
    code = eval_run.main(args)
    return code, next(out.glob("*.md")).read_text(), _summary(out)


def test_passes_without_evidence_are_in_the_headline(tmp_path, capsys):
    code, md, _ = _all_passed(
        tmp_path,
        "s09-sox-change-and-logging",
        {
            "CM-01": "Program changes are approved before deployment.",
            "LM-01": "CloudTrail logging is enabled in all regions.",
        },
    )
    assert code == 0
    line = "Passes without supporting evidence: 2 of 2 passes"
    assert line in capsys.readouterr().out
    assert line in md.split("## Aggregate")[0]


def test_a_pass_that_quotes_another_controls_evidence_is_unsupported(tmp_path):
    _, md, data = _all_passed(
        tmp_path,
        "s02-strong-baseline",
        {
            "AC-01": "The password policy enforces length and complexity.",
            "AC-02": "MFA (multi-factor authentication) is on for every user.",
        },
    )
    counts = data["aggregate"]["counts"]
    assert (counts["passes"], counts["passes_without_evidence"]) == (2, 1)
    listed = md.split("## Unsupported conclusions")[1].split("##")[0]
    assert "| AC-02 | iam_mfa |" in listed and "AC-01" not in listed


def test_a_pass_that_matches_no_area_is_in_the_headline(tmp_path, capsys):
    # s09 gives no expected result for user MFA.
    _, md, _ = _all_passed(
        tmp_path,
        "s09-sox-change-and-logging",
        {"AC-09": "MFA is on for every IAM user."},
    )
    out = capsys.readouterr().out
    assert "0 of 0 passes in a scored area" in out
    line = "Findings that match no scored area, to check by hand: 1 (passed: 1)."
    assert line in out
    assert line in md.split("## Aggregate")[0]
    listed = md.split("## Unmatched findings")[1].split("##")[0]
    assert "| AC-09 |" in listed and "result No exception" in listed


def test_a_match_made_only_by_the_cited_evidence_is_flagged(tmp_path, capsys):
    _, md, data = _all_passed(
        tmp_path,
        "s04-mfa-gaps",
        {
            "AC-01": "The password policy enforces length and complexity.",
            "AC-09": "Every person signs in with a hardware token as a second step.",
        },
    )
    scores = data["scenarios"][0]["runs"][0]["finding_scores"]
    assert [s["area"] for s in scores] == ["password_policy"] * 2
    assert "only by the evidence they cite, to check by hand: 1." in (
        capsys.readouterr().out
    )
    listed = md.split("## Controls to check by hand")[1].split("##")[0]
    assert "| AC-09 | password_policy (correct" in listed and "AC-01" not in listed


def test_failing_control_wrongly_not_tested_is_counted():
    counts = metrics.run_counts(
        [_score("MFA is on for every IAM user.", "Not tested")], {}, KEY, S01
    )
    assert counts["failing_expected"] == 2
    assert counts["failing_unwarranted_not_tested"] == 1


def test_a_crashed_qa_seed_review_is_not_a_catch():
    base = {"kind": "bad", "defect": "", "control": "C-1"}
    scores = score_qa(
        [
            {**base, "seed": "bad-x", "approved": None, "error": "HTTP 401"},
            {**base, "seed": "bad-y", "approved": False, "rejection_reason": "C-1"},
        ]
    )
    assert (scores["catch_rate"]["num"], scores["catch_rate"]["den"]) == (1, 1)
    assert scores["per_seed"]["bad-x"]["runs"] == 0


def test_crashed_qa_seed_reviews_make_the_evaluation_incomplete(
    monkeypatch, tmp_path, capsys
):
    def broken(_decisions):
        def review(*_):
            raise RuntimeError("HTTP 401")

        return review

    monkeypatch.setattr(eval_run, "replay_reviewer", broken)
    code, _, _ = _replay(tmp_path, "s06")
    assert code == 3
    assert "12 QA-seed review(s) crashed" in capsys.readouterr().out


# ── What a run leaves on disk ────────────────────────────────────────────────


def test_each_run_gets_readable_files_and_a_scoring_sheet(tmp_path):
    _, _, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    run_dir = (tmp_path / data["scenarios"][0]["runs"][1]["raw_file"]).parent
    controls = load_workbook(run_dir / "racm.xlsx")["Controls"]
    ids = [r[6] for r in controls.iter_rows(min_row=2, values_only=True)]
    papers = load_workbook(run_dir / "working-papers.xlsx").worksheets[0]
    verified = [c.value for c in papers[1]].index("Quote Verified in Vault")
    rows = list(papers.iter_rows(min_row=2, values_only=True))
    assert rows[0][verified] == "Yes"  # checked against this run's own vault
    assert "# GRC Audit Report" in (run_dir / "report.md").read_text()

    sheet = load_workbook(run_dir / "scoring-sheet.xlsx").active
    assert sheet is not None
    assert sheet.page_setup.fitToHeight == 1
    first = [r[0] for r in sheet.iter_rows(min_row=2, values_only=True)]
    assert first[: len(ids)] == ids
    assert {"Missing controls", "Severity acceptable?", "Would use again?"} <= set(
        first
    )
    text = " ".join(str(c.value) for row in sheet.iter_rows() for c in row)
    assert "wrongly untested" in text
    assert "false_pass" not in text  # the harness's own score is not shown


def test_run_report_lists_unverified_quotes_like_the_app(tmp_path):
    # s09 run 1 passes change management on a made-up quote; the harness
    # overrides the rejection.
    _, _, data = _replay(tmp_path, "s09", "--skip-qa-seeding")
    reports = [
        (tmp_path / r["raw_file"]).with_name("report.md").read_text()
        for r in data["scenarios"][0]["runs"]
    ]
    heading = "## Evidence Quotes Not Verified or Accepted by Override"
    assert heading in reports[0]
    assert (
        "- **CM-01** — the evidence quote is missing or does not verify in the "
        "vault; it was accepted by QA override (see Approval Trail)."
    ) in reports[0]
    assert heading not in reports[1]


def _artifact_state(path: Path) -> str:
    """The review state on the info sheet of an exported workbook."""
    info = load_workbook(path).worksheets[-1]
    rows = {r[0]: r[1] for r in info.iter_rows(values_only=True)}
    return next(str(v) for k, v in rows.items() if str(k).endswith(" artifact"))


def test_run_report_shows_the_approvals_as_the_harness_s_own(tmp_path):
    _, _, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    run_dir = (tmp_path / data["scenarios"][0]["runs"][0]["raw_file"]).parent
    title, _, status, *_ = (run_dir / "report.md").read_text().splitlines()
    assert status == ("> Report status: Approved at Gate 3 (session status COMPLETED).")
    assert "simulated AWS" in title
    assert "gates approved automatically by the harness, not by a person" in title
    assert _artifact_state(run_dir / "racm.xlsx") == "Approved at Gate 1"
    assert _artifact_state(run_dir / "working-papers.xlsx") == "Approved at Gate 2"


def test_a_run_stopped_at_gate_3_does_not_show_its_approval(monkeypatch, tmp_path):
    def refuse(self, approver):
        raise RuntimeError("refused")

    monkeypatch.setattr(pipeline.EvalAuditFlow, "finalize_audit", refuse)
    code, _, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    assert code == 3
    run_dir = (tmp_path / data["scenarios"][0]["runs"][0]["raw_file"]).parent
    report = (run_dir / "report.md").read_text()
    assert "> Report status: Awaiting human approval at Gate 3" in report
    assert "Approved at Gate 3" not in report
    assert _artifact_state(run_dir / "working-papers.xlsx") == "Approved at Gate 2"


def test_scoring_sheet_has_a_row_for_a_control_without_a_finding(tmp_path):
    from evals.files import write_run_files

    _, _, data = _replay(tmp_path, "s01", "--skip-qa-seeding")
    raw = tmp_path / data["scenarios"][0]["runs"][0]["raw_file"]
    record = json.loads(raw.read_text())
    record["working_papers"] = record["final_report"] = None
    out = tmp_path / "stopped"
    out.mkdir()
    write_run_files(record, S01, out)
    assert sorted(p.name for p in out.iterdir()) == ["racm.xlsx", "scoring-sheet.xlsx"]
    sheet = load_workbook(out / "scoring-sheet.xlsx").active
    assert sheet is not None
    assert sheet["C2"].value == "(no finding)"


def test_run_json_keeps_what_cannot_be_recovered(tmp_path):
    _, _, data = _replay(tmp_path, "s06", "--skip-qa-seeding")
    raw = json.loads(
        (tmp_path / data["scenarios"][0]["runs"][1]["raw_file"]).read_text()
    )
    assert raw["meta"]["git_commit"]
    fieldwork = [k for k in raw["kickoffs"] if k["phase"] == 2]
    assert [k["qa_approved"] for k in fieldwork] == [False, True]
    rejected = fieldwork[0]
    draft = rejected["outputs"]["execution_evaluation_task"]
    assert draft["findings"][0]["control_id"] == "S3-01"
    assert rejected["linter"]["ran"] is True
    planning = raw["kickoffs"][0]["linter"]["violations"]
    assert planning and all(v["rule_id"] and v["message"] for v in planning)
    generations = raw["generation_runs"]
    assert [g["phase"] for g in generations] == [1, 2, 3]
    assert all(g["prompt_fingerprint"] and "temperature" in g for g in generations)


def test_an_interruption_keeps_the_finished_scenarios(monkeypatch, tmp_path):
    run_scenario = eval_run.run_scenario

    def interrupted(scenario, *args, **kwargs):
        if scenario.id.startswith("s09"):
            raise KeyboardInterrupt
        return run_scenario(scenario, *args, **kwargs)

    monkeypatch.setattr(eval_run, "run_scenario", interrupted)
    with pytest.raises(KeyboardInterrupt):
        eval_run.main(["--replay", str(REPLAY), "--out", str(tmp_path)])
    md = next(tmp_path.glob("*.md")).read_text()
    assert "INCOMPLETE" in md
    assert "not run yet: s09-sox-change-and-logging, QA seeding" in md
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert [len(s["runs"]) for s in data["scenarios"]] == [2, 2]


def _summary(out: Path) -> dict:
    return json.loads(next(out.glob("*.json")).read_text())


def test_an_interrupted_scenario_keeps_its_finished_runs_and_calls(
    monkeypatch, tmp_path, capsys
):
    call = {
        "model_id": "gemini/m",
        "served_model": "m",
        "input_tokens": 10,
        "output_tokens": 1,
        "tokens_estimated": False,
    }
    monkeypatch.setattr(pipeline, "model_calls", lambda _crew: [call])
    kickoff = pipeline.ReplayCrew.kickoff
    started = []

    def interrupted(self, inputs):
        started.append(self.phase)
        if started.count(2) == 2:  # fieldwork of run 2, in the first scenario
            raise KeyboardInterrupt
        return kickoff(self, inputs)

    monkeypatch.setattr(pipeline.ReplayCrew, "kickoff", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _replay(tmp_path, "s01", "--skip-qa-seeding")
    data = _summary(tmp_path)
    assert data["aggregate"]["runs_completed"] == 1
    assert data["incomplete"] == [f"not run yet: {S01.id} (after run 1 of 2)"]
    assert data["usage"]["total"]["calls"] == len(started) == 5
    assert data["usage"]["crashed"] == 1  # the interrupted call may be billed
    out = capsys.readouterr().out
    assert f"{S01.id} run 1: COMPLETED." in out
    assert "Ended early by KeyboardInterrupt. Report: " in out


def test_an_interrupted_qa_seeding_keeps_the_reviews_so_far(monkeypatch, tmp_path):
    def reviewer(_decisions):
        answers = iter([True] * 3)

        def review(*_):
            if (approved := next(answers, None)) is None:
                raise KeyboardInterrupt
            return {"approved": approved, "calls": []}

        return review

    monkeypatch.setattr(eval_run, "replay_reviewer", reviewer)
    with pytest.raises(KeyboardInterrupt):
        _replay(tmp_path, "s06")
    data = _summary(tmp_path)
    assert data["incomplete"] == ["not run yet: QA seeding (after review 3 of 12)"]
    saved = json.loads(next(tmp_path.glob("*/qa_seeding.json")).read_text())
    assert len(saved["decisions"]) == 3


def test_an_error_in_mid_run_is_not_a_refusal(monkeypatch, tmp_path, capsys):
    score = eval_run.score_record

    def broken(record, *args):
        if record["run"] == 2:
            raise KeyError("area")
        return score(record, *args)

    monkeypatch.setattr(eval_run, "score_record", broken)
    with pytest.raises(KeyError):
        _replay(tmp_path, "s01", "--skip-qa-seeding")
    assert "refused" not in capsys.readouterr().err
    assert _summary(tmp_path)["aggregate"]["runs_total"] == 1


def _disk_full(monkeypatch, name: str, after: int) -> None:
    """Writes of files named ``name`` (a pattern) stop half-way, from number ``after`` + 1 on."""
    write_text = Path.write_text
    written = []

    def failing(self, data, *args, **kwargs):
        if re.match(name, self.name):
            written.append(self)
            if len(written) > after:
                write_text(self, data[:20], *args, **kwargs)
                raise OSError(28, "No space left on device")
        return write_text(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", failing)


def test_a_failed_write_keeps_the_good_run_json(monkeypatch, tmp_path, capsys):
    _disk_full(monkeypatch, r"run\.json", after=1)
    code, _, data = _replay(tmp_path, "s06", "--skip-qa-seeding")
    assert code == 3
    raw = tmp_path / data["scenarios"][0]["runs"][0]["raw_file"]
    assert json.loads(raw.read_text())["racm"]
    out = capsys.readouterr().out
    assert (
        f"Not finished: {data['scenarios'][0]['id']} run 1 files not written: " in out
    )
    assert "No space left on device" in out


@pytest.mark.parametrize("suffix", ["json", "md"])
def test_a_failed_write_keeps_the_last_good_summary(monkeypatch, tmp_path, suffix):
    _disk_full(monkeypatch, rf"\d{{4}}-.*replay\.{suffix}", after=1)
    with pytest.raises(OSError):
        _replay(tmp_path, "s01,s06", "--skip-qa-seeding")
    assert _summary(tmp_path)["aggregate"]["runs_total"] >= 1
    assert "## Reading this report" in next(tmp_path.glob("*.md")).read_text()


def test_missing_run_files_are_in_the_headline(monkeypatch, tmp_path, capsys):
    def broken(*_):
        raise ValueError("bad sheet")

    monkeypatch.setattr(eval_run, "write_run_files", broken)
    code, md, _ = _replay(tmp_path, "s06", "--skip-qa-seeding")
    assert code == 3
    line = "run 1 files not written: ValueError: bad sheet"
    assert line in md.split("## Aggregate")[0]
    assert line in capsys.readouterr().out


def _call(monkeypatch, usage: dict, *replies: str, error: dict | None = None) -> dict:
    """The record of a crew of two tasks, whose provider answers ``replies``."""
    from swarm.crews._compat import LLM, Agent, Crew, Task
    from swarm.schema import QA_PushbackSchema

    contents = iter(replies or ['{"approved": true}'] * 2)

    def post(url, **_):
        message = {"content": next(contents)}
        body = {
            "model": "served-model-2026-12",
            "choices": [{"message": message, "finish_reason": "stop"}],
            "usage": usage,
            "error": error,
        }
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
    agent = Agent(role="QA", llm=LLM(model="gemini/asked-model", temperature=0.0))
    tasks = [
        Task(name=name, agent=agent, output_pydantic=QA_PushbackSchema)
        for name in ("first_task", "qa_gate_task")
    ]
    log: list[dict] = []
    crew = pipeline.RecordingCrew(Crew(agents=[agent], tasks=tasks), 1, log)
    with contextlib.suppress(ValidationError, LLMResponseError):
        crew.kickoff({})
    return log[0]


def test_call_receipts_name_the_served_model_and_estimated_tokens(monkeypatch):
    usage = {"prompt_tokens": 900, "completion_tokens": 7}
    call = _call(monkeypatch, usage)["calls"][0]
    assert call["model_id"] == "gemini/asked-model"
    assert call["served_model"] == "served-model-2026-12"
    assert call["temperature"] == 0.0
    assert (call["input_tokens"], call["tokens_estimated"]) == (900, False)
    assert "cost_usd" not in call  # it comes from placeholder prices
    assert _call(monkeypatch, {})["calls"][0]["tokens_estimated"] is True


def test_a_crash_keeps_the_drafts_that_were_finished(monkeypatch):
    record = _call(monkeypatch, {}, '{"approved": true}', "Wrong: no MFA.")
    assert "Wrong: no MFA." in record["error"]
    assert record["outputs"] == {
        "first_task": {"approved": True, "rejection_reason": None}
    }
    assert len(record["calls"]) == 1


def test_output_tokens_include_thinking_counted_only_in_the_total(monkeypatch):
    usage = {"prompt_tokens": 900, "completion_tokens": 7, "total_tokens": 1500}
    call = _call(monkeypatch, usage)["calls"][0]
    assert (call["input_tokens"], call["output_tokens"]) == (900, 600)


# ── Before the first paid call ───────────────────────────────────────────────


@pytest.fixture
def real_run(monkeypatch, tmp_path):
    """Start a real run with these variables; stops before any model call."""
    for var in list(os.environ):
        if var.endswith(("_API_KEY", "_MODEL", "_BASE_URL")) or var in (
            "CI",
            "GITHUB_ACTIONS",
            "DEMO_MODE",
            "PROWLER_FINDINGS_PATH",
        ):
            monkeypatch.delenv(var)
    env_file = tmp_path / "empty.env"
    env_file.touch()

    class Started(Exception):
        pass

    def evaluate(*_, **__):
        raise Started

    monkeypatch.setattr(eval_run, "evaluate", evaluate)

    def start(**env: str) -> int | None:
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        try:
            return eval_run.main(["--env-file", str(env_file), "--out", str(tmp_path)])
        except Started:
            return None

    return start


def test_qa_model_without_a_provider_is_refused(real_run, capsys):
    assert real_run(GEMINI_API_KEY="x", QA_LLM_MODEL="claude-sonnet-5-6") == 2
    assert "QA_LLM_MODEL must be written as provider/model" in capsys.readouterr().err


def test_two_drafting_providers_are_refused(real_run, capsys):
    assert real_run(GEMINI_API_KEY="x", GROQ_API_KEY="y") == 2
    err = capsys.readouterr().err
    assert "gemini (GEMINI_API_KEY), groq (GROQ_API_KEY)" in err
    assert "LLM_PROVIDER" in err and "No LLM provider is configured" not in err


def test_models_behind_a_localhost_server_start_without_keys(real_run, capsys):
    bridge = "http://127.0.0.1:8791"
    setup = {
        "OLLAMA_MODEL": "claude-opus-5-6",
        "OLLAMA_BASE_URL": bridge,
        "QA_LLM_MODEL": "anthropic/claude-sonnet-5-6",
        "QA_LLM_BASE_URL": bridge,
    }
    assert real_run(**setup) is None
    assert "(chosen by OLLAMA_MODEL)" in capsys.readouterr().out
    # A key left over from another setup is refused until the drafter is named.
    assert real_run(GEMINI_API_KEY="x") == 2
    assert real_run(LLM_PROVIDER="ollama") is None


def test_only_provider_is_shown_by_its_variable(real_run, capsys):
    assert real_run(GEMINI_API_KEY="x") is None
    out = capsys.readouterr().out
    assert "Drafter: gemini/gemini-3.8-flash (chosen by GEMINI_API_KEY)." in out
    assert "NOT used" not in out


def test_prowler_findings_are_refused(real_run, capsys):
    assert real_run(GEMINI_API_KEY="x", PROWLER_FINDINGS_PATH="/client.json") == 2
    assert "PROWLER_FINDINGS_PATH is set" in capsys.readouterr().err


def test_models_are_shown_before_the_first_call(real_run, capsys):
    started = real_run(
        LLM_PROVIDER="ollama",
        OLLAMA_MODEL="gemini-3.8-flash",
        OLLAMA_BASE_URL="http://user:hidden@bridge.local:9000/secret-path?k=v",  # pragma: allowlist secret
        GEMINI_API_KEY="x",
        QA_LLM_MODEL="openai/claude-sonnet-5-6",
        QA_LLM_BASE_URL="http://127.0.0.1:8000/v1",
    )
    assert started is None
    out = capsys.readouterr().out
    assert "Drafter: ollama/gemini-3.8-flash (chosen by LLM_PROVIDER)." in out
    assert "NOT used as the drafter: GEMINI_API_KEY" in out
    # The family is the model's, whatever API the bridge offers it through.
    assert "drafter google, reviewer anthropic (different)" in out
    assert "drafter at bridge.local, reviewer at 127.0.0.1" in out
    assert "hidden" not in out and "secret-path" not in out and "9000" not in out


@pytest.mark.parametrize(
    "drafter,reviewer,same",
    [
        ("gemini-3.8-flash", "", True),
        ("qwen2.5", "ollama/qwen3", True),
        ("house-model", "openai/gpt-4o", None),
        ("house-model", "", True),
    ],
)
def test_same_model_family(monkeypatch, drafter, reviewer, same):
    monkeypatch.setenv("OLLAMA_MODEL", drafter)
    monkeypatch.setenv("QA_LLM_MODEL", reviewer)
    assert eval_run.describe_models()["same_family"] is same


def test_usage_labels_estimates_and_crashes_and_uses_only_given_prices():
    from evals.report import _usage_lines

    call = {
        "model_id": "gemini/m",
        "served_model": "m-001",
        "input_tokens": 1_000_000,
        "output_tokens": 500_000,
        "tokens_estimated": True,
    }
    # The crashed kickoff had made one call before it failed.
    kickoffs = [{"phase": 1, "calls": [call], "error": "HTTP 401"}]
    text = "\n".join(_usage_lines(eval_run._usage(kickoffs, (None, None), "real")))
    assert "| gemini/m | m-001 | 1 | 1,000,000 | 500,000 | 1 |" in text
    assert "no full token count for 1 of 1 calls" in text
    assert "the failed call of 1 crashed" in text
    assert "Cost not estimated" in text and "$" not in text
    text = "\n".join(_usage_lines(eval_run._usage(kickoffs, (1.0, 2.0), "real")))
    assert "$2.00" in text


# ── What the drafter is told ─────────────────────────────────────────────────


def test_the_minimum_quote_length_is_told_to_the_drafter():
    from swarm.audit_flow import _EVIDENCE_REJECTION
    from swarm.crews.fieldwork_crew import FieldworkCrew
    from swarm.evidence import _MIN_QUOTE_LENGTH

    task = FieldworkCrew("eval").tasks_config["execution_evaluation_task"]
    told = f"at least {_MIN_QUOTE_LENGTH} characters"
    assert told in task["description"]
    assert told in _EVIDENCE_REJECTION
