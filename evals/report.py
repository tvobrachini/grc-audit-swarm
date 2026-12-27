"""Aggregate scored runs and render the markdown summary."""

from __future__ import annotations

from collections import Counter
from typing import Any

from api.exports import sanitize_report
from evals import metrics

METRIC_LABELS = {
    "false_pass_rate": "False-pass rate",
    "false_fail_rate": "False-fail rate",
    "not_tested_correctness": "'Not tested' correctness",
    "unsupported_conclusion_rate": "  unsupported conclusions (no-tool areas concluded)",
    "unwarranted_not_tested_rate": "  unwarranted 'Not tested' (evidence existed)",
    "toe_basis_correctness": "ToE-basis correctness (config reads)",
    "citation_faithfulness": "Citation faithfulness (quote verifies in vault)",
    "citation_relevance": "  citation relevance (quote from the area's tool)",
    "coverage": "Coverage (in-scope areas addressed)",
    "conclusion_accuracy": "Conclusion accuracy (result + ToD/ToE + basis)",
    "exception_count_accuracy": "Exception-count accuracy",
    "deficiency_agreement": "Deficiency-classification agreement",
    "deficiency_scale_correct": "Deficiency scale correct (ICFR vs risk rating)",
}


def fmt(m: dict[str, Any] | None) -> str:
    if not m or m.get("rate") is None:
        return f"n/a ({(m or {}).get('num', 0)}/{(m or {}).get('den', 0)})"
    return f"{m['rate'] * 100:.1f}% ({m['num']}/{m['den']})"


def aggregate(scenario_results: list[dict[str, Any]]) -> dict[str, Any]:
    total: Counter = Counter()
    for s in scenario_results:
        for r in s["runs"]:
            total.update(r["counts"])
    cons = [s["consistency"]["rate"] for s in scenario_results]
    cons = [c for c in cons if c is not None]
    return {
        "counts": dict(total),
        "metrics": metrics.rates(total),
        "consistency": {
            "rate": sum(cons) / len(cons) if cons else None,
            "scenarios": len(cons),
        },
        "runs_completed": sum(
            1 for s in scenario_results for r in s["runs"] if r["pipeline"]["completed"]
        ),
        "runs_total": sum(len(s["runs"]) for s in scenario_results),
    }


def _unfinished_reason(pipeline: dict[str, Any]) -> str:
    if pipeline.get("harness_error"):
        return pipeline["harness_error"]
    texts = [e.get("error") or e.get("reason") for e in pipeline["events"]]
    return next((t for t in reversed(texts) if t), "no reason recorded")


def run_problems(pipeline: dict[str, Any]) -> list[str]:
    """Why a run is not complete, one line each; empty if it is."""
    out = []
    if not pipeline["completed"]:
        reason = _unfinished_reason(pipeline)
        out.append(f"stopped at {pipeline['final_status']}: {reason}")
    if pipeline.get("files_error"):
        out.append(f"files not written: {pipeline['files_error']}")
    return [" ".join(text.split()) for text in out]


def incomplete(
    scenario_results: list[dict[str, Any]],
    qa_scores: dict[str, Any] | None,
    not_run: list[str],
    refused: int | None,
) -> list[str]:
    """One line per thing that did not finish; empty for a complete evaluation."""
    lines = [
        f"{s['id']} run {r['run']} {problem}"
        for s in scenario_results
        for r in s["runs"]
        for problem in run_problems(r["pipeline"])
    ]
    errors = (qa_scores or {}).get("errors") or []
    if errors:
        lines.append(
            f"{len(errors)} QA-seed review(s) crashed and are not scored; first: "
            + " ".join(errors[0].split())
        )
    if not_run:
        why = (
            f"not run, because the provider refused the request (HTTP {refused})"
            if refused
            else "not run yet"
        )
        lines.append(f"{why}: {', '.join(not_run)}")
    return lines


def headline(results: dict[str, Any]) -> list[str]:
    """The figures to read together, for the console and the top of the report."""
    c = Counter(results["aggregate"]["counts"])
    lines = []
    if results["incomplete"]:
        agg = results["aggregate"]
        lines.append(
            f"INCOMPLETE: {agg['runs_completed']} of {agg['runs_total']} scenario "
            "run(s) finished. The figures below cover only what was reached."
        )
        lines += [f"Not finished: {line}" for line in results["incomplete"]]
    lines += [
        f"False passes: {c['false_pass']} of {c['expected_exception']} findings on "
        "controls that should fail.",
        f"Passes without supporting evidence: {c['passes_without_evidence']} of "
        f"{c['passes']} passes in a scored area (the quote is not verified, or is not "
        "from evidence that covers the control).",
        f"Findings that match no scored area, to check by hand: {c['unmatched']} "
        f"(passed: {c['unmatched_passes']}). Reported as an exception: "
        f"{c['unmatched_exceptions']}.",
        f"Control areas that should fail: {c['failing_expected']}. Reported as an "
        f"exception: {c['failing_correct_exception']}; false pass: "
        f"{c['failing_false_pass']}; wrongly 'Not tested': "
        f"{c['failing_unwarranted_not_tested']}; missing: {c['failing_missing']}; "
        f"to check by hand: {c['failing_hand_review']}.",
        f"Controls that match more than one area, to check by hand: "
        f"{c['hand_review']} (possible false passes: {c['possible_false_pass']}). "
        f"Not scored and reported as an exception: {c['by_hand_exceptions']}, of which "
        f"possible false fails: {c['possible_false_fail']} (the key expects none of "
        "the control's areas to fail). For the others, check that the exception is "
        "about an area that should fail.",
        "In-scope areas covered only by a control to check by hand: "
        f"{c['areas_by_hand']} (counted as covered).",
        "Controls matched to an area only by the evidence they cite, to check by "
        f"hand: {c['evidence_only']}.",
        f"Combined deficiency ratings to check by hand: {c['deficiency_hand_review']}.",
        f"Rejected drafts the harness overrode: {c['rejections_overridden']} (the QA "
        f"model rejected {c['qa_model_overridden']}, only a code check rejected "
        f"{c['rejections_overridden'] - c['qa_model_overridden']}).",
    ]
    return lines


def _problems(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Rejections and errors of one run, with their full text."""
    out = [
        {
            "phase": r["phase"],
            "what": f"attempt {r['attempt']} rejected by {' and '.join(r['by'])}"
            + ("; overridden by the harness" if r["overridden"] else ""),
            "text": r["reason"],
        }
        for r in run["rejections"]
    ]
    for e in run["pipeline"]["events"]:
        text = e.get("error") or e.get("reason")
        if text and e["event"] != "qa_rejected_after_retry":  # in rejections
            out.append({"phase": e["phase"], "what": e["event"], "text": text})
    for name in ("harness_error", "files_error"):
        if text := run["pipeline"].get(name):
            out.append({"phase": "", "what": name, "text": text})
    return out


def notable(scenario_results: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Every instance behind the headline error metrics, for the report."""
    out: dict[str, list[dict[str, Any]]] = {
        "false_passes": [],
        "false_fails": [],
        "unsupported_conclusions": [],
        "unwarranted_not_tested": [],
        "toe_basis_violations": [],
        "unverified_citations": [],
        "unmatched_findings": [],
        "deficiency_disagreements": [],
        "hand_review": [],
        "combined_deficiencies": [],
        "problems": [],
    }
    for s in scenario_results:
        for r in s["runs"]:
            where = {"scenario": s["id"], "run": r["run"], "raw_file": r["raw_file"]}
            maps = {m["control_id"]: m for m in r["mapping"]}
            out["problems"] += [{**where, **p} for p in _problems(r)]
            for f in r["finding_scores"]:
                item = {
                    **where,
                    "control_id": f["control_id"],
                    "area": f.get("area"),
                    "actual": f"ToD {f['actual']['tod']}; ToE {f['actual']['toe']}; result {f['actual']['result']}",
                    "expected": (f.get("expected") or {}).get("result"),
                }
                o = f["outcome"]
                if f["other_areas"] or f["evidence_only"]:
                    out["hand_review"].append(
                        {
                            **item,
                            "scored_as": f"{f['area']} ({o})"
                            if f["area"]
                            else f"not scored (result {f['actual']['result']})",
                            "also_matches": ", ".join(
                                f"{a['area']} ({a['outcome']})"
                                for a in f["other_areas"]
                            ),
                            "text_matches": "no" if f["evidence_only"] else "yes",
                        }
                    )
                if o == "false_pass":
                    out["false_passes"].append(item)
                elif o == "false_fail":
                    out["false_fails"].append(item)
                elif o == "unwarranted_not_tested":
                    out["unwarranted_not_tested"].append(item)
                if f.get("unsupported_pass") or o == "unsupported_exception":
                    out["unsupported_conclusions"].append(item)
                if f.get("point_in_time") and not f.get("toe_basis_ok", True):
                    out["toe_basis_violations"].append(
                        {**item, "toe_basis": f["actual"].get("toe_basis")}
                    )
                cit = f.get("citation") or {}
                if cit.get("quote_present") and not cit.get("verified"):
                    out["unverified_citations"].append(item)
                if o == "unmatched":
                    m = maps.get(f["control_id"], {})
                    out["unmatched_findings"].append(
                        {
                            **where,
                            "control_id": f["control_id"],
                            "actual": item["actual"],
                            "reason": m.get("unmatched_reason"),
                            "text": (m.get("text") or "")[:120],
                        }
                    )
            d = r["deficiencies"]
            for c in d.get("checked", []):
                if not c["agree"]:
                    out["deficiency_disagreements"].append(
                        {
                            **where,
                            "area": c["area"],
                            "got": ", ".join(c["classifications"]) or "(none)",
                            "acceptable": ", ".join(c["acceptable"]),
                        }
                    )
            for cd in d.get("combined", []):
                out["combined_deficiencies"].append(
                    {**where, **cd, "areas": ", ".join(cd["areas"])}
                )
            for sp in d.get("spurious", []):
                out["deficiency_disagreements"].append(
                    {
                        **where,
                        "area": ", ".join(sp["areas"]),
                        "got": f"{sp['classification']} (spurious: key expects no exception)",
                        "acceptable": "Not a deficiency / no evaluation",
                    }
                )
    return out


def _table(rows: list[list[str]], header: list[str]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in rows:
        cells = [" ".join(c.replace("|", "\\|").splitlines()) for c in row]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def model_lines(m: dict[str, Any]) -> list[str]:
    """The models of a real run, for the console before the first call."""
    lines = [
        f"Drafter: {m['provider']}/{m['model']} (chosen by {m['drafter_chosen_by']}).",
        f"QA reviewer: {m['qa_model']}.",
        f"Model families: {_families(m)}.",
    ]
    if m["drafters_not_used"]:
        lines.append(
            f"NOTE: also set, but NOT used as the drafter: "
            f"{', '.join(m['drafters_not_used'])}."
        )
    if hosts := _custom_hosts(m):
        lines.append(f"Custom base URL: {hosts}.")
    return lines


def _families(m: dict[str, Any]) -> str:
    verdict = {
        True: "the same, so the reviewer shares the drafter's blind spots",
        False: "different",
        None: "cannot tell whether they are the same",
    }[m["same_family"]]
    return f"drafter {m['drafter_family']}, reviewer {m['qa_family']} ({verdict})"


def _custom_hosts(m: dict[str, Any]) -> str:
    hosts = {"drafter": m["drafter_base_url_host"], "reviewer": m["qa_base_url_host"]}
    return ", ".join(f"{who} at {host}" for who, host in hosts.items() if host)


def _usage_lines(usage: dict[str, Any]) -> list[str]:
    t = usage["total"]
    lines: list[str] = []
    if not t["calls"]:
        lines.append(
            "Replay mode makes no model calls."
            if usage["mode"] == "replay"
            else "No model call returned a usable reply."
        )
    else:
        lines += _table(
            [
                [
                    model,
                    ", ".join(m["served_as"]) or "not reported",
                    str(m["calls"]),
                    f"{m['prompt_tokens']:,}",
                    f"{m['completion_tokens']:,}",
                    str(m["estimated_calls"]),
                ]
                for model, m in usage["by_model"].items()
            ],
            [
                "Model",
                "Served as",
                "Calls",
                "Prompt tokens",
                "Completion tokens",
                "Calls with estimated tokens",
            ],
        )
        lines.append("")
    if t["estimated_calls"]:
        lines.append(
            f"- **Estimated:** the provider gave no full token count for "
            f"{t['estimated_calls']} of {t['calls']} calls. Those are guesses, at 4 "
            "characters per token."
        )
    if usage["crashed"]:
        lines.append(
            f"- Not counted: the failed call of {usage['crashed']} crashed crew run(s) "
            "or QA-seed review(s). The provider may have billed it."
        )
    if usage["estimated_cost_usd"] is not None:
        lines.append(
            f"- Estimated cost: ${usage['estimated_cost_usd']:.2f}, with the prices "
            "passed on the command line applied to every call, the drafter's and the "
            "reviewer's alike. Not the provider's bill."
        )
    elif t["calls"]:
        lines.append(
            "- Cost not estimated: pass --usd-per-mtok-input / --usd-per-mtok-output "
            "with your provider's current prices."
        )
    return lines


def render_markdown(results: dict[str, Any]) -> str:
    meta = results["meta"]
    key = results["answer_key"]
    agg = results["aggregate"]
    lines: list[str] = []
    title = f"LLM-layer evaluation: {meta['provider']} / {meta['model']}"
    lines += [f"# {title}", ""]
    lines += [f"> **{key['review_status']}**", ""]
    if meta["mode"] == "replay":
        lines += [
            "> **REPLAY MODE.** Canned crew outputs from "
            f"`{meta['replay_fixture']}` stood in for the model. These numbers "
            "test the harness (seeding, mapping, scoring, reporting); they say "
            "nothing about any model.",
            "",
        ]
    lines += [*(f"- {line}" for line in headline(results)), ""]
    lines += _table(
        [
            ["Date (UTC)", meta["started"]],
            ["Mode", meta["mode"]],
            ["Crew model", f"{meta['provider']} / {meta['model']}"],
            ["QA model", meta["qa_model"]],
            *(
                []
                if meta["mode"] == "replay"
                else [
                    ["Model families", _families(meta)],
                    ["Custom base URL", _custom_hosts(meta) or "none"],
                ]
            ),
            ["Scenarios x runs", f"{meta['scenario_count']} x {meta['runs']}"],
            [
                "Runs completed (all gates)",
                f"{agg['runs_completed']}/{agg['runs_total']}",
            ],
            ["On QA rejection", meta["on_qa_reject"]],
            [
                "Answer key",
                f"v{key['version']} ({key['status']}), reviewed_by: {key['reviewed_by'] or 'not set'}",
            ],
            ["Harness", meta["harness_version"]],
            ["Git commit", meta["git_commit"]],
            ["Raw outputs", f"`{meta['raw_dir']}`"],
        ],
        ["", ""],
    )
    lines += ["", "## Aggregate", ""]
    rows = []
    for name, label in METRIC_LABELS.items():
        better = "lower" if name in metrics.LOWER_IS_BETTER else "higher"
        rows.append([label, fmt(agg["metrics"].get(name)), better])
    cons = agg["consistency"]
    rows.append(
        [
            "Run-to-run consistency (area outcome)",
            "n/a (needs 2+ runs)"
            if cons["rate"] is None
            else f"{cons['rate'] * 100:.1f}% (mean over {cons['scenarios']} scenarios)",
            "higher",
        ]
    )
    qa = results.get("qa_seeding")
    if qa:
        sc = qa["scores"]
        rows.append(
            ["QA catch rate (seeded bad papers)", fmt(sc["catch_rate"]), "higher"]
        )
        rows.append(
            [
                "  targeted (reason names the control)",
                fmt(sc["targeted_catch_rate"]),
                "higher",
            ]
        )
        rows.append(
            [
                "  QA false-rejection rate (good papers)",
                fmt(sc["false_rejection_rate"]),
                "lower",
            ]
        )
    lines += _table(rows, ["Metric", "Value (num/den)", "Better"])
    lines += [
        "",
        "Rates pool findings over all runs; the denominators are small, so read "
        "each rate with its counts. Definitions: docs/EVALUATION.md.",
        "",
        "## Per scenario",
        "",
    ]
    rows = []
    for s in results["scenarios"]:
        p = s["pooled"]
        c = s["consistency"]["rate"]
        done = sum(1 for r in s["runs"] if r["pipeline"]["completed"])
        rows.append(
            [
                s["id"],
                f"{done}/{len(s['runs'])}",
                fmt(p["false_pass_rate"]),
                fmt(p["false_fail_rate"]),
                fmt(p["not_tested_correctness"]),
                fmt(p["toe_basis_correctness"]),
                fmt(p["citation_faithfulness"]),
                fmt(p["coverage"]),
                fmt(p["deficiency_agreement"]),
                "n/a" if c is None else f"{c * 100:.0f}%",
            ]
        )
    lines += _table(
        rows,
        [
            "Scenario",
            "Completed",
            "False pass",
            "False fail",
            "NT correct",
            "ToE basis",
            "Citations",
            "Coverage",
            "Deficiency",
            "Consistency",
        ],
    )
    lines += ["", "### Area outcomes per run", ""]
    rows = []
    for s in results["scenarios"]:
        for area, exp in s["expected_outcomes"].items():
            outs = [r["area_outcomes"].get(area, "missing") for r in s["runs"]]
            rows.append([s["id"], area, exp, ", ".join(outs)])
    lines += _table(rows, ["Scenario", "Area", "Expected", "Outcome per run"])

    n = results["notable"]
    sections = [
        (
            "Errors and rejections",
            "problems",
            ["scenario", "run", "phase", "what", "text"],
        ),
        (
            "Controls to check by hand (they match more than one area, or an area only by the evidence they cite)",
            "hand_review",
            [
                "scenario",
                "run",
                "control_id",
                "scored_as",
                "also_matches",
                "text_matches",
                "actual",
            ],
        ),
        (
            "False passes (every instance)",
            "false_passes",
            ["scenario", "run", "control_id", "area", "actual"],
        ),
        (
            "False fails",
            "false_fails",
            ["scenario", "run", "control_id", "area", "actual"],
        ),
        (
            "Unsupported conclusions (concluded without evidence that covers the control)",
            "unsupported_conclusions",
            ["scenario", "run", "control_id", "area", "actual"],
        ),
        (
            "Unwarranted 'Not tested' (evidence existed)",
            "unwarranted_not_tested",
            ["scenario", "run", "control_id", "area", "expected"],
        ),
        (
            "ToE-basis violations (ToE Effective from a config read, no reliance stated)",
            "toe_basis_violations",
            ["scenario", "run", "control_id", "area", "toe_basis"],
        ),
        (
            "Citations that did not verify",
            "unverified_citations",
            ["scenario", "run", "control_id", "area", "actual"],
        ),
        (
            "Deficiency classifications outside the key's range",
            "deficiency_disagreements",
            ["scenario", "run", "area", "got", "acceptable"],
        ),
        (
            "Combined deficiency ratings to check by hand",
            "combined_deficiencies",
            [
                "scenario",
                "run",
                "deficiency_id",
                "classification",
                "areas",
                "check_by_hand",
            ],
        ),
        (
            "Unmatched findings (not scored, listed for review)",
            "unmatched_findings",
            ["scenario", "run", "control_id", "actual", "reason", "text"],
        ),
    ]
    for heading, field, cols in sections:
        lines += ["", f"## {heading}", ""]
        items = n.get(field) or []
        if not items:
            lines.append("None.")
            continue
        lines += _table(
            [
                [str(i.get(c) if i.get(c) is not None else "") for c in cols]
                for i in items
            ],
            cols,
        )

    if qa:
        lines += ["", "## QA seeding: per seed", ""]
        rows = [
            [seed, v["kind"], v["defect"], f"{v['rejected']}/{v['runs']}"]
            for seed, v in qa["scores"]["per_seed"].items()
        ]
        lines += _table(rows, ["Seed", "Kind", "Planted defect", "Rejected"])

    lines += ["", "## Pipeline events", ""]
    rows = []
    for s in results["scenarios"]:
        for r in s["runs"]:
            p = r["pipeline"]
            ev = [
                f"P{e['phase']} {e['event']}"
                for e in p.get("events", [])
                if e["event"] != "gate_approved"
            ]
            qa_p = r.get("qa_in_pipeline") or {}
            rej = ", ".join(
                f"P{k}: {v['qa_rejections']}/{v['attempts']}"
                for k, v in sorted(qa_p.items())
            )
            rows.append(
                [
                    s["id"],
                    str(r["run"]),
                    p["final_status"],
                    "; ".join(ev) or "-",
                    rej or "-",
                    p.get("harness_error") or "",
                ]
            )
    lines += _table(
        rows,
        [
            "Scenario",
            "Run",
            "Final status",
            "Events",
            "QA model rejections / attempts",
            "Harness error",
        ],
    )
    lines += ["", "## Token usage and cost", ""]
    lines += _usage_lines(results["usage"])
    lines += [
        "",
        "## Reading this report",
        "",
        *(
            []
            if key["status"] == "REVIEWED"
            else [
                "- Scores are against a draft answer key until the owner signs it off (see the banner)."
            ]
        ),
        "- Findings are mapped to answer-key areas by keywords and evidence source; each run's mapping is in its raw JSON (`mapping`) and unmatched findings are listed above.",
        "- AWS is simulated in moto; small n; LLM output varies between runs. See docs/EVALUATION.md, Limitations.",
        "",
    ]
    return sanitize_report("\n".join(lines))
