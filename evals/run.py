"""Evaluate the LLM layer: run scenarios through the real pipeline and score them.

Real run (makes paid model calls; never in CI):

    uv run python -m evals.run --runs 3 --scenarios all --out evals/results/

Offline replay of canned crew outputs (tests the harness, not a model):

    uv run python -m evals.run --replay evals/fixtures/replay --out /tmp/eval-replay

See docs/EVALUATION.md.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess  # nosec B404
import sys
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import evals
from evals import metrics
from evals.answer_key import (
    DEFAULT_ANSWER_KEY,
    AnswerKey,
    Scenario,
    load_answer_key,
    select_scenarios,
)
from evals.files import write_json, write_run_files, write_text
from evals.pipeline import RealCrews, ReplayCrews, run_scenario, score_record, sum_usage
from evals.qa_seeding import (
    SEEDS,
    real_reviewer,
    replay_reviewer,
    run_qa_seeding,
    score_qa,
)
from evals.report import (
    aggregate,
    headline,
    incomplete,
    model_lines,
    notable,
    render_markdown,
    run_problems,
)

logger = logging.getLogger("evals")

EXIT_REFUSED = 2
EXIT_INCOMPLETE = 3

_TRUTHY = {"1", "true", "yes", "on"}
_CI_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL")

NO_PROVIDER_MESSAGE = (
    "No LLM provider is configured, so the evaluation cannot run.\n"
    "This harness makes real (paid) model calls through the app's LLM factory. "
    "Set one of OLLAMA_MODEL, NVIDIA_API_KEY, OPENROUTER_API_KEY, GEMINI_API_KEY, "
    "OPENAI_API_KEY or GROQ_API_KEY (optionally QA_LLM_MODEL for a separate QA model), in the "
    "environment or in .env, and run again.\n"
    "To exercise the harness offline instead: "
    "uv run python -m evals.run --replay evals/fixtures/replay --out <dir>"
)


def _refuse(message: str) -> int:
    print(f"evals.run: refused. {message}", file=sys.stderr)
    return EXIT_REFUSED


def in_ci() -> bool:
    """True when a CI system is detected (its marker variable is set)."""
    if os.environ.get("JENKINS_URL", "").strip():
        return True
    return any(os.environ.get(v, "").strip().lower() in _TRUTHY for v in _CI_VARS)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-").lower() or "unknown"


def _family(model: str) -> str:
    """Family of the model itself. The provider prefix only says through which
    API it is called: a local bridge can serve any model."""
    from swarm.model_routing import detect_model_family

    return detect_model_family(model.partition("/")[2]).value


def _custom_host(variable: str) -> str | None:
    """Host of a base URL set in ``variable``; never its path, user or query."""
    url = os.environ.get(variable, "").strip()
    if not url:
        return None
    try:
        return urlsplit(url).hostname or "(unreadable)"
    except ValueError:
        return "(unreadable)"


def describe_models() -> dict[str, Any]:
    """What the app's LLM factory would use now. Calls no model."""
    from swarm.llm_factory import (
        configured_providers,
        describe_crew_llm,
        describe_qa_llm,
        qa_llm_configured,
    )

    crew = describe_crew_llm()
    drafter = f"{crew['provider']}/{crew['model']}"
    separate = qa_llm_configured()
    reviewer = describe_qa_llm()["model"] if separate else drafter
    families = _family(drafter), _family(reviewer)
    base_url = {"ollama": "OLLAMA_BASE_URL", "nvidia_nim": "NVIDIA_BASE_URL"}
    drafter_host = _custom_host(base_url.get(crew["provider"], ""))
    others = configured_providers()
    chosen_by = others.pop(crew["provider"])
    if os.environ.get("LLM_PROVIDER", "").strip():
        chosen_by = "LLM_PROVIDER"
    return {
        "provider": crew["provider"],
        "model": crew["model"],
        "qa_model": reviewer if separate else f"same as crew ({drafter})",
        "drafter_family": families[0],
        "qa_family": families[1],
        "same_family": (
            None
            if "other" in families and drafter != reviewer
            else families[0] == families[1]
        ),
        "drafter_base_url_host": drafter_host,
        "qa_base_url_host": (
            _custom_host("QA_LLM_BASE_URL") if separate else drafter_host
        ),
        "drafter_chosen_by": chosen_by,
        "drafters_not_used": list(others.values()),
    }


def check_real_run_allowed(env_file: str | None) -> str | None:
    """None if a real run may start, else the reason it may not."""
    if in_ci():
        return (
            "A CI environment was detected. The LLM evaluation makes paid model "
            "calls and must never run in CI; use --replay for offline checks."
        )
    if env_file is not None and not Path(env_file).is_file():
        return f"--env-file is not an existing file: {env_file!r}"
    env_path = Path(env_file or ".env")
    if env_path.is_file():
        from dotenv import load_dotenv

        load_dotenv(env_path, override=False)
    if os.environ.get("DEMO_MODE", "0").strip().lower() in _TRUTHY:
        return (
            "DEMO_MODE is on. Demo crews return fixed artifacts, so there is "
            "nothing to evaluate; unset DEMO_MODE."
        )
    if os.environ.get("PROWLER_FINDINGS_PATH", "").strip():
        return (
            "PROWLER_FINDINGS_PATH is set. The evaluation runs on simulated "
            "accounts, but the Fieldwork crew would read that file and send its "
            "findings to the model; unset PROWLER_FINDINGS_PATH."
        )
    from swarm.llm_factory import (
        LLMConfigurationError,
        configured_providers,
        get_crew_llm,
        get_qa_llm,
    )

    try:
        get_crew_llm()
    except LLMConfigurationError as exc:
        if configured_providers() or os.environ.get("LLM_PROVIDER", "").strip():
            return f"The drafting model cannot be used: {exc}"
        return NO_PROVIDER_MESSAGE
    except Exception as exc:  # e.g. the provider's client package is missing
        return (
            "The configured LLM provider failed to initialise: "
            f"{type(exc).__name__}: {exc}"
        )
    try:
        get_qa_llm()
    except Exception as exc:
        return f"The QA reviewer model cannot be used: {exc}"
    return None


def load_replay(
    fixture_dir: Path,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Scenario id -> canned runs, and the QA-seed decisions."""
    if not fixture_dir.is_dir():
        raise FileNotFoundError(f"replay fixture directory not found: {fixture_dir}")
    runs: dict[str, list[dict[str, Any]]] = {}
    qa: dict[str, Any] = {}
    for path in sorted(fixture_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if path.name == "qa_seeds.json":
            qa = data.get("decisions", {})
            continue
        runs[data["scenario"]] = list(data["runs"])
    return runs, qa


def _output_paths(
    out: Path, provider: str, model: str, started: datetime
) -> tuple[Path, Path, Path]:
    stem = f"{started:%Y-%m-%d}-{_slug(provider)}-{_slug(model)}"
    if (out / f"{stem}.md").exists() or (out / stem).exists():
        stem = f"{stem}-{started:%H%M%S}"
    return out / f"{stem}.md", out / f"{stem}.json", out / stem


def git_commit() -> str:
    """The commit the harness runs from, marked when tracked files differ."""

    def git(*args: str) -> str:
        return subprocess.run(  # nosec B603 B607
            ["git", "-C", str(Path(__file__).parent), *args],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    try:
        changed = git("status", "--porcelain", "--untracked-files=no")
        return git("rev-parse", "HEAD") + (
            " plus uncommitted changes" if changed else ""
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _scenario_result(
    scenario: Scenario, run_results: list[dict[str, Any]]
) -> dict[str, Any]:
    pooled: Counter = Counter()
    for r in run_results:
        pooled.update(r["counts"])
    return {
        "id": scenario.id,
        "title": scenario.title,
        "expected_outcomes": {
            a: str(e.expected_result.value) for a, e in scenario.areas.items()
        },
        "runs": run_results,
        "pooled": metrics.rates(pooled),
        "consistency": metrics.consistency(
            [r["finding_scores"] for r in run_results], scenario
        ),
    }


def _try_write(record: dict[str, Any], write: Callable[..., None], *args: Any) -> None:
    """Write files of a run. A failure is reported and does not lose the run."""
    try:
        write(*args)
    except Exception as exc:
        logger.exception("Files of %s run %d", record["scenario"], record["run"])
        record["pipeline"]["files_error"] = f"{type(exc).__name__}: {exc}"


def evaluate(
    key: AnswerKey,
    scenarios: list[Scenario],
    *,
    runs: int,
    out: Path,
    replay: Path | None = None,
    on_qa_reject: str = "override",
    qa_seeding: bool = True,
    prices: tuple[float | None, float | None] = (None, None),
) -> dict[str, Any]:
    """Run, score and write the report. Returns the results dict.

    A run's files and the report are written as soon as the run ends, so an
    interruption keeps every run that finished.
    """
    started = datetime.now(UTC)
    replay_runs: dict[str, list[dict[str, Any]]] = {}
    qa_decisions: dict[str, Any] = {}
    if replay is not None:
        replay_runs, qa_decisions = load_replay(replay)
        models: dict[str, Any] = {
            "provider": "replay",
            "model": _slug(replay.name),
            "qa_model": "replay (canned decisions)",
        }
    else:
        models = describe_models()
    planned = {
        s.id: runs if replay is None else len(replay_runs[s.id]) for s in scenarios
    }
    qa_runs = 0 if not qa_seeding else runs if replay is None else 1

    out.mkdir(parents=True, exist_ok=True)
    md_path, json_path, raw_dir = _output_paths(
        out, models["provider"], models["model"], started
    )
    raw_dir.mkdir(parents=True, exist_ok=True)

    meta = {
        "harness_version": evals.HARNESS_VERSION,
        "git_commit": git_commit(),
        "mode": "replay" if replay is not None else "real",
        "replay_fixture": str(replay) if replay is not None else None,
        **models,
        "runs": runs if replay is None else "per fixture",
        "scenario_count": len(scenarios),
        "scenarios": [s.id for s in scenarios],
        "on_qa_reject": on_qa_reject,
        "started": started.strftime("%Y-%m-%d %H:%M"),
        "raw_dir": str(raw_dir.relative_to(out)),
    }
    done: dict[str, list[dict[str, Any]]] = {s.id: [] for s in scenarios}
    kickoffs: list[dict[str, Any]] = []  # of every run, also one that was interrupted
    seeds: list[dict[str, Any]] = []

    def refused() -> int | None:
        return next((e["refused"] for e in [*kickoffs, *seeds] if "refused" in e), None)

    def not_run() -> list[str]:
        left = [
            f"{i} (after run {len(done[i])} of {n})" if done[i] else i
            for i, n in planned.items()
            if len(done[i]) < n
        ]
        reviews = qa_runs * len(SEEDS)
        if len(seeds) < reviews:
            after = f" (after review {len(seeds)} of {reviews})" if seeds else ""
            left.append(f"QA seeding{after}")
        return left

    def save() -> dict[str, Any]:
        """Write the summary of what has finished so far."""
        scenario_results = [
            _scenario_result(s, done[s.id]) for s in scenarios if done[s.id]
        ]
        qa_scores = score_qa(seeds) if seeds else None
        seed_calls = [
            {"phase": "qa_seed", "calls": d.get("calls"), "error": d.get("error")}
            for d in seeds
        ]
        results = {
            "meta": meta,
            "answer_key": {
                "version": key.version,
                "status": key.status,
                "reviewed_by": key.reviewed_by,
                "reviewed_on": key.reviewed_on,
                "review_status": key.review_status(),
            },
            "incomplete": incomplete(scenario_results, qa_scores, not_run(), refused()),
            "aggregate": aggregate(scenario_results),
            "scenarios": scenario_results,
            "notable": notable(scenario_results),
            "qa_seeding": (
                {"scores": qa_scores, "seeds": len(SEEDS)} if qa_scores else None
            ),
            "usage": _usage([*kickoffs, *seed_calls], prices, meta["mode"]),
            "outputs": {"markdown": str(md_path), "json": str(json_path)},
        }
        write_json(json_path, results)
        write_text(md_path, render_markdown(results))
        return results

    def run_once(scenario: Scenario, i: int) -> None:
        logger.info("Scenario %s run %d/%d", scenario.id, i, planned[scenario.id])
        crews = (
            RealCrews()
            if replay is None
            else ReplayCrews(replay_runs[scenario.id][i - 1])
        )
        run_dir = raw_dir / scenario.id / f"run-{i}"
        try:
            record = run_scenario(
                scenario, i, crews, run_dir, on_qa_reject=on_qa_reject
            )
        finally:
            kickoffs.extend(crews.kickoffs)
        record["meta"] = meta
        raw_file = run_dir / "run.json"
        _try_write(record, write_json, raw_file, record)  # before anything can fail
        _try_write(record, write_run_files, record, scenario, run_dir)
        scored = score_record(record, key, scenario)
        record["scoring"] = scored
        _try_write(record, write_json, raw_file, record)
        done[scenario.id].append(
            {
                "run": i,
                "raw_file": str(raw_file.relative_to(out)),
                "pipeline": record["pipeline"],
                **scored,
            }
        )
        status = "; ".join(run_problems(record["pipeline"])) or "COMPLETED"
        print(f"{scenario.id} run {i}: {status}. Files: {run_dir}", flush=True)

    try:
        for scenario, i in [
            (s, i + 1) for s in scenarios for i in range(planned[s.id])
        ]:
            run_once(scenario, i)
            save()
            if refused():
                break
        if qa_seeding and not refused():
            reviewer = (
                real_reviewer() if replay is None else replay_reviewer(qa_decisions)
            )
            run_qa_seeding(reviewer, qa_runs, raw_dir, seeds)
        return save()
    except BaseException as exc:
        print(f"Ended early by {type(exc).__name__}. Report: {md_path}", flush=True)
        save()
        raise


def _usage(
    kickoffs: list[dict[str, Any]],
    prices: tuple[float | None, float | None],
    mode: str,
) -> dict[str, Any]:
    usage = sum_usage(kickoffs)
    cost = None
    price_in, price_out = prices
    if usage["by_model"] and price_in is not None and price_out is not None:
        cost = (
            usage["total"]["prompt_tokens"] * price_in
            + usage["total"]["completion_tokens"] * price_out
        ) / 1_000_000
    return {"mode": mode, **usage, "estimated_cost_usd": cost}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m evals.run",
        description="Evaluate the audit conclusions of the LLM layer against a versioned answer key.",
    )
    p.add_argument(
        "--runs", type=int, default=3, help="runs per scenario (real mode; default 3)"
    )
    p.add_argument(
        "--scenarios",
        default="all",
        help="'all' or comma-separated scenario ids / prefixes (e.g. s01,s05)",
    )
    p.add_argument(
        "--out",
        default="evals/results/",
        help="output directory (default evals/results/)",
    )
    p.add_argument(
        "--replay",
        default=None,
        help="replay canned crew outputs from this fixture directory (no model calls)",
    )
    p.add_argument(
        "--answer-key", default=str(DEFAULT_ANSWER_KEY), help="answer key YAML"
    )
    p.add_argument(
        "--on-qa-reject",
        choices=["override", "stop"],
        default="override",
        help="after a QA rejection that survives the automatic retry: override it with the synthetic reviewer (recorded) so later phases are measured, or stop the run",
    )
    p.add_argument(
        "--skip-qa-seeding",
        action="store_true",
        help="do not run the QA catch-rate seeds",
    )
    p.add_argument(
        "--env-file",
        default=None,
        help="dotenv file with provider keys (real mode; default .env, if it exists)",
    )
    p.add_argument(
        "--usd-per-mtok-input",
        type=float,
        default=None,
        help="price per million prompt tokens, for a cost estimate",
    )
    p.add_argument(
        "--usd-per-mtok-output",
        type=float,
        default=None,
        help="price per million completion tokens, for a cost estimate",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.runs < 1:
        return _refuse("--runs must be at least 1.")
    key = load_answer_key(args.answer_key)
    replay = Path(args.replay) if args.replay else None

    if replay is None:
        reason = check_real_run_allowed(args.env_file)
        if reason:
            return _refuse(reason)
    try:
        scenarios = select_scenarios(key, args.scenarios)
        if replay is not None:
            available, _ = load_replay(replay)
            missing = [s.id for s in scenarios if s.id not in available]
            if missing and args.scenarios.strip().lower() != "all":
                return _refuse(f"replay fixture has no runs for: {', '.join(missing)}")
            scenarios = [s for s in scenarios if s.id in available]
    except (KeyError, FileNotFoundError) as exc:
        return _refuse(str(exc))

    print(key.review_status())
    if replay is None:
        print("\n".join(model_lines(describe_models())))
        seeds = 0 if args.skip_qa_seeding else len(SEEDS) * args.runs
        print(
            f"COST WARNING: real model calls. {len(scenarios)} scenario(s) x "
            f"{args.runs} run(s) x 3 phase crews (up to 2 attempts each), plus "
            f"{seeds} QA-seed reviews. Each crew run makes several LLM calls; "
            "watch your provider's usage dashboard."
        )
    results = evaluate(
        key,
        scenarios,
        runs=args.runs,
        out=Path(args.out),
        replay=replay,
        on_qa_reject=args.on_qa_reject,
        qa_seeding=not args.skip_qa_seeding,
        prices=(args.usd_per_mtok_input, args.usd_per_mtok_output),
    )
    print("\n".join(headline(results)))
    print(f"Report: {results['outputs']['markdown']}")
    return EXIT_INCOMPLETE if results["incomplete"] else 0


if __name__ == "__main__":
    sys.exit(main())
