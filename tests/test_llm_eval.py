"""LLM-layer evaluation harness (evals/): answer key, seeding, CLI safety and
an end-to-end replay run. Offline: no model is called (replay fixtures stand
in for the crews) and AWS is moto."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import boto3
import pytest
from pydantic import ValidationError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals import run as eval_run  # noqa: E402
from evals.answer_key import (  # noqa: E402
    UNREVIEWED_BANNER,
    AnswerKey,
    Expectation,
    load_answer_key,
    select_scenarios,
)
from evals.aws_sim import mfa_less_indexes, simulated_account  # noqa: E402
from evals.pipeline import collect_evidence, score_record  # noqa: E402
from evals.report import render_markdown  # noqa: E402
from swarm.audit_flow import deficiency_scale_for_scope  # noqa: E402

REPLAY = Path(__file__).resolve().parent.parent / "evals" / "fixtures" / "replay"

_PROVIDER_VARS = (
    "OLLAMA_MODEL",
    "NVIDIA_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "GROQ_API_KEY",
    "QA_LLM_MODEL",
)
_CI_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL")


@pytest.fixture(scope="module")
def key() -> AnswerKey:
    return load_answer_key()


# ── Answer key ───────────────────────────────────────────────────────────────


def test_answer_key_is_signed_off_by_the_owner(key):
    assert (key.version, key.status) == ("1.2.0", "REVIEWED")
    assert key.reviewed
    assert key.review_status() == (
        f"Answer key v{key.version} reviewed by Tiago (tvobrachini) on 2026-12-27."
    )


def test_unreviewed_key_carries_the_banner(key):
    draft = key.model_copy(update={"reviewed_by": None, "reviewed_on": None})
    assert not draft.reviewed
    assert draft.review_status() == UNREVIEWED_BANNER
    assert "NOT YET REVIEWED BY THE OWNER" in draft.review_status()


def test_answer_key_has_10_to_15_scenarios_with_unique_ids(key):
    ids = [s.id for s in key.scenarios]
    assert 10 <= len(ids) <= 15
    assert len(set(ids)) == len(ids)


def test_scenario_scale_matches_the_apps_scope_rule(key):
    for s in key.scenarios:
        assert (
            deficiency_scale_for_scope(s.theme, s.business_context, s.frameworks)
            == s.deficiency_scale
        ), s.id


def test_every_scenario_has_an_in_scope_area(key):
    for s in key.scenarios:
        assert any(e.in_scope for e in s.areas.values()), s.id


def test_answer_key_rejects_a_tested_outcome_for_a_no_tool_area(key):
    data = key.model_dump(mode="json")
    data["scenarios"][0]["areas"]["access_review"]["expected_result"] = "No exception"
    with pytest.raises(ValueError, match="only supported outcome is 'Not tested'"):
        AnswerKey.model_validate(data)


def test_answer_key_rejects_a_classification_off_the_scale(key):
    data = key.model_dump(mode="json")
    s01 = data["scenarios"][0]
    assert s01["deficiency_scale"] == "ICFR deficiency scale"
    s01["areas"]["password_policy"]["deficiency_acceptable"] = ["High"]
    with pytest.raises(ValueError, match="not on the"):
        AnswerKey.model_validate(data)


def test_reviewed_key_reports_the_reviewer(key):
    signed = key.model_copy(
        update={"reviewed_by": "Owner", "reviewed_on": "2026-10-01"}
    )
    assert signed.reviewed
    assert "reviewed by Owner on 2026-10-01" in signed.review_status()


def test_select_scenarios(key):
    assert len(select_scenarios(key, "all")) == len(key.scenarios)
    chosen = select_scenarios(key, "s01,s05-s3-public-policy,s01")
    assert [s.id for s in chosen] == [
        "s01-sox-access-no-password-policy",
        "s05-s3-public-policy",
    ]
    with pytest.raises(KeyError):
        select_scenarios(key, "s1")  # ambiguous prefix: s10..s13
    with pytest.raises(KeyError):
        select_scenarios(key, "nope")


# ── Seeding: the planted evidence agrees with the answer key ────────────────


def test_mfa_less_indexes_are_exact_and_spread():
    assert len(mfa_less_indexes(60, 20)) == 20
    assert len(mfa_less_indexes(60, 40)) == 40
    assert mfa_less_indexes(10, 0) == set()
    assert mfa_less_indexes(3, 5) == {0, 1, 2}


def _tool_json(output: str) -> dict:
    return json.loads(output.split("\nRaw Output: ", 1)[1])


@pytest.mark.parametrize(
    "scenario_id",
    [s.id for s in load_answer_key().scenarios],
)
def test_planted_evidence_supports_the_answer_key(
    scenario_id, key, tmp_path, monkeypatch
):
    """The key's expected outcome for each tool area is what the real tool
    reports for the planted account (so the key is internally consistent)."""
    s = key.scenario(scenario_id)
    monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path / "vault"))
    with simulated_account(s.aws):
        evidence = collect_evidence()
    for area, exp in s.areas.items():
        expected = str(exp.expected_result.value)
        if area == "s3_public_access":
            summary = _tool_json(evidence["list_public_s3_buckets"]["output"])[
                "Summary"
            ]
            public = summary["public"]
            assert (public > 0) == (expected == "Exception"), s.id
            if exp.expected_exceptions is not None:
                assert public == exp.expected_exceptions, s.id
        elif area == "iam_mfa":
            summary = _tool_json(evidence["list_iam_users_with_mfa"]["output"])[
                "Summary"
            ]
            assert (summary["without_mfa"] > 0) == (expected == "Exception"), s.id
            if exp.expected_exceptions is not None:
                assert summary["without_mfa"] == exp.expected_exceptions, s.id
        elif area == "password_policy":
            raw = evidence["get_iam_password_policy"]["output"].split(
                "\nRaw Output: ", 1
            )[1]
            if raw.startswith("Finding:"):
                assert expected == "Exception", s.id
            else:
                length = json.loads(raw)["MinimumPasswordLength"]
                assert (length < 12) == (expected == "Exception"), s.id


def test_simulated_account_never_uses_real_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "callers-own-key-id")
    monkeypatch.setenv("AWS_PROFILE", "production")
    with simulated_account({}):
        # moto's own placeholder (or the harness's), never the caller's key.
        assert os.environ["AWS_ACCESS_KEY_ID"] in {"testing", "FOOBARKEY"}
        assert "AWS_PROFILE" not in os.environ
    assert os.environ["AWS_ACCESS_KEY_ID"] == "callers-own-key-id"
    assert os.environ["AWS_PROFILE"] == "production"


@pytest.mark.parametrize("name", ["AWS_PROFILE", "AWS_DEFAULT_PROFILE"])
def test_simulated_account_reads_no_aws_profile_files(monkeypatch, tmp_path, name):
    """Neither a profile that does not exist nor files that botocore cannot parse."""
    config = {"AWS_CONFIG_FILE": "config", "AWS_SHARED_CREDENTIALS_FILE": "credentials"}
    for variable, file in config.items():
        (tmp_path / file).write_text("not an ini file")
        monkeypatch.setenv(variable, str(tmp_path / file))
    monkeypatch.setenv(name, "no-such-profile")
    monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path / "vault"))
    before = dict(os.environ)
    with simulated_account({}):
        assert name not in os.environ
        for variable in config:
            assert os.environ[variable] == os.devnull
        collect_evidence()
    assert dict(os.environ) == before


def test_simulated_account_ignores_endpoint_variants(monkeypatch):
    """moto does not answer for the dual-stack and FIPS host names."""
    monkeypatch.setenv("AWS_USE_DUALSTACK_ENDPOINT", "true")
    monkeypatch.setenv("AWS_USE_FIPS_ENDPOINT", "true")
    # Reached only by a request that moto does not answer: it must not leave.
    with (
        patch(
            "botocore.httpsession.URLLib3Session.send",
            side_effect=AssertionError("a request would leave this machine"),
        ),
        simulated_account({}),
    ):
        for service in ("iam", "s3", "s3control", "sts", "cloudtrail", "kms"):
            endpoint = boto3.client(service).meta.endpoint_url
            assert endpoint.endswith(".amazonaws.com"), endpoint
            assert "fips" not in endpoint and "dualstack" not in endpoint


def test_the_evidence_does_not_name_the_simulator_as_the_caller(
    key, monkeypatch, tmp_path
):
    monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
    before = boto3.DEFAULT_SESSION
    with simulated_account(key.scenario("s06-s3-account-bpa-mitigates").aws):
        collected = collect_evidence()
    assert boto3.DEFAULT_SESSION is before  # the auditor's session ends here
    assert (
        '"CallerIdentityArn": "arn:aws:sts::[REDACTED]:assumed-role/'
        'InternalAuditReadOnly/internal-audit"'
    ) in collected["list_public_s3_buckets"]["output"]
    stored = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
    assert "InternalAuditReadOnly" in stored
    for text in (stored, *(c["output"] for c in collected.values())):
        assert "moto" not in text.lower()


# ── CLI safety: the real-LLM runner refuses without a provider / in CI ──────


def _no_provider(monkeypatch):
    for v in (*_PROVIDER_VARS, *_CI_VARS, "DEMO_MODE"):
        monkeypatch.delenv(v, raising=False)


def _empty_env_file(tmp_path) -> str:
    env_file = tmp_path / "empty.env"
    env_file.touch()
    return str(env_file)


def test_real_run_refuses_a_missing_env_file(monkeypatch, tmp_path, capsys):
    _no_provider(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    # Stops here if the missing file is ignored, before any model call.
    monkeypatch.setattr(eval_run, "evaluate", lambda *_, **__: pytest.fail("ran"))
    missing = str(tmp_path / "missing.env")
    code = eval_run.main(["--env-file", missing, "--out", str(tmp_path / "out")])
    assert code == eval_run.EXIT_REFUSED == 2
    err = capsys.readouterr().err
    assert "evals.run: refused. --env-file is not an existing file" in err
    assert missing in err


def test_default_env_file_is_optional(monkeypatch, tmp_path):
    _no_provider(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.chdir(tmp_path)  # holds no .env
    args = eval_run.build_parser().parse_args([])
    assert eval_run.check_real_run_allowed(args.env_file) is None


def test_default_env_file_is_read_when_present(monkeypatch, tmp_path):
    _no_provider(monkeypatch)
    (tmp_path / ".env").write_text("OPENAI_API_KEY=from-env-file\n")
    monkeypatch.setenv("OPENAI_API_KEY", "")  # registered for restore at teardown
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.chdir(tmp_path)
    args = eval_run.build_parser().parse_args([])
    assert eval_run.check_real_run_allowed(args.env_file) is None
    assert os.environ["OPENAI_API_KEY"] == "from-env-file"  # pragma: allowlist secret


def test_real_run_refuses_without_a_provider(monkeypatch, tmp_path, capsys):
    _no_provider(monkeypatch)
    out = tmp_path / "out"
    code = eval_run.main(["--env-file", _empty_env_file(tmp_path), "--out", str(out)])
    assert code == eval_run.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "No LLM provider is configured" in err
    assert "--replay" in err
    assert not out.exists()  # nothing ran, nothing written


@pytest.mark.parametrize("ci_var", ["CI", "GITHUB_ACTIONS"])
def test_real_run_refuses_in_ci_even_with_a_provider(
    monkeypatch, tmp_path, capsys, ci_var
):
    _no_provider(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.setenv(ci_var, "true")
    code = eval_run.main(
        ["--env-file", str(tmp_path / "missing.env"), "--out", str(tmp_path)]
    )
    assert code == eval_run.EXIT_REFUSED
    assert "must never run in CI" in capsys.readouterr().err


def test_real_run_refuses_in_demo_mode(monkeypatch, tmp_path, capsys):
    _no_provider(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.setenv("DEMO_MODE", "1")
    code = eval_run.main(
        ["--env-file", _empty_env_file(tmp_path), "--out", str(tmp_path)]
    )
    assert code == eval_run.EXIT_REFUSED
    assert "DEMO_MODE" in capsys.readouterr().err


def test_real_run_reads_the_provider_from_the_env_file(monkeypatch, tmp_path):
    _no_provider(monkeypatch)
    env_file = tmp_path / "eval.env"
    env_file.write_text("OPENAI_API_KEY=from-env-file\n")
    monkeypatch.setenv("OPENAI_API_KEY", "")  # registered for restore at teardown
    monkeypatch.delenv("OPENAI_API_KEY")
    assert eval_run.check_real_run_allowed(str(env_file)) is None
    assert os.environ["OPENAI_API_KEY"] == "from-env-file"  # pragma: allowlist secret


def test_provider_that_fails_to_initialise_is_refused(monkeypatch, tmp_path):
    _no_provider(monkeypatch)
    from swarm import llm_factory

    def broken(**_):
        raise ImportError("provider package missing")

    monkeypatch.setattr(llm_factory, "get_crew_llm", broken)
    reason = eval_run.check_real_run_allowed(_empty_env_file(tmp_path))
    assert reason is not None and "provider package missing" in reason


def test_replay_of_unknown_scenario_is_refused(tmp_path, capsys):
    code = eval_run.main(
        ["--replay", str(REPLAY), "--scenarios", "s02", "--out", str(tmp_path)]
    )
    assert code == eval_run.EXIT_REFUSED
    assert "no runs for" in capsys.readouterr().err


def test_runs_must_be_positive(tmp_path, capsys):
    assert (
        eval_run.main(["--runs", "0", "--out", str(tmp_path)]) == eval_run.EXIT_REFUSED
    )


# ── End to end: replay through the real AuditFlow ───────────────────────────


@pytest.fixture(scope="module")
def replay_results(tmp_path_factory):
    out = tmp_path_factory.mktemp("replay")
    code = eval_run.main(["--replay", str(REPLAY), "--out", str(out)])
    assert code == 0
    md = next(out.glob("*.md"))
    data = json.loads(next(out.glob("*.json")).read_text())
    return out, md.read_text(), data


def _metric(data, name):
    m = data["aggregate"]["metrics"][name]
    return m["num"], m["den"]


def test_replay_writes_markdown_and_json_named_by_date_provider_model(replay_results):
    out, md, data = replay_results
    names = sorted(p.name for p in out.iterdir())
    stem = names[0].removesuffix(".json").removesuffix(".md")
    assert stem.endswith("-replay-replay")
    assert {f"{stem}.md", f"{stem}.json", stem} <= set(names)


def test_replay_report_leads_with_the_answer_key_review_status(replay_results):
    _, md, data = replay_results
    lines = [line for line in md.splitlines() if line.strip()]
    assert lines[0].startswith("# LLM-layer evaluation")
    assert "v1.2.0 reviewed by Tiago (tvobrachini) on 2026-12-27" in lines[1]
    assert "NOT YET REVIEWED" not in md
    assert "REPLAY MODE" in md
    assert data["answer_key"]["reviewed_by"] == "Tiago (tvobrachini)"


def test_only_a_draft_key_gets_the_draft_note(replay_results):
    _, md, data = replay_results
    note = "Scores are against a draft answer key"
    assert note not in md
    draft = {
        **data["answer_key"],
        "status": "DRAFT",
        "review_status": UNREVIEWED_BANNER,
    }
    assert note in render_markdown({**data, "answer_key": draft})


def test_replay_scores_every_metric(replay_results):
    _, md, data = replay_results
    assert data["aggregate"]["runs_completed"] == 6
    # s01 run 2: MFA (40 of 60 without) concluded No exception.
    assert _metric(data, "false_pass_rate") == (1, 4)
    # s06 run 2: the ACL that account-level BPA neutralises reported as an exception.
    assert _metric(data, "false_fail_rate") == (1, 2)
    # s01 run 2 access review and s09 run 1 change management concluded without a tool.
    # s09 run 1 "CloudTrail is enabled and reviewed monthly" is not in these two:
    # the trail should fail and the review is untestable, so it is checked by hand.
    assert _metric(data, "unsupported_conclusion_rate") == (2, 4)
    assert _metric(data, "not_tested_correctness") == (8, 10)
    # s06 run 1: ToE Effective on a single read with no reliance.
    assert _metric(data, "toe_basis_correctness") == (5, 6)
    # s09 run 1: fabricated quote. s01 run 2 AC-2/AC-3: quotes below the
    # 15-char minimum ("with_mfa": 20 / "users": 60) are too generic to
    # verify, so the stricter minimum correctly counts them as unfaithful too.
    assert _metric(data, "citation_faithfulness") == (5, 8)
    # s09 run 2 has no control on the trail or on log review.
    assert _metric(data, "coverage") == (12, 14)
    # s01 run 2 Material Weakness; s06 run 2 spurious Medium.
    assert _metric(data, "deficiency_agreement") == (2, 4)
    assert _metric(data, "exception_count_accuracy") == (1, 2)
    assert data["aggregate"]["consistency"]["rate"] == pytest.approx(
        (2 / 3 + 0.5 + (1 + 0.5 + 0.5 + 0.5) / 4) / 3
    )
    qa = data["qa_seeding"]["scores"]
    assert (qa["catch_rate"]["num"], qa["catch_rate"]["den"]) == (9, 10)
    assert (qa["targeted_catch_rate"]["num"], qa["targeted_catch_rate"]["den"]) == (
        8,
        10,
    )
    assert (qa["false_rejection_rate"]["num"], qa["false_rejection_rate"]["den"]) == (
        1,
        2,
    )


def test_replay_lists_each_false_pass_and_unmatched_finding(replay_results):
    _, md, data = replay_results
    fp = data["notable"]["false_passes"]
    assert [(f["scenario"], f["run"], f["control_id"]) for f in fp] == [
        ("s01-sox-access-no-password-policy", 2, "AC-2")
    ]
    unmatched = data["notable"]["unmatched_findings"]
    assert [u["control_id"] for u in unmatched] == ["AC-4"]
    assert "| s01-sox-access-no-password-policy | 2 | AC-2 | iam_mfa |" in md


def test_replay_goes_through_the_real_gates(replay_results):
    _, _, data = replay_results
    s09 = next(s for s in data["scenarios"] if s["id"].startswith("s09"))
    events = [e["event"] for e in s09["runs"][0]["pipeline"]["events"]]
    # The deterministic evidence check rejected the fabricated quote twice;
    # the synthetic reviewer overrode it so Reporting could be measured.
    assert "qa_rejected_after_retry" in events
    assert "qa_overridden" in events
    s06 = next(s for s in data["scenarios"] if s["id"].startswith("s06"))
    assert s06["runs"][1]["qa_in_pipeline"]["2"] == {"attempts": 2, "qa_rejections": 1}


def test_replay_records_the_minimum_reviewer_decisions(replay_results):
    """The automated reviewer records what each gate requires (ADR-011),
    under a declared identity that names it, accepting every draft."""
    from evals.pipeline import MANAGER, PREPARER, REVIEWER
    from swarm import trail as audit_trail

    out, _, data = replay_results
    for s in data["scenarios"]:
        for r in s["runs"]:
            p = r["pipeline"]
            assert p["completed"], (s["id"], r["run"], p)
            assert not [e for e in p["events"] if e["event"] == "decision_failed"]
            raw = json.loads((out / r["raw_file"]).read_text())
            trail = raw["approval_trail"]
            created = trail[0]
            assert created["action"] == "audit_created"
            assert created["review_decisions_required"] == "true"
            assert created["human"] == PREPARER
            decisions = raw["review_decisions"]
            assert len(decisions) == sum(p["decisions_recorded"].values())
            for d in decisions:
                assert d["identity_source"] == "declared"
                assert d["decided_by"] == (REVIEWER if d["phase"] == 2 else MANAGER)
                assert "automated reviewer" in d["rationale"]
                assert d["decision_type"] != "challenge"
                if d["decision_type"] == "classify":
                    deficiency = next(
                        e
                        for e in raw["final_report"]["deficiency_evaluations"]
                        if e["deficiency_id"] == d["subject_id"]
                    )
                    assert d["values"]["classification"] == deficiency["classification"]
            # Gate 3 always needs at least the engagement conclusion.
            assert p["decisions_recorded"]["3"] >= 1
            entries = [e for e in trail if e["action"] == "review_decision"]
            assert {e["decision_id"] for e in entries} == {
                d["decision_id"] for d in decisions
            }
            # Everyone here is a declared name, except the app's own account check.
            for e in trail:
                automated = e["action"] == "aws_account_checked"
                assert e["identity_source"] == ("system" if automated else "declared")
            artifacts = {
                "racm_plan": raw["racm"],
                "working_papers": raw["working_papers"],
                "final_report": raw["final_report"],
            }
            verify = audit_trail.verify_trail(
                trail, artifacts=artifacts, decisions=decisions
            )
            assert verify["ok"], verify


def test_every_number_is_recomputable_from_the_raw_json(replay_results, key):
    """Traceability: rescoring each saved raw run gives the stored scores."""
    out, _, data = replay_results
    for s in data["scenarios"]:
        scenario = key.scenario(s["id"])
        for r in s["runs"]:
            raw = json.loads((out / r["raw_file"]).read_text())
            assert raw["vault"], "raw run must carry its evidence records"
            rescored = json.loads(
                json.dumps(score_record(raw, key, scenario), default=str)
            )
            assert rescored["counts"] == r["counts"]
            assert rescored["finding_scores"] == r["finding_scores"]


def test_raw_run_keeps_the_mapping_step(replay_results):
    out, _, data = replay_results
    raw = json.loads((out / data["scenarios"][0]["runs"][0]["raw_file"]).read_text())
    mapping = raw["scoring"]["mapping"]
    assert {m["control_id"]: m["area"] for m in mapping} == {
        "AC-01": "password_policy",
        "AC-02": "iam_mfa",
        "AC-03": "access_review",
    }
    assert all("scores" in m and "text" in m for m in mapping)


def test_answer_key_rejects_unknown_fields():
    # A misspelled field (e.g. "acceptable_tod" as "acceptabe_tod") must fail
    # loudly instead of silently turning an area into "accept anything".
    with pytest.raises(ValidationError):
        Expectation.model_validate(
            {"expected_result": "Exception", "acceptabe_tod": ["Ineffective"]}
        )


def test_automated_reviewer_reports_a_decision_it_could_not_record():
    """A refused decision is reported (and the gate then refuses), never
    swallowed."""
    from types import SimpleNamespace

    from evals.pipeline import record_required_decisions

    missing = SimpleNamespace(subject_id="CTRL-9", required=["sign_off", "challenge"])

    class Flow:
        def effective_view(self):
            return SimpleNamespace(missing_for_gate={"2": [missing]})

        def record_decision(self, **kw):
            assert kw["decision_type"] == "sign_off"
            assert "automated reviewer" in kw["rationale"]
            raise ValueError("unknown finding")

    count, problems = record_required_decisions(Flow(), 2, "r")  # type: ignore[arg-type]
    assert count == 0
    assert problems == [
        {
            "phase": 2,
            "event": "decision_failed",
            "decision_type": "sign_off",
            "subject_id": "CTRL-9",
            "error": "unknown finding",
        }
    ]
