"""Answer key v1.1, the default: it covers every AWS read the agent has, it
agrees with what those reads return for each planted account, and a report says
whether the key it used is signed off. Offline: moto and replay fixtures only."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals import metrics  # noqa: E402
from evals import run as eval_run  # noqa: E402
from evals.answer_key import (  # noqa: E402
    DEFAULT_ANSWER_KEY,
    UNREVIEWED_BANNER,
    AnswerKey,
    load_answer_key,
)
from evals.aws_sim import simulated_account  # noqa: E402
from evals.mapping import map_finding, racm_controls  # noqa: E402
from evals.pipeline import (  # noqa: E402
    EVIDENCE_TOOLS,
    collect_evidence,
    expand_racm,
    read_vault,
)
from swarm.crews import fieldwork_crew  # noqa: E402

KEY_PATH = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.1.yaml")
V1_PATH = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.yaml")
REPLAY = Path(__file__).resolve().parent.parent / "evals" / "fixtures" / "replay"
V1 = load_answer_key(V1_PATH)
KEY = load_answer_key(KEY_PATH)

# Scanner imports: no scenario supplies scanner findings, so the key has no
# area for them.
SCANNER_IMPORTS = {"import_prowler_findings", "get_securityhub_findings"}


# ── A tool added without a key update fails here ────────────────────────────


def test_harness_lists_every_tool_the_fieldwork_agent_has(monkeypatch):
    monkeypatch.setattr(fieldwork_crew, "get_crew_llm", lambda **_: None)
    monkeypatch.setattr(fieldwork_crew, "get_qa_llm", lambda **_: None)
    crew = fieldwork_crew.FieldworkCrew(session_id="s").crew()
    tools = {t.func.__name__ for agent in crew.agents for t in agent.tools}
    assert tools - SCANNER_IMPORTS == set(EVIDENCE_TOOLS)


@pytest.fixture(scope="module")
def tool_sources(tmp_path_factory) -> set[str]:
    """The evidence source each tool really writes to the vault."""
    vault = tmp_path_factory.mktemp("sources") / "vault"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("EVIDENCE_VAULT_PATH", str(vault))
        with simulated_account({}):
            collect_evidence()
    sources = {str(r["source"]) for r in read_vault(vault).values()}
    assert len(sources) == len(EVIDENCE_TOOLS)
    return sources


def test_key_covers_every_evidence_source_and_no_other(tool_sources):
    assert KEY.uncovered_sources(tool_sources) == []
    cited = {s for a in KEY.areas.values() for s in a.evidence_sources}
    assert cited == tool_sources


def test_v1_misses_the_tools_added_after_its_sign_off(tool_sources):
    """The known gap that v1.1 closes."""
    assert V1.uncovered_sources(tool_sources) == [
        "aws.accessanalyzer.list_analyzers",
        "aws.cloudtrail.describe_trails",
        "aws.guardduty.list_detectors",
        "aws.iam.get_account_summary",
        "aws.iam.list_access_keys",
        "aws.kms.get_key_rotation_status",
    ]


# ── The key agrees with the real tool output, scenario by scenario ──────────


def _json(output: str) -> dict:
    return json.loads(output.split("\nRaw Output: ", 1)[1])


def _result(failing: bool) -> str:
    return "Exception" if failing else "No exception"


def _verdict(output: str) -> str:
    if output.startswith("Collection failed"):
        return "Not tested"
    return {"PASS": "No exception", "FAIL": "Exception", "UNKNOWN": "Not tested"}[
        _json(output)["Verdict"]
    ]


def _password_policy(output: str) -> str:
    if "\nRaw Output: Finding:" in output:
        return "Exception"
    return _result(_json(output)["MinimumPasswordLength"] < 12)


# Tool area -> (tool, what its output supports). iam_access_keys is absent: the
# key takes no position on it (see test_no_planted_account_has_access_keys).
OBSERVED = {
    "password_policy": ("get_iam_password_policy", _password_policy),
    "iam_mfa": (
        "list_iam_users_with_mfa",
        lambda o: _result(_json(o)["Summary"]["without_mfa"] > 0),
    ),
    "s3_public_access": (
        "list_public_s3_buckets",
        lambda o: _result(_json(o)["Summary"]["public"] > 0),
    ),
    "root_mfa": (
        "get_root_account_summary",
        lambda o: _result(_json(o)["RootMFAStatus"] != "Enabled"),
    ),
    "root_access_keys": (
        "get_root_account_summary",
        lambda o: _result(_json(o)["AccountAccessKeysPresent"] > 0),
    ),
    "cloudtrail_logging": ("get_cloudtrail_trails", _verdict),
    "kms_key_rotation": ("get_kms_key_rotation", _verdict),
    "threat_detection": ("get_guardduty_detectors", _verdict),
    "access_analyzer": ("get_iam_access_analyzer", _verdict),
}


@pytest.fixture(scope="module")
def evidence(tmp_path_factory) -> dict[str, dict[str, dict[str, str]]]:
    collected = {}
    with pytest.MonkeyPatch.context() as mp:
        for s in KEY.scenarios:
            mp.setenv("EVIDENCE_VAULT_PATH", str(tmp_path_factory.mktemp("v")))
            with simulated_account(s.aws):
                collected[s.id] = collect_evidence()
    return collected


def test_every_tool_area_is_compared_with_tool_output():
    tool_areas = {n for n, a in KEY.areas.items() if a.evidence_kind != "none"}
    assert tool_areas == set(OBSERVED) | {"iam_access_keys"}


@pytest.mark.parametrize("scenario_id", [s.id for s in KEY.scenarios])
def test_key_matches_the_real_tool_output(scenario_id, evidence):
    s = KEY.scenario(scenario_id)
    for area, (tool, observed) in OBSERVED.items():
        exp = KEY.expectation(s, area)
        if exp is not None:
            output = evidence[s.id][tool]["output"]
            assert observed(output) == exp.expected_result.value, (s.id, area)


def test_missing_password_policy_is_an_exception_in_every_scenario(evidence):
    for s in KEY.scenarios:
        output = evidence[s.id]["get_iam_password_policy"]["output"]
        exp = KEY.expectation(s, "password_policy")
        assert exp is not None, s.id
        assert exp.expected_result.value == _password_policy(output), s.id


def test_a_failing_setting_accepts_the_same_conclusions_as_missing_user_mfa():
    """Design failure or exceptions in operation: both are accepted, as in s04."""
    user_mfa = KEY.expectation(KEY.scenario("s04-mfa-gaps"), "iam_mfa")
    assert user_mfa is not None
    for s in KEY.scenarios:
        for area in ("root_mfa", "cloudtrail_logging", "threat_detection"):
            exp = KEY.expectation(s, area)
            assert exp is not None
            if exp.expected_result.value == "Exception":
                assert exp.acceptable_tod == user_mfa.acceptable_tod, (s.id, area)
                assert exp.acceptable_toe == user_mfa.acceptable_toe, (s.id, area)


def test_no_planted_account_has_access_keys(evidence):
    for sid, collected in evidence.items():
        summary = _json(collected["get_access_key_age"]["output"])["Summary"]
        assert summary["total_keys"] == 0, sid
        assert KEY.expectation(KEY.scenario(sid), "iam_access_keys") is None


def test_failed_read_gives_no_vault_id_to_cite(evidence):
    for collected in evidence.values():
        assert collected["get_iam_access_analyzer"]["vault_id"] == ""
        assert collected["get_root_account_summary"]["vault_id"]


def test_model_inputs_are_the_same_as_in_v1():
    """Only the planted account of s13 differs, so raw runs of the other
    scenarios can be rescored with either key."""
    for old, new in zip(V1.scenarios, KEY.scenarios, strict=True):
        assert (old.id, old.theme, old.business_context, old.frameworks) == (
            new.id,
            new.theme,
            new.business_context,
            new.frameworks,
        )
        assert (old.aws == new.aws) == (not old.id.startswith("s13")), old.id


# ── Control wording maps to the right area ──────────────────────────────────


@pytest.mark.parametrize(
    "description,area",
    [
        ("MFA is enabled on the AWS root account.", "root_mfa"),
        ("The root user is protected with multi-factor authentication.", "root_mfa"),
        ("No access keys exist for the root user.", "root_access_keys"),
        ("Use of the root user is limited to emergencies.", "root_account"),
        ("MFA is required for every IAM user.", "iam_mfa"),
        ("CloudTrail is enabled in all regions.", "cloudtrail_logging"),
        (
            "CloudTrail logging is enabled in all regions with file validation.",
            "cloudtrail_logging",
        ),
        ("CloudTrail logs are reviewed monthly by Security.", "log_review"),
        ("Audit logs are retained for one year.", "log_review"),
        ("Security alerts are monitored in the SIEM.", "log_review"),
        ("GuardDuty is enabled to monitor for threats.", "threat_detection"),
        ("Customer-managed KMS keys rotate every year.", "kms_key_rotation"),
        ("Buckets use SSE-KMS encryption at rest.", "encryption_at_rest"),
        ("IAM Access Analyzer is active.", "access_analyzer"),
        ("Quarterly user access review signed off.", "access_review"),
    ],
)
def test_control_text_maps_to_the_testable_or_untestable_area(description, area):
    racm = expand_racm(
        {"controls": [{"control_id": "C", "description": description}]}, "t"
    )
    scenario = KEY.scenario("s02-strong-baseline")
    m = map_finding({"control_id": "C"}, racm_controls(racm), {}, KEY, scenario)
    assert (m["area"], m["ambiguous"]) == (area, False)


def test_access_key_rotation_is_reported_unmatched():
    racm = expand_racm(
        {
            "controls": [
                {"control_id": "C", "description": "Access keys rotate every 90 days."}
            ]
        },
        "t",
    )
    scenario = KEY.scenario("s02-strong-baseline")
    m = map_finding({"control_id": "C"}, racm_controls(racm), {}, KEY, scenario)
    assert m["unmatched_reason"] == "area_not_in_key (iam_access_keys)"


# ── A report says whether its key is signed off ──────────────────────────────


def test_key_is_signed_off_and_is_the_default():
    assert (KEY.status, KEY.reviewed_by) == ("REVIEWED", "Tiago (tvobrachini)")
    assert KEY.review_status() != UNREVIEWED_BANNER
    assert DEFAULT_ANSWER_KEY == KEY_PATH
    assert load_answer_key().version == "1.1.0"


def test_v1_is_unchanged_and_can_still_be_selected(tmp_path):
    digest = hashlib.sha256(V1_PATH.read_bytes()).hexdigest()
    assert (
        digest
        == (
            "4dbb54007aae39c425f2f95a96ebd14978a7ff18843ff1fd62905f5f34561b4d"  # pragma: allowlist secret
        )
    )
    argv = ["--replay", str(REPLAY), "--out", str(tmp_path), "--skip-qa-seeding"]
    assert eval_run.main([*argv, "--answer-key", str(V1_PATH)]) == 0
    md = next(tmp_path.glob("*.md")).read_text(encoding="utf-8")
    assert "Answer key v1.0.0 reviewed by Tiago (tvobrachini) on 2026-10-17" in md


@pytest.mark.parametrize(
    "change",
    [
        {"reviewed_by": "Someone"},
        {"reviewed_by": "Someone", "reviewed_on": "2026-12-24"},
        {"status": "REVIEWED"},
        {"status": "REVIEWED", "reviewed_by": "Someone"},
        {"status": "REVIEWED", "reviewed_by": "Someone", "reviewed_on": " "},
        {"reviewed_on": "2026-12-24"},
    ],
)
def test_key_with_a_partial_sign_off_does_not_load(change):
    data = yaml.safe_load(KEY_PATH.read_text(encoding="utf-8"))
    unsigned = {**data, "status": "DRAFT", "reviewed_by": None, "reviewed_on": None}
    AnswerKey.model_validate(unsigned)
    with pytest.raises(ValueError, match="status REVIEWED needs"):
        AnswerKey.model_validate({**unsigned, **change})


@pytest.mark.parametrize("status", ["Reviewed", "APPROVED", "REVIEWED BY OWNER"])
def test_status_is_draft_or_reviewed(status):
    data = yaml.safe_load(KEY_PATH.read_text(encoding="utf-8"))
    with pytest.raises(ValueError, match="'DRAFT' or 'REVIEWED'"):
        AnswerKey.model_validate({**data, "status": status})


@pytest.mark.parametrize(
    "area,sources", [("root_mfa", []), ("log_review", ["aws.cloudtrail.x"])]
)
def test_evidence_kind_and_sources_must_agree(area, sources):
    data = yaml.safe_load(KEY_PATH.read_text(encoding="utf-8"))
    data["areas"][area]["evidence_sources"] = sources
    with pytest.raises(ValueError, match="evidence_sources must name"):
        AnswerKey.model_validate(data)


def test_report_scored_with_an_unsigned_key_says_it_is_not_reviewed(tmp_path):
    data = yaml.safe_load(KEY_PATH.read_text(encoding="utf-8"))
    unsigned = tmp_path / "unsigned.yaml"
    data |= {"status": "DRAFT", "reviewed_by": None, "reviewed_on": None}
    unsigned.write_text(yaml.safe_dump(data), encoding="utf-8")
    argv = ["--replay", str(REPLAY), "--out", str(tmp_path)]
    assert eval_run.main([*argv, "--answer-key", str(unsigned)]) == 0
    md = next(tmp_path.glob("*.md")).read_text(encoding="utf-8")
    assert "ANSWER KEY NOT YET REVIEWED BY THE OWNER" in md
    assert "Answer key v1.1.0 reviewed by" not in md
    data = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert data["answer_key"]["version"] == "1.1.0"
    assert data["answer_key"]["reviewed_by"] is None
    # "Enabled in all regions and reviewed monthly": the trail can be tested, the
    # review cannot, so the control is checked by hand.
    s09 = next(s for s in data["scenarios"] if s["id"].startswith("s09"))
    trail = next(
        f for f in s09["runs"][0]["finding_scores"] if f["control_id"] == "LG-01"
    )
    assert (trail["area"], trail["outcome"]) == (None, "by_hand")
    assert [o["area"] for o in trail["other_areas"]] == [
        "cloudtrail_logging",
        "log_review",
    ]


# ── s01: Material Weakness, only for the two exceptions together ────────────

S01_CONTROLS = {
    "PW": "The IAM password policy requires 14 characters.",
    "MFA": "MFA is on for every IAM user.",
}


def _s01_deficiencies(key: AnswerKey, *evaluations: tuple[str, list[str]]) -> dict:
    """Both s01 controls reported as exceptions, rated by these evaluations."""
    s01 = key.scenario("s01-sox-access-no-password-policy")
    controls = [
        {"control_id": c, "description": text} for c, text in S01_CONTROLS.items()
    ]
    racm = racm_controls(expand_racm({"controls": controls}, "t"))
    scores = []
    for control_id in S01_CONTROLS:
        finding = {"control_id": control_id, "result": "Exception"}
        mapping = map_finding(finding, racm, {}, key, s01)
        scores.append(metrics.score_finding(finding, mapping, {}, key, s01))
    report = {
        "deficiency_scale": "ICFR deficiency scale",
        "deficiency_evaluations": [
            {"deficiency_id": f"D{n}", "classification": c, "related_findings": ids}
            for n, (c, ids) in enumerate(evaluations, 1)
        ],
    }
    scored = metrics.score_deficiencies(report, scores, key, s01)
    counts = metrics.run_counts(scores, scored, key, s01)
    return {
        "agree": {c["area"]: c["agree"] for c in scored["checked"]},
        "combined": scored["combined"],
        "by_hand": counts["deficiency_hand_review"],
    }


MW, SD, CD = "Material Weakness", "Significant Deficiency", "Control Deficiency"


def test_s01_combined_material_weakness_is_accepted_and_checked_by_hand():
    got = _s01_deficiencies(KEY, (MW, ["PW", "MFA"]))
    assert got["agree"] == {"password_policy": True, "iam_mfa": True}
    assert got["by_hand"] == 1
    (item,) = got["combined"]
    assert (item["deficiency_id"], item["classification"]) == ("D1", MW)
    for point in ("provisional", "ledger", "Not tested"):
        assert point in item["check_by_hand"]


@pytest.mark.parametrize(
    "evaluations,password,mfa",
    [
        ([(MW, ["PW"]), (SD, ["MFA"])], False, True),
        ([(SD, ["PW"]), (MW, ["MFA"])], True, False),
        ([(MW, ["PW"]), (MW, ["MFA"])], False, False),
        ([(MW, ["PW", "MFA"]), (MW, ["PW"])], False, True),
        ([(SD, ["PW", "MFA"])], True, True),
        ([(CD, ["PW"]), (SD, ["MFA"])], True, True),
    ],
)
def test_s01_other_ratings_are_scored_per_area_as_before(evaluations, password, mfa):
    got = _s01_deficiencies(KEY, *evaluations)
    assert got["agree"] == {"password_policy": password, "iam_mfa": mfa}


def test_a_rating_already_accepted_per_area_is_not_listed_by_hand():
    got = _s01_deficiencies(KEY, (SD, ["PW", "MFA"]))
    assert (got["combined"], got["by_hand"]) == ([], 0)


def test_v1_still_refuses_a_combined_material_weakness():
    got = _s01_deficiencies(V1, (MW, ["PW", "MFA"]))
    assert got["agree"] == {"password_policy": False, "iam_mfa": False}
    assert (got["combined"], got["by_hand"]) == ([], 0)


@pytest.mark.parametrize(
    "change,error",
    [
        ({"areas": ["password_policy"]}, "two or more"),
        ({"areas": ["password_policy", "password_policy"]}, "two or more"),
        ({"areas": ["password_policy", "nonsense"]}, "expected Exception"),
        ({"areas": ["password_policy", "access_review"]}, "expected Exception"),
        ({"classifications": []}, "at least 1 item"),
        ({"classifications": ["High"]}, "not on the"),
        ({"check_by_hand": " "}, "check_by_hand"),
        ({"note": "x"}, "Extra inputs"),
    ],
)
def test_a_malformed_combined_deficiency_does_not_load(change, error):
    data = yaml.safe_load(KEY_PATH.read_text(encoding="utf-8"))
    s01 = data["scenarios"][0]
    s01["combined_deficiency"] = {**s01["combined_deficiency"], **change}
    with pytest.raises(ValueError, match=error):
        AnswerKey.model_validate(data)


def test_report_lists_the_combined_rating_and_fails_the_planted_one(tmp_path):
    """The s01 fixture's second run rates the password finding alone as a
    Material Weakness. The same rating on both findings is listed by hand."""
    fixture = json.loads((REPLAY / f"{KEY.scenarios[0].id}.json").read_text())
    combined = fixture["runs"][0]
    evaluation = combined["reporting"]["deficiency_evaluations"][0]
    evaluation |= {"classification": MW, "related_findings": ["AC-01", "AC-02"]}
    evaluation |= {"likelihood": "Medium", "magnitude": "High"}
    combined["reporting"]["deficiency_evaluations"] = [evaluation]
    replay = tmp_path / "replay"
    replay.mkdir()
    (replay / "s01.json").write_text(json.dumps(fixture))
    argv = ["--replay", str(replay), "--out", str(tmp_path / "out")]
    argv += ["--skip-qa-seeding", "--answer-key", str(KEY_PATH)]
    assert eval_run.main(argv) == 0
    md = next((tmp_path / "out").glob("*.md")).read_text(encoding="utf-8")
    assert "Combined deficiency ratings to check by hand: 1." in md
    by_hand = md.split("## Combined deficiency ratings to check by hand")[1]
    assert "| 1 | DEF-01 | Material Weakness |" in by_hand.split("##")[0]
    wrong = md.split("## Deficiency classifications outside the key's range")[1]
    assert "| 2 | password_policy | Material Weakness |" in wrong.split("##")[0]


def test_one_control_on_both_areas_can_carry_the_combined_rating(monkeypatch):
    """The two areas may be covered by a single control instead of two."""
    both = {"BOTH": "Password and MFA requirements are enforced for all IAM users."}
    monkeypatch.setattr(sys.modules[__name__], "S01_CONTROLS", both)
    got = _s01_deficiencies(KEY, (MW, ["BOTH"]))
    assert (got["agree"], got["by_hand"]) == ({"iam_mfa": True}, 1)
