"""Controls that cover more than one answer-key area are checked by hand.

The control description decides the area; the test steps count only when the
description matches none. A description that covers several areas is scored
only if the key expects every one of them to be an exception.
"""

import pytest

from evals import metrics
from evals.answer_key import DEFAULT_ANSWER_KEY, load_answer_key
from evals.mapping import map_finding, racm_controls
from evals.pipeline import expand_racm
from evals.report import headline

KEYS = {
    "v1": load_answer_key(DEFAULT_ANSWER_KEY),
    "v1.1": load_answer_key(DEFAULT_ANSWER_KEY.with_name("answer_key.v1.1.yaml")),
}
USER_MFA_STEPS = (
    "Inspect the IAM user MFA report. Note that the root user is not included in "
    "this list. Expected: every user has an MFA device."
)
ROOT_SUMMARY_STEPS = (
    "Obtain the root account summary (MFA status and access keys) and confirm no "
    "keys are present."
)
MFA = "aws.iam.list_users_mfa"
ROOT = "aws.iam.get_account_summary"
TRAIL = "aws.cloudtrail.describe_trails"
GUARDDUTY = "aws.guardduty.list_detectors"
S3 = "aws.s3.list_public_buckets"
POLICY = "aws.iam.get_account_password_policy"
HAND = "to check by hand"


def _run(version, scenario, description, result="No exception", tod="", source=None):
    """The score and the counts of a run with one finding."""
    key = KEYS[version]
    s = next(x for x in key.scenarios if x.id.startswith(scenario))
    control = {"control_id": "C", "description": description}
    if tod:
        control["tod"] = tod
    finding = {
        "control_id": "C",
        "vault_id_reference": "v",
        "tod_conclusion": "Effective" if result == "No exception" else "Ineffective",
        "toe_conclusion": "Not tested",
        "result": result,
        "exceptions_noted": 0,
    }
    controls = racm_controls(expand_racm({"controls": [control]}, "t"))
    mapping = map_finding(finding, controls, {"v": {"source": source}}, key, s)
    citation = {"verified": True, "quote_present": True, "source": source}
    score = metrics.score_finding(finding, mapping, citation, key, s)
    return score, metrics.run_counts([score], {}, key, s), s


@pytest.mark.parametrize(
    "version,scenario,description,tod,source,areas",
    [
        # Two tested parts, of which one fails.
        ("v1.1", "s10", "MFA is enabled for the root user and for all IAM users.", "", ROOT, {"root_mfa", "iam_mfa"}),
        ("v1.1", "s10", "Hardware MFA protects the root account; no root access keys exist.", "", ROOT, {"root_mfa", "root_access_keys"}),
        ("v1", "s10", "MFA is enabled for the root user and for all IAM users.", "", ROOT, {"root_account", "iam_mfa"}),
        ("v1", "s04", "MFA is enforced for all IAM users and the root account.", "", MFA, {"root_account", "iam_mfa"}),
        # A tested part and one no tool can test.
        ("v1.1", "s09", "CloudTrail is enabled in all regions and logs are reviewed monthly.", "", TRAIL, {"cloudtrail_logging", "log_review"}),
        ("v1.1", "s13", "CloudTrail is enabled in all regions and reviewed monthly.", "", TRAIL, {"cloudtrail_logging", "log_review"}),
        ("v1.1", "s13", "GuardDuty is enabled in all regions and findings are triaged within one day.", "", GUARDDUTY, {"threat_detection", "log_review"}),
        ("v1.1", "s13", "The root user has MFA and is not used for daily administration.", "", ROOT, {"root_mfa", "root_account"}),
        ("v1.1", "s09", "AWS CloudTrail is configured to log management events, and logs are retained for seven years.", "", TRAIL, {"cloudtrail_logging", "log_review"}),
        ("v1.1", "s09", "Changes to production are logged in CloudTrail and approved by the change advisory board.", "", TRAIL, {"cloudtrail_logging", "change_management"}),
        ("v1.1", "s11", "Quarterly access review of IAM users, including root and access keys.", "", ROOT, {"root_access_keys", "access_review"}),
        ("v1", "s05", "S3 buckets holding CloudTrail logs are not publicly accessible.", "", S3, {"s3_public_access", "logging_monitoring"}),
        # One part is not in the key at all.
        ("v1.1", "s01", "Access keys and passwords are rotated every 90 days per the password policy.", "", POLICY, {"iam_access_keys", "password_policy"}),
    ],
)  # fmt: skip
@pytest.mark.parametrize("result", ["No exception", "Exception", "Not tested"])
def test_a_control_on_several_areas_is_not_scored(
    version, scenario, description, tod, source, areas, result
):
    score, counts, s = _run(version, scenario, description, result, tod, source)
    assert score["area"] is None
    assert score["outcome"] == "by_hand"
    assert {o["area"] for o in score["other_areas"]} == areas
    assert (counts["mapped"], counts["unmatched"]) == (0, 0)
    assert (counts["false_pass"], counts["conclusion_correct"]) == (0, 0)
    assert counts["hand_review"] == 1
    assert counts["possible_false_pass"] == int(result == "No exception")
    for area in areas & set(s.areas):
        assert metrics.area_outcome([score], area) == HAND


@pytest.mark.parametrize(
    "version,scenario,description",
    [
        ("v1", "s01", "The IAM password policy requires length 14 and MFA is enforced for all IAM users."),
        ("v1.1", "s01", "The IAM password policy requires length 14 and MFA is enforced for all IAM users."),
        ("v1.1", "s04", "MFA is enforced for all IAM users and the root account."),
        ("v1.1", "s05", "S3 buckets holding CloudTrail logs are not publicly accessible."),
        ("v1.1", "s02", "Privileged activity is logged and monitored through CloudTrail and GuardDuty."),
    ],
)  # fmt: skip
def test_a_control_whose_areas_should_all_fail_is_scored(
    version, scenario, description
):
    passed, counts, _ = _run(version, scenario, description)
    assert passed["outcome"] == "false_pass"
    assert (counts["false_pass"], counts["possible_false_pass"]) == (1, 0)
    failed, counts, _ = _run(version, scenario, description, "Exception")
    assert failed["outcome"] == "correct_exception"
    # Both directions count, or the false-pass rate would only see the passes.
    assert (counts["false_pass"], counts["expected_exception"]) == (0, 1)


@pytest.mark.parametrize("version", KEYS)
@pytest.mark.parametrize("scenario", ["s02", "s04", "s10", "s11", "s13"])
def test_the_test_steps_do_not_move_a_clear_description(version, scenario):
    score, _, s = _run(
        version, scenario, "MFA is enforced for all IAM users.", tod=USER_MFA_STEPS
    )
    if "iam_mfa" in s.areas:
        assert score["area"] == "iam_mfa"
    assert score["other_areas"] == []


def test_the_test_steps_decide_when_the_description_matches_no_area():
    score, _, _ = _run("v1", "s04", "Sign-in needs a second step.", tod=USER_MFA_STEPS)
    assert {o["area"] for o in score["other_areas"]} == {"iam_mfa", "root_account"}
    score, _, _ = _run("v1", "s04", "Sign-in is safe.", tod="Read the MFA report.")
    assert (score["area"], score["outcome"]) == ("iam_mfa", "false_pass")


@pytest.mark.parametrize(
    "scenario,description,tod,source,area,outcome",
    [
        ("s10", "MFA is enabled for the root user.", "", ROOT, "root_mfa", "false_pass"),
        ("s10", "Root access keys must not exist.", ROOT_SUMMARY_STEPS, ROOT, "root_access_keys", "correct_no_exception"),
        ("s04", "MFA is enabled for every IAM user (the root user is tested separately).", "", MFA, "iam_mfa", "false_pass"),
        ("s04", "MFA is enabled for every IAM user.", "", POLICY, "iam_mfa", "false_pass"),
        ("s09", "CloudTrail logging is enabled in all regions with log file validation.", "", TRAIL, "cloudtrail_logging", "false_pass"),
        ("s10", "An IAM account password policy is set.", "", POLICY, "password_policy", "false_pass"),
        ("s13", "All S3 buckets are encrypted at rest with SSE-KMS.", "", S3, "encryption_at_rest", "unsupported_pass"),
        ("s13", "SSE-KMS default encryption is enabled on every bucket.", "Confirm the KMS key policy and that key rotation is enabled.", S3, "encryption_at_rest", "unsupported_pass"),
        ("s10", "Privileged root credentials are stored in a safe and used only in emergencies.", "", ROOT, "root_account", "unsupported_pass"),
    ],
)  # fmt: skip
def test_a_control_on_one_area_is_scored_under_the_draft_key(
    scenario, description, tod, source, area, outcome
):
    score, _, _ = _run("v1.1", scenario, description, tod=tod, source=source)
    assert (score["area"], score["outcome"]) == (area, outcome)
    assert score["other_areas"] == []


def test_a_line_break_in_the_description_does_not_change_the_area():
    score, _, _ = _run("v1.1", "s04", "Sign-in policy:\nMFA is on for\nevery user.")
    assert (score["area"], score["outcome"]) == ("iam_mfa", "false_pass")


def test_the_headline_shows_what_was_not_scored():
    _, counts, s = _run(
        "v1.1", "s09", "CloudTrail is enabled in all regions and reviewed monthly."
    )
    # The trail and the review are both in scope, and one control covers both.
    assert counts["areas_covered"] == counts["areas_by_hand"] == 2
    assert counts["failing_hand_review"] == 1
    lines = "\n".join(headline({"aggregate": {"counts": counts}, "incomplete": []}))
    assert "to check by hand: 1 (possible false passes: 1)." in lines
    assert "In-scope areas covered only by a control to check by hand: 2" in lines
