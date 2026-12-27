"""Answer key v1.2: v1.1 plus one keyword for access reviews."""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals.answer_key import DEFAULT_ANSWER_KEY, load_answer_key  # noqa: E402
from evals.mapping import map_finding, racm_controls  # noqa: E402
from evals.pipeline import expand_racm  # noqa: E402

V1_1 = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.1.yaml")
V1_2 = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.2.yaml")
KEY = load_answer_key(V1_2)
HEADER = ("version", "status", "reviewed_by", "reviewed_on", "authored_with")


def _match(description, scenario="s11", result="Not tested"):
    controls = [{"control_id": "C", "description": description}]
    finding = {"control_id": "C", "result": result}
    chosen = next(s for s in KEY.scenarios if s.id.startswith(scenario))
    racm = racm_controls(expand_racm({"controls": controls}, "t"))
    record = map_finding(finding, racm, {}, KEY, chosen)
    return record["area"], record["other_areas"]


def test_key_is_signed_off_and_is_the_default():
    assert (KEY.status, KEY.reviewed_by) == ("REVIEWED", "Tiago (tvobrachini)")
    assert DEFAULT_ANSWER_KEY == V1_2
    assert load_answer_key().version == "1.2.0"


def test_one_keyword_is_the_only_difference_from_v1_1():
    old, new = (yaml.safe_load(p.read_text(encoding="utf-8")) for p in (V1_1, V1_2))
    for data in (old, new):
        for field in HEADER:
            data.pop(field)
    keywords = new["areas"]["access_review"]["keywords"]
    added = [k for k in keywords if k not in old["areas"]["access_review"]["keywords"]]
    assert len(added) == 1
    keywords.remove(added[0])
    assert new == old


@pytest.mark.parametrize(
    "description",
    [
        "Access to the billing system is reviewed quarterly.",
        "Access to production servers and databases is periodically reviewed.",
    ],
)
def test_a_review_of_access_to_a_system_is_an_access_review(description):
    assert _match(description) == ("access_review", [])


@pytest.mark.parametrize(
    "description,area",
    [
        (
            "Access to source code is restricted, and changes are reviewed "
            "before deployment.",
            "change_management",
        ),
        ("Access to the AWS account requires MFA.", "iam_mfa"),
    ],
)
def test_a_review_of_something_else_is_not_an_access_review(description, area):
    assert _match(description) == (area, [])


def test_a_pass_on_public_access_is_still_scored():
    control = "Public access to S3 buckets is reviewed monthly."
    assert _match(control, "s05", "No exception") == ("s3_public_access", [])


def test_a_pass_on_a_setting_and_a_review_of_access_is_checked_by_hand():
    control = (
        "Access to the AWS console requires MFA for every IAM user and is "
        "reviewed monthly."
    )
    area, by_hand = _match(control, "s01", "No exception")
    assert (area, set(by_hand)) == (None, {"iam_mfa", "access_review"})
