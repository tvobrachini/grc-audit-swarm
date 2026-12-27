"""Answer key v1.2: v1.1 plus one keyword for access reviews."""

import pytest
import yaml

from evals.answer_key import DEFAULT_ANSWER_KEY, load_answer_key
from evals.mapping import map_finding, racm_controls
from evals.pipeline import expand_racm

V1_1 = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.1.yaml")
V1_2 = DEFAULT_ANSWER_KEY.with_name("answer_key.v1.2.yaml")
KEY = load_answer_key(V1_2)
HEADER = ("version", "status", "reviewed_by", "reviewed_on", "authored_with")


def _match(description):
    controls = [{"control_id": "C", "description": description}]
    finding = {"control_id": "C", "result": "Not tested"}
    s11 = next(s for s in KEY.scenarios if s.id.startswith("s11"))
    racm = racm_controls(expand_racm({"controls": controls}, "t"))
    record = map_finding(finding, racm, {}, KEY, s11)
    return record["area"], record["other_areas"]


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
