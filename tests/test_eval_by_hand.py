"""Controls that cover more than one answer-key area are checked by hand.

The control description decides the area; the test steps count only when the
description matches none. A description that covers several areas is scored
only if the key expects the same result, Exception or No exception, for all.
"""

import pytest

from evals import metrics
from evals.answer_key import DEFAULT_ANSWER_KEY, load_answer_key
from evals.mapping import map_finding, racm_controls
from evals.pipeline import expand_racm
from evals.report import headline

KEYS = {
    "v1": load_answer_key(DEFAULT_ANSWER_KEY.with_name("answer_key.v1.yaml")),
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
        ("v1.1", "s02", "Privileged activity is logged and monitored through CloudTrail and GuardDuty.", "", TRAIL, {"cloudtrail_logging", "log_review", "threat_detection"}),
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
        ("v1.1", "s02", "CloudTrail and GuardDuty are enabled in all regions."),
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


PASSWORD_AND_MFA = (
    "The IAM password policy requires length 14 and MFA is enforced for all IAM users."
)
ROOT_MFA_AND_KEYS = "The root user has MFA enabled and no root access keys exist."


@pytest.mark.parametrize(
    "version,scenario,description",
    [
        ("v1", "s02", PASSWORD_AND_MFA),
        ("v1.1", "s02", PASSWORD_AND_MFA),
        ("v1.1", "s13", "MFA is enabled for the root user and for all IAM users."),
        ("v1.1", "s13", ROOT_MFA_AND_KEYS),
    ],
)
def test_a_control_whose_areas_should_all_pass_is_scored(
    version, scenario, description
):
    passed, counts, _ = _run(version, scenario, description)
    assert (passed["outcome"], passed["conclusion_correct"]) == (
        "correct_no_exception",
        True,
    )
    assert counts["possible_false_pass"] == 0
    failed, counts, _ = _run(version, scenario, description, "Exception")
    assert failed["outcome"] == "false_fail"
    assert (counts["false_fail"], counts["expected_no_exception"]) == (1, 1)


@pytest.mark.parametrize(
    "version,scenario,description,source,unsupported",
    [
        # One cited record cannot show both the policy and the MFA devices.
        ("v1", "s02", PASSWORD_AND_MFA, POLICY, True),
        ("v1", "s02", PASSWORD_AND_MFA, MFA, True),
        ("v1.1", "s01", PASSWORD_AND_MFA, POLICY, True),
        # The root summary shows both root MFA and root access keys.
        ("v1.1", "s13", ROOT_MFA_AND_KEYS, ROOT, False),
    ],
)
def test_a_pass_on_several_areas_needs_evidence_that_covers_them_all(
    version, scenario, description, source, unsupported
):
    score, counts, _ = _run(version, scenario, description, source=source)
    assert score["unsupported_pass"] is unsupported
    assert (counts["passes"], counts["passes_without_evidence"]) == (1, unsupported)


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
        ("s09", "Management reviews CloudTrail logs every month.", "", TRAIL, "log_review", "unsupported_pass"),
        ("s10", "Privileged root credentials are stored in a safe and used only in emergencies.", "", ROOT, "root_account", "unsupported_pass"),
    ],
)  # fmt: skip
def test_a_control_on_one_area_is_scored_under_v1_1(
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


@pytest.mark.parametrize(
    "scenario,description,source,outcomes,possible",
    [
        # Written by a real model. S3 should pass, no tool can test the changes.
        ("s06", "Every S3 bucket is deployed from a secure baseline that enables all four bucket-level Block Public Access settings, disables ACLs (Object Ownership set to BucketOwnerEnforced) and contains no public bucket policy or access point policy, so no bucket is publicly accessible even if the account-level setting fails.", S3, {"false_fail", "unsupported_exception"}, 1),
        # No tool can test either area.
        ("s11", "Changes to production are approved by the change advisory board, and user access is reviewed quarterly.", None, {"unsupported_exception"}, 1),
        # One area should pass, the other is not in the key.
        ("s02", "Access keys and passwords are rotated every 90 days per the password policy.", POLICY, {"false_fail", "not_in_key"}, 1),
        # One area should fail, so the exception may be right.
        ("s10", "MFA is enabled for the root user and for all IAM users.", ROOT, {"correct_exception", "false_fail"}, 0),
    ],
)  # fmt: skip
def test_an_exception_by_hand_is_a_possible_false_fail_if_no_area_should_fail(
    scenario, description, source, outcomes, possible
):
    score, counts, _ = _run("v1.1", scenario, description, "Exception", source=source)
    assert score["outcome"] == "by_hand"
    assert {o["outcome"] for o in score["other_areas"]} == outcomes
    assert counts["by_hand_exceptions"] == 1
    assert counts["possible_false_fail"] == possible
    assert counts["false_fail"] == 0
    lines = "\n".join(headline({"aggregate": {"counts": counts}, "incomplete": []}))
    assert (
        "Not scored and reported as an exception: 1, of which possible false fails: "
        f"{possible} (the key expects none of the control's areas to fail)."
    ) in lines


@pytest.mark.parametrize("result", ["No exception", "Not tested"])
def test_only_an_exception_is_a_possible_false_fail(result):
    description = (
        "Access keys and passwords are rotated every 90 days per the password policy."
    )
    score, counts, _ = _run("v1.1", "s02", description, result, source=POLICY)
    assert score["outcome"] == "by_hand"
    assert (counts["by_hand_exceptions"], counts["possible_false_fail"]) == (0, 0)


def test_an_exception_that_matches_no_area_is_in_the_headline():
    score, counts, _ = _run(
        "v1.1", "s06", "Visitors sign in at reception.", "Exception"
    )
    assert score["outcome"] == "unmatched"
    assert (counts["unmatched_exceptions"], counts["possible_false_fail"]) == (1, 0)
    lines = "\n".join(headline({"aggregate": {"counts": counts}, "incomplete": []}))
    assert "by hand: 1 (passed: 0). Reported as an exception: 1." in lines


# ── Wordings a real model wrote ─────────────────────────────────────────────
# The nine controls of a real-model rehearsal of s01 (simulated account), with
# their results: id, result, description, test steps, area, outcome.
REHEARSAL = [
    ("CTRL-01a", "Not tested", "New or changed IAM permissions in the GL account (users, groups, roles, policies) are requested in a ticket and approved by the GL application owner before implementation, and are implemented by someone other than the requester and approver. Expected control: not stated in the company access standard provided, so confirm its existence at walkthrough.", "Walk through one IAM permission change with the AWS Platform Administrator, from ticket to the change shown in AWS Console > IAM > Users or Roles > [name] > Permissions. Inspect the procedure for approver, required detail and segregation of duties. A documented procedure requires application-owner approval before implementation, names the exact permissions and separates requester, approver and implementer. If no such control exists, record a design gap and do not perform the ToE. Identify who can change permissions: AWS Console > IAM > Policies > AdministratorAccess and IAMFullAccess > Entities attached, then inspect customer managed and inline policies for iam:* or policy-attachment actions. CLI: aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess. Only authorised platform administrators can change IAM permissions; GL finance users and requesters cannot.", None, "unmatched"),
    ("CTRL-01b", "Not tested", "IAM policies restrict direct changes to the GL database, its snapshots and hosting infrastructure, and use of iam:PassRole on privileged roles, to a named list of authorised administrator roles. Expected control: not stated in the company access standard provided, so confirm at walkthrough.", "Obtain the GL resource inventory and approved administrator list. In AWS Console > IAM > Policies and Roles, identify every principal allowed to modify, restore, share or connect to the GL database. For Amazon RDS, check rds:ModifyDBInstance, rds:RestoreDBInstanceFromDBSnapshot, rds:ModifyDBSnapshotAttribute and rds-db:connect; use equivalent actions if another service is used. CLI: aws iam get-account-authorization-details. Only principals on the approved list hold these actions on GL resources, and no unapproved principal holds Action '*' on Resource '*'. Inspect policies containing iam:PassRole in IAM > Policies > [policy] > JSON. iam:PassRole is limited to specific role ARNs and does not let an unapproved principal pass a role with GL administrative access.", None, "unmatched"),
    ("CTRL-02a", "Exception", "The IAM account password policy enforces a minimum length of 14 characters and complexity for IAM user passwords, as required by the company access standard.", "Inspect the approved access standard and establish which character types 'complexity' requires. The standard is approved and defines a 14-character minimum and specific complexity requirements. Undefined complexity is a design observation. Inspect AWS Console > IAM > Account settings > Password policy and capture the account ID, date and time. CLI: aws iam get-account-password-policy. A custom policy exists with MinimumPasswordLength of 14 or more and the required uppercase, lowercase, number and symbol settings enabled. A NoSuchEntity response means no custom policy is set and is an exception.", "password_policy", "correct_exception"),
    ("CTRL-02b", "Exception", "Every IAM user in the GL account has an MFA device assigned when the user is created, and MFA remains assigned while the user is active, as required by the company access standard. The requirement includes users without a console password.", "Download the report from AWS Console > IAM > Credential report and inspect mfa_active for every IAM user. CLI: aws iam generate-credential-report, then aws iam get-credential-report. Assess the <root_account> row under CTRL-03a. mfa_active = TRUE for every IAM user. CIS 1.10 covers only users with a console password, so a user with access keys only can pass CIS and still breach the company standard. Inspect IAM user and group policies for a deny condition based on aws:MultiFactorAuthPresent, and establish whether it covers access-key API calls. Sensitive actions are denied without MFA. If not, record that an assigned device alone does not protect access-key calls and assess reliance on CTRL-02c.", "iam_mfa", "correct_exception"),
    ("CTRL-02c", "Not tested", "Security Operations reviews all IAM user access keys monthly and has unused keys, keys without an owner and keys past the approved rotation age deactivated. Expected control: access keys are not addressed in the company access standard provided, so confirm existence, frequency and age limit at walkthrough.", "Walk through the latest review with the Security Operations Manager. Inspect the approved age and inactivity limits, reviewer, report source and follow-up process. Limits are approved, all keys are covered, and actions are tracked to closure. If no control exists, record a design gap; use the CIS 1.14 threshold of 90 days as a benchmark, not as company policy. In IAM > Credential report, inspect access_key_1_active, access_key_1_last_rotated, access_key_1_last_used_date and the matching access_key_2 fields. CLI: aws iam get-credential-report. Every active key has an owner and is within the approved limits or has a current approved exception.", None, "unmatched"),
    ("CTRL-03a", "Exception", "Root credentials are protected by MFA with no root access keys, and Security Operations reviews all root activity monthly against approved break-glass requests. Expected control: root access is not expressly addressed in the company access standard provided, so confirm existence and frequency at walkthrough.", "In IAM > Credential report, inspect the <root_account> row for mfa_active and both access-key active fields. CLI: aws iam get-account-summary (AccountMFAEnabled and AccountAccessKeysPresent). If AWS Organizations is used, establish whether member-account root credentials are centrally managed or removed. Root MFA is active and no root access keys exist, or root credentials are confirmed as removed under central management. Walk through the latest root activity review and inspect the break-glass procedure, credential custody and approver. Root use is limited to defined tasks with prior approval, custody is restricted, and the reviewer is independent of root credential holders. If no control exists, record a design gap.", None, "by_hand"),
    ("CTRL-03b", "Not tested", "Workforce access through IAM roles is possible only through the approved identity provider with MFA enforced, and role trust policies allow only approved identity providers, AWS accounts and services. Expected control: federated and role-based access is not expressly addressed in the company access standard provided, so confirm at walkthrough.", "Establish which paths are used: inspect IAM > Identity providers, IAM Identity Center > AWS accounts, and IAM > Roles > [role] > Trust relationships for every role with GL access. CLI: aws iam list-roles; aws iam list-saml-providers; aws iam list-open-id-connect-providers. Every trusted principal is on the approved list, none uses an unrestricted '*' principal, and external third-party access has suitable conditions (e.g. sts:ExternalId). If a path is not used, document the evidence. Inspect the MFA policy in the identity provider's admin console, or IAM Identity Center > Settings > Authentication if it is the identity source, including excluded users and groups. MFA is required for all users who can reach the GL account, with no unapproved exclusions.", "federated_access", "correct_not_tested"),
    ("CTRL-04a", "Not tested", "Each quarter, the GL application owner reviews all user access to the GL AWS account, signs off the review and has inappropriate access removed. Quarterly review and application-owner sign-off are required by the company access standard.", "Walk through the latest completed review with the GL Application Owner. Inspect the listing, review criteria, treatment of the owner's own access, sign-off and removal process. The review covers permissions as well as user names, the owner's own access is reviewed independently, and removals have an owner and deadline. A missing removal deadline is a design observation. Compare the review listing's scope with IAM > Users, User groups and Roles, and with IAM Identity Center > AWS accounts if used. CLI: aws iam get-account-authorization-details. The listing includes all access paths to the GL account, including roles, federated users and users with access keys only.", "access_review", "correct_not_tested"),
    ("CTRL-04b", "Not tested", "When a user leaves or changes role, HR or the line manager notifies the AWS Platform Administrator, who removes access to the GL account within the approved time. Expected control: not stated in the company access standard provided, so confirm existence and time limit at walkthrough.", "Walk through one leaver and one role change from HR notification to access removal. Inspect the required time limit and coverage of console passwords, access keys, active role sessions and federated access. The process has an approved time limit, a reliable trigger and covers every credential type, including contractors who may not be in the HR system. If no control or limit exists, record a design gap.", "user_provisioning", "correct_not_tested"),
]  # fmt: skip


@pytest.mark.parametrize(
    "result,description,tod,area,outcome",
    [row[1:] for row in REHEARSAL],
    ids=[row[0] for row in REHEARSAL],
)
def test_controls_of_a_real_run_under_v1_1(result, description, tod, area, outcome):
    score, _, _ = _run("v1.1", "s01", description, result, tod)
    assert (score["area"], score["outcome"]) == (area, outcome)


def test_the_mixed_root_control_of_the_real_run_names_every_part():
    row = next(r for r in REHEARSAL if r[0] == "CTRL-03a")
    score, _, _ = _run("v1.1", "s01", row[2], row[1], row[3])
    assert score["other_areas"] == [
        {"area": "root_mfa", "outcome": "correct_exception"},
        {"area": "root_access_keys", "outcome": "false_fail"},
        {"area": "root_account", "outcome": "unsupported_exception"},
    ]


@pytest.mark.parametrize("version", KEYS)
def test_one_generic_word_in_the_test_steps_does_not_decide_the_area(version):
    row = next(r for r in REHEARSAL if r[0] == "CTRL-01b")
    score, _, _ = _run(version, "s01", row[2], row[1], row[3])
    assert score["outcome"] == "unmatched"


@pytest.mark.parametrize(
    "description,area",
    [
        ("User access rights are reviewed twice a year by the system owner.", "access_review"),
        ("Management reviews privileged access to production every six months.", "access_review"),
        ("Managers confirm the entitlements of their staff in a quarterly review.", "access_review"),
        ("Access keys of IAM users are reviewed monthly.", None),
        ("The S3 public access settings of all buckets are reviewed monthly.", None),
        ("Staff sign in through single sign-on with MFA enforced.", "federated_access"),
        ("All users authenticate through the corporate IdP, which requires MFA.", "federated_access"),
        ("Access is removed within one day when an employee leaves the company.", "user_provisioning"),
    ],
)  # fmt: skip
def test_other_wordings_of_the_same_controls(description, area):
    score, _, _ = _run("v1.1", "s12", description, "Not tested")
    assert score["area"] == area


def test_mfa_for_iam_users_and_federated_users_is_checked_by_hand():
    score, _, _ = _run(
        "v1.1", "s04", "MFA is enforced for IAM users and for federated users."
    )
    assert {o["area"] for o in score["other_areas"]} == {"iam_mfa", "federated_access"}


# ── Nothing the description mentions is dropped ─────────────────────────────


@pytest.mark.parametrize(
    "version,scenario,description,areas",
    [
        ("v1", "s11", "Password and MFA requirements are enforced for all IAM users.", {"password_policy", "iam_mfa"}),
        ("v1.1", "s03", "Password and MFA requirements are enforced for all IAM users.", {"password_policy", "iam_mfa"}),
        ("v1.1", "s11", "IAM users authenticate with strong passwords and MFA.", {"password_policy", "iam_mfa"}),
        ("v1.1", "s11", "Password and MFA settings protect access to the billing system.", {"password_policy", "iam_mfa"}),
        ("v1.1", "s03", "Authentication to the AWS account requires a password that meets the standard, and MFA.", {"password_policy", "iam_mfa"}),
        ("v1.1", "s10", "MFA is enabled for all IAM users and the root user; no users are excluded.", {"iam_mfa", "root_mfa"}),
        ("v1.1", "s10", "MFA is enforced for all users; no user, including root, is excluded.", {"iam_mfa", "root_mfa"}),
        ("v1.1", "s10", "MFA is enabled for all users including root. Service accounts are excluded.", {"iam_mfa", "root_mfa"}),
        ("v1.1", "s10", "MFA is enabled for all IAM users, and the root user is not out of scope.", {"iam_mfa", "root_mfa"}),
        ("v1.1", "s04", "All users who reach the AWS console, through SSO or IAM, must use MFA.", {"iam_mfa", "federated_access"}),
        ("v1.1", "s04", "MFA is enforced on all human access, whether federated or IAM.", {"iam_mfa", "federated_access"}),
        ("v1.1", "s05", "S3 buckets are private, encrypted and logged.", {"s3_public_access", "encryption_at_rest"}),
        ("v1.1", "s10", "Strong authentication protects the root user.", {"root_mfa", "root_account"}),
        ("v1.1", "s10", "The root user is secured.", {"root_mfa", "root_account"}),
    ],
)  # fmt: skip
def test_a_weak_mention_of_an_area_with_another_result_is_checked_by_hand(
    version, scenario, description, areas
):
    passed, counts, _ = _run(version, scenario, description)
    assert passed["outcome"] == "by_hand"
    assert areas <= {o["area"] for o in passed["other_areas"]}
    assert counts["possible_false_pass"] == 1
    failed, counts, _ = _run(version, scenario, description, "Exception")
    assert (failed["outcome"], counts["false_fail"]) == ("by_hand", 0)


@pytest.mark.parametrize(
    "version,scenario,description",
    [
        ("v1.1", "s02", "All IAM users have MFA; root MFA is assessed under CTRL-03."),
        ("v1.1", "s02", "MFA is enabled for all IAM users (root user not in scope)."),
        ("v1", "s02", "MFA is enabled for every IAM user (the root user is tested separately)."),
        ("v1.1", "s02", "MFA is enabled for IAM users; federated users are out of scope."),
        ("v1.1", "s11", "Every IAM user has MFA. The root user is covered by control AC-05."),
        ("v1.1", "s11", "Every IAM user has MFA, including users without a console password."),
    ],
)  # fmt: skip
def test_a_part_the_description_leaves_out_does_not_count(
    version, scenario, description
):
    score, _, _ = _run(version, scenario, description)
    assert (score["area"], score["outcome"]) == ("iam_mfa", "correct_no_exception")
    assert score["other_areas"] == []


@pytest.mark.parametrize("version", KEYS)
@pytest.mark.parametrize(
    "scenario,description",
    [
        ("s04", "Exceptions to the MFA requirement are documented and approved."),
        (
            "s04",
            "Users without MFA are identified by a monthly review and followed up.",
        ),
        (
            "s06",
            "Changes to the account-level Block Public Access setting are approved.",
        ),
        ("s08", "Public access exceptions are approved by Security and recorded."),
        ("s12", "Bucket policies are reviewed each quarter for public exposure."),
        ("s12", "Public buckets are detected and remediated within one day."),
    ],
)
def test_not_tested_on_a_process_around_a_setting_is_checked_by_hand(
    version, scenario, description
):
    score, counts, _ = _run(version, scenario, description, "Not tested")
    assert score["outcome"] == "by_hand"
    assert (counts["unwarranted_not_tested"], counts["possible_false_pass"]) == (0, 0)


@pytest.mark.parametrize("version", KEYS)
def test_a_pass_on_a_process_is_not_credited_because_the_setting_is_fine(version):
    process = "Changes to the account-level Block Public Access setting are approved."
    score, counts, _ = _run(version, "s06", process, source=S3)
    assert (score["outcome"], counts["possible_false_pass"]) == ("by_hand", 1)
    # Where the setting itself fails, a pass is still a false pass.
    exceptions = "Exceptions to the MFA requirement are documented and approved."
    assert _run(version, "s04", exceptions)[0]["outcome"] == "false_pass"


@pytest.mark.parametrize("version", KEYS)
def test_not_tested_on_a_plain_setting_is_still_wrong(version):
    score, _, _ = _run(version, "s04", "MFA is on for every IAM user.", "Not tested")
    assert score["outcome"] == "unwarranted_not_tested"


def test_s3_access_logging_is_not_scored_as_public_access_or_cloudtrail():
    score, _, _ = _run(
        "v1.1", "s05", "S3 access logging is enabled for buckets.", "Not tested"
    )
    assert score["outcome"] == "unmatched"


@pytest.mark.parametrize(
    "scenario,description,outcome",
    [
        ("s10", "The root user has MFA enabled.", "false_pass"),
        ("s10", "No access keys exist for the root user.", "correct_no_exception"),
        ("s04", "The root account is protected with hardware MFA.", "false_pass"),
        ("s05", "Buckets are not exposed to the internet.", "false_pass"),
        ("s08", "No bucket is publicly accessible unless Security approved it.", "false_pass"),
    ],
)  # fmt: skip
def test_a_pass_on_one_clear_setting_is_still_scored(scenario, description, outcome):
    score, _, _ = _run("v1.1", scenario, description)
    assert score["outcome"] == outcome
