"""
Unit tests for swarm.tools.aws_checks using botocore's Stubber.

Stubber validates every request and response against the real AWS service
model, so these tests pin the exact API calls and parameters (including the
S3 Control AccountId and IAM pagination markers). They also cover the
branches moto does not implement faithfully (see tests/eval/):
GetBucketPolicyStatus, AccessDenied on individual reads, and IAM pagination.
"""

import datetime
import os
import sys

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm.tools.aws_checks import (  # noqa: E402
    NO_PASSWORD_POLICY_FINDING,
    check_bucket_public_access,
    collect_access_key_age,
    collect_cloudtrail_trails,
    collect_guardduty_detectors,
    collect_iam_access_analyzer,
    collect_iam_users_mfa,
    collect_kms_key_rotation,
    collect_password_policy,
    collect_s3_public_access,
    describe_error,
    failed_lines,
    get_account_bpa,
    get_caller_identity,
    to_payload,
)

ACCOUNT_ID = "111122223333"
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"
OWNER = {"ID": "a" * 64, "DisplayName": "owner"}


def _client(service, region="us-east-1"):
    return boto3.client(
        service,
        region_name=region,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",  # pragma: allowlist secret
    )


def _bpa(**flags):
    return {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": flags.get("BlockPublicAcls", False),
            "IgnorePublicAcls": flags.get("IgnorePublicAcls", False),
            "BlockPublicPolicy": flags.get("BlockPublicPolicy", False),
            "RestrictPublicBuckets": flags.get("RestrictPublicBuckets", False),
        }
    }


def _layer(**flags):
    return {"status": "configured", **_bpa(**flags)["PublicAccessBlockConfiguration"]}


NOT_CONFIGURED = {"status": "not configured"}
UNKNOWN_LAYER = {"status": "unknown", "error": "AccessDenied: denied"}


def _acl(*grants):
    return {
        "Owner": OWNER,
        "Grants": [
            {
                "Grantee": {"Type": "CanonicalUser", **OWNER},
                "Permission": "FULL_CONTROL",
            }
        ]
        + [
            {"Grantee": {"Type": "Group", "URI": uri}, "Permission": perm}
            for uri, perm in grants
        ],
    }


class _Bucket:
    """Queue the three per-bucket reads on an S3 Stubber, in call order."""

    def __init__(self, stub: Stubber, name: str = "bkt"):
        self.stub, self.name = stub, name

    def bpa(self, response=None, error=None):
        if error:
            self.stub.add_client_error(
                "get_public_access_block",
                service_error_code=error,
                expected_params={"Bucket": self.name},
            )
        else:
            self.stub.add_response(
                "get_public_access_block", response, {"Bucket": self.name}
            )
        return self

    def policy(self, is_public=None, error=None):
        if error:
            self.stub.add_client_error(
                "get_bucket_policy_status",
                service_error_code=error,
                expected_params={"Bucket": self.name},
            )
        else:
            self.stub.add_response(
                "get_bucket_policy_status",
                {"PolicyStatus": {"IsPublic": is_public}},
                {"Bucket": self.name},
            )
        return self

    def acl(self, response=None, error=None):
        if error:
            self.stub.add_client_error(
                "get_bucket_acl",
                service_error_code=error,
                expected_params={"Bucket": self.name},
            )
        else:
            self.stub.add_response("get_bucket_acl", response, {"Bucket": self.name})
        return self


def _evaluate(
    account_layer,
    *,
    bpa=None,
    bpa_error=None,
    policy=None,
    policy_error=None,
    acl=None,
    acl_error=None,
):
    s3 = _client("s3")
    with Stubber(s3) as stub:
        _Bucket(stub).bpa(bpa, bpa_error).policy(policy, policy_error).acl(
            acl, acl_error
        )
        result = check_bucket_public_access(s3, "bkt", account_layer)
        stub.assert_no_pending_responses()
    return result


NO_BPA = "NoSuchPublicAccessBlockConfiguration"


# ─── Bucket decision logic ───────────────────────────────────────────────────


class TestBucketVerdict:
    def test_nothing_public_no_bpa_is_not_public(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa_error=NO_BPA,
            policy_error="NoSuchBucketPolicy",
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["EffectivePublic"] is False
        assert r["Reasons"] == [] and r["Unknowns"] == []
        assert r["PolicyIsPublic"] is False

    def test_partial_bpa_with_nothing_public_is_not_public(self):
        """Regression: the old check flagged any partial BPA as public."""
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(BlockPublicAcls=True),
            policy_error="NoSuchBucketPolicy",
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["BlockPublicAccess"]["Effective"]["BlockPublicAcls"] is True
        assert r["BlockPublicAccess"]["Effective"]["IgnorePublicAcls"] is False

    def test_public_policy_is_public(self):
        r = _evaluate(NOT_CONFIGURED, bpa_error=NO_BPA, policy=True, acl=_acl())
        assert r["Verdict"] == "PUBLIC"
        assert r["Reasons"] == ["public bucket policy"]

    def test_non_public_policy_is_not_public(self):
        r = _evaluate(NOT_CONFIGURED, bpa_error=NO_BPA, policy=False, acl=_acl())
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["PolicyIsPublic"] is False

    def test_public_policy_neutralised_by_bucket_restrict_public_buckets(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(RestrictPublicBuckets=True),
            policy=True,
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert "RestrictPublicBuckets is on at the bucket level" in r["Notes"][0]

    def test_public_policy_neutralised_by_account_restrict_public_buckets(self):
        r = _evaluate(
            _layer(RestrictPublicBuckets=True),
            bpa_error=NO_BPA,
            policy=True,
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert "account level" in r["Notes"][0]

    def test_block_public_policy_alone_does_not_neutralise_existing_policy(self):
        """BlockPublicPolicy only rejects new public policies; it does not
        restrict access through a public policy already in place."""
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(BlockPublicPolicy=True, BlockPublicAcls=True),
            policy=True,
            acl=_acl(),
        )
        assert r["Verdict"] == "PUBLIC"

    @pytest.mark.parametrize(
        "uri,perm,reason",
        [
            (ALL_USERS, "READ", "ACL grants AllUsers READ"),
            (AUTH_USERS, "READ", "ACL grants AuthenticatedUsers READ"),
            (ALL_USERS, "WRITE", "ACL grants AllUsers WRITE"),
            (AUTH_USERS, "FULL_CONTROL", "ACL grants AuthenticatedUsers FULL_CONTROL"),
        ],
    )
    def test_public_acl_grants_are_public(self, uri, perm, reason):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa_error=NO_BPA,
            policy_error="NoSuchBucketPolicy",
            acl=_acl((uri, perm)),
        )
        assert r["Verdict"] == "PUBLIC"
        assert r["Reasons"] == [reason]

    def test_log_delivery_group_is_not_public(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa_error=NO_BPA,
            policy_error="NoSuchBucketPolicy",
            acl=_acl((LOG_DELIVERY, "WRITE")),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["PublicAclGrants"] == []

    def test_public_acl_ignored_by_account_ignore_public_acls(self):
        r = _evaluate(
            _layer(IgnorePublicAcls=True),
            bpa_error=NO_BPA,
            policy_error="NoSuchBucketPolicy",
            acl=_acl((ALL_USERS, "READ")),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["PublicAclGrants"] == ["AllUsers READ"]
        assert "IgnorePublicAcls is on at the account level" in r["Notes"][0]

    def test_block_public_acls_alone_does_not_neutralise_existing_acl(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(BlockPublicAcls=True),
            policy_error="NoSuchBucketPolicy",
            acl=_acl((ALL_USERS, "READ")),
        )
        assert r["Verdict"] == "PUBLIC"

    def test_policy_and_acl_both_public_list_both_reasons(self):
        r = _evaluate(
            NOT_CONFIGURED, bpa_error=NO_BPA, policy=True, acl=_acl((ALL_USERS, "READ"))
        )
        assert r["Reasons"] == ["public bucket policy", "ACL grants AllUsers READ"]

    def test_effective_flags_are_account_or_bucket(self):
        r = _evaluate(
            _layer(IgnorePublicAcls=True),
            bpa=_bpa(RestrictPublicBuckets=True),
            policy=True,
            acl=_acl((ALL_USERS, "READ")),
        )
        eff = r["BlockPublicAccess"]["Effective"]
        assert eff == {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        }
        assert r["Verdict"] == "NOT_PUBLIC"


class TestUnknowns:
    def test_policy_status_access_denied_is_unknown_not_guessed(self):
        r = _evaluate(
            NOT_CONFIGURED, bpa_error=NO_BPA, policy_error="AccessDenied", acl=_acl()
        )
        assert r["Verdict"] == "UNKNOWN"
        assert r["EffectivePublic"] is None
        assert r["PolicyIsPublic"] is None
        assert "bucket policy status unknown (AccessDenied" in r["Unknowns"][0]

    def test_policy_status_unknown_but_restrict_public_buckets_on_is_not_public(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(RestrictPublicBuckets=True),
            policy_error="AccessDenied",
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"

    def test_failed_read_is_surfaced_even_when_verdict_is_decided(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa=_bpa(RestrictPublicBuckets=True),
            policy_error="AccessDenied",
            acl=_acl(),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert r["Unknowns"] == ["bucket policy status unknown (AccessDenied)"]

    def test_acl_access_denied_is_unknown(self):
        r = _evaluate(
            NOT_CONFIGURED, bpa_error=NO_BPA, policy=False, acl_error="AccessDenied"
        )
        assert r["Verdict"] == "UNKNOWN"
        assert r["PublicAclGrants"] is None
        assert any("bucket ACL unknown" in u for u in r["Unknowns"])

    def test_known_public_wins_over_unknown(self):
        r = _evaluate(
            NOT_CONFIGURED, bpa_error=NO_BPA, policy=True, acl_error="AccessDenied"
        )
        assert r["Verdict"] == "PUBLIC"
        assert r["Unknowns"]

    def test_bucket_bpa_denied_with_public_acl_is_unknown(self):
        r = _evaluate(
            NOT_CONFIGURED,
            bpa_error="AccessDenied",
            policy_error="NoSuchBucketPolicy",
            acl=_acl((ALL_USERS, "READ")),
        )
        assert r["Verdict"] == "UNKNOWN"
        assert r["BlockPublicAccess"]["Bucket"]["status"] == "unknown"
        assert any(
            "IgnorePublicAcls could not be determined" in u for u in r["Unknowns"]
        )
        assert any(
            "bucket-level Block Public Access unknown" in u for u in r["Unknowns"]
        )

    def test_account_bpa_unknown_but_bucket_ignores_acls_is_not_public(self):
        r = _evaluate(
            UNKNOWN_LAYER,
            bpa=_bpa(IgnorePublicAcls=True),
            policy_error="NoSuchBucketPolicy",
            acl=_acl((ALL_USERS, "READ")),
        )
        assert r["Verdict"] == "NOT_PUBLIC"
        assert any(
            "account-level Block Public Access unknown" in u for u in r["Unknowns"]
        )

    def test_policy_status_without_is_public_is_unknown(self):
        s3 = _client("s3")
        with Stubber(s3) as stub:
            b = _Bucket(stub).bpa(error=NO_BPA)
            stub.add_response(
                "get_bucket_policy_status", {"PolicyStatus": {}}, {"Bucket": "bkt"}
            )
            b.acl(_acl())
            r = check_bucket_public_access(s3, "bkt", NOT_CONFIGURED)
        assert r["Verdict"] == "UNKNOWN"


# ─── Account-level Block Public Access ───────────────────────────────────────


class TestGetCallerIdentity:
    def test_returns_account_id_and_redacted_arn(self):
        sts = _client("sts")
        with Stubber(sts) as sts_stub:
            sts_stub.add_response(
                "get_caller_identity",
                {
                    "Account": ACCOUNT_ID,
                    "UserId": "AIDEXAMPLE",
                    "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/auditor",
                },
                {},
            )
            account_id, arn = get_caller_identity(sts)
        assert account_id == ACCOUNT_ID
        assert arn == "arn:aws:iam::[REDACTED]:user/auditor"
        assert ACCOUNT_ID not in arn

    def test_no_arn_in_response_returns_none(self):
        sts = _client("sts")
        with Stubber(sts) as sts_stub:
            sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID}, {})
            account_id, arn = get_caller_identity(sts)
        assert account_id == ACCOUNT_ID
        assert arn is None

    def test_failure_returns_none_none_and_is_redacted_in_logs(self, caplog):
        sts = _client("sts")
        with Stubber(sts) as sts_stub:
            sts_stub.add_client_error(
                "get_caller_identity", service_error_code="ExpiredToken"
            )
            with caplog.at_level("WARNING"):
                account_id, arn = get_caller_identity(sts)
        assert (account_id, arn) == (None, None)
        assert "ExpiredToken" in caplog.text


class TestAccountBpa:
    def test_reads_account_bpa_with_caller_account_id(self):
        s3control = _client("s3control")
        with Stubber(s3control) as ctl_stub:
            ctl_stub.add_response(
                "get_public_access_block",
                _bpa(IgnorePublicAcls=True, RestrictPublicBuckets=True),
                {"AccountId": ACCOUNT_ID},
            )
            layer = get_account_bpa(ACCOUNT_ID, s3control)
        assert layer["status"] == "configured"
        assert layer["IgnorePublicAcls"] is True
        assert layer["BlockPublicAcls"] is False
        assert ACCOUNT_ID not in repr(layer)

    def test_not_configured(self):
        s3control = _client("s3control")
        with Stubber(s3control) as ctl_stub:
            ctl_stub.add_client_error(
                "get_public_access_block",
                service_error_code=NO_BPA,
                expected_params={"AccountId": ACCOUNT_ID},
            )
            layer = get_account_bpa(ACCOUNT_ID, s3control)
        assert layer == {"status": "not configured"}

    def test_access_denied_is_unknown_and_redacted(self, caplog):
        s3control = _client("s3control")
        message = f"User: arn:aws:iam::{ACCOUNT_ID}:user/auditor is not authorized"
        with Stubber(s3control) as ctl_stub:
            ctl_stub.add_client_error(
                "get_public_access_block",
                service_error_code="AccessDenied",
                service_message=message,
                expected_params={"AccountId": ACCOUNT_ID},
            )
            with caplog.at_level("WARNING"):
                layer = get_account_bpa(ACCOUNT_ID, s3control)
        assert layer["status"] == "unknown"
        assert "AccessDenied" in layer["error"]
        assert ACCOUNT_ID not in layer["error"]
        assert ACCOUNT_ID not in caplog.text

    def test_no_account_id_is_unknown(self):
        s3control = _client("s3control")
        layer = get_account_bpa(None, s3control)
        assert layer["status"] == "unknown"
        assert "GetCallerIdentity failed" in layer["error"]


class TestCollectS3:
    def test_end_to_end_single_bucket_never_outputs_account_id(self):
        sts, s3control, s3 = _client("sts"), _client("s3control"), _client("s3")
        with (
            Stubber(sts) as sts_stub,
            Stubber(s3control) as ctl_stub,
            Stubber(s3) as s3_stub,
        ):
            sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID}, {})
            ctl_stub.add_client_error(
                "get_public_access_block", service_error_code=NO_BPA
            )
            s3_stub.add_response(
                "list_buckets", {"Buckets": [{"Name": "bkt"}], "Owner": OWNER}
            )
            _Bucket(s3_stub).bpa(error=NO_BPA).policy(True).acl(_acl())
            result = collect_s3_public_access(s3, s3control, sts)
        assert result["Summary"] == {
            "buckets": 1,
            "public": 1,
            "not_public": 0,
            "unknown": 0,
        }
        assert result["Buckets"][0]["Verdict"] == "PUBLIC"
        assert ACCOUNT_ID not in repr(result)


# ─── IAM ─────────────────────────────────────────────────────────────────────


class TestIam:
    def test_no_password_policy_is_a_finding_not_an_error(self):
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_client_error(
                "get_account_password_policy",
                service_error_code="NoSuchEntity",
                http_status_code=404,
            )
            out = collect_password_policy(iam)
        assert out == NO_PASSWORD_POLICY_FINDING
        assert not out.startswith("Error")

    def test_password_policy_access_denied_is_an_error(self):
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_client_error(
                "get_account_password_policy", service_error_code="AccessDenied"
            )
            with pytest.raises(ClientError, match="AccessDenied"):
                collect_password_policy(iam)

    def test_list_users_follows_pagination_marker(self):
        iam = _client("iam")
        created = "2024-01-01T00:00:00Z"

        def user(name):
            return {
                "UserName": name,
                "UserId": "AIDA" + "X" * 16,
                "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}",
                "Path": "/",
                "CreateDate": created,
            }

        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {
                    "Users": [user("u1"), user("u2")],
                    "IsTruncated": True,
                    "Marker": "page2",
                },
                {},
            )
            stub.add_response(
                "list_users",
                {"Users": [user("u3")], "IsTruncated": False},
                {"Marker": "page2"},
            )
            for _ in range(3):
                stub.add_response(
                    "list_mfa_devices", {"MFADevices": [], "IsTruncated": False}
                )
            result = collect_iam_users_mfa(iam)
            stub.assert_no_pending_responses()
        assert sorted(u["UserName"] for u in result["Users"]) == ["u1", "u2", "u3"]
        assert result["Summary"]["without_mfa"] == 3

    def test_list_mfa_devices_follows_pagination_marker(self):
        iam = _client("iam")
        device = {
            "UserName": "u1",
            "SerialNumber": "arn:aws:iam::" + ACCOUNT_ID + ":mfa/u1",
            "EnableDate": "2024-01-01T00:00:00Z",
        }
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {
                    "Users": [
                        {
                            "UserName": "u1",
                            "UserId": "AIDA" + "X" * 16,
                            "Arn": "arn:aws:iam::" + ACCOUNT_ID + ":user/u1",
                            "Path": "/",
                            "CreateDate": "2024-01-01T00:00:00Z",
                        }
                    ],
                    "IsTruncated": False,
                },
                {},
            )
            stub.add_response(
                "list_mfa_devices",
                {"MFADevices": [], "IsTruncated": True, "Marker": "m2"},
                {"UserName": "u1"},
            )
            stub.add_response(
                "list_mfa_devices",
                {"MFADevices": [device], "IsTruncated": False},
                {"UserName": "u1", "Marker": "m2"},
            )
            result = collect_iam_users_mfa(iam)
        assert result["Users"] == [
            {"UserName": "u1", "MFA_Enabled": "Yes", "MFADeviceCount": 1}
        ]

    def test_mfa_access_denied_is_unknown(self):
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {
                    "Users": [
                        {
                            "UserName": "u1",
                            "UserId": "AIDA" + "X" * 16,
                            "Arn": "arn:aws:iam::" + ACCOUNT_ID + ":user/u1",
                            "Path": "/",
                            "CreateDate": "2024-01-01T00:00:00Z",
                        }
                    ],
                    "IsTruncated": False,
                },
                {},
            )
            stub.add_client_error("list_mfa_devices", service_error_code="AccessDenied")
            result = collect_iam_users_mfa(iam)
        assert result["Users"][0]["MFA_Enabled"] == "Unknown"
        assert result["Summary"]["unknown"] == 1

    def test_notes_state_root_user_is_not_covered(self):
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_response("list_users", {"Users": [], "IsTruncated": False}, {})
            result = collect_iam_users_mfa(iam)
        assert any(
            "root user is not returned by iam:ListUsers" in n for n in result["Notes"]
        )


def test_describe_error_redacts_account_ids():
    from botocore.exceptions import ClientError

    err = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": f"arn:aws:iam::{ACCOUNT_ID}:user/x",
            }
        },
        "Op",
    )
    assert describe_error(err) == "AccessDenied: arn:aws:iam::[REDACTED]:user/x"


# ─── Access key age (fail-closed) ────────────────────────────────────────────


class TestAccessKeyAge:
    def _iam_user(self, name: str) -> dict:
        return {
            "UserName": name,
            "UserId": "AIDA" + "X" * 16,
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}",
            "Path": "/",
            "CreateDate": datetime.datetime(2024, 1, 1, tzinfo=datetime.UTC),
        }

    def test_access_denied_returns_unknown_not_pass(self):
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {"Users": [self._iam_user("alice")], "IsTruncated": False},
                {},
            )
            stub.add_client_error(
                "list_access_keys",
                service_error_code="AccessDenied",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/auditor denied",
                expected_params={"UserName": "alice"},
            )
            result = collect_access_key_age(iam)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Summary"]["unknown_keys"] == 1
        assert ACCOUNT_ID not in repr(result)

    def test_fresh_active_key_returns_pass(self):
        iam = _client("iam")
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {"Users": [self._iam_user("alice")], "IsTruncated": False},
                {},
            )
            stub.add_response(
                "list_access_keys",
                {
                    "AccessKeyMetadata": [
                        {
                            "UserName": "alice",
                            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
                            "Status": "Active",
                            "CreateDate": datetime.datetime(
                                2026, 5, 1, tzinfo=datetime.UTC
                            ),
                        }
                    ]
                },
                {"UserName": "alice"},
            )
            result = collect_access_key_age(iam, max_age_days=90, reference_time=now)
        assert result["Verdict"] == "PASS"
        assert result["Summary"]["unknown_keys"] == 0
        assert result["Summary"]["exceeding_max_age"] == 0

    def test_key_without_a_status_is_not_said_to_be_within_the_limit(self):
        iam = _client("iam")
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
        key = {
            "UserName": "alice",
            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
            "CreateDate": datetime.datetime(2025, 1, 1, tzinfo=datetime.UTC),
        }
        with Stubber(iam) as stub:
            stub.add_response("list_users", {"Users": [self._iam_user("alice")]}, {})
            stub.add_response(
                "list_access_keys", {"AccessKeyMetadata": [key]}, {"UserName": "alice"}
            )
            result = collect_access_key_age(iam, reference_time=now)
        assert result["AccessKeys"][0]["ExceedsMaxAge"] is None
        assert result["Verdict"] == "UNKNOWN"

    def test_expired_wins_over_unknown(self):
        iam = _client("iam")
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users",
                {
                    "Users": [self._iam_user("alice"), self._iam_user("bob")],
                    "IsTruncated": False,
                },
                {},
            )
            stub.add_response(
                "list_access_keys",
                {
                    "AccessKeyMetadata": [
                        {
                            "UserName": "alice",
                            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
                            "Status": "Active",
                            "CreateDate": datetime.datetime(
                                2025, 1, 1, tzinfo=datetime.UTC
                            ),
                        }
                    ]
                },
                {"UserName": "alice"},
            )
            stub.add_client_error(
                "list_access_keys",
                service_error_code="AccessDenied",
                expected_params={"UserName": "bob"},
            )
            result = collect_access_key_age(iam, max_age_days=90, reference_time=now)
        assert result["Verdict"] == "FAIL"
        assert result["Summary"]["exceeding_max_age"] == 1
        assert result["Summary"]["unknown_keys"] == 1


class TestFailedLinesOfAResult:
    def test_text_computed_from_an_unread_value_is_excluded(self):
        def bucket(name, policy_is_public):
            return {
                "Bucket": name,
                "Reasons": ["public bucket policy"],
                "PolicyIsPublic": policy_is_public,
            }

        result = {
            "Buckets": [bucket("a", None), bucket("b", True)],
            "Verdict": "PUBLIC",
        }
        excluded = {
            number
            for first, last in failed_lines(result)
            for number in range(first, last + 1)
        }
        lines = to_payload(result).split("\n")
        assert [lines[n - 1].strip() for n in sorted(excluded)] == [
            '"Reasons": [',
            '"public bucket policy"',
            "],",
            '"PolicyIsPublic": null',
            # Bucket b was read completely, so its reasons stay quotable.
        ]

    @pytest.mark.parametrize("key", ["Reasons", "Notes"])
    def test_empty_top_level_text_is_not_an_item(self, key):
        result = {"Keys": [{"KeyRotationEnabled": None}], key: []}
        assert failed_lines(result) == [[4, 4], [7, 7]]


# ─── CloudTrail ──────────────────────────────────────────────────────────────


ALL_MANAGEMENT = {
    "EventSelectors": [
        {
            "ReadWriteType": "All",
            "IncludeManagementEvents": True,
            "DataResources": [],
            "ExcludeManagementEventSources": [],
        }
    ]
}


def _advanced(*field_selectors):
    return {
        "AdvancedEventSelectors": [
            {"FieldSelectors": list(fields)} for fields in field_selectors
        ]
    }


MANAGEMENT = {"Field": "eventCategory", "Equals": ["Management"]}


class TestCloudTrailTrails:
    ARN = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/org-trail"

    def _collect(
        self,
        *,
        region="us-east-1",
        logging=True,
        selectors=ALL_MANAGEMENT,
        multi_region=True,
        selectors_client=None,
        home_region="us-east-1",
    ):
        """One validated trail homed in us-east-1, read from ``region``.
        ``logging=None`` / ``selectors=None`` deny that read. With
        ``home_region=None`` AWS omits it, and no selector read is expected."""
        ct = _client("cloudtrail", region)
        home = selectors_client or ct
        with Stubber(ct) as stub:
            selectors_stub = Stubber(home) if home is not ct else stub
            selectors_stub.activate()
            stub.add_response(
                "describe_trails",
                {
                    "trailList": [
                        {
                            "Name": "org-trail",
                            "TrailARN": self.ARN,
                            "IsMultiRegionTrail": multi_region,
                            "LogFileValidationEnabled": True,
                        }
                        | ({"HomeRegion": home_region} if home_region else {})
                    ]
                },
                {"includeShadowTrails": True},
            )
            if logging is None:
                stub.add_client_error(
                    "get_trail_status",
                    service_error_code="AccessDeniedException",
                    expected_params={"Name": self.ARN},
                )
            else:
                stub.add_response(
                    "get_trail_status", {"IsLogging": logging}, {"Name": self.ARN}
                )
            if home_region is None:
                pass
            elif selectors is None:
                selectors_stub.add_client_error(
                    "get_event_selectors",
                    service_error_code="AccessDeniedException",
                    service_message=f"{self.ARN} denied",
                    expected_params={"TrailName": self.ARN},
                )
            else:
                selectors_stub.add_response(
                    "get_event_selectors", selectors, {"TrailName": self.ARN}
                )
            result = collect_cloudtrail_trails(ct)
            stub.assert_no_pending_responses()
            selectors_stub.assert_no_pending_responses()
        assert ACCOUNT_ID not in repr(result)
        return result

    @mock_aws
    def test_trail_homed_elsewhere_end_to_end(self, monkeypatch):
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
        monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
        _client("s3").create_bucket(Bucket="acme-trail-logs")
        home = _client("cloudtrail")
        home.create_trail(
            Name="main",
            S3BucketName="acme-trail-logs",
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
        )
        home.start_logging(Name="main")
        home.put_event_selectors(
            TrailName="main", EventSelectors=ALL_MANAGEMENT["EventSelectors"]
        )
        result = collect_cloudtrail_trails(_client("cloudtrail", "sa-east-1"))
        assert result["Verdict"] == "PASS"
        assert result["Region"] == "sa-east-1"

    def test_compliant_multi_region_trail_passes_and_redacts_arn(self):
        result = self._collect()
        assert result["Verdict"] == "PASS"
        assert result["Summary"]["compliant_trails"] == 1
        assert result["Trails"][0]["ManagementEvents"] == "ALL"

    def test_multi_region_trail_homed_elsewhere_is_seen(self, monkeypatch):
        # GetEventSelectors goes to the home region; only GetTrailStatus
        # documents reading a trail from another one.
        home = _client("cloudtrail", "us-east-1")
        asked = []

        def home_client(client, region, home_region):
            asked.append((region, home_region))
            return home

        monkeypatch.setattr("swarm.tools.aws_checks._home_region_client", home_client)
        result = self._collect(region="sa-east-1", selectors_client=home)
        assert asked == [("sa-east-1", "us-east-1")]
        assert result["Verdict"] == "PASS"
        assert result["Region"] == "sa-east-1"
        assert result["Trails"][0]["HomeRegion"] == "us-east-1"
        assert any("sa-east-1" in r for r in result["Reasons"])

    @pytest.mark.parametrize(
        ("selectors", "coverage"),
        [
            (
                {
                    "EventSelectors": [
                        {"ReadWriteType": "All", "IncludeManagementEvents": False}
                    ]
                },
                "NONE",
            ),
            (
                {
                    "EventSelectors": [
                        {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}
                    ]
                },
                "PARTIAL",
            ),
            (
                {
                    "EventSelectors": [
                        {
                            "ReadWriteType": "All",
                            "IncludeManagementEvents": True,
                            "ExcludeManagementEventSources": ["kms.amazonaws.com"],
                        }
                    ]
                },
                "PARTIAL",
            ),
            (_advanced([{"Field": "eventCategory", "Equals": ["Data"]}]), "NONE"),
            (
                _advanced([MANAGEMENT, {"Field": "readOnly", "Equals": ["false"]}]),
                "PARTIAL",
            ),
            (
                _advanced(
                    [
                        MANAGEMENT,
                        {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]},
                    ]
                ),
                "PARTIAL",
            ),
        ],
    )
    def test_trail_without_all_management_events_fails(self, selectors, coverage):
        result = self._collect(selectors=selectors)
        assert result["Verdict"] == "FAIL"
        assert result["Trails"][0]["ManagementEvents"] == coverage
        assert any("management events" in r for r in result["Reasons"])

    @pytest.mark.parametrize(
        "selectors",
        [
            {
                "EventSelectors": [
                    {"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True},
                    {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True},
                ]
            },
            # AWS documents All, true and no exclusion as the defaults.
            {"EventSelectors": [{}]},
            {"EventSelectors": [{"DataResources": []}]},
            _advanced([MANAGEMENT], [{"Field": "eventCategory", "Equals": ["Data"]}]),
            _advanced(
                [MANAGEMENT, {"Field": "readOnly", "Equals": ["true"]}],
                [MANAGEMENT, {"Field": "readOnly", "Equals": ["false"]}],
            ),
        ],
    )
    def test_selectors_that_cover_all_management_events_pass(self, selectors):
        assert self._collect(selectors=selectors)["Verdict"] == "PASS"

    @pytest.mark.parametrize(
        "selectors",
        [
            {
                "EventSelectors": [
                    {
                        "ReadWriteType": "All",
                        "IncludeManagementEvents": True,
                        "ExcludeManagementEventSources": ["kms.amazonaws.com"],
                    }
                ]
            },
            _advanced(
                [
                    MANAGEMENT,
                    {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]},
                ]
            ),
        ],
    )
    def test_excluded_sources_are_named(self, selectors):
        result = self._collect(selectors=selectors)
        assert result["Verdict"] == "FAIL"
        trail = result["Trails"][0]
        assert trail["ExcludedManagementEventSources"] == ["kms.amazonaws.com"]
        assert (
            "Trail org-trail does not log all management events from "
            "kms.amazonaws.com." in result["Reasons"]
        )

    def test_partly_excluded_source_is_not_said_to_be_unlogged(self):
        # Reads skip KMS, but every write is logged, KMS writes included.
        reads = {
            "ReadWriteType": "ReadOnly",
            "ExcludeManagementEventSources": ["kms.amazonaws.com"],
        }
        writes = {"ReadWriteType": "WriteOnly"}
        result = self._collect(selectors={"EventSelectors": [reads, writes]})
        assert result["Verdict"] == "FAIL"
        assert (
            "Trail org-trail does not log all management events from "
            "kms.amazonaws.com." in result["Reasons"]
        )

    def test_trail_without_a_home_region_is_undecided(self):
        result = self._collect(home_region=None)
        assert result["Verdict"] == "UNKNOWN"
        trail = result["Trails"][0]
        assert "HomeRegion" not in trail
        assert trail["ManagementEvents"] == "UNKNOWN"
        assert "home region" in trail["EventSelectorsError"]
        assert "None" not in " ".join(result["Reasons"])

    def test_unrecognised_read_only_value_does_not_count_as_write(self):
        fields = {"Field": "readOnly", "Equals": ["true", "TRUE", "maybe"]}
        result = self._collect(selectors=_advanced([MANAGEMENT, fields]))
        assert result["Trails"][0]["ManagementEvents"] == "PARTIAL"
        assert result["Verdict"] == "FAIL"

    @pytest.mark.parametrize("selectors", [None, {}])
    def test_unreadable_event_selectors_are_unknown_not_pass(self, selectors):
        result = self._collect(selectors=selectors)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Trails"][0]["ManagementEvents"] == "UNKNOWN"
        assert any("us-east-1" in r for r in result["Reasons"])

    def test_single_region_trail_fails_even_if_selectors_are_unreadable(self):
        result = self._collect(selectors=None, multi_region=False)
        assert result["Verdict"] == "FAIL"

    def test_stopped_trail_fails(self):
        assert self._collect(logging=False)["Verdict"] == "FAIL"

    def test_no_trails_or_non_compliant_fails(self):
        ct = _client("cloudtrail")
        with Stubber(ct) as stub:
            stub.add_response(
                "describe_trails", {"trailList": []}, {"includeShadowTrails": True}
            )
            result = collect_cloudtrail_trails(ct)
        assert result["Verdict"] == "FAIL"
        assert result["Summary"]["total_trails"] == 0
        assert "us-east-1" in result["Reasons"][0]

    def test_describe_trails_access_denied_is_unknown(self):
        ct = _client("cloudtrail")
        with Stubber(ct) as stub:
            stub.add_client_error(
                "describe_trails",
                service_error_code="AccessDeniedException",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/auditor denied",
            )
            result = collect_cloudtrail_trails(ct)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Region"] == "us-east-1"
        assert ACCOUNT_ID not in repr(result)

    def test_get_trail_status_access_denied_is_unknown(self):
        result = self._collect(logging=None)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Summary"]["unknown_status_trails"] == 1


# ─── KMS Key Rotation ────────────────────────────────────────────────────────


class TestKmsKeyRotation:
    def test_enabled_customer_symmetric_key_with_rotation_passes(self):
        kms = _client("kms")
        key_id = "11111111-2222-3333-4444-555555555555"
        with Stubber(kms) as stub:
            stub.add_response(
                "list_keys",
                {"Keys": [{"KeyId": key_id}], "Truncated": False},
                {},
            )
            stub.add_response(
                "describe_key",
                {
                    "KeyMetadata": {
                        "KeyId": key_id,
                        "Arn": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/{key_id}",
                        "KeyManager": "CUSTOMER",
                        "KeyState": "Enabled",
                        "KeySpec": "SYMMETRIC_DEFAULT",
                        "Origin": "AWS_KMS",
                    }
                },
                {"KeyId": key_id},
            )
            stub.add_response(
                "get_key_rotation_status",
                {"KeyRotationEnabled": True},
                {"KeyId": key_id},
            )
            result = collect_kms_key_rotation(kms)
            stub.assert_no_pending_responses()
        assert result["Verdict"] == "PASS"
        assert result["Summary"]["rotation_enabled"] == 1
        assert result["Region"] == "us-east-1"
        assert any("us-east-1" in r for r in result["Reasons"])
        assert ACCOUNT_ID not in repr(result)

    def test_rotation_disabled_fails_and_skips_aws_managed_keys(self):
        kms = _client("kms")
        aws_key = "00000000-0000-0000-0000-000000000001"
        cust_key = "00000000-0000-0000-0000-000000000002"
        with Stubber(kms) as stub:
            stub.add_response(
                "list_keys",
                {"Keys": [{"KeyId": aws_key}, {"KeyId": cust_key}], "Truncated": False},
                {},
            )
            stub.add_response(
                "describe_key",
                {
                    "KeyMetadata": {
                        "KeyId": aws_key,
                        "KeyManager": "AWS",
                        "KeyState": "Enabled",
                    }
                },
                {"KeyId": aws_key},
            )
            stub.add_response(
                "describe_key",
                {
                    "KeyMetadata": {
                        "KeyId": cust_key,
                        "Arn": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/{cust_key}",
                        "KeyManager": "CUSTOMER",
                        "KeyState": "Enabled",
                        "KeySpec": "SYMMETRIC_DEFAULT",
                    }
                },
                {"KeyId": cust_key},
            )
            stub.add_response(
                "get_key_rotation_status",
                {"KeyRotationEnabled": False},
                {"KeyId": cust_key},
            )
            result = collect_kms_key_rotation(kms)
            stub.assert_no_pending_responses()
        assert result["Verdict"] == "FAIL"
        assert result["Summary"]["evaluated_keys"] == 1
        assert result["Summary"]["rotation_disabled"] == 1

    def test_list_keys_access_denied_is_unknown(self):
        kms = _client("kms")
        with Stubber(kms) as stub:
            stub.add_client_error(
                "list_keys",
                service_error_code="AccessDeniedException",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/auditor denied",
            )
            result = collect_kms_key_rotation(kms)
        assert result["Verdict"] == "UNKNOWN"
        assert ACCOUNT_ID not in repr(result)

    def test_no_keys_in_one_region_is_not_a_pass(self):
        kms = _client("kms", "sa-east-1")
        with Stubber(kms) as stub:
            stub.add_response("list_keys", {"Keys": [], "Truncated": False}, {})
            result = collect_kms_key_rotation(kms)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Summary"]["evaluated_keys"] == 0
        assert "Error" not in result


# ─── GuardDuty ───────────────────────────────────────────────────────────────


class TestGuardDutyDetectors:
    def test_enabled_detector_passes(self):
        gd = _client("guardduty")
        with Stubber(gd) as stub:
            stub.add_response("list_detectors", {"DetectorIds": ["det-1"]}, {})
            stub.add_response(
                "get_detector",
                {
                    "ServiceRole": f"arn:aws:iam::{ACCOUNT_ID}:role/gd",
                    "Status": "ENABLED",
                    "FindingPublishingFrequency": "FIFTEEN_MINUTES",
                },
                {"DetectorId": "det-1"},
            )
            result = collect_guardduty_detectors(gd)
            stub.assert_no_pending_responses()
        assert result["Verdict"] == "PASS"
        assert result["Summary"]["enabled_detectors"] == 1
        assert result["Region"] == "us-east-1"
        assert any("us-east-1" in r for r in result["Reasons"])
        assert ACCOUNT_ID not in repr(result)

    def test_no_detectors_fails(self):
        gd = _client("guardduty")
        with Stubber(gd) as stub:
            stub.add_response("list_detectors", {"DetectorIds": []}, {})
            result = collect_guardduty_detectors(gd)
        assert result["Verdict"] == "FAIL"
        assert result["Summary"]["total_detectors"] == 0

    def test_list_detectors_access_denied_is_unknown(self):
        gd = _client("guardduty")
        with Stubber(gd) as stub:
            stub.add_client_error(
                "list_detectors",
                service_error_code="AccessDeniedException",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/auditor denied",
            )
            result = collect_guardduty_detectors(gd)
        assert result["Verdict"] == "UNKNOWN"
        assert ACCOUNT_ID not in repr(result)


# ─── IAM Access Analyzer ─────────────────────────────────────────────────────


class TestIamAccessAnalyzer:
    def test_active_analyzer_with_zero_findings_passes_and_redacts_arn(self):
        aa = _client("accessanalyzer")
        arn = f"arn:aws:access-analyzer:us-east-1:{ACCOUNT_ID}:analyzer/ConsoleAnalyzer"
        with Stubber(aa) as stub:
            stub.add_response(
                "list_analyzers",
                {
                    "analyzers": [
                        {
                            "arn": arn,
                            "name": "ConsoleAnalyzer",
                            "type": "ACCOUNT",
                            "status": "ACTIVE",
                            "createdAt": datetime.datetime(
                                2025, 1, 1, tzinfo=datetime.UTC
                            ),
                        }
                    ]
                },
                {},
            )
            stub.add_response(
                "list_findings",
                {"findings": []},
                {"analyzerArn": arn, "filter": {"status": {"eq": ["ACTIVE"]}}},
            )
            result = collect_iam_access_analyzer(aa)
            stub.assert_no_pending_responses()
        assert result["Verdict"] == "PASS"
        assert result["Summary"]["active_analyzers"] == 1
        assert result["Region"] == "us-east-1"
        assert any("us-east-1" in r for r in result["Reasons"])
        assert result["Summary"]["active_findings"] == 0
        assert ACCOUNT_ID not in repr(result)

    def test_active_findings_fails(self):
        aa = _client("accessanalyzer")
        arn = f"arn:aws:access-analyzer:us-east-1:{ACCOUNT_ID}:analyzer/ConsoleAnalyzer"
        with Stubber(aa) as stub:
            stub.add_response(
                "list_analyzers",
                {
                    "analyzers": [
                        {
                            "arn": arn,
                            "name": "ConsoleAnalyzer",
                            "type": "ACCOUNT",
                            "status": "ACTIVE",
                            "createdAt": datetime.datetime(
                                2025, 1, 1, tzinfo=datetime.UTC
                            ),
                        }
                    ]
                },
                {},
            )
            stub.add_response(
                "list_findings",
                {
                    "findings": [
                        {
                            "id": "finding-1",
                            "resourceType": "AWS::S3::Bucket",
                            "createdAt": datetime.datetime(
                                2025, 1, 2, tzinfo=datetime.UTC
                            ),
                            "analyzedAt": datetime.datetime(
                                2025, 1, 2, tzinfo=datetime.UTC
                            ),
                            "updatedAt": datetime.datetime(
                                2025, 1, 2, tzinfo=datetime.UTC
                            ),
                            "status": "ACTIVE",
                            "resourceOwnerAccount": ACCOUNT_ID,
                            "condition": {},
                        }
                    ]
                },
                {"analyzerArn": arn, "filter": {"status": {"eq": ["ACTIVE"]}}},
            )
            result = collect_iam_access_analyzer(aa)
        assert result["Verdict"] == "FAIL"
        assert result["Summary"]["active_findings"] == 1

    def test_list_analyzers_access_denied_is_unknown(self):
        aa = _client("accessanalyzer")
        with Stubber(aa) as stub:
            stub.add_client_error(
                "list_analyzers",
                service_error_code="AccessDeniedException",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/auditor denied",
            )
            result = collect_iam_access_analyzer(aa)
        assert result["Verdict"] == "UNKNOWN"
        assert ACCOUNT_ID not in repr(result)


# ─── Region scope of the regional checks ─────────────────────────────────────


REGIONAL_CHECKS = [
    (
        "kms",
        collect_kms_key_rotation,
        "list_keys",
        {"Keys": [], "Truncated": False},
    ),
    ("guardduty", collect_guardduty_detectors, "list_detectors", {"DetectorIds": []}),
    (
        "accessanalyzer",
        collect_iam_access_analyzer,
        "list_analyzers",
        {"analyzers": []},
    ),
]


@pytest.mark.parametrize(
    ("service", "collect", "operation", "empty"),
    REGIONAL_CHECKS,
    ids=[c[0] for c in REGIONAL_CHECKS],
)
class TestRegionScope:
    def test_empty_region_is_named_and_not_a_pass(
        self, service, collect, operation, empty
    ):
        client = _client(service, "sa-east-1")
        with Stubber(client) as stub:
            stub.add_response(operation, empty, {})
            result = collect(client)
        assert result["Verdict"] != "PASS"
        assert result["Region"] == "sa-east-1"
        assert any("other regions were not read" in r for r in result["Reasons"])
        assert "sa-east-1" in result["Reasons"][0]

    def test_failed_read_names_the_region(self, service, collect, operation, empty):
        client = _client(service, "sa-east-1")
        with Stubber(client) as stub:
            stub.add_client_error(operation, service_error_code="AccessDenied")
            result = collect(client)
        assert result["Verdict"] == "UNKNOWN"
        assert result["Region"] == "sa-east-1"
        assert "sa-east-1" in result["Reasons"][0]
