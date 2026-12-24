"""
Tests for the AWS evidence tools (vault registration, redaction, errors).
The decision logic itself is tested in test_aws_checks.py and tests/eval/.
All AWS API calls are stubbed — no real credentials required.
"""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError, NoCredentialsError, NoRegionError
from botocore.stub import Stubber

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm.evidence import EvidenceAssuranceProtocol  # noqa: E402

ACCOUNT_ID = "123456789012"


def _client(service):
    return boto3.client(
        service,
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",  # pragma: allowlist secret
    )


def _split(result: str) -> tuple[str, str]:
    head, raw = result.split("\nRaw Output: ", 1)
    return head.removeprefix("Vault ID: "), raw


def _user(name):
    return {
        "UserName": name,
        "UserId": "AIDA" + "X" * 16,
        "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}",
        "Path": "/",
        "CreateDate": "2024-01-01T00:00:00Z",
    }


# ─── get_iam_password_policy ─────────────────────────────────────────────────


class TestGetIamPasswordPolicy:
    def test_returns_vault_id_on_success(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        mock_client = MagicMock()
        mock_client.get_account_password_policy.return_value = {
            "PasswordPolicy": {"MinimumPasswordLength": 14, "RequireSymbols": True}
        }

        with patch("swarm.tools.aws_tools._boto_client", return_value=mock_client):
            from swarm.tools.aws_tools import get_iam_password_policy

            result = get_iam_password_policy.run("")

        vault_id, raw = _split(result)
        assert json.loads(raw)["MinimumPasswordLength"] == 14
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            vault_id, '"MinimumPasswordLength": 14'
        )

    def test_no_policy_defined_returns_finding(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_client_error(
                "get_account_password_policy",
                service_error_code="NoSuchEntity",
                service_message=f"The Password Policy with domain name {ACCOUNT_ID} cannot be found.",
                http_status_code=404,
            )
            with patch("swarm.tools.aws_tools._boto_client", return_value=iam):
                from swarm.tools.aws_tools import get_iam_password_policy

                result = get_iam_password_policy.run("")

        assert "Finding: No IAM account password policy is set" in result
        assert ACCOUNT_ID not in result

    def test_client_creation_failure_returns_clean_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        with patch(
            "swarm.tools.aws_tools._boto_client",
            side_effect=NoCredentialsError(),
        ):
            from swarm.tools.aws_tools import get_iam_password_policy

            result = get_iam_password_policy.run("")

        assert "Vault ID:" not in result
        assert "Error fetching password policy" in result

    def test_account_id_not_in_output(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        mock_client = MagicMock()
        mock_client.get_account_password_policy.return_value = {
            "PasswordPolicy": {"AccountId": ACCOUNT_ID, "MinimumPasswordLength": 8}
        }

        with patch("swarm.tools.aws_tools._boto_client", return_value=mock_client):
            from swarm.tools.aws_tools import get_iam_password_policy

            result = get_iam_password_policy.run("")

        assert ACCOUNT_ID not in result


# ─── list_iam_users_with_mfa ─────────────────────────────────────────────────


class TestListIamUsersWithMfa:
    def test_user_with_and_without_mfa(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_response(
                "list_users", {"Users": [_user("alice")], "IsTruncated": False}, {}
            )
            stub.add_response(
                "list_mfa_devices",
                {
                    "MFADevices": [
                        {
                            "UserName": "alice",
                            "SerialNumber": f"arn:aws:iam::{ACCOUNT_ID}:mfa/alice",
                            "EnableDate": "2024-01-01T00:00:00Z",
                        }
                    ],
                    "IsTruncated": False,
                },
                {"UserName": "alice"},
            )
            with patch("swarm.tools.aws_tools._boto_client", return_value=iam):
                from swarm.tools.aws_tools import list_iam_users_with_mfa

                result = list_iam_users_with_mfa.run("")

        vault_id, raw = _split(result)
        data = json.loads(raw)
        assert data["Users"] == [
            {"UserName": "alice", "MFA_Enabled": "Yes", "MFADeviceCount": 1}
        ]
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            vault_id, '"MFA_Enabled": "Yes"'
        )

    def test_list_users_access_denied_is_error_and_redacted(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        iam = _client("iam")
        with Stubber(iam) as stub:
            stub.add_client_error(
                "list_users",
                service_error_code="AccessDenied",
                service_message=f"arn:aws:iam::{ACCOUNT_ID}:user/x is not authorized",
            )
            with patch("swarm.tools.aws_tools._boto_client", return_value=iam):
                from swarm.tools.aws_tools import list_iam_users_with_mfa

                result = list_iam_users_with_mfa.run("")

        assert "Error listing IAM users: AccessDenied" in result
        assert ACCOUNT_ID not in result


# ─── list_public_s3_buckets ──────────────────────────────────────────────────


class TestListPublicS3Buckets:
    def test_routes_each_service_to_its_client_and_registers(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        clients = {s: _client(s) for s in ("s3", "s3control", "sts")}
        stubs = {s: Stubber(c) for s, c in clients.items()}
        stubs["sts"].add_response("get_caller_identity", {"Account": ACCOUNT_ID}, {})
        stubs["s3control"].add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            {"AccountId": ACCOUNT_ID},
        )
        stubs["s3"].add_response("list_buckets", {"Buckets": []})
        for s in stubs.values():
            s.activate()

        with patch("swarm.tools.aws_tools._boto_client", side_effect=clients.get):
            from swarm.tools.aws_tools import list_public_s3_buckets

            result = list_public_s3_buckets.run("")

        for s in stubs.values():
            s.assert_no_pending_responses()
        vault_id, raw = _split(result)
        data = json.loads(raw)
        assert data["AccountBlockPublicAccess"]["status"] == "configured"
        assert data["Summary"]["buckets"] == 0
        assert ACCOUNT_ID not in result
        record = json.loads((tmp_path / f"{vault_id}.json").read_text())
        assert record["mcp_source"] == "aws.s3.list_public_buckets"

    def test_list_buckets_denied_is_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        client = MagicMock()
        client.get_caller_identity.return_value = {"Account": ACCOUNT_ID}
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {}
        }
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": ""}}, "ListBuckets"
        )
        with patch("swarm.tools.aws_tools._boto_client", return_value=client):
            from swarm.tools.aws_tools import list_public_s3_buckets

            result = list_public_s3_buckets.run("")

        assert "Error listing S3 buckets: AccessDenied" in result

    def test_missing_region_is_reported_not_raised(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        with patch("swarm.tools.aws_tools._boto_client", side_effect=NoRegionError()):
            from swarm.tools.aws_tools import list_public_s3_buckets

            result = list_public_s3_buckets.run("")

        assert "Vault ID:" not in result
        assert "Error listing S3 buckets: NoRegionError" in result


# ─── Newly wired collectors in make_aws_tools ────────────────────────────────


class TestExtendedAwsTools:
    def test_make_aws_tools_exposes_all_nine_tools(self):
        from swarm.tools.aws_tools import make_aws_tools

        tools = make_aws_tools("sess-1")
        assert len(tools) == 9

    def test_new_tools_register_vault_and_redact_account_ids(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        from swarm.tools import aws_tools

        cases = [
            (
                aws_tools.get_root_account_summary,
                "swarm.tools.aws_tools.collect_root_account_summary",
                {"Verdict": "PASS", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                "aws.iam.get_account_summary",
            ),
            (
                aws_tools.get_access_key_age,
                "swarm.tools.aws_tools.collect_access_key_age",
                {"Verdict": "PASS", "Owner": ACCOUNT_ID},
                "aws.iam.list_access_keys",
            ),
            (
                aws_tools.get_cloudtrail_trails,
                "swarm.tools.aws_tools.collect_cloudtrail_trails",
                {
                    "Verdict": "PASS",
                    "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/t",
                },
                "aws.cloudtrail.describe_trails",
            ),
            (
                aws_tools.get_kms_key_rotation,
                "swarm.tools.aws_tools.collect_kms_key_rotation",
                {
                    "Verdict": "PASS",
                    "Arn": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/k1",
                },
                "aws.kms.get_key_rotation_status",
            ),
            (
                aws_tools.get_guardduty_detectors,
                "swarm.tools.aws_tools.collect_guardduty_detectors",
                {"Verdict": "PASS", "Account": ACCOUNT_ID},
                "aws.guardduty.list_detectors",
            ),
            (
                aws_tools.get_iam_access_analyzer,
                "swarm.tools.aws_tools.collect_iam_access_analyzer",
                {
                    "Verdict": "PASS",
                    "Arn": f"arn:aws:access-analyzer:us-east-1:{ACCOUNT_ID}:analyzer/a",
                },
                "aws.accessanalyzer.list_analyzers",
            ),
        ]

        mock_client = MagicMock()
        mock_client.meta.region_name = "us-east-1"

        for tool_obj, collector_path, payload, expected_source in cases:
            with (
                patch("swarm.tools.aws_tools._boto_client", return_value=mock_client),
                patch(collector_path, return_value=payload),
            ):
                result = tool_obj.run("")
            vault_id, raw = _split(result)
            assert ACCOUNT_ID not in result
            assert "[REDACTED]" in raw
            record = json.loads((tmp_path / f"{vault_id}.json").read_text())
            assert record["mcp_source"] == expected_source
            assert ACCOUNT_ID not in json.dumps(record)


# ─── Failed reads cannot support a finding ───────────────────────────────────


NINE_TOOLS = [
    "get_iam_password_policy",
    "list_iam_users_with_mfa",
    "list_public_s3_buckets",
    "get_root_account_summary",
    "get_access_key_age",
    "get_cloudtrail_trails",
    "get_kms_key_rotation",
    "get_guardduty_detectors",
    "get_iam_access_analyzer",
]
DENIED = ClientError(
    {"Error": {"Code": "AccessDenied", "Message": "auditor is not authorized"}}, "Read"
)


def _fake_client(pages=None, **calls):
    """AWS client whose calls are all denied except the ones given."""
    client = MagicMock()
    client.meta.region_name = "sa-east-1"

    def paginator(name):
        found = MagicMock()
        if name in (pages or {}):
            found.paginate.side_effect = lambda **_: [pages[name]]
        else:
            found.paginate.side_effect = DENIED
        return found

    client.get_paginator.side_effect = paginator
    for name in (
        "get_account_password_policy",
        "get_account_summary",
        "list_access_keys",
        "describe_trails",
        "get_trail_status",
        "get_event_selectors",
        "describe_key",
        "get_key_rotation_status",
        "get_detector",
        "get_caller_identity",
        "get_public_access_block",
        "get_bucket_policy_status",
        "get_bucket_acl",
    ):
        getattr(client, name).side_effect = calls.get(name, DENIED)
    return client


def _run(tool_name, client, tmp_path, monkeypatch):
    """Run a tool; return (its output, the one vault record it wrote)."""
    monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
    from swarm.tools import aws_tools

    with patch("swarm.tools.aws_tools._boto_client", return_value=client):
        output = getattr(aws_tools, tool_name).run("")
    (path,) = tmp_path.glob("*.json")
    return output, json.loads(path.read_text())


def _verifies(record, quote):
    assert quote in record["raw_payload"], quote
    return EvidenceAssuranceProtocol.verify_exact_quote(record["vault_id"], quote)


def _assert_nothing_verifies(record):
    lines = record["raw_payload"].split("\n")
    assert not _verifies(record, record["raw_payload"])
    assert not any(_verifies(record, line) for line in lines)


class TestFailedReads:
    @pytest.mark.parametrize("tool_name", NINE_TOOLS)
    def test_denied_read_is_recorded_but_never_verifies(
        self, tool_name, tmp_path, monkeypatch
    ):
        output, record = _run(tool_name, _fake_client(), tmp_path, monkeypatch)
        assert "AccessDenied" in output
        assert "Vault ID:" not in output
        # The attempt leaves a trace the reviewer can find.
        assert record["vault_id"] in output
        assert record["metadata"]["collection_status"] == "failed"
        assert record["metadata"]["tool"] == tool_name
        assert "AccessDenied" in record["raw_payload"]
        _assert_nothing_verifies(record)

    def test_client_that_cannot_be_built_leaves_a_failed_record(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        from swarm.tools import aws_tools

        with patch("swarm.tools.aws_tools._boto_client", side_effect=NoRegionError()):
            aws_tools.get_kms_key_rotation.run("")
        (path,) = tmp_path.glob("*.json")
        record = json.loads(path.read_text())
        assert record["metadata"]["collection_status"] == "failed"
        _assert_nothing_verifies(record)

    @pytest.mark.parametrize(
        ("tool_name", "client"),
        [
            (
                "list_iam_users_with_mfa",
                _fake_client({"list_users": {"Users": [{"UserName": "carol"}]}}),
            ),
            (
                "get_access_key_age",
                _fake_client({"list_users": {"Users": [{"UserName": "carol"}]}}),
            ),
            (
                "list_public_s3_buckets",
                _fake_client({"list_buckets": {"Buckets": [{"Name": "payroll"}]}}),
            ),
            (
                "get_cloudtrail_trails",
                _fake_client(
                    describe_trails=[
                        {
                            "trailList": [
                                {
                                    "Name": "main",
                                    "IsMultiRegionTrail": True,
                                    "LogFileValidationEnabled": True,
                                }
                            ]
                        }
                    ]
                ),
            ),
            (
                "get_kms_key_rotation",
                _fake_client({"list_keys": {"Keys": [{"KeyId": "key-1"}]}}),
            ),
            (
                "get_guardduty_detectors",
                _fake_client({"list_detectors": {"DetectorIds": ["det-1"]}}),
            ),
            (
                "get_iam_access_analyzer",
                _fake_client(
                    {
                        "list_analyzers": {
                            "analyzers": [
                                {"name": "a", "arn": "arn:a", "status": "ACTIVE"}
                            ]
                        }
                    }
                ),
            ),
        ],
        ids=lambda v: v if isinstance(v, str) else "",
    )
    def test_undecided_result_never_verifies(
        self, tool_name, client, tmp_path, monkeypatch
    ):
        """The listing worked but the reads behind the conclusion were denied:
        counts such as "without_mfa": 0 must not pass as evidence."""
        output, record = _run(tool_name, client, tmp_path, monkeypatch)
        assert "Vault ID:" not in output
        assert record["metadata"]["collection_status"] == "failed"
        _assert_nothing_verifies(record)

    def test_partial_mfa_read_keeps_the_users_that_were_read(
        self, tmp_path, monkeypatch
    ):
        client = _fake_client()
        devices = {"alice": [{"SerialNumber": "s"}], "bob": []}

        def paginator(name):
            found = MagicMock()
            if name == "list_users":
                found.paginate.return_value = [
                    {"Users": [{"UserName": n} for n in ("alice", "bob", "carol")]}
                ]
            else:

                def paginate(UserName):
                    if UserName not in devices:
                        raise DENIED
                    return [{"MFADevices": devices[UserName]}]

                found.paginate.side_effect = paginate
            return found

        client.get_paginator.side_effect = paginator
        output, record = _run("list_iam_users_with_mfa", client, tmp_path, monkeypatch)
        assert output.startswith(f"Vault ID: {record['vault_id']}\nRaw Output: ")
        assert record["metadata"]["collection_status"] == "partial"
        assert _verifies(record, '"UserName": "bob",\n      "MFA_Enabled": "No"')
        assert not _verifies(record, '"MFA_Enabled": "Unknown"')
        assert not _verifies(record, "AccessDenied: auditor is not authorized")
        # Counts over users that were not all read.
        assert not _verifies(record, '"without_mfa": 1')

    def test_decided_bucket_stays_quotable_without_its_failed_read(
        self, tmp_path, monkeypatch
    ):
        client = _fake_client(
            {"list_buckets": {"Buckets": [{"Name": "payroll"}]}},
            get_bucket_policy_status=[{"PolicyStatus": {"IsPublic": False}}],
            get_bucket_acl=[{"Grants": []}],
        )
        _, record = _run("list_public_s3_buckets", client, tmp_path, monkeypatch)
        assert record["metadata"]["collection_status"] == "partial"
        assert _verifies(record, '"Bucket": "payroll",\n      "Verdict": "NOT_PUBLIC"')
        assert _verifies(record, '"not_public": 1')
        assert not _verifies(record, "level Block Public Access unknown (AccessDenied")
        assert not _verifies(record, '"error": "AccessDenied: auditor')

    def test_empty_region_is_a_real_read(self, tmp_path, monkeypatch):
        client = _fake_client({"list_keys": {"Keys": []}})
        output, record = _run("get_kms_key_rotation", client, tmp_path, monkeypatch)
        assert output.startswith("Vault ID: ")
        assert "collection_status" not in record["metadata"]
        assert _verifies(record, "symmetric KMS keys found in sa-east-1")
