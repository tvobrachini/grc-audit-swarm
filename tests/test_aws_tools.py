"""
Tests for the AWS evidence tools (vault registration, redaction, errors).
The decision logic itself is tested in test_aws_checks.py and tests/eval/.
All AWS API calls are stubbed — no real credentials required.
"""

import datetime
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
    return head.split("\n")[0].removeprefix("Vault ID: "), raw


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


def _incomplete_records():
    """(tool, client, quotable "key": value lines of 15+ characters)."""
    decided = '"Verdict": "FAIL"'
    region = '"Region": "sa-east-1"'
    buckets = {"list_buckets": {"Buckets": [{"Name": "payroll"}]}}
    bpa_on = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    flags_on = {
        '"BlockPublicAcls": true',
        '"IgnorePublicAcls": true',
        '"BlockPublicPolicy": true',
        '"RestrictPublicBuckets": true',
    }
    # Block Public Access decides the verdict; policy and ACL were denied.
    yield (
        "list_public_s3_buckets",
        _fake_client(
            buckets,
            get_caller_identity=[{"Account": "1"}],
            get_public_access_block=[bpa_on, bpa_on],
        ),
        flags_on
        | {
            '"status": "configured"',
            '"Bucket": "payroll"',
            '"Verdict": "NOT_PUBLIC"',
            '"EffectivePublic": false',
        },
    )
    # Policy and ACL decide it; Block Public Access was denied.
    yield (
        "list_public_s3_buckets",
        _fake_client(
            buckets,
            get_bucket_policy_status=[{"PolicyStatus": {"IsPublic": False}}],
            get_bucket_acl=[{"Grants": []}],
        ),
        {
            '"Bucket": "payroll"',
            '"Verdict": "NOT_PUBLIC"',
            '"EffectivePublic": false',
            '"PolicyIsPublic": false',
            '"PublicAclGrants": []',
        },
    )
    # A public policy that is restricted, and an ACL that was denied: the bucket
    # is undecided, so its note about limited access is not evidence.
    restricted = {
        "PublicAccessBlockConfiguration": bpa_on["PublicAccessBlockConfiguration"]
        | {"IgnorePublicAcls": False}
    }
    yield (
        "list_public_s3_buckets",
        _fake_client(
            buckets,
            get_caller_identity=[{"Account": "1"}],
            get_public_access_block=[restricted, restricted],
            get_bucket_policy_status=[{"PolicyStatus": {"IsPublic": True}}],
        ),
        flags_on - {'"IgnorePublicAcls": true'}
        | {
            '"IgnorePublicAcls": false',
            '"status": "configured"',
            '"Bucket": "payroll"',
            '"PolicyIsPublic": true',
        },
    )
    yield (
        "list_iam_users_with_mfa",
        _fake_client({"list_users": {"Users": [{"UserName": "carol"}]}}),
        {'"UserName": "carol"'},
    )
    old = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    # One expired key, one without a creation date, one without a status.
    yield (
        "get_access_key_age",
        _fake_client(
            {"list_users": {"Users": [{"UserName": "carol"}]}},
            list_access_keys=[
                {
                    "AccessKeyMetadata": [
                        {"AccessKeyId": "K1", "Status": "Active", "CreateDate": old},
                        {"AccessKeyId": "K2", "Status": "Active"},
                        {"AccessKeyId": "K3", "CreateDate": old},
                    ]
                }
            ],
        ),
        {
            decided,
            '"UserName": "carol"',
            '"AccessKeyIdSuffix": "K1"',
            '"AccessKeyIdSuffix": "K2"',
            '"AccessKeyIdSuffix": "K3"',
            '"Status": "Active"',
            f'"AgeDays": {(datetime.datetime.now(datetime.UTC) - old).days}',
            '"ExceedsMaxAge": true',
        },
    )
    trail = {
        "Name": "main-trail",
        "TrailARN": "arn:main-trail",
        "IsMultiRegionTrail": False,
        "LogFileValidationEnabled": False,
    }
    trail_facts = {
        decided,
        region,
        '"Name": "main-trail"',
        '"TrailARN": "arn:main-trail"',
        '"IsMultiRegionTrail": false',
        '"IsLogging": false',
        '"LogFileValidationEnabled": false',
    }
    home = {"HomeRegion": "sa-east-1"}
    logs_all = {"EventSelectors": [{}]}
    # Event selectors denied, answered without any selector, and not read
    # because AWS did not say which region the trail belongs to.
    for home_region, selectors in ((home, DENIED), (home, [{}]), ({}, [logs_all])):
        yield (
            "get_cloudtrail_trails",
            _fake_client(
                describe_trails=[{"trailList": [trail | home_region]}],
                get_trail_status=[{"IsLogging": False}],
                get_event_selectors=selectors,
            ),
            trail_facts | {f'"{k}": "{v}"' for k, v in home_region.items()},
        )
    yield (
        "get_kms_key_rotation",
        _fake_client(
            {"list_keys": {"Keys": [{"KeyId": "key-0001"}, {"KeyId": "key-0002"}]}},
            describe_key=[
                {"KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled"}},
                DENIED,
            ],
            get_key_rotation_status=[{"KeyRotationEnabled": False}],
        ),
        {
            decided,
            region,
            '"KeyId": "key-0001"',
            '"KeyId": "key-0002"',
            '"KeyState": "Enabled"',
            '"KeySpec": "SYMMETRIC_DEFAULT"',
            '"KeyRotationEnabled": false',
        },
    )
    yield (
        "get_guardduty_detectors",
        _fake_client(
            {"list_detectors": {"DetectorIds": ["det-1", "det-2"]}},
            get_detector=[
                {"Status": "ENABLED", "FindingPublishingFrequency": "SIX_HOURS"},
                {"FindingPublishingFrequency": "SIX_HOURS"},
            ],
        ),
        {
            '"Verdict": "PASS"',
            region,
            '"DetectorId": "det-1"',
            '"DetectorId": "det-2"',
            '"Status": "ENABLED"',
            '"FindingPublishingFrequency": "SIX_HOURS"',
        },
    )
    analyzer = {"arn": "arn:a", "type": "ACCOUNT", "status": "ACTIVE"}
    client = _fake_client()
    client.get_paginator.side_effect = lambda _: MagicMock(
        paginate=MagicMock(
            side_effect=lambda **kwargs: _analyzer_pages(analyzer, **kwargs)
        )
    )
    yield (
        "get_iam_access_analyzer",
        client,
        {
            decided,
            region,
            '"Name": "reads"',
            '"Name": "denied"',
            '"Arn": "arn:reads"',
            '"Arn": "arn:denied"',
            '"Type": "ACCOUNT"',
            '"Status": "ACTIVE"',
            '"ActiveFindingsCount": 1',
        },
    )


def _analyzer_pages(analyzer, analyzerArn=None, **_):
    if analyzerArn is None:
        return [
            {
                "analyzers": [
                    analyzer | {"name": "reads", "arn": "arn:reads"},
                    analyzer | {"name": "denied", "arn": "arn:denied"},
                ]
            }
        ]
    if analyzerArn == "arn:denied":
        raise DENIED
    return [{"findings": [{"id": "f"}]}]


def _run(tool_name, client, tmp_path, monkeypatch):
    """Run a tool; return (its output, the one vault record it wrote)."""
    tmp_path.mkdir(exist_ok=True)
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

    def test_failed_reads_leave_only_the_facts_that_were_read(
        self, tmp_path, monkeypatch
    ):
        """Every line of every incomplete record, against the full list of what
        may be quoted. Anything not listed here must be refused."""
        for index, (tool_name, client, allowed) in enumerate(_incomplete_records()):
            vault = tmp_path / str(index)
            output, record = _run(tool_name, client, vault, monkeypatch)
            assert record["metadata"]["collection_status"] == "partial"
            quotable = {
                line.strip().rstrip(",")
                for line in record["raw_payload"].split("\n")
                if not line.rstrip().endswith(("[", "{"))
                and EvidenceAssuranceProtocol.verify_exact_quote(
                    record["vault_id"], line
                )
            }
            assert quotable == allowed, tool_name
            assert not _verifies(record, record["raw_payload"])
            # The agent is told, between the vault ID and the output.
            vault_line, notice, _ = output.split("\n", 2)
            assert vault_line == f"Vault ID: {record['vault_id']}"
            assert notice.startswith("Not quotable, because some reads failed:")
            assert "Summary" in notice

    def test_complete_record_has_no_notice(self, tmp_path, monkeypatch):
        client = _fake_client({"list_users": {"Users": []}})
        output, record = _run("list_iam_users_with_mfa", client, tmp_path, monkeypatch)
        vault_line, time_line, raw = output.split("\n", 2)
        assert vault_line == f"Vault ID: {record['vault_id']}"
        assert time_line.startswith("Collection time (written by the app): ")
        assert raw.startswith("Raw Output: {")
        assert record["metadata"]["collection_status"] == "complete"

    def test_field_that_aws_omits_does_not_make_the_record_partial(
        self, tmp_path, monkeypatch
    ):
        client = _fake_client(
            {"list_detectors": {"DetectorIds": ["det-1"]}},
            get_detector=[{"Status": "ENABLED"}],
        )
        _, record = _run("get_guardduty_detectors", client, tmp_path, monkeypatch)
        assert record["metadata"]["collection_status"] == "complete"
        assert "FindingPublishingFrequency" not in record["raw_payload"]
        assert _verifies(record, '"enabled_detectors": 1')

    def test_a_user_named_unknown_is_not_a_failed_read(self, tmp_path, monkeypatch):
        client = _fake_client(
            {
                "list_users": {"Users": [{"UserName": "unknown"}]},
                "list_mfa_devices": {"MFADevices": []},
            }
        )
        _, record = _run("list_iam_users_with_mfa", client, tmp_path, monkeypatch)
        assert _verifies(record, '"without_mfa": 1')

    def test_empty_region_is_a_real_read(self, tmp_path, monkeypatch):
        client = _fake_client({"list_keys": {"Keys": []}})
        output, record = _run("get_kms_key_rotation", client, tmp_path, monkeypatch)
        assert output.startswith("Vault ID: ")
        assert record["metadata"]["collection_status"] == "complete"
        assert _verifies(record, "symmetric KMS keys found in sa-east-1")
