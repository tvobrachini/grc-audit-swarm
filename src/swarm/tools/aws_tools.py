"""Agent tools for read-only AWS evidence collection.

The collection logic lives in ``swarm.tools.aws_checks`` (shared with the MCP
server). These wrappers add what the audit path needs: every raw result is
registered in the evidence vault (which redacts account IDs before storing)
and the text returned to the agent is redacted the same way. Each
registration also carries non-sensitive collection metadata — AWS region,
the API operation(s) called, the tool name and app version, and (where
already available at no extra API call cost) the caller's identity as an ARN
with the account id redacted — see ADR-010 and ``swarm.evidence``.
"""

from collections.abc import Callable
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from swarm.crews._compat import tool
from swarm.evidence import (
    EvidenceAssuranceProtocol,
    _redact_account_ids,
    collection_time_line,
)
from swarm.evidence import app_version as _app_version
from swarm.tools.aws_checks import (
    ACCESS_KEY_MAX_AGE_DAYS,
    collect_access_key_age,
    collect_cloudtrail_trails,
    collect_guardduty_detectors,
    collect_iam_access_analyzer,
    collect_iam_users_mfa,
    collect_kms_key_rotation,
    collect_password_policy,
    collect_root_account_summary,
    collect_s3_public_access,
    describe_error,
    failed_lines,
    region_of,
    to_payload,
)
from swarm.tools.scope import (
    aws_regions_context,
    current_aws_regions,
)

# Re-exported so callers can import region scoping directly from aws_tools.
__all__ = [
    "aws_regions_context",
    "current_aws_regions",
    "make_aws_tools",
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

# Added to the tool output when only part of a result can be quoted, so the agent
# does not cite a line that the quote check refuses.
_PARTIAL_NOTICE = (
    "Not quotable, because some reads failed: null or unknown values, error text, "
    "and the Summary, Reasons, Notes and any UNKNOWN Verdict. Quote only values "
    "that were read. This output cannot support 'No exception', whatever is "
    "quoted: conclude 'Not tested', or 'Exception' if a value that was read shows "
    "one."
)


def _boto_client(service: str, region_name: str | None = None):
    return boto3.client(service, region_name=region_name)


_APP_VERSION = _app_version()


def _collection_metadata(
    tool_name: str,
    operation: str,
    *,
    region: str | None = None,
    regions: list[str] | None = None,
    caller_identity: str | None = None,
    parameters: dict | None = None,
) -> dict:
    """Non-sensitive evidence-collection metadata for ``register_evidence``.

    ``caller_identity`` must already be an ARN with its account id redacted
    (see ``swarm.tools.aws_checks.get_caller_identity``) — never a key,
    token, or credential. It is ``None`` when capturing it would need an
    extra AWS call this tool does not otherwise make (IAM tools below); the
    S3 tool gets it for free from a call it already makes.
    """
    metadata: dict = {
        "tool": tool_name,
        "operation": operation,
        "app_version": _APP_VERSION,
        "region": region,
        "caller_identity": caller_identity,
    }
    if regions:
        metadata["regions"] = list(regions)
    if parameters:
        metadata["parameters"] = parameters
    return metadata


def _run_collector_once(
    service: str,
    collect: Callable[[Any], dict | str],
    *,
    failure: str,
    target_region: str | None = None,
) -> tuple[str, list[list[int]], bool, str | None, str | None]:
    region: str | None = None
    caller_identity: str | None = None
    failed: list[list[int]] = []
    try:
        client = (
            _boto_client(service, region_name=target_region)
            if target_region
            else _boto_client(service)
        )
        region = region_of(client) or target_region
        result = collect(client)
    except (ClientError, BotoCoreError) as e:
        raw_output = f"{failure}: {describe_error(e)}"
        failed = [[1, 1 + raw_output.count("\n")]]
        return raw_output, failed, True, region, caller_identity
    if isinstance(result, dict):
        raw_output = to_payload(result)
        failed = failed_lines(result)
        caller_identity = result.get("CallerIdentityArn")
    else:
        raw_output = result
    nothing_usable = failed == [[1, 1 + raw_output.count("\n")]]
    return raw_output, failed, nothing_usable, region, caller_identity


def _collect_and_register(
    service: str,
    collect: Callable[[Any], dict | str],
    *,
    tool_name: str,
    operation: str,
    source: str,
    failure: str,
    session_id: str | None,
    regional: bool = False,
) -> str:
    """Run one collector and register what it returned, including a failure.

    A failed read is stored as a trace that collection was attempted, marked
    so that the quote check never accepts it as evidence. If nothing in the
    result is usable, the agent gets no "Vault ID:" line to cite.
    """
    scoped_regions = current_aws_regions() if regional else ()
    if not scoped_regions:
        raw_output, failed, nothing_usable, region, caller_identity = (
            _run_collector_once(service, collect, failure=failure)
        )
        regions_meta: list[str] | None = None
    else:
        sections: list[str] = []
        failed = []
        resolved_regions: list[str] = []
        caller_identity = None
        all_failed = True
        line_offset = 0
        for target_region in scoped_regions:
            body, body_failed, body_nothing_usable, sec_region, sec_caller = (
                _run_collector_once(
                    service, collect, failure=failure, target_region=target_region
                )
            )
            body_height = body.count("\n") + 1
            if sec_caller and caller_identity is None:
                caller_identity = sec_caller
            resolved_regions.append(sec_region or target_region)
            if body_nothing_usable:
                # Mark both the region header and error body as non-quotable.
                failed.append([line_offset + 1, line_offset + 1 + body_height])
            else:
                all_failed = False
                for first, last in body_failed:
                    failed.append([line_offset + 1 + first, line_offset + 1 + last])
            sections.append(f"=== Region: {target_region} ===\n{body}")
            line_offset += 1 + body_height
        raw_output = "\n".join(sections)
        nothing_usable = all_failed
        if all_failed:
            failed = [[1, 1 + raw_output.count("\n")]]
        region = resolved_regions[0] if len(resolved_regions) == 1 else None
        regions_meta = list(scoped_regions)

    metadata = _collection_metadata(
        tool_name,
        operation,
        region=region,
        regions=regions_meta,
        caller_identity=caller_identity,
    )
    metadata["collection_status"] = "complete"
    if failed:
        metadata["collection_status"] = "failed" if nothing_usable else "partial"
        metadata["failed_lines"] = failed
    vault_id = EvidenceAssuranceProtocol.register_evidence(
        raw_output, source, metadata=metadata, session_id=session_id
    )["vault_id"]
    head = f"Vault ID: {vault_id}"
    if nothing_usable:
        head = (
            "Collection failed: this output cannot be quoted as evidence, so it "
            f"does not test any control. Attempt recorded as {vault_id}."
        )
    elif failed:
        head = f"{head}\n{_PARTIAL_NOTICE}"
    return (
        f"{head}\n{collection_time_line(vault_id)}\n"
        f"Raw Output: {_redact_account_ids(raw_output)}"
    )


def make_aws_tools(session_id: str | None):
    @tool("Get IAM Password Policy")
    def get_iam_password_policy(context: str = "") -> str:
        """Fetches the AWS IAM account password policy. Essential for NIST SP 800-53 IA-5(1) password authenticator compliance. If no policy is set, returns a finding saying so. Covers IAM user passwords only."""
        return _collect_and_register(
            "iam",
            collect_password_policy,
            tool_name="get_iam_password_policy",
            operation="iam:GetAccountPasswordPolicy",
            source="aws.iam.get_account_password_policy",
            failure="Error fetching password policy",
            session_id=session_id,
        )

    @tool("List AWS IAM Users with MFA")
    def list_iam_users_with_mfa(context: str = "") -> str:
        """Lists every IAM user and whether an MFA device is assigned. Essential for NIST SP 800-53 IA-2(1)/IA-2(2) and AC-2 access and multi-factor authentication compliance. The account root user is not included (iam:ListUsers does not return it). Does not show whether a user has console access or whether a policy enforces MFA."""
        return _collect_and_register(
            "iam",
            collect_iam_users_mfa,
            tool_name="list_iam_users_with_mfa",
            operation="iam:ListUsers, iam:ListMFADevices",
            source="aws.iam.list_users_mfa",
            failure="Error listing IAM users",
            session_id=session_id,
        )

    @tool("List Public S3 Buckets")
    def list_public_s3_buckets(context: str = "") -> str:
        """
        Evaluates every S3 bucket for effective public access: bucket policy status,
        bucket ACL grants to AllUsers/AuthenticatedUsers, and account- and
        bucket-level Block Public Access. Each bucket gets a Verdict of PUBLIC,
        NOT_PUBLIC or UNKNOWN (a read was denied), with reasons. A grant that Block
        Public Access makes ineffective does not make a bucket public. Does not
        show access point policies, object ACLs or cross-account access granted by a
        policy that AWS does not class as public. Essential for data security audit.
        """
        return _collect_and_register(
            "s3",
            lambda s3: collect_s3_public_access(
                s3, _boto_client("s3control"), _boto_client("sts")
            ),
            tool_name="list_public_s3_buckets",
            operation=(
                "s3:ListBuckets, s3:GetPublicAccessBlock, s3control:GetPublicAccessBlock, "
                "s3:GetBucketPolicyStatus, s3:GetBucketAcl, sts:GetCallerIdentity"
            ),
            source="aws.s3.list_public_buckets",
            failure="Error listing S3 buckets",
            session_id=session_id,
        )

    @tool("Get AWS Root Account Summary")
    def get_root_account_summary(context: str = "") -> str:
        """Checks AWS root account MFA status and active root access keys via iam:GetAccountSummary. Essential for CIS 1.4/1.5 and NIST SP 800-53 IA-2(1). Does not show how the root user is used."""
        return _collect_and_register(
            "iam",
            collect_root_account_summary,
            tool_name="get_root_account_summary",
            operation="iam:GetAccountSummary",
            source="aws.iam.get_account_summary",
            failure="Error fetching root account summary",
            session_id=session_id,
        )

    @tool("Get IAM Access Key Age")
    def get_access_key_age(context: str = "") -> str:
        """Lists IAM user access keys with each key's age in days. Its verdict fails if an active key is above {max_age_days} days, whatever the scope says. Essential for CIS 1.14 and NIST SP 800-53 IA-5(1)/AC-2. Does not show when a key was last used."""
        return _collect_and_register(
            "iam",
            collect_access_key_age,
            tool_name="get_access_key_age",
            operation="iam:ListUsers, iam:ListAccessKeys",
            source="aws.iam.list_access_keys",
            failure="Error checking IAM access key age",
            session_id=session_id,
        )

    get_access_key_age.description = get_access_key_age.description.format(
        max_age_days=ACCESS_KEY_MAX_AGE_DAYS
    )

    @tool("Get CloudTrail Trails")
    def get_cloudtrail_trails(context: str = "") -> str:
        """Checks CloudTrail trails for multi-region logging of all management events and log file validation. Its verdict needs log file validation too, whatever the scope says. Essential for CIS 3.1/3.2 and NIST SP 800-53 AU-2/AU-9/AU-12. Does not read data events, log retention or the log bucket."""
        return _collect_and_register(
            "cloudtrail",
            collect_cloudtrail_trails,
            tool_name="get_cloudtrail_trails",
            operation=(
                "cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus, "
                "cloudtrail:GetEventSelectors"
            ),
            source="aws.cloudtrail.describe_trails",
            failure="Error checking CloudTrail trails",
            session_id=session_id,
            regional=True,
        )

    @tool("Get KMS Key Rotation")
    def get_kms_key_rotation(context: str = "") -> str:
        """Checks enabled customer-managed symmetric KMS keys in the configured region for automatic annual key rotation. Essential for CIS 3.6 and NIST SP 800-53 SC-12. Does not show what the keys encrypt."""
        return _collect_and_register(
            "kms",
            collect_kms_key_rotation,
            tool_name="get_kms_key_rotation",
            operation="kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus",
            source="aws.kms.get_key_rotation_status",
            failure="Error checking KMS key rotation",
            session_id=session_id,
            regional=True,
        )

    @tool("Get GuardDuty Detectors")
    def get_guardduty_detectors(context: str = "") -> str:
        """Checks AWS GuardDuty detectors to confirm active threat detection is enabled in the configured region. Essential for NIST SP 800-53 SI-4."""
        return _collect_and_register(
            "guardduty",
            collect_guardduty_detectors,
            tool_name="get_guardduty_detectors",
            operation="guardduty:ListDetectors, guardduty:GetDetector",
            source="aws.guardduty.list_detectors",
            failure="Error checking GuardDuty detectors",
            session_id=session_id,
            regional=True,
        )

    @tool("Get IAM Access Analyzer")
    def get_iam_access_analyzer(context: str = "") -> str:
        """Checks IAM Access Analyzer status and active external-access findings count in the configured region. Its verdict fails while any finding is active, whatever the scope says. Essential for CIS 1.20 and NIST SP 800-53 AC-2/AC-6."""
        return _collect_and_register(
            "accessanalyzer",
            collect_iam_access_analyzer,
            tool_name="get_iam_access_analyzer",
            operation="access-analyzer:ListAnalyzers, access-analyzer:ListFindings",
            source="aws.accessanalyzer.list_analyzers",
            failure="Error checking IAM Access Analyzer",
            session_id=session_id,
            regional=True,
        )

    return [
        get_iam_password_policy,
        list_iam_users_with_mfa,
        list_public_s3_buckets,
        get_root_account_summary,
        get_access_key_age,
        get_cloudtrail_trails,
        get_kms_key_rotation,
        get_guardduty_detectors,
        get_iam_access_analyzer,
    ]


# Session-less instances for the tests and the evaluation harness (evals/),
# which look tools up by name. Evidence they register is not bound to a
# session; audit runs build their own via the factory above.
_test_tools = make_aws_tools(None)
get_iam_password_policy = _test_tools[0]
list_iam_users_with_mfa = _test_tools[1]
list_public_s3_buckets = _test_tools[2]
get_root_account_summary = _test_tools[3]
get_access_key_age = _test_tools[4]
get_cloudtrail_trails = _test_tools[5]
get_kms_key_rotation = _test_tools[6]
get_guardduty_detectors = _test_tools[7]
get_iam_access_analyzer = _test_tools[8]
