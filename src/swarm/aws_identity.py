"""AWS account fingerprint binding and caller verification (PR 6a).

Raw 12-digit AWS account IDs supplied at audit creation or returned by
``sts:GetCallerIdentity`` are converted immediately to deterministic
fingerprints (``hmac-sha256:<16 hex>`` when ``VAULT_ENCRYPTION_KEY`` is set,
else unkeyed ``sha256:<16 hex>``) and never stored, logged, returned by the
API, stamped in ``approval_trail``, or exported.

Note on strength: unkeyed ``sha256:`` over a 12-digit AWS account ID is only
a pseudonym — the 10^12 keyspace can be brute-forced offline. Setting
``VAULT_ENCRYPTION_KEY`` switches to purpose-derived ``hmac-sha256:``, which
resists offline enumeration without the key.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable, Mapping
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from swarm.evidence import derive_labelled_key
from swarm.tools.aws_checks import describe_error
from swarm.tools.findings_checks import ProwlerParseResult

# Purpose-specific domain separation label for deriving the HMAC key from
# VAULT_ENCRYPTION_KEY (same pattern as swarm.trail / swarm.evidence).
ACCOUNT_FINGERPRINT_KEY_LABEL = (
    b"grc-audit-swarm/aws-account-fingerprint/hmac-sha256/v1"
)

_RAW_ACCOUNT_ID_RE = re.compile(r"^(?:[0-9]{12}|[0-9]{4}-[0-9]{4}-[0-9]{4})$")
# The account in an ARN, if it has one: S3 buckets have none, AWS-owned resources "aws".
_ARN_ACCOUNT_RE = re.compile(r"arn:[^:]*:[^:]*:[^:]*:([0-9]{12}):")
_FINGERPRINT_RE = re.compile(r"^(?:sha256|hmac-sha256):[0-9a-f]{16}$")

_STS_CONFIG = Config(
    connect_timeout=5, read_timeout=5, retries={"total_max_attempts": 1}
)


class AccountFingerprintError(RuntimeError):
    """Raised when caller AWS account verification fails closed."""


def _normalize_raw_account_id(value: str) -> str:
    """Validate and return a 12-digit account ID string (or '' if blank).

    Strips surrounding spaces/tabs only so embedded or trailing newlines are
    rejected. Error messages never echo the submitted value.
    """
    if not isinstance(value, str):
        raise ValueError(
            "expected_account_id must be a 12-digit AWS account ID "
            "(12 digits, optionally in 4-4-4 hyphenated form)."
        )
    cleaned = value.strip(" \t")
    if not cleaned:
        return ""
    if not _RAW_ACCOUNT_ID_RE.fullmatch(cleaned):
        raise ValueError(
            "expected_account_id must be a 12-digit AWS account ID "
            "(12 digits, optionally in 4-4-4 hyphenated form)."
        )
    return cleaned.replace("-", "")


def validate_account_fingerprint(value: str) -> str:
    """Validate an account fingerprint string (or '' if blank)."""
    if not isinstance(value, str):
        raise ValueError(
            "expected_account_fingerprint must match "
            "'sha256:<16 hex>' or 'hmac-sha256:<16 hex>'."
        )
    cleaned = value.strip(" \t")
    if not cleaned:
        return ""
    if not _FINGERPRINT_RE.fullmatch(cleaned):
        raise ValueError(
            "expected_account_fingerprint must match "
            "'sha256:<16 hex>' or 'hmac-sha256:<16 hex>'."
        )
    return cleaned


def account_fingerprint(account_id: str) -> str:
    """Compute the deterministic fingerprint for a 12-digit AWS account ID.

    Uses HMAC-SHA256 keyed with a purpose-derived key from
    ``VAULT_ENCRYPTION_KEY`` when set (non-empty); otherwise unkeyed SHA-256.
    """
    digits = _normalize_raw_account_id(account_id)
    if not digits:
        raise ValueError(
            "account_id must be a 12-digit AWS account ID "
            "(12 digits, optionally in 4-4-4 hyphenated form)."
        )
    message = f"grc-audit-swarm:aws-account:{digits}".encode()
    key = derive_labelled_key(ACCOUNT_FINGERPRINT_KEY_LABEL)
    if key is not None:
        digest = hmac.new(key, message, hashlib.sha256).hexdigest()
        return f"hmac-sha256:{digest[:16]}"
    digest = hashlib.sha256(message).hexdigest()
    return f"sha256:{digest[:16]}"


def resolve_expected_account_fingerprint(
    expected_account_id: str = "",
    expected_account_fingerprint: str = "",
) -> str:
    """Convert optional creation inputs into a validated fingerprint (or '').

    Rejects supplying both fields at once so they can never conflict.
    """
    raw_id = (
        expected_account_id.strip(" \t")
        if isinstance(expected_account_id, str)
        else expected_account_id
    )
    raw_fp = (
        expected_account_fingerprint.strip(" \t")
        if isinstance(expected_account_fingerprint, str)
        else expected_account_fingerprint
    )
    if raw_id and raw_fp:
        raise ValueError(
            "Specify at most one of expected_account_id or "
            "expected_account_fingerprint."
        )
    if raw_id:
        return account_fingerprint(raw_id)
    if raw_fp:
        return validate_account_fingerprint(raw_fp)
    return ""


def verify_account_fingerprint(expected: str, observed: str) -> None:
    """Verify ``observed`` matches ``expected``, failing closed on any mismatch.

    Checks algorithm compatibility first so an ``hmac-sha256:`` binding cannot
    silently degrade when ``VAULT_ENCRYPTION_KEY`` is unset.
    """
    exp = validate_account_fingerprint(expected)
    obs = validate_account_fingerprint(observed)
    if not exp:
        return
    if not obs:
        raise AccountFingerprintError(
            f"AWS account verification failed: expected {exp}, observed none."
        )
    exp_alg = exp.split(":", 1)[0]
    obs_alg = obs.split(":", 1)[0]
    if exp_alg != obs_alg:
        if exp_alg == "hmac-sha256":
            raise AccountFingerprintError(
                "Expected AWS account fingerprint uses hmac-sha256, but "
                "VAULT_ENCRYPTION_KEY is not set so the caller account cannot "
                "be verified."
            )
        raise AccountFingerprintError(
            f"AWS account fingerprint algorithm mismatch: expected {exp_alg} "
            f"({exp}), observed {obs_alg} ({obs}). The expected one was made "
            "without VAULT_ENCRYPTION_KEY, which is set now."
        )
    if not hmac.compare_digest(obs, exp):
        raise AccountFingerprintError(
            f"AWS account fingerprint mismatch: expected {exp}, observed {obs}."
            + (
                " A VAULT_ENCRYPTION_KEY changed since the audit was created also "
                "causes this."
                if exp_alg == "hmac-sha256"
                else ""
            )
        )


def fetch_caller_account_fingerprint(sts_client: Any = None) -> str:
    """Call ``sts:GetCallerIdentity`` and return only the account fingerprint.

    The raw 12-digit ``Account`` value never leaves this function, and any
    AWS client error is redacted before raising :class:`AccountFingerprintError`.
    """
    try:
        client = (
            sts_client
            if sts_client is not None
            else boto3.client("sts", config=_STS_CONFIG)
        )
        identity = client.get_caller_identity()
    except (ClientError, BotoCoreError) as exc:
        raise AccountFingerprintError(
            f"STS GetCallerIdentity failed: {describe_error(exc)}"
        ) from exc
    account = identity.get("Account") if isinstance(identity, dict) else None
    if not isinstance(account, str) or not _RAW_ACCOUNT_ID_RE.fullmatch(
        account.strip(" \t")
    ):
        raise AccountFingerprintError(
            "STS GetCallerIdentity returned no valid AWS account ID."
        )
    return account_fingerprint(account)


def check_scanner_accounts(expected: str, scan: ProwlerParseResult) -> str:
    """Result of comparing a Prowler file's findings with the expected account.

    ``matched`` if every record is a finding that names that account,
    ``credentials_only`` if some name none or could not be parsed. The caller's
    credentials say nothing about whose file it is. The ARN of a finding without
    an account can only show that it is from another one.

    Raises:
        AccountFingerprintError: if a finding names anything else.
    """
    others = 0
    for finding in scan.findings:
        account = finding.account_id
        if account is None:
            arn = _ARN_ACCOUNT_RE.match(finding.resource_uid or "")
            if arn is None:
                continue
            account = arn.group(1)
        if not _RAW_ACCOUNT_ID_RE.fullmatch(account) or not hmac.compare_digest(
            account_fingerprint(account), expected
        ):
            others += 1
    if others:
        raise AccountFingerprintError(
            f"{others} of {len(scan.findings)} findings in the Prowler file "
            "(PROWLER_FINDINGS_PATH) are not from the expected AWS account."
        )
    complete = scan.findings and not scan.errors
    if complete and all(f.account_id for f in scan.findings):
        return "matched"
    return "credentials_only"


def latest_account_check(trail: Iterable[Mapping[str, Any]]) -> Mapping[str, Any]:
    """The newest ``aws_account_checked`` entry, or an empty mapping."""
    latest: Mapping[str, Any] = {}
    for e in trail:
        if e.get("action") == "aws_account_checked":
            latest = e
    return latest


_NOT_CHECKED = (
    "not checked. Nothing confirms which AWS account the evidence comes from."
)
_ACCOUNT_CHECK_TEXT = {
    "matched": (
        "matched. The AWS credentials belong to the expected account, and so does "
        "every finding of the Prowler file, if one is set. Security Hub findings were "
        "not compared."
    ),
    "credentials_only": (
        "matched for the AWS credentials only. The Prowler file does not name the "
        "account of every record, so its findings were not confirmed. Security Hub "
        "findings were not compared."
    ),
    "observed": (
        "not compared. No expected account was set for this audit, so nothing "
        "confirms that the evidence comes from the intended account."
    ),
    "mismatch": (
        "mismatch. The AWS credentials belong to another account than expected."
    ),
    "scanner_file_mismatch": (
        "mismatch. The Prowler file holds findings from another account than expected."
    ),
}


def account_check_line(trail: Iterable[Mapping[str, Any]]) -> str:
    """The newest account check in fixed words, for the Fieldwork prompts.

    Never an account ID, an ARN or a fingerprint. Any other result, such as
    ``skipped`` or ``unavailable``, and an empty trail are "not checked".
    """
    result = str(latest_account_check(trail).get("result"))
    text = _ACCOUNT_CHECK_TEXT.get(result, _NOT_CHECKED)
    return f"AWS account check (written by the app): {text}"


def observed_account_fingerprint(trail: Iterable[Mapping[str, Any]]) -> str:
    """The account the current fieldwork evidence came from ("" if not established).

    Only the newest check counts, and only if it passed for all the evidence it
    covers: after a mismatch, a check that could not run, or ``credentials_only``
    this is empty, and the entry itself says why.
    """
    latest = latest_account_check(trail)
    if latest.get("result") not in ("matched", "observed"):
        return ""
    return str(latest.get("aws_account_fingerprint") or "")
