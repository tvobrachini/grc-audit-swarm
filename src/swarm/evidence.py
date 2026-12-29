import base64
import datetime
import errno
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import tempfile
import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import TYPE_CHECKING, Any

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from cryptography.fernet import InvalidToken
else:
    try:
        from cryptography.fernet import InvalidToken
    except ImportError:  # cryptography is an optional dependency (encryption is opt-in)

        class InvalidToken(Exception):
            pass


# Configurable via env var for Docker volume mounts.
_DEFAULT_EVIDENCE_DIR = os.path.join(
    os.path.dirname(__file__), "..", "..", "evidence_vault"
)

# Matches 12-digit AWS account IDs (standalone — not part of longer numbers),
# in either bare form (123456789012) or the hyphenated 4-4-4 form some AWS
# consoles/CLIs display (1234-5678-9012).
_ACCOUNT_ID_RE = re.compile(r"(?<!\d)\d{12}(?!\d)|(?<!\d)\d{4}-\d{4}-\d{4}(?!\d)")
# The same in error text, where a 12-digit run inside an account fingerprint
# (swarm.aws_identity) is kept: group 1 is exactly 16 hex characters after "sha256:",
# at least one of them a letter.
_ACCOUNT_ID_OR_FINGERPRINT_RE = re.compile(
    r"((?<![\w-])(?:hmac-)?sha256:(?=[0-9a-f]*[a-f])[0-9a-f]{16}(?!\w))|"
    + _ACCOUNT_ID_RE.pattern
)
# Negative lookbehind prevents O(n^2) retries inside scheme-like runs while
# allowing punctuation/text prefixes such as "...https://", "--https://", "1.https://".
_URL_USERINFO_RE = re.compile(
    r"((?<![\w+.-])[0-9+.-]*[a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s?#\"'<>)]+@"
)
_URL_QUERY_PARAM_RE = re.compile(
    r"(?i)([?&](?:"
    r"api_key|apikey|x-api-key|x_api_key"
    r"|access_token|auth_token|session_token|refresh_token|token"
    r"|client_secret|secret|private_key|key"
    r"|x-amz-security-token|x-amz-signature|x-amz-credential|sig|password"
    r")=)(?:\[REDACTED\][^&#\s\"'<>)\]]*|[^&#\s\"'<>)\]]+)"
)
_BEARER_PREFIX_RE = re.compile(r"(?<![0-9A-Za-z])(?i:bearer)[ \t]+")
_AWS_LABEL_FIELD_RE = re.compile(
    r"""(?i)(?:\\?["'])?(?:aws_secret_access_key|secret_access_key|secretaccesskey"""
    r"""|aws_session_token|session_token|sessiontoken)(?:\\?["'])?[ \t]*[:=][ \t]*"""
)
_UNQUOTED_STOPS = frozenset(" \t\r\n,;'\"})&")
_STATIC_PREFIX_RE = re.compile(
    r"""(?<![0-9A-Za-z])(?:"""
    r"""(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Za-z])"""
    r"""|(?:sk-|gsk_|nvapi-)[A-Za-z0-9_-]{10,}"""
    r"""|AIza[0-9A-Za-z_-]{20,}"""
    r""")"""
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# A quote shorter than this proves little: it would match almost any payload
# by chance (e.g. a lone word or punctuation). Runs of whitespace count as one
# character, so padding cannot reach the minimum.
_MIN_QUOTE_LENGTH = 15

# ``metadata.quote_rule`` of a record that holds third-party text (scanner
# findings): only whole lines can be quoted. On every line the importer writes the
# real status or counts before any scanner text, so that text inside a field
# cannot be passed off as a result.
WHOLE_LINES = "whole_lines"

# Fields of an AWS record that name a resource.
RESOURCE_NAME_KEYS = {"UserName", "Bucket", "Name", "KeyId", "DetectorId"}
# Fields that, like a name or an ARN, do not say what was found: where it was
# read, a threshold the tool sets, what could not be read, and a tool's notes.
_LABEL_KEYS = RESOURCE_NAME_KEYS | {
    "AccessKeyIdSuffix",
    "Region",
    "HomeRegion",
    "MaxAgeThresholdDays",
    "Notes",
    "Unknowns",
}

# One field per line, as ``swarm.tools.aws_checks.to_payload`` writes a record.
_FIELD_RE = re.compile(r'\s*"(\w+)": ')
_PASSING_VERDICTS = {"PASS", "NOT_PUBLIC"}

# A record read in the audit's AWS regions has one section per region: this
# header, then what the tool returned there. No value can start a line, so none
# can imitate a header or a top-level Verdict.
_REGION_HEADER_RE = re.compile(r"^=== Region: \S+ ===$", re.MULTILINE)
_TOP_VERDICT_RE = re.compile(r'^  "Verdict": "(\w+)"', re.MULTILINE)
# The KMS result of a region that was read and has no key to test.
_NO_KEYS_RE = re.compile(r'^    "evaluated_keys": 0\b', re.MULTILINE)
# The root summary has one Verdict for two controls, root MFA and root access keys.
_ROOT_SUMMARY_TOOL = "get_root_account_summary"
# Values a tool tests and no top-level Verdict refuses: the record has none, or it
# passes when one trail or detector does. Tool -> field -> pattern of a value that
# passes.
_PASSING_VALUES = {
    _ROOT_SUMMARY_TOOL: {
        "AccountMFAEnabled": "1",
        "RootMFAStatus": "Enabled",
        "AccountAccessKeysPresent": "0",
    },
    "list_iam_users_with_mfa": {
        "MFA_Enabled": "Yes",
        "MFADeviceCount": r"[1-9]\d*",
        "without_mfa": "0",
    },
    "list_public_s3_buckets": {
        "EffectivePublic": "false",
        "PolicyIsPublic": "false",
        "PublicAclGrants": r"\[\]",
        "Reasons": r"\[\]",  # why the bucket is public
        "public": "0",
    },
    "get_cloudtrail_trails": {
        "IsLogging": "true",
        "LogFileValidationEnabled": "true",
        "ManagementEvents": "ALL",
        "ExcludedManagementEventSources": r"\[\]",
    },
    "get_guardduty_detectors": {
        "Status": "ENABLED",
        "disabled_detectors": "0",
        "unknown_detectors": "0",
    },
    "get_iam_access_analyzer": {"Status": "ACTIVE"},
}
# Block Public Access can make these harmless; the bucket's own Verdict says so.
_RESTRICTED_BY_BPA = {"PolicyIsPublic", "PublicAclGrants"}
# Records of a population without a Verdict over all of it: the field that names
# a member, the total that shows one failed, and the values that say a member, or
# a number of them, passed.
_POPULATIONS = {
    "list_iam_users_with_mfa": (
        "UserName",
        re.compile(r'^    "without_mfa": [1-9]', re.MULTILINE),
        {"MFA_Enabled", "MFADeviceCount", "users", "with_mfa"},
    ),
    "list_public_s3_buckets": (
        "Bucket",
        re.compile(r'^    "public": [1-9]', re.MULTILINE),
        {"Verdict", "EffectivePublic", "Reasons", "buckets", "not_public"},
    ),
}

# Tool -> the list its record holds, and per failure of a member: how many of them
# an item is, and what one and several are called. Never a name from the record.
_FAILURES: dict[str, tuple[str, list[tuple[Callable[[Any], int], str, str]]]] = {
    "list_iam_users_with_mfa": (
        "Users",
        [(lambda u: u["MFA_Enabled"] == "No", "user without MFA", "users without MFA")],
    ),
    "list_public_s3_buckets": (
        "Buckets",
        [(lambda b: b["Verdict"] == "PUBLIC", "public bucket", "public buckets")],
    ),
    "get_access_key_age": (
        "AccessKeys",
        [
            (
                lambda k: k.get("ExceedsMaxAge") is True,
                "access key older than the limit",
                "access keys older than the limit",
            )
        ],
    ),
    "get_cloudtrail_trails": (
        "Trails",
        [
            (
                lambda t: t["IsLogging"] is False,
                "trail that is not logging",
                "trails that are not logging",
            ),
            (
                lambda t: t["LogFileValidationEnabled"] is False,
                "trail without log file validation",
                "trails without log file validation",
            ),
            (
                lambda t: t["ManagementEvents"] in ("PARTIAL", "NONE"),
                "trail that does not log all management events",
                "trails that do not log all management events",
            ),
        ],
    ),
    "get_kms_key_rotation": (
        "Keys",
        [
            (
                lambda k: k["KeyRotationEnabled"] is False,
                "KMS key without automatic rotation",
                "KMS keys without automatic rotation",
            )
        ],
    ),
    "get_guardduty_detectors": (
        "Detectors",
        [
            (
                lambda d: d["Status"] != "ENABLED" and "Error" not in d,
                "GuardDuty detector that is not enabled",
                "GuardDuty detectors that are not enabled",
            )
        ],
    ),
    "get_iam_access_analyzer": (
        "Analyzers",
        [
            (
                lambda a: a["Status"] != "ACTIVE",
                "access analyzer that is not active",
                "access analyzers that are not active",
            ),
            (
                lambda a: a.get("ActiveFindingsCount") or 0,
                "active external-access finding",
                "active external-access findings",
            ),
        ],
    ),
}

# Tools whose records hold scanner findings; older ones have no ``quote_rule``.
_SCANNER_TOOLS = (
    "import_prowler_findings",
    "import_prowler_findings_file",
    "get_securityhub_findings",
)
# Only a status starts a line in brackets: that of one finding ("[FAIL]", after
# "- " in older records), or the totals of a check ("- [1 FAIL, 2 PASS]"). The
# second group marks a finding's extra line of compliance mappings, which does
# not say what was checked.
_SCANNER_LINE_RE = re.compile(
    r"\s*(?:- )?\[([^\]]*)\] ?(compliance: |related requirements: )?"
)
# The totals of a check in older records: "- s3_check (title): 1 FAIL, 2 PASS".
_OLD_SCANNER_TOTALS_RE = re.compile(r"\s*- .*: (\d+ [^a-z,:]+(?:, \d+ [^a-z,:]+)*)$")
# The totals of a whole import: "Summary: 3 findings parsed, 1 FAIL, 2 PASS".
_SCANNER_SUMMARY_RE = re.compile(
    r"Summary: \d+ findings (?:parsed|read)(?: \([^)]*\))?, "
    r"(\d+ (?!unparseable ).+?)(?:, \d+ unparseable record\(s\) skipped)?$"
)
# What a long import does not list: "3 further check(s) are not listed below ...
# Their findings by severity: high 1 MANUAL; low 2 PASS, 1 MUTED."
_SCANNER_NOT_LISTED_RE = re.compile(
    r"\s*\d+ further (?:check|generator)\(s\) are not listed.* findings by severity: "
    r"(.+)\.$"
)
_PASSING_SCANNER_STATUSES = {"PASS", "PASSED"}
# The header of a Prowler check: "- [1 FAIL, 2 PASS] check s3_check (title)", in
# older records "- s3_check (title): 1 FAIL, 2 PASS".
_CHECK_HEADER_RE = re.compile(r"- (?:\[(\d+ .+?)\] check |.*\): (?=\d+ )(.+)$)")
_CHECK_REST_RE = re.compile(
    r"    \.\.\. (\d+) finding line\(s\) for this check not listed"
)
# A Security Hub finding: status, then generator, title and fields.
_HUB_FINDING_RE = re.compile(r"(?:    |- )\[([^\]]*)\] (?!related requirements: )(.*)$")
# Findings that the list leaves out: "  - [3 PASSED] generator cis-1.1".
_HUB_REST_RE = re.compile(r"  - \[(.+?)\] generator (.*)$")

# Repo root: src/swarm/evidence.py -> src/swarm -> src -> repo root.
_REPO_ROOT = Path(__file__).resolve().parents[2]


@lru_cache(maxsize=1)
def app_version() -> str:
    """The running app's version — for generation and evidence provenance.

    Tries the installed package's metadata first (the case in a built image);
    falls back to ``pyproject.toml``'s ``project.version`` (the case running
    from a source checkout, as in local dev and tests, where the project is
    never installed as a distribution). ``"unknown"`` if neither is
    available.
    """
    try:
        return _pkg_version("grc-audit-swarm")
    except PackageNotFoundError:
        pass
    try:
        import tomllib

        with open(_REPO_ROOT / "pyproject.toml", "rb") as f:
            return tomllib.load(f)["project"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        return os.environ.get("APP_VERSION", "unknown")


def _get_fernet():
    """Return a Fernet instance if VAULT_ENCRYPTION_KEY is set, else None."""
    key_b64 = os.environ.get("VAULT_ENCRYPTION_KEY")
    if not key_b64:
        return None
    return _build_fernet(key_b64)


@lru_cache(maxsize=4)
def _build_fernet(key_b64: str):
    """Build (and cache per key value) a Fernet instance for the given base64 key."""
    try:
        from cryptography.fernet import Fernet

        key_bytes = base64.urlsafe_b64decode(key_b64.encode())
        if len(key_bytes) != 32:
            raise ValueError("VAULT_ENCRYPTION_KEY must be 32 bytes (base64-encoded).")
        return Fernet(key_b64.encode())
    except ImportError:
        raise RuntimeError(
            "cryptography package is required for vault encryption. "
            "Install it with: pip install cryptography"
        )


# Domain-separation label for deriving the HMAC key from VAULT_ENCRYPTION_KEY,
# so the Fernet key itself is never reused directly for a second purpose.
_HMAC_KEY_LABEL = b"grc-audit-swarm/evidence-vault/hmac-sha256/v1"


def _derive_hmac_key(key_b64: str, label: bytes = _HMAC_KEY_LABEL) -> bytes:
    """Derive a purpose-specific HMAC key from the base64 VAULT_ENCRYPTION_KEY.

    ``label`` separates the purposes: the evidence vault and the approval
    trail (see ``swarm.trail``) each get their own key, so a digest made for
    one can never be replayed as a valid digest for the other.
    """
    raw_key = base64.urlsafe_b64decode(key_b64.encode())
    return hmac.new(raw_key, label, hashlib.sha256).digest()


def derive_labelled_key(label: bytes) -> bytes | None:
    """HMAC key for ``label`` derived from VAULT_ENCRYPTION_KEY, or None if unset."""
    key_b64 = os.environ.get("VAULT_ENCRYPTION_KEY")
    if not key_b64:
        return None
    return _derive_hmac_key(key_b64, label)


def _keyed_digest(payload: str, key_b64: str) -> str:
    """HMAC-SHA256 of the payload, keyed from VAULT_ENCRYPTION_KEY.

    Used instead of a bare SHA-256 when the vault is encrypted: evidence
    payloads are small and guessable (a password policy, a user's MFA flag),
    so a plain hash stored next to the ciphertext would let anyone holding the
    file confirm a guessed payload without the key.
    """
    return hmac.new(
        _derive_hmac_key(key_b64), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _redact_account_ids(text: str) -> str:
    """Replace 12-digit AWS account IDs with [REDACTED] before storing."""
    return _ACCOUNT_ID_RE.sub("[REDACTED]", text)


def _count_backslashes_before(text: str, idx: int) -> int:
    count = 0
    while idx - count - 1 >= 0 and text[idx - count - 1] == "\\":
        count += 1
    return count


def _opening_quote_at(text: str, idx: int) -> tuple[str, int, bool] | None:
    """Return ``(quote_char, opener_len, escaped)`` if ``text[idx:]`` starts with a quote."""
    n = len(text)
    if idx < n and text[idx] in ('"', "'"):
        return text[idx], 1, False
    if idx + 1 < n and text[idx] == "\\" and text[idx + 1] in ('"', "'"):
        return text[idx + 1], 2, True
    return None


def _scan_quoted_end(
    text: str,
    start: int,
    quote: str,
    escaped: bool,
    no_close_before: dict[tuple[str, bool], int],
) -> tuple[int, int] | None:
    """Scan to the matching closing quote on the same line, in amortized O(n).

    Returns ``(content_end, close_end)`` or ``None`` if unclosed.
    """
    key = (quote, escaped)
    if start < no_close_before.get(key, -1):
        return None
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            no_close_before[key] = max(no_close_before.get(key, -1), i)
            return None
        if ch == "\\":
            bs = 0
            while i < n and text[i] == "\\":
                bs += 1
                i += 1
            if i < n and text[i] == quote:
                if not escaped:
                    if bs % 2 == 0:
                        return i, i + 1
                    i += 1
                else:
                    rem = bs % 4
                    if rem == 1:
                        return i - 1, i + 1
                    if rem == 3:
                        i += 1
                    else:
                        no_close_before[key] = max(no_close_before.get(key, -1), i)
                        return None
            continue
        if ch == quote:
            if not escaped:
                return i, i + 1
            no_close_before[key] = max(no_close_before.get(key, -1), i)
            return None
        i += 1
    no_close_before[key] = n
    return None


def _scan_non_ws_end(text: str, start: int) -> int:
    n = len(text)
    i = start
    while i < n and text[i] not in " \t\r\n":
        i += 1
    return i


def _scan_unclosed_escaped_value(text: str, start: int, quote: str) -> tuple[int, str]:
    """Scan an unclosed/malformed double-encoded secret up to whitespace without
    leaking delimiter tails or swallowing the terminating quote/comma."""
    end = _scan_non_ws_end(text, start)
    if end >= start + 3 and text[end - 3 : end] == f"\\{quote},":
        return end, f"\\{quote},"
    if end >= start + 2 and text[end - 2 : end] == f"\\{quote}":
        return end, f"\\{quote}"
    if end >= start + 1 and text[end - 1] == quote:
        bs = 0
        while end - 1 - bs > start and text[end - 2 - bs] == "\\":
            bs += 1
        if bs % 2 == 0:
            return end, quote
    j = start
    while j < end:
        if text[j] == "\\":
            bs = 0
            while j < end and text[j] == "\\":
                bs += 1
                j += 1
            if j < end and text[j] == quote:
                if bs % 2 == 0:
                    return end, quote
                j += 1
            continue
        if text[j] == quote:
            return end, quote
        j += 1
    return end, ""


def _scan_unquoted_end(text: str, start: int) -> int:
    n = len(text)
    i = start
    while i < n:
        if text.startswith("[REDACTED]", i):
            i += len("[REDACTED]")
            continue
        ch = text[i]
        if ch in _UNQUOTED_STOPS:
            break
        if ch == "\\":
            bs = 0
            while i + bs < n and text[i + bs] == "\\":
                bs += 1
            if i + bs < n and text[i + bs] in ('"', "'"):
                if bs % 2 == 1:
                    i += bs - 1
                    break
                i += bs
                continue
            i += bs
            continue
        if ch == "]" and (
            i + 1 == n or text[i + 1] in _UNQUOTED_STOPS or text[i + 1] == "]"
        ):
            break
        i += 1
    return i


def _redact_bearer_values(text: str) -> str:
    parts: list[str] = []
    cursor = 0
    no_close_before: dict[tuple[str, bool], int] = {}
    while True:
        match = _BEARER_PREFIX_RE.search(text, cursor)
        if match is None:
            break
        start = match.start()
        val_start = match.end()
        if start > 0 and text[start - 1] in ('"', "'"):
            quote = text[start - 1]
            bs = _count_backslashes_before(text, start - 1)
            if bs % 2 == 0 or bs % 4 == 1:
                escaped = bs % 2 == 1
                bounds = _scan_quoted_end(
                    text, val_start, quote, escaped, no_close_before
                )
                if bounds is not None:
                    content_end, close_end = bounds
                    if content_end == val_start:
                        parts.append(text[cursor:close_end])
                    else:
                        parts.append(text[cursor:start])
                        parts.append("[REDACTED]")
                        parts.append(text[content_end:close_end])
                    cursor = close_end
                    continue
                end = _scan_unquoted_end(text, val_start)
                if end > val_start:
                    parts.append(text[cursor:start])
                    parts.append("[REDACTED]")
                    cursor = end
                    continue
                parts.append(text[cursor:val_start])
                cursor = val_start
                continue
        opener = _opening_quote_at(text, val_start)
        if opener is not None:
            quote, open_len, escaped = opener
            content_start = val_start + open_len
            bounds = _scan_quoted_end(
                text, content_start, quote, escaped, no_close_before
            )
            if bounds is not None:
                content_end, close_end = bounds
                if content_end == content_start:
                    parts.append(text[cursor:close_end])
                else:
                    parts.append(text[cursor:start])
                    parts.append("[REDACTED]")
                cursor = close_end
                continue
            end = _scan_non_ws_end(text, content_start)
            if end > content_start:
                parts.append(text[cursor:start])
                parts.append("[REDACTED]")
                cursor = end
                continue
            parts.append(text[cursor:content_start])
            cursor = content_start
            continue
        end = _scan_unquoted_end(text, val_start)
        if end > val_start:
            parts.append(text[cursor:start])
            parts.append("[REDACTED]")
            cursor = end
        else:
            parts.append(text[cursor:val_start])
            cursor = val_start
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_aws_labelled_fields(text: str) -> str:
    parts: list[str] = []
    cursor = 0
    no_close_before: dict[tuple[str, bool], int] = {}
    while True:
        match = _AWS_LABEL_FIELD_RE.search(text, cursor)
        if match is None:
            break
        val_start = match.end()
        opener = _opening_quote_at(text, val_start)
        if opener is not None:
            quote, open_len, escaped = opener
            content_start = val_start + open_len
            bounds = _scan_quoted_end(
                text, content_start, quote, escaped, no_close_before
            )
            if bounds is not None:
                content_end, close_end = bounds
                if content_end == content_start:
                    parts.append(text[cursor:close_end])
                else:
                    parts.append(text[cursor:content_start])
                    parts.append("[REDACTED]")
                    parts.append(text[content_end:close_end])
                cursor = close_end
                continue
            if escaped:
                end, suffix = _scan_unclosed_escaped_value(text, content_start, quote)
                if end > content_start:
                    parts.append(text[cursor:content_start])
                    parts.append("[REDACTED]")
                    parts.append(suffix)
                    cursor = end
                    continue
            else:
                end = _scan_non_ws_end(text, content_start)
                if end > content_start:
                    parts.append(text[cursor:content_start])
                    parts.append("[REDACTED]")
                    cursor = end
                    continue
            parts.append(text[cursor:content_start])
            cursor = content_start
            continue
        end = _scan_unquoted_end(text, val_start)
        if end > val_start:
            parts.append(text[cursor:val_start])
            parts.append("[REDACTED]")
            cursor = end
        else:
            parts.append(text[cursor:val_start])
            cursor = val_start
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def redact_secrets(text: str) -> str:
    """Redact credentials, API keys, bearer tokens, and URL secrets without touching account IDs."""
    text = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    text = _URL_QUERY_PARAM_RE.sub(r"\1[REDACTED]", text)
    text = _redact_bearer_values(text)
    text = _STATIC_PREFIX_RE.sub("[REDACTED]", text)
    return _redact_aws_labelled_fields(text)


def redact_error_text(text: str) -> str:
    """Redact AWS account IDs, credentials, API keys, and URL secrets in error/log text.

    Preserves labelled key names (e.g. ``aws_secret_access_key=[REDACTED]``,
    ``"SecretAccessKey": "[REDACTED]"``), account fingerprints and ordinary audit
    text.
    """
    return _ACCOUNT_ID_OR_FINGERPRINT_RE.sub(
        lambda m: m.group(1) or "[REDACTED]", redact_secrets(text)
    )


def _sanitize_metadata(value: Any) -> Any:
    """Redact AWS account IDs from every string in ``value``, recursively.

    Applied to collection metadata (region, operation, caller identity …)
    before it is stored or hashed. Metadata must already be free of secrets
    and credentials — see :meth:`EvidenceAssuranceProtocol.register_evidence`.
    """
    if isinstance(value, str):
        return _redact_account_ids(value)
    if isinstance(value, dict):
        return {k: _sanitize_metadata(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_metadata(v) for v in value]
    return value


def canonical_metadata(metadata: Any) -> str:
    """The JSON text of a record's metadata that its digest covers."""
    return json.dumps(
        metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _digest_input(payload: str, metadata: dict[str, Any] | None) -> str:
    """Text whose hash is the record's integrity digest.

    Binds non-sensitive collection metadata (region, operation, caller
    identity …) into the same digest as the payload, so tampering with either
    is detected the same way (see DECISIONS.md, ADR-010). A record with no
    metadata — every record written before this field existed, and any
    record that is not given one — hashes the payload alone, identical to
    before, so old digests keep verifying unchanged.
    """
    if not metadata:
        return payload
    return payload + "\x00" + canonical_metadata(metadata)


def record_session_id(record: dict[str, Any]) -> str | None:
    """Session a vault record is bound to, or None for an unbound record.

    ``metadata.session_id`` is written by :meth:`register_evidence`; records
    imported through the API before that field existed carry the session in
    ``metadata.parameters.session_id``. Records with neither (written before
    session binding, or outside a session) are unbound.
    """
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        return None
    sid = metadata.get("session_id")
    if not sid:
        params = metadata.get("parameters")
        sid = params.get("session_id") if isinstance(params, dict) else None
    return str(sid) if sid else None


def _bound_elsewhere(record: dict[str, Any], session_id: str) -> bool:
    """Whether the record is bound to another session than this one."""
    bound = record_session_id(record)
    # An id stored under metadata.parameters went through account id redaction,
    # so compare its redacted form too.
    return bound not in (None, session_id, _redact_account_ids(session_id))


def _failed_ranges(payload: str, record: dict[str, Any]) -> list[list[int]]:
    """The lines that rest on a failed read, as 1-based [first, last] ranges.

    ``metadata.failed_lines`` (written by ``swarm.tools.aws_tools``) marks an
    error message or an unknown result: it shows that a read was attempted, not
    what it would have returned. A marker that is not a list of ascending line
    ranges, or metadata that is not an object, marks the whole record. Records
    without metadata have no marker.
    """
    height = payload.count("\n") + 1
    everything = [[1, height]]
    metadata = record.get("metadata")
    if metadata is None:
        return []
    failed = (
        metadata.get("failed_lines", []) if isinstance(metadata, dict) else everything
    )
    if not isinstance(failed, list):
        return everything
    end = 0
    try:
        for first, last in failed:
            if type(first) is not int or type(last) is not int:
                return everything
            if not end < first <= last <= height:
                return everything
            end = last
    except (TypeError, ValueError):
        return everything
    return failed


def _quotable_parts(payload: str, record: dict[str, Any]) -> list[tuple[int, str]]:
    """The payload without the lines that rest on a failed read: each part with
    the number of lines before it."""
    lines = payload.split("\n")
    parts, start = [], 0
    for first, last in _failed_ranges(payload, record):
        parts.append((start, "\n".join(lines[start : first - 1])))
        start = last
    parts.append((start, "\n".join(lines[start:])))
    return parts


def _quote_lines(quote: str, payload: str, record: dict[str, Any]) -> list[list[int]]:
    """[first, last] lines of each place that has the quote and can be quoted,
    under the record's quote rule."""
    if len(" ".join(quote.split())) < _MIN_QUOTE_LENGTH:
        return []
    # Metadata that is not an object leaves nothing quotable (_failed_ranges).
    metadata = record.get("metadata")
    rule = metadata.get("quote_rule") if isinstance(metadata, dict) else None
    # A line break at an end of the quote is not a line of it.
    lead = len(quote) - len(quote.lstrip("\r\n"))
    height = quote.strip("\r\n").count("\n")
    places = []
    for start, part in _quotable_parts(payload, record):
        if rule is None:
            line, pos = start + 1, 0
            for match in re.finditer(re.escape(quote), part):
                line += part.count("\n", pos, match.start() + lead)
                pos = match.start() + lead
                places.append([line, line + height])
        elif rule == WHOLE_LINES:
            # Whitespace at the ends of a line (indentation, a CR) does not matter.
            lines = [line.strip() for line in part.split("\n")]
            wanted = [line.strip() for line in quote.strip().split("\n")]
            places += [
                [start + i + 1, start + i + len(wanted)]
                for i in range(len(lines) - len(wanted) + 1)
                if lines[i : i + len(wanted)] == wanted
            ]
    return places


def _quoted_fields(quote: str, payload: str) -> Iterable[list[tuple[str, str, str]]]:
    """(field, whole value, quoted part of it) of the lines the quote covers, for
    each place it occurs. The field is "" on a line that has none, and "Name[]" on
    one that holds a text of the list "Name", also if the quote leaves its name out.

    Each line is read whole, to tell which field a cut quote is from.
    """
    for match in re.finditer(re.escape(quote), payload):
        fields = []
        pos = payload.rfind("\n", 0, match.start()) + 1
        while pos < match.end():
            line_end = payload.find("\n", pos)
            line_end = len(payload) if line_end == -1 else line_end
            field = _FIELD_RE.match(payload, pos, line_end)
            value = field.end() if field else pos
            shown = payload[max(match.start(), value) : min(match.end(), line_end)]
            key = field[1] if field else ""
            if not field and payload[pos:line_end].lstrip().startswith('"'):
                # Only texts stand between a list's name and one of them.
                name_end = payload.rfind('": [\n', 0, pos)
                key = payload[payload.rfind('"', 0, name_end) + 1 : name_end] + "[]"
            fields.append((key, payload[value:line_end], shown))
            pos = line_end + 1
        yield fields


def _shows_a_tested_value(key: str, shown: str) -> bool:
    """Not a name, an ARN, a line without a field (text the tools add) or a
    field whose value was left out of the quote."""
    label = not key or key in _LABEL_KEYS or key.lower().endswith(("arn", "[]"))
    return not label and re.search(r"\w|\[\]", shown) is not None


def _write_record_atomically(filepath: str, record: dict[str, Any]) -> None:
    """Write a vault record via a temp file in the same dir + os.replace, so a
    crash never leaves a truncated record behind."""
    dir_path = os.path.dirname(filepath) or "."
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", dir=dir_path, delete=False, suffix=".tmp", encoding="utf-8"
        ) as tmp:
            tmp_path = tmp.name
            json.dump(record, tmp, indent=2)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, filepath)
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


def _stored_record(vault_id: str) -> dict[str, Any] | None:
    """The record as it is in its file, not verified. None if there is none, {}
    if it cannot be read."""
    if not _UUID_RE.fullmatch(vault_id or ""):
        return None
    base = os.path.realpath(EvidenceAssuranceProtocol._evidence_dir())
    path = os.path.normpath(os.path.realpath(os.path.join(base, f"{vault_id}.json")))
    if not path.startswith(base + os.sep):
        return None
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            record = json.load(f)
    except (OSError, ValueError, RecursionError) as exc:
        logger.warning("Vault record %s could not be read: %s", vault_id, exc)
        return {}
    return record if isinstance(record, dict) else {}


class EvidenceAssuranceProtocol:
    """Integrity digest (SHA-256, or HMAC-SHA256 when encrypted) plus exact-quote check for collected audit evidence."""

    @staticmethod
    def _evidence_dir() -> str:
        return os.environ.get("EVIDENCE_VAULT_PATH", _DEFAULT_EVIDENCE_DIR)

    @staticmethod
    def register_evidence(
        raw_payload: str,
        source_mcp_operation: str,
        *,
        metadata: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict:
        """
        Receives raw payload from an MCP, scrubs AWS account IDs, computes an
        integrity digest (SHA-256, or HMAC-SHA256 keyed from VAULT_ENCRYPTION_KEY
        when the vault is encrypted), stores it on disk, and returns the
        Vault-ID and digest.

        ``metadata`` is optional, non-sensitive collection context (AWS
        region, the API operation(s) called and their non-sensitive
        parameters, the collecting tool's name, the app version, and the
        caller's identity as an ARN with the account id redacted — never a
        key, token or credential). Every string in it is redacted the same
        way as the payload before it is stored. When given, it is folded into
        the same integrity digest as the payload (see ``_digest_input`` and
        ADR-010), so tampering with either is detected the same way; a
        record with no metadata hashes the payload alone, exactly as before.

        ``session_id``, when given, is stored as ``metadata.session_id`` and
        so is covered by the digest too; the Gate 2 quote check only accepts a record bound to the
        session it is checking (see :func:`unverified_findings`).
        """
        evidence_dir = EvidenceAssuranceProtocol._evidence_dir()
        os.makedirs(evidence_dir, exist_ok=True)

        # Redact 12-digit AWS account IDs before they leave the environment.
        sanitized_payload = _redact_account_ids(raw_payload)
        sanitized_metadata = _sanitize_metadata(metadata) if metadata else None
        bound_session = session_id
        if bound_session:
            # Added after redaction: a session id is a UUID, never an account
            # id, and must be stored exactly to be compared later.
            sanitized_metadata = dict(sanitized_metadata or {})
            sanitized_metadata["session_id"] = str(bound_session)
        digest_input = _digest_input(sanitized_payload, sanitized_metadata)

        vault_id = str(uuid.uuid4())
        fernet = _get_fernet()
        encrypted = fernet is not None
        if fernet is not None:
            # Keyed digest: a bare SHA-256 beside the ciphertext would leak
            # guessable payloads (see _keyed_digest).
            digest_field = "hmac_sha256"
            digest = _keyed_digest(digest_input, os.environ["VAULT_ENCRYPTION_KEY"])
            stored_payload = fernet.encrypt(sanitized_payload.encode("utf-8")).decode(
                "ascii"
            )
        else:
            # Plaintext is stored alongside, so the hash reveals nothing extra;
            # it detects accidental corruption only.
            digest_field = "sha256"
            digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
            stored_payload = sanitized_payload

        evidence_record = {
            "vault_id": vault_id,
            digest_field: digest,
            "mcp_source": source_mcp_operation,
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "raw_payload": stored_payload,
            "encrypted": encrypted,
        }
        if sanitized_metadata is not None:
            evidence_record["metadata"] = sanitized_metadata

        filepath = os.path.join(evidence_dir, f"{vault_id}.json")
        _write_record_atomically(filepath, evidence_record)

        return {"vault_id": vault_id, digest_field: digest}

    @staticmethod
    def verify_exact_quote(
        vault_id: str, exact_quote_claim: str, *, session_id: str | None = None
    ) -> bool:
        """
        Check that a cited quote appears verbatim in a stored evidence record.

        Returns True only if the record exists inside the vault directory, its
        digest still matches the payload, and the quote is an exact substring
        of that payload. It shows the words exist in the evidence, not that the
        conclusion drawn from them is right.

        Lines marked as resting on a failed read are not evidence: a quote
        that touches one is rejected (see :func:`_failed_ranges`). A record
        of scanner findings only accepts whole lines (see ``WHOLE_LINES``).

        With ``session_id``, a record bound to a different session (see
        :func:`record_session_id`) is rejected. Unbound records (written
        before session binding) are still accepted.
        """
        if not exact_quote_claim:
            return False
        verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
        if verified is None:
            return False
        payload, evidence_record = verified
        return bool(_quote_lines(exact_quote_claim, payload, evidence_record))

    @staticmethod
    def _verified_record(
        vault_id: str, session_id: str | None
    ) -> tuple[str, dict[str, Any]] | None:
        """(decrypted payload, record) of a record whose digest still matches
        and that is not bound to another session, else None."""
        evidence_record = _stored_record(vault_id)
        if not evidence_record:
            return None

        try:
            payload = evidence_record["raw_payload"]
            if evidence_record.get("encrypted"):
                fernet = _get_fernet()
                if fernet is None:
                    return None
                payload = fernet.decrypt(payload.encode("ascii")).decode("utf-8")

            # Metadata (if any) was folded into the digest at registration
            # time — see _digest_input. Records written before metadata
            # existed have none, so this reproduces the original digest input
            # (the payload alone) for them, unchanged.
            digest_input = _digest_input(payload, evidence_record.get("metadata"))

            if "hmac_sha256" in evidence_record:
                key_b64 = os.environ.get("VAULT_ENCRYPTION_KEY")
                if not key_b64:
                    return None
                expected = _keyed_digest(digest_input, key_b64)
                stored = evidence_record["hmac_sha256"]
            else:
                # Unencrypted records, and encrypted records written before
                # the keyed digest was introduced.
                expected = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
                stored = evidence_record["sha256"]
            if not hmac.compare_digest(expected, str(stored)):
                return None

            if session_id and _bound_elsewhere(evidence_record, session_id):
                logger.warning(
                    "Vault record %s belongs to another session; not "
                    "accepted as evidence for session %s",
                    vault_id,
                    session_id,
                )
                return None

            return payload, evidence_record
        except (
            KeyError,
            TypeError,  # a field that does not hold text
            AttributeError,
            ValueError,
            InvalidToken,
            RuntimeError,
        ) as exc:
            logger.warning("Vault record %s could not be verified: %s", vault_id, exc)
            return None

    @staticmethod
    def _delete_record_in_dir(
        dir_fd: int,
        vault_id: str,
        *,
        session_id: str,
        entry_name: str | None = None,
        skipped_unreadable: list[str] | None = None,
    ) -> dict[str, str] | None:
        """Delete one vault record relative to an open vault ``dir_fd``.

        Uses ``O_NOFOLLOW`` and ``O_NONBLOCK``, verifies the open fd is a
        regular file, reads its binding from that exact fd without decrypting,
        and confirms ``lstat`` matches ``(st_dev, st_ino)`` before unlinking.
        Propagates ``OSError`` only when ``unlink`` itself fails (other than
        ``FileNotFoundError``). Records UUID filenames whose ownership could not
        be determined (open/fstat/read/parse failure other than ``ELOOP``, or
        replaced inode during inspection) into ``skipped_unreadable``.
        """
        if entry_name is not None:
            entry = entry_name
        else:
            expected = f"{vault_id}.json"
            entry = next((e for e in os.listdir(dir_fd) if e == expected), None)
            if entry is None:
                return None
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(entry, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                logger.warning("Refusing to delete symlinked vault entry %s", vault_id)
                return None
            logger.warning("Vault record %s could not be opened: %s", vault_id, exc)
            if skipped_unreadable is not None:
                skipped_unreadable.append(vault_id)
            return None
        try:
            try:
                st_open = os.fstat(fd)
            except OSError as exc:
                logger.warning("Vault record %s could not be stated: %s", vault_id, exc)
                if skipped_unreadable is not None:
                    skipped_unreadable.append(vault_id)
                return None
            if not stat.S_ISREG(st_open.st_mode):
                logger.warning(
                    "Refusing to delete non-regular vault entry %s", vault_id
                )
                return None
            try:
                with os.fdopen(os.dup(fd), "r", encoding="utf-8") as f:
                    record = json.load(f)
            except (OSError, ValueError, RecursionError) as exc:
                logger.warning("Vault record %s could not be read: %s", vault_id, exc)
                if skipped_unreadable is not None:
                    skipped_unreadable.append(vault_id)
                return None
            if not isinstance(record, dict):
                if skipped_unreadable is not None:
                    skipped_unreadable.append(vault_id)
                return None
            bound = record_session_id(record)
            if bound is None or bound != session_id or "[REDACTED]" in bound:
                return None
            digest = str(record.get("hmac_sha256") or record.get("sha256") or "")
            try:
                st_cur = os.lstat(entry, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
            if (st_cur.st_dev, st_cur.st_ino) != (st_open.st_dev, st_open.st_ino):
                logger.warning(
                    "Refusing to delete vault entry %s: replaced during inspection",
                    vault_id,
                )
                if skipped_unreadable is not None:
                    skipped_unreadable.append(vault_id)
                return None
            try:
                os.unlink(entry, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
            return {"vault_id": vault_id, "digest": digest}
        finally:
            os.close(fd)

    @staticmethod
    def delete_record(vault_id: str, *, session_id: str) -> dict[str, str] | None:
        """Delete a single vault record explicitly bound to ``session_id``.

        Returns ``{"vault_id": vault_id, "digest": digest}`` on deletion, or
        ``None`` if the session ID is blank, the vault ID is malformed, the
        file is missing/symlinked/non-regular/unreadable, unbound (legacy),
        bound to a redacted/ambiguous session ID, or bound to a different
        session. Never decrypts the payload so retention/deletion still works
        without ``VAULT_ENCRYPTION_KEY``.
        """
        if (
            not isinstance(session_id, str)
            or not session_id.strip()
            or not _UUID_RE.fullmatch(vault_id or "")
        ):
            return None
        evidence_dir = EvidenceAssuranceProtocol._evidence_dir()
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            dir_fd = os.open(evidence_dir, dir_flags)
        except (FileNotFoundError, NotADirectoryError):
            return None
        try:
            return EvidenceAssuranceProtocol._delete_record_in_dir(
                dir_fd, vault_id, session_id=session_id
            )
        finally:
            os.close(dir_fd)

    @staticmethod
    def delete_session_records(
        session_id: str,
        *,
        failed: list[dict[str, str]] | None = None,
        skipped_unreadable: list[str] | None = None,
    ) -> list[dict[str, str]]:
        """Delete every UUID vault record explicitly bound to ``session_id``.

        Unbound legacy records, redacted session bindings, and records bound to
        other sessions are never deleted. Continues past per-file ``OSError``s,
        logging each unlink and failure; when ``failed`` is provided, each
        failed record is appended as ``{"vault_id": ..., "error": ...}``. When
        ``skipped_unreadable`` is provided, UUID entries whose ownership could
        not be determined are appended to it. Returns a list of
        ``{"vault_id": ..., "digest": ...}`` sorted by ``vault_id``.
        """
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string")
        evidence_dir = EvidenceAssuranceProtocol._evidence_dir()
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            dir_fd = os.open(evidence_dir, dir_flags)
        except (FileNotFoundError, NotADirectoryError):
            return []
        deleted: list[dict[str, str]] = []
        try:
            for name in sorted(os.listdir(dir_fd)):
                if not name.endswith(".json") or not _UUID_RE.fullmatch(name[:-5]):
                    continue
                vault_id = name[:-5]
                try:
                    removed = EvidenceAssuranceProtocol._delete_record_in_dir(
                        dir_fd,
                        vault_id,
                        session_id=session_id,
                        entry_name=name,
                        skipped_unreadable=skipped_unreadable,
                    )
                except OSError as exc:
                    logger.warning(
                        "Failed to delete vault record %s for session %s: %s",
                        vault_id,
                        session_id,
                        exc,
                    )
                    if failed is not None:
                        failed.append({"vault_id": vault_id, "error": str(exc)})
                    continue
                if removed is not None:
                    logger.info(
                        "Unlinked vault record %s (digest=%s) for session %s",
                        removed["vault_id"],
                        removed["digest"],
                        session_id,
                    )
                    deleted.append(removed)
        finally:
            os.close(dir_fd)
        return deleted

    @staticmethod
    def migrate_legacy_digests() -> dict:
        """Replace the plain SHA-256 on encrypted records with the keyed HMAC.

        Encrypted records written before the keyed digest existed still carry
        an unkeyed SHA-256 next to the ciphertext, which lets anyone holding
        the file confirm a guessed payload. This rewrites each such record
        with an HMAC-SHA256 and drops the plain hash. A record is only
        migrated if its payload decrypts and still matches its stored SHA-256,
        so corrupted evidence is never re-sealed with a valid digest; those
        records are left untouched and counted as failed. Unencrypted records
        are not changed. Each file is rewritten atomically.

        Returns counts: {"migrated", "already_keyed", "unencrypted", "failed"}.
        """
        key_b64 = os.environ.get("VAULT_ENCRYPTION_KEY")
        fernet = _get_fernet()
        if fernet is None or not key_b64:
            raise RuntimeError(
                "VAULT_ENCRYPTION_KEY must be set to migrate encrypted records."
            )

        counts = {"migrated": 0, "already_keyed": 0, "unencrypted": 0, "failed": 0}
        evidence_dir = EvidenceAssuranceProtocol._evidence_dir()
        if not os.path.isdir(evidence_dir):
            return counts

        for name in sorted(os.listdir(evidence_dir)):
            if not name.endswith(".json") or not _UUID_RE.fullmatch(name[:-5]):
                continue
            filepath = os.path.join(evidence_dir, name)
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    record = json.load(f)

                if not record.get("encrypted"):
                    counts["unencrypted"] += 1
                    continue
                if "hmac_sha256" in record:
                    counts["already_keyed"] += 1
                    continue

                payload = fernet.decrypt(record["raw_payload"].encode("ascii")).decode(
                    "utf-8"
                )
                digest_input = _digest_input(payload, record.get("metadata"))
                plain = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
                if not hmac.compare_digest(plain, str(record["sha256"])):
                    logger.error(
                        "Not migrating %s: payload does not match its stored "
                        "SHA-256 (corrupted or tampered)",
                        name,
                    )
                    counts["failed"] += 1
                    continue

                del record["sha256"]
                record["hmac_sha256"] = _keyed_digest(digest_input, key_b64)
                _write_record_atomically(filepath, record)
                counts["migrated"] += 1
            except (
                KeyError,
                json.JSONDecodeError,
                OSError,
                ValueError,
                InvalidToken,
            ) as exc:
                logger.error("Not migrating %s: %s", name, exc)
                counts["failed"] += 1

        return counts


@dataclass(frozen=True)
class EvidenceMeta:
    """Read-only collection metadata for a vault record (never includes payload or digest)."""

    collected: str | None
    source: str


def _single_line(value: Any) -> str:
    return "" if value is None else " ".join(str(value).split())


def _normalize_iso_utc(value: Any) -> str | None:
    text = _single_line(value)
    if not text:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.UTC)
    return parsed.astimezone(datetime.UTC).isoformat()


def vault_metadata(vault_id: str) -> EvidenceMeta | None:
    """Collection time and source operation of a vault record (read-only).

    Never returns payload or digest: exports and linters cite evidence metadata
    without loading raw payloads.
    """
    record = _stored_record(vault_id)
    if not record:
        return None
    return EvidenceMeta(
        collected=_normalize_iso_utc(record.get("timestamp")),
        source=_single_line(record.get("mcp_source")),
    )


def collection_time_line(vault_id: str, *, imported: bool = False) -> str:
    """When a record was stored, for the models that read the evidence.

    It goes above the raw output and is not part of the stored text, so a quote of
    it does not verify. ``imported`` is for scanner findings, which are older.
    """
    meta = vault_metadata(vault_id)
    when = f"{meta.collected} (UTC)" if meta and meta.collected else "unknown"
    if imported:
        return (
            f"Import time (written by the app): {when}. This is the time of the "
            "import, not of the scan."
        )
    return f"Collection time (written by the app): {when}."


@dataclass(frozen=True)
class EvidenceView:
    """One vault record for a reader. ``problem`` says why it does not verify
    now; then ``text`` is None and the other fields are what the file says."""

    vault_id: str
    problem: str | None
    text: str | None
    source: str | None
    operation: str | None
    region: str | None
    collected_at: str | None
    caller_identity: str | None
    collection_status: str | None
    failed_lines: list[list[int]]
    digest: str | None
    digest_algorithm: str
    record: dict[str, Any]

    @property
    def verified(self) -> bool:
        return self.problem is None

    def quote_lines(self, quote: str) -> list[list[int]]:
        """[first, last] lines of each place that supports the quote; none if
        the quote does not verify."""
        return [] if self.text is None else _quote_lines(quote, self.text, self.record)


def _why_unverified(record: dict[str, Any]) -> str:
    if not record:
        return "the stored record cannot be read"
    keyed = bool(record.get("encrypted")) or "hmac_sha256" in record
    if keyed and not os.environ.get("VAULT_ENCRYPTION_KEY"):
        return "VAULT_ENCRYPTION_KEY is not set, and the record needs it"
    if keyed:
        return (
            "it cannot be decrypted with this VAULT_ENCRYPTION_KEY, or its digest "
            "is missing or does not match its content"
        )
    return "its digest is missing or does not match its content"


def read_evidence(
    vault_id: str, *, session_id: str, cited: bool
) -> EvidenceView | None:
    """A record of this audit, or None: an unknown or malformed ID, or a record
    of another audit. An older record that names no audit, and one that cannot be
    read, are the audit's only if one of its findings cites them (``cited``)."""
    record = _stored_record(vault_id)
    if record is None or _bound_elsewhere(record, session_id):
        return None
    if record_session_id(record) is None and not cited:
        return None
    verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
    text, record = verified or (None, record)
    stored = record.get("metadata")
    metadata = stored if isinstance(stored, dict) else {}
    keyed = "hmac_sha256" in record

    def shown(value: Any) -> str | None:
        return _single_line(value) or None

    # A record of several regions has no single ``region``.
    regions = metadata.get("regions")
    joined = ", ".join(map(str, regions)) if isinstance(regions, list) else None

    return EvidenceView(
        vault_id=vault_id,
        problem=None if verified else _why_unverified(record),
        text=text,
        source=shown(record.get("mcp_source")),
        operation=shown(metadata.get("operation")),
        region=shown(metadata.get("region")) or shown(joined),
        collected_at=_normalize_iso_utc(record.get("timestamp")),
        caller_identity=shown(metadata.get("caller_identity")),
        collection_status=shown(metadata.get("collection_status")),
        failed_lines=[] if text is None else _failed_ranges(text, record),
        digest=shown(record.get("hmac_sha256" if keyed else "sha256")),
        digest_algorithm="hmac-sha256" if keyed else "sha256",
        record=record,
    )


_NOT_TESTED = "not tested"
# Finding fields that may carry the "Not tested" conclusion (schema-version
# tolerant: read defensively, whichever the working-paper schema defines).
_NOT_TESTED_FIELDS = ("result", "toe_conclusion")


def _normalised_label(value: Any) -> str:
    raw = getattr(value, "value", value)  # Enum members → their value
    if not isinstance(raw, str):
        return ""
    return " ".join(raw.replace("_", " ").replace("-", " ").split()).casefold()


def finding_marked_not_tested(finding: Any) -> bool:
    """True if the finding records that the control was not tested."""
    return any(
        _normalised_label(getattr(finding, name, None)) == _NOT_TESTED
        for name in _NOT_TESTED_FIELDS
    )


def unverified_findings(
    findings: Iterable[Any], *, session_id: str | None = None
) -> list[str]:
    """Control IDs of findings whose evidence quote is not found in the vault.

    Deterministic, no model involved. Every finding with a quote must pass
    :meth:`EvidenceAssuranceProtocol.verify_exact_quote` (for ``session_id``
    when given: a record bound to another session does not count). A finding without a
    quote passes only if it says the control was not tested (``result`` or
    ``toe_conclusion`` equal to "Not tested"); a tested conclusion must be
    backed by a verifiable quote.
    """
    unverified: list[str] = []
    for index, finding in enumerate(findings):
        control_id = getattr(finding, "control_id", None) or f"finding #{index + 1}"
        quote = getattr(finding, "exact_quote_from_evidence", None) or ""
        vault_id = getattr(finding, "vault_id_reference", None) or ""
        if not quote.strip():
            if not finding_marked_not_tested(finding):
                unverified.append(str(control_id))
            continue
        if not EvidenceAssuranceProtocol.verify_exact_quote(
            str(vault_id), quote, session_id=session_id
        ):
            unverified.append(str(control_id))
    return unverified


def collection_status(vault_id: str, *, session_id: str | None = None) -> str | None:
    """complete | partial | failed, as the tool recorded it, or None if the
    record does not say (one from before this was stored, or that no AWS tool
    wrote) or does not verify for the session."""
    verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
    if verified is None:
        return None
    metadata = verified[1].get("metadata")
    status = metadata.get("collection_status") if isinstance(metadata, dict) else None
    return None if status is None else str(status)


def _regions_objection(quote: str, payload: str) -> str | None:
    """Why the verdicts of a record of several regions support no pass, or None.

    A FAIL in any region counts, whatever is quoted. An UNKNOWN is accepted
    beside a PASS only if the region had nothing to test, and never as the quote.
    """
    starts = [match.start() for match in _REGION_HEADER_RE.finditer(payload)]
    not_tested = []
    for start, end in zip(starts, [*starts[1:], len(payload)], strict=True):
        section = payload[start:end]
        found = _TOP_VERDICT_RE.search(section)
        verdict = found[1] if found else "UNKNOWN"
        if verdict in _PASSING_VERDICTS:
            continue
        if verdict != "UNKNOWN" or not _NO_KEYS_RE.search(section):
            return f"cites a record with the Verdict {verdict} in a region"
        not_tested.append((start, end))
    for match in re.finditer(re.escape(quote), payload):
        if any(
            match.start() < end and start < match.end() for start, end in not_tested
        ):
            return "quotes a region whose Verdict is UNKNOWN"
    return None


def _values_objection(
    tool: str, payload: str, fields: list[tuple[str, str, str]]
) -> str | None:
    """Why the values quoted in one place support no pass, or None.

    A value that fails is refused. If a member of the population fails, one that
    passes has to be quoted with its name: a control can be about one bucket or
    some of the users, and then the quote says which.
    """
    passing = _PASSING_VALUES.get(tool, {})
    name_key, failed_total, judged = _POPULATIONS.get(tool, ("", None, set()))
    one_fails = failed_total is not None and failed_total.search(payload)
    named = verdict_shown = False
    for key, line_value, shown in fields:
        if not key and line_value.strip() == "{":  # the next member starts
            named = verdict_shown = False
        if key == name_key and shown.startswith('"'):
            named = True
        if not key or not re.search(r"[\w\[]", shown):
            continue
        name = key.removesuffix("[]")
        value = line_value.strip('", ')
        if key == "Verdict":
            if value not in _PASSING_VERDICTS:
                return f"quotes the Verdict {value}"
            verdict_shown = True
        restricted = name in _RESTRICTED_BY_BPA
        if not (restricted and verdict_shown) and (
            not re.fullmatch(passing.get(name, ".*"), value)
        ):
            in_list = key != name or value == "["
            what = f"a {name} list that is not empty" if in_list else f"{key} {value}"
            return f"quotes {what}, which " + (
                "can only pass in one quote with the bucket's own Verdict NOT_PUBLIC"
                if restricted
                else "does not pass"
            )
        if one_fails and key in judged and not named:
            return (
                f"quotes {key} {value} without its {name_key}, while another one "
                "in the record fails"
            )
    return None


def _scanner_objection(quote: str, payload: str, record: dict[str, Any]) -> str | None:
    """Why a quote of scanner findings supports no pass, or None: it needs a
    finding that passed, and no finding or total with another status.

    The lines it is on are read whole: in older records part of a line verifies.
    """
    lines = payload.split("\n")
    patterns = [_SCANNER_LINE_RE, _SCANNER_SUMMARY_RE, _SCANNER_NOT_LISTED_RE]
    # Later records have the totals first, and a title at the end that can look
    # like totals.
    if record["metadata"].get("quote_rule") != WHOLE_LINES:
        patterns.append(_OLD_SCANNER_TOTALS_RE)
    for first, last in _quote_lines(quote, payload, record):
        passed = False
        for line in lines[first - 1 : last]:
            found = _SCANNER_LINE_RE.match(line)
            for part in (m[1] for p in patterns if (m := p.match(line))):
                for counted in re.split("[,;] ", part):
                    status = re.sub(r"^(?:[a-z]+ )?\d+ ", "", counted).strip()
                    if status not in _PASSING_SCANNER_STATUSES:
                        return f"quotes a scanner finding with the status {status}"
            if found and not found[2]:
                passed = passed or found[1] in _PASSING_SCANNER_STATUSES
        if not passed:
            return (
                "quotes no scanner finding that passed, only a title, a total, "
                "a note or a list of requirements"
            )
    return None


def pass_objection(
    vault_id: str, quote: str, *, session_id: str | None = None
) -> str | None:
    """Why the record and quote cannot support a "No exception", or None.

    Whether the quote verifies is a separate check (:func:`unverified_findings`).
    A record that does not say how complete its collection was is not judged,
    unless it holds scanner findings.

    * A record that is not complete supports no pass, whatever is quoted: code
      cannot tell whether the denied read is the one the control needed.
    * Nor does one with a top-level Verdict other than a passing one, except a
      root summary: there the quote must not show the value that fails. If it
      covers several regions, see :func:`_regions_objection`. Its ``regions``
      have to match the sections of its text.
    * The quote has to show a tested value, no Verdict other than a passing one
      and no value that fails, see :func:`_values_objection`.
    * From scanner findings, which have no fields, see :func:`_scanner_objection`.
      A region header is refused.
    """
    status = collection_status(vault_id, session_id=session_id)
    if status not in (None, "complete"):
        return f"cites a record whose collection was {status}"
    verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
    if verified is None or not quote.strip():
        return None
    payload, record = verified
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        return None
    tool = metadata.get("tool")
    scanner = metadata.get("quote_rule") == WHOLE_LINES or tool in _SCANNER_TOOLS
    if status is None and not scanner:
        return None
    regions = metadata.get("regions", [])
    if (
        not isinstance(regions, list)
        or not all(isinstance(region, str) for region in regions)
        or len(regions) != len(_REGION_HEADER_RE.findall(payload))
    ):
        return "cites a record whose AWS regions do not match its text"
    if scanner:
        if any(_REGION_HEADER_RE.match(line.strip()) for line in quote.split("\n")):
            return "quotes a region header, which shows no tested value"
        return _scanner_objection(quote, payload, record)
    if len(regions) > 1:
        objection = _regions_objection(quote, payload)
        if objection:
            return objection
    elif tool != _ROOT_SUMMARY_TOOL:
        found = _TOP_VERDICT_RE.search(payload)
        if found and found[1] not in _PASSING_VERDICTS:
            return f"cites a record with the Verdict {found[1]}"
    places = list(_quoted_fields(quote, payload))
    for fields in places:
        objection = _values_objection(str(tool), payload, fields)
        if objection:
            return objection
    if not all(
        any(_shows_a_tested_value(key, shown) for key, _, shown in fields)
        for fields in places
    ):
        return "quotes only names or fixed text, which show no tested value"
    return None


def unsupported_passes(
    findings: Iterable[Any], *, session_id: str | None = None
) -> dict[str, str]:
    """Control IDs whose "No exception" the evidence cannot support -> why (see
    :func:`pass_objection`). One with counted failures is always here, whatever
    it quotes: only a supervisor can accept it.

    An Exception is never refused here: what was read is enough to show one.
    """
    unsupported: dict[str, str] = {}
    for finding in findings:
        if _normalised_label(getattr(finding, "result", None)) != "no exception":
            continue
        objection = pass_objection(
            finding.vault_id_reference,
            finding.exact_quote_from_evidence,
            session_id=session_id,
        )
        reasons = [objection] if objection else []
        if block := getattr(finding, "counted_failures", None):
            reasons.append(
                f"has {block.failed} of {block.total} failures, "
                f"{'more than' if block.above_limit else 'within'} the limit of "
                f"{block.limit}"
            )
        if reasons:
            unsupported[finding.control_id] = (
                f"the 'No exception' {' and '.join(reasons)}"
            )
    return unsupported


def _sections(payload: str) -> list[str]:
    """The text of each region, or the whole text of a record without regions."""
    first, *regions = _REGION_HEADER_RE.split(payload)
    return regions or [first]


def _root_failures(payload: str, complete: bool) -> str | None:
    result = json.loads(payload)
    mfa, keys = result["AccountMFAEnabled"], result["AccountAccessKeysPresent"]
    texts = []
    if mfa not in (1, None):
        texts.append("root user without MFA")
    if (keys or 0) > 0:
        texts.append("root access keys present")
    if not texts:
        return "" if complete and None not in (mfa, keys) else None
    if mfa is None:
        texts[0] += "; the MFA value was not returned"
    if keys is None:
        texts[0] += "; the number of access keys was not returned"
    return ", ".join(texts)


def _aws_failures(tool: str, payload: str, complete: bool) -> str | None:
    list_key, rules = _FAILURES[tool]
    counts = [0] * len(rules)
    for section in _sections(payload):
        try:
            result = json.loads(section)
            found = [
                sum(int(fails(i)) for i in result[list_key]) for fails, _, _ in rules
            ]
        except (ValueError, KeyError, TypeError, AttributeError):
            complete = False  # a region that failed, or not what the tool writes
            continue
        counts = [a + b for a, b in zip(counts, found, strict=True)]
    least = "" if complete else "at least "
    texts = [
        f"{least}{count} {one if count == 1 else several}"
        for count, (_, one, several) in zip(counts, rules, strict=True)
        if count
    ]
    return ", ".join(texts) if texts or complete else None


# Measure -> the tool that lists all of it, the list, its number in the Summary,
# the field that was tested, and the value that fails and the one that passes.
_POPULATION_RECORDS = {
    "iam_users_without_mfa": (
        "list_iam_users_with_mfa",
        *("Users", "users", "MFA_Enabled", "No", "Yes"),
    ),
    "public_s3_buckets": (
        "list_public_s3_buckets",
        *("Buckets", "buckets", "Verdict", "PUBLIC", "NOT_PUBLIC"),
    ),
}


def population_counts(
    vault_id: str, measure: str, *, session_id: str | None = None
) -> tuple[int, int] | None:
    """(failed, total) of a whole population from its record, or None unless the
    record verifies, was collected in full and has a result for every member."""
    try:
        tool, list_key, total_key, field, fails, passes = _POPULATION_RECORDS[measure]
        verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
        if verified is None:
            return None
        payload, record = verified
        metadata = record["metadata"]
        if (metadata["tool"], metadata["collection_status"]) != (tool, "complete"):
            return None
        result = json.loads(payload)
        values = [member[field] for member in result[list_key]]
        failed = values.count(fails)
        if failed + values.count(passes) != len(values) or result["Summary"][
            total_key
        ] != len(values):
            return None
        return failed, len(values)
    except Exception as exc:
        # Not the message: it can hold text of the record.
        logger.warning(
            "Vault record %s has no counts: %s", vault_id, type(exc).__name__
        )
        return None


def _status_totals(text: str) -> Counter[str]:
    """The totals "1 FAIL, 2 PASS" of a scan, by status."""
    counts: Counter[str] = Counter()
    # Older records kept the status text of the file, which can hold a comma.
    for part in re.split(r", (?=\d+ )", text):
        number, _, status = part.partition(" ")
        counts[status] += int(number)
    return counts


def _passing(counts: Counter[str]) -> Counter[str]:
    return Counter({s: counts[s] for s in _PASSING_SCANNER_STATUSES})


def _scan_failures(payload: str, complete: bool) -> str | None:
    """How many findings of a scan did not pass: "3" or "at least 3"."""
    failed = 0
    for section in _sections(payload):
        lines = section.split("\n")
        if "Summary: 0 findings read" in lines:  # a region without findings
            continue
        found = [m for m in map(_SCANNER_SUMMARY_RE.match, lines) if m]
        if len(found) != 1:
            complete = False
            continue
        line = found[0].string
        if "(truncated " in line or " unparseable " in line:
            complete = False
        counts = _status_totals(found[0][1])
        if counts.total() != int(line.split(" ")[1]):
            return None
        failed += (counts - _passing(counts)).total()
    if failed:
        return str(failed) if complete else f"at least {failed}"
    return "" if complete else None


def _prowler_check(lines: list[str], index: int) -> tuple[Any, Counter[str]] | None:
    """The check that a line belongs to and its totals, from its header; None if
    the header cannot be read or does not agree with the lines below it."""
    while index > 0 and lines[index].startswith("    "):
        index -= 1
    header = _CHECK_HEADER_RE.match(lines[index])
    if not header:
        return None
    counts = _status_totals(header[1] or header[2])
    listed: Counter[str] = Counter()
    rest = 0
    for line in lines[index + 1 :]:
        if not line.startswith("    "):
            break
        if left_out := _CHECK_REST_RE.match(line):
            rest = int(left_out[1])
        elif found := re.match(r"    \[([^\]]*)\] severity=", line):
            listed[found[1]] += 1
    if listed - counts or listed.total() + rest != counts.total():
        return None
    return index, counts


def _hub_check(lines: list[str], index: int) -> tuple[Any, Counter[str], bool] | None:
    """The check of a Security Hub finding, its totals in all regions, and if
    these are complete. A Security Hub record has no header per check: its
    generator tells the check, unless that has findings with another title."""
    quoted = _HUB_FINDING_RE.match(lines[index])
    # Twice: a generator, title or description that holds the field name.
    if not quoted or quoted[2].count(" severity=") != 1:
        return None
    check = quoted[2].partition(" severity=")[0]
    generator = check.partition(" (")[0]
    counts: Counter[str] = Counter()
    complete = True
    for line in lines:
        if found := _HUB_FINDING_RE.match(line):
            if found[2].partition(" (")[0] != generator:
                continue
            if (
                found[2].count(" severity=") != 1
                or found[2].partition(" severity=")[0] != check
            ):
                return None
            counts[found[1]] += 1
        elif left_out := _HUB_REST_RE.match(line):
            if check.startswith(f"{left_out[2]} ("):
                totals = _status_totals(left_out[1])
                complete = complete and totals == _passing(totals)
        elif line.startswith("  - ") or "further generator(s) are not listed" in line:
            complete = False  # an older record, or not all generators
    return check, counts, complete


def _check_failures(
    quote: str, payload: str, record: dict[str, Any], complete: bool
) -> str | None:
    """What fails in the check that a quote of a scan is from: "3 findings with
    the status FAIL". "" if nothing does, None if that cannot be told."""
    from swarm.tools.findings_checks import _ASFF_STATUSES, _PROWLER_STATUSES

    lines = payload.split("\n")
    hub = record["metadata"]["tool"] == "get_securityhub_findings"
    results: set[str | None] = set()
    # The line of a finding does not name its check, so it can be in several.
    for first, last in _quote_lines(quote, payload, record):
        checks: dict[Any, Counter[str]] = {}
        in_full = complete
        for index in range(first - 1, last):
            if hub:
                if re.match(r"    \[[^\]]*\] related requirements: ", lines[index]):
                    continue
                found = _hub_check(lines, index)
                in_full = in_full and found is not None and found[2]
            else:
                found = _prowler_check(lines, index)
            if found is None:
                return None
            checks[found[0]] = found[1]
        if len(checks) != 1:
            return None
        [counts] = checks.values()
        named: Counter[str] = Counter()
        for status, count in sorted((counts - _passing(counts)).items()):
            known = status in _PROWLER_STATUSES | _ASFF_STATUSES
            named[f"the status {status}" if known else "another status"] += count
        texts = [f"{count} with {label}" for label, count in named.items()]
        if texts:
            number, _, rest = texts[0].partition(" ")
            noun = "finding" if number == "1" else "findings"
            least = "" if in_full else "at least "
            texts[0] = f"{least}{number} {noun} {rest}"
        results.add(", ".join(texts) if texts or in_full else None)
    return results.pop() if len(results) == 1 else None


def _failures(
    vault_id: str, quote: str, session_id: str | None
) -> tuple[bool, str | None, str | None]:
    """(the record is a scan, what fails in it, what fails in the check quoted
    from it). "" if nothing does, None if that cannot be told. Never raises: this
    only adds to an export."""
    scan = False
    try:
        verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
        if verified is None:
            return scan, None, None
        payload, record = verified
        metadata = record.get("metadata")
        if not isinstance(metadata, dict):
            return scan, None, None
        tool = metadata.get("tool")
        status = metadata.get("collection_status")
        if tool in _SCANNER_TOOLS:
            scan = True
            # A scan without a status says in its text what it leaves out.
            failures = _scan_failures(payload, status in (None, "complete"))
            if failures == "":
                return scan, "", ""
            complete = failures is not None and not failures.startswith("at least")
            return scan, failures, _check_failures(quote, payload, record, complete)
        failures = None
        if tool == "get_iam_password_policy":  # no members, and no known standard
            if status in (None, "complete") and isinstance(json.loads(payload), dict):
                failures = ""
        elif tool == _ROOT_SUMMARY_TOOL:
            failures = _root_failures(payload, status == "complete")
        elif tool in list(_FAILURES):
            failures = _aws_failures(tool, payload, status == "complete")
        return scan, failures, ""
    except Exception as exc:
        # Not the message: it can hold text of the record.
        logger.warning(
            "Failures in vault record %s not counted: %s", vault_id, type(exc).__name__
        )
        return scan, None, None


def failing_members(vault_id: str, *, session_id: str | None = None) -> str | None:
    """What fails in an AWS record, whatever is quoted from it, as counts without
    names: "1 user without MFA", "at least 1" if the record is not complete.

    "" if nothing does, None if that cannot be told: the record does not verify
    for the session, or shows no failure but does not say that it is complete.
    Also "" for a scan, where nearly every one has findings that did not pass: see
    :func:`quoted_check_failures`.
    """
    scan, failures, _ = _failures(vault_id, "", session_id)
    return "" if scan else failures


def quoted_check_failures(
    vault_id: str, quote: str, *, session_id: str | None = None
) -> str | None:
    """What fails in the scanner check that the quote is from: "3 findings with
    the status FAIL". "" if nothing does or the record is no scan, None if that
    cannot be told."""
    return _failures(vault_id, quote, session_id)[2]


_NOT_COUNTED = (
    "failures not counted: the cited record cannot be read, or does not say that "
    "it was collected in full"
)


_OTHER_KIND = (
    "failures not counted: the cited record was collected in full, but code does "
    "not count failures in this kind of record"
)


def _is_other_kind(vault_id: str, session_id: str | None) -> bool:
    """Whether a record without a count was collected in full, and is of a kind
    that code does not count."""
    from swarm.tools.aws_checks import NO_PASSWORD_POLICY_FINDING

    verified = EvidenceAssuranceProtocol._verified_record(vault_id, session_id)
    metadata = verified and verified[1].get("metadata")
    if not isinstance(metadata, dict) or (
        metadata.get("collection_status") != "complete"
    ):
        return False
    tool = metadata.get("tool")
    if tool == "get_iam_password_policy":
        return verified is not None and verified[0] == NO_PASSWORD_POLICY_FINDING
    return tool not in [*_SCANNER_TOOLS, _ROOT_SUMMARY_TOOL, *_FAILURES]


def failure_note(vault_id: str, quote: str, *, session_id: str | None = None) -> str:
    """The sentence for a "No exception" that cites the record: what fails in it
    (of a scan, in the check that is quoted, if anything does), or that this
    cannot be told. "" if nothing fails.

    A statement about the record, not about the pass: the control may not be
    about the members that fail.
    """
    scan, failures, check = _failures(vault_id, quote, session_id)
    if scan and check:
        return f"the check quoted here also has {check} in this scan"
    if failures is None:
        return _OTHER_KIND if _is_other_kind(vault_id, session_id) else _NOT_COUNTED
    if scan and failures:
        note = (
            f"the cited scan covers many checks; {failures} of its findings did not "
            "pass, on this or other checks"
        )
        if check is None:
            note = f"failures of the check quoted here not counted; {note}"
        return note
    return failures and f"the cited record also shows {failures}"


def pass_notes(
    findings: Iterable[Any], *, session_id: str | None = None
) -> dict[str, str]:
    """Control IDs whose result is a "No exception" -> its :func:`failure_note`,
    if there is one."""
    notes: dict[str, str] = {}
    for finding in findings:
        if _normalised_label(getattr(finding, "result", None)) != "no exception":
            continue
        note = failure_note(
            finding.vault_id_reference,
            finding.exact_quote_from_evidence,
            session_id=session_id,
        )
        if note:
            notes[finding.control_id] = note
    return notes


def incomplete_collections(
    findings: Iterable[Any], *, session_id: str | None = None
) -> dict[str, str]:
    """Control IDs whose cited record was collected only in part, or not at all
    -> the record's collection status, the worst one if there are several."""
    statuses: dict[str, str] = {}
    for finding in findings:
        status = collection_status(finding.vault_id_reference, session_id=session_id)
        if status not in (None, "complete") and (
            statuses.get(finding.control_id) != "failed"
        ):
            statuses[finding.control_id] = status
    return statuses


def _cli_check_session_deletable(session_id: str, *, force: bool) -> None:
    """Refuse offline deletion of an active mid-review session unless forced."""
    import sys

    from swarm import session_manager
    from swarm.trail import approvals_in_force

    try:
        with open(session_manager.SESSIONS_PATH, "r", encoding="utf-8") as f:
            sessions = json.load(f)
    except FileNotFoundError:
        if not force:
            sys.exit(
                f"Sessions file not found at {session_manager.SESSIONS_PATH}; "
                "pass --force to override."
            )
        return
    except (OSError, ValueError) as exc:
        if not force:
            sys.exit(
                f"Could not read sessions file at {session_manager.SESSIONS_PATH} "
                f"({exc}); pass --force to override."
            )
        return
    if not isinstance(sessions, dict):
        if not force:
            sys.exit(
                f"Could not read sessions file at {session_manager.SESSIONS_PATH} "
                f"(expected JSON object, got {type(sessions).__name__}); "
                "pass --force to override."
            )
        return
    if session_id not in sessions:
        return
    data = sessions[session_id]
    if not isinstance(data, dict):
        if not force:
            sys.exit(
                f"Malformed session entry for {session_id} in "
                f"{session_manager.SESSIONS_PATH} (expected JSON object, got "
                f"{type(data).__name__}); pass --force to override."
            )
        return
    snapshot = data.get("state_snapshot") or {}
    if not isinstance(snapshot, dict):
        snapshot = {}
    status = str(snapshot.get("status") or data.get("status") or "")
    trail = snapshot.get("approval_trail") or []
    artifacts = {
        k: snapshot.get(k) for k in ("racm_plan", "working_papers", "final_report")
    }
    in_force = (
        approvals_in_force(trail, artifacts) if isinstance(trail, list) else frozenset()
    )
    phase = (
        1
        if "1" in status
        else 2
        if "2" in status
        else 3
        if ("3" in status or status == "COMPLETED")
        else 0
    )
    if (
        status != "COMPLETED"
        and (bool(in_force) or phase > 1 or status.startswith("RUNNING_PHASE"))
        and not force
    ):
        sys.exit(
            f"Refusing to delete evidence for active session {session_id} "
            f"(status={status or 'unknown'}, approvals_in_force={sorted(in_force)}). "
            "Pass --force to override."
        )


if __name__ == "__main__":
    import sys

    usage = (
        "usage: python -m swarm.evidence "
        "{migrate-digests | delete-session [--force] <session_id>}"
    )
    args = sys.argv[1:]
    if args in (["--help"], ["-h"]):
        print(usage)
        sys.exit(0)
    if args == ["migrate-digests"]:
        logging.basicConfig(level=logging.INFO)
        result = EvidenceAssuranceProtocol.migrate_legacy_digests()
        print(json.dumps(result))
        sys.exit(1 if result["failed"] else 0)
    if args and args[0] == "delete-session":
        rest = args[1:]
        if rest in (["--help"], ["-h"]):
            print(usage)
            sys.exit(0)
        force = False
        positional: list[str] = []
        for token in rest:
            if token == "--force":
                force = True
            elif token.startswith("-"):
                sys.exit(usage)
            else:
                positional.append(token)
        if len(positional) != 1 or not positional[0].strip():
            sys.exit(usage)
        target_session = positional[0]
        _cli_check_session_deletable(target_session, force=force)
        print(
            "WARNING: offline deletion is not recorded in the approval trail.",
            file=sys.stderr,
        )
        logging.basicConfig(level=logging.INFO)
        failed: list[dict[str, str]] = []
        skipped_unreadable: list[str] = []
        deleted = EvidenceAssuranceProtocol.delete_session_records(
            target_session, failed=failed, skipped_unreadable=skipped_unreadable
        )
        print(
            json.dumps(
                {
                    "deleted_count": len(deleted),
                    "vault_ids": [d["vault_id"] for d in deleted],
                    "failed_count": len(failed),
                    "skipped_unreadable_count": len(skipped_unreadable),
                }
            )
        )
        sys.exit(1 if (failed or skipped_unreadable) else 0)
    sys.exit(usage)
