"""Per-audit fieldwork tool allowlist and AWS regional scoping helpers."""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

MAX_AWS_REGIONS = 20

# Strict AWS region name format (commercial, GovCloud, China, ISO-like partitions
# using standard ``<cc>-<dir>(-<dir>)*-<num>`` syntax).
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")

AVAILABLE_FIELDWORK_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "id": "get_iam_password_policy",
        "label": "Get IAM Password Policy",
        "source_type": "aws",
        "regional": False,
    },
    {
        "id": "list_iam_users_with_mfa",
        "label": "List AWS IAM Users with MFA",
        "source_type": "aws",
        "regional": False,
    },
    {
        "id": "list_public_s3_buckets",
        "label": "List Public S3 Buckets",
        "source_type": "aws",
        "regional": False,
    },
    {
        "id": "get_root_account_summary",
        "label": "Get AWS Root Account Summary",
        "source_type": "aws",
        "regional": False,
    },
    {
        "id": "get_access_key_age",
        "label": "Get IAM Access Key Age",
        "source_type": "aws",
        "regional": False,
    },
    {
        "id": "get_cloudtrail_trails",
        "label": "Get CloudTrail Trails",
        "source_type": "aws",
        "regional": True,
    },
    {
        "id": "get_kms_key_rotation",
        "label": "Get KMS Key Rotation",
        "source_type": "aws",
        "regional": True,
    },
    {
        "id": "get_guardduty_detectors",
        "label": "Get GuardDuty Detectors",
        "source_type": "aws",
        "regional": True,
    },
    {
        "id": "get_iam_access_analyzer",
        "label": "Get IAM Access Analyzer",
        "source_type": "aws",
        "regional": True,
    },
    {
        "id": "import_prowler_findings",
        "label": "Import Prowler Findings",
        "source_type": "scanner",
        "regional": False,
    },
    {
        "id": "get_securityhub_findings",
        "label": "Get Security Hub Findings",
        "source_type": "scanner",
        "regional": True,
    },
)

FIELDWORK_TOOL_IDS: frozenset[str] = frozenset(
    item["id"] for item in AVAILABLE_FIELDWORK_TOOLS
)
REGIONAL_TOOL_IDS: frozenset[str] = frozenset(
    item["id"] for item in AVAILABLE_FIELDWORK_TOOLS if item["regional"]
)

_CURRENT_AWS_REGIONS: ContextVar[tuple[str, ...]] = ContextVar(
    "current_aws_regions", default=()
)


def available_fieldwork_tools() -> list[dict[str, Any]]:
    """Return mutable copies of the canonical fieldwork tool catalog."""
    return [dict(item) for item in AVAILABLE_FIELDWORK_TOOLS]


def normalize_selected_tools(tools: Sequence[str] | None) -> list[str]:
    """Validate and deduplicate selected fieldwork tool IDs preserving order.

    ``None`` or ``[]`` returns ``[]`` (meaning default: all enabled tools).
    Bare strings and bytes are rejected to prevent iterating over characters.
    """
    if tools is None:
        return []
    if isinstance(tools, (str, bytes)):
        raise ValueError("selected_tools must be a list of tool IDs, not a string")
    if not isinstance(tools, Sequence):
        raise ValueError("selected_tools must be a list of tool IDs")
    seen: set[str] = set()
    result: list[str] = []
    for item in tools:
        if not isinstance(item, str):
            raise ValueError("selected_tools entries must be strings")
        cleaned = item.strip()
        if not cleaned:
            raise ValueError("selected_tools entries must not be blank")
        if cleaned not in FIELDWORK_TOOL_IDS:
            raise ValueError(f"Unknown fieldwork tool: {cleaned!r}")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def normalize_aws_regions(regions: Sequence[str] | None) -> list[str]:
    """Validate, lowercase, and deduplicate AWS region names preserving order.

    ``None`` or ``[]`` returns ``[]`` (meaning default: environment region).
    Bare strings and bytes are rejected. At most :data:`MAX_AWS_REGIONS` unique
    regions are allowed.
    """
    if regions is None:
        return []
    if isinstance(regions, (str, bytes)):
        raise ValueError("aws_regions must be a list of region names, not a string")
    if not isinstance(regions, Sequence):
        raise ValueError("aws_regions must be a list of region names")
    seen: set[str] = set()
    result: list[str] = []
    for item in regions:
        if not isinstance(item, str):
            raise ValueError("aws_regions entries must be strings")
        cleaned = item.strip().lower()
        if not cleaned:
            raise ValueError("aws_regions entries must not be blank")
        if not _AWS_REGION_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid AWS region: {cleaned!r}")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    if len(result) > MAX_AWS_REGIONS:
        raise ValueError(f"At most {MAX_AWS_REGIONS} AWS regions may be specified")
    return result


def current_aws_regions() -> tuple[str, ...]:
    """Return the active per-audit AWS region scope (empty for default)."""
    return _CURRENT_AWS_REGIONS.get()


@contextmanager
def aws_regions_context(regions: Sequence[str] | None) -> Iterator[None]:
    """Scope regional AWS/scanner tools inside this block to ``regions``."""
    normalized = tuple(normalize_aws_regions(regions))
    token = _CURRENT_AWS_REGIONS.set(normalized)
    try:
        yield
    finally:
        _CURRENT_AWS_REGIONS.reset(token)


def accepts_region_name(factory: Callable[..., Any]) -> bool:
    """True when ``factory`` accepts a ``region_name`` keyword argument."""
    try:
        sig = inspect.signature(factory)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if name == "region_name" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def boto_client_for_region(
    factory: Callable[..., Any], service: str, region: str | None = None
) -> Any:
    """Call ``factory`` for ``service``, passing ``region_name`` when supported."""
    if region is None:
        return factory(service)
    if accepts_region_name(factory):
        return factory(service, region_name=region)
    import boto3

    return boto3.client(service, region_name=region)


def filter_tools(
    tools: Sequence[Any], selected_tools: Sequence[str] | None
) -> list[Any]:
    """Return only tools matching ``selected_tools`` (or all when empty)."""
    allowed = normalize_selected_tools(selected_tools)
    if not allowed:
        return list(tools)
    allowed_set = set(allowed)
    return [
        t
        for t in tools
        if getattr(getattr(t, "func", None), "__name__", "") in allowed_set
    ]
