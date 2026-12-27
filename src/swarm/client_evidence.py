"""Whether evidence may go to a language model (see DECISIONS.md, ADR-014).

Evidence from a real AWS account or a scanner file goes to a model only with
``ALLOW_CLIENT_EVIDENCE_TO_LLM=1``. ``AuditFlow`` works out where the evidence of a
phase comes from and runs the crew inside :func:`prompts_hold`. The crew asks
:func:`refuse_client_evidence` before its first tool reads anything, and the gateway
asks again before each request. Prompts nobody has described are refused, so a new
call path cannot skip the check by leaving it out.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from enum import StrEnum
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_TRUTHY = {"1", "true", "yes", "on"}


class EvidenceSource(StrEnum):
    """Where the evidence in a prompt comes from."""

    NONE = "none"  # no collected evidence, as in Planning
    DEMO = "demo"
    SIMULATED = "simulated"  # the AWS emulator or the evaluation harness
    CLIENT = "client"  # a real AWS account or a scanner file
    UNKNOWN = "unknown"


# Any other value, also one read from a stored audit, needs the setting.
_NOT_CLIENT_DATA = (EvidenceSource.NONE, EvidenceSource.DEMO, EvidenceSource.SIMULATED)

_prompt_source: ContextVar[str] = ContextVar(
    "prompt_source", default=EvidenceSource.UNKNOWN
)


class ClientEvidenceRefusedError(RuntimeError):
    """Raised instead of sending client evidence to a model."""


@contextmanager
def prompts_hold(source: str) -> Iterator[None]:
    """Declare the evidence source of every model prompt sent inside the block."""
    token = _prompt_source.set(source)
    try:
        yield
    finally:
        _prompt_source.reset(token)


def current_prompt_source() -> str:
    """Return the evidence source declared by the active :func:`prompts_hold` block."""
    return _prompt_source.get()


def client_evidence_allowed() -> bool:
    """True if ``ALLOW_CLIENT_EVIDENCE_TO_LLM`` is on. Any other value refuses."""
    value = os.environ.get("ALLOW_CLIENT_EVIDENCE_TO_LLM", "")
    return value.strip().lower() in _TRUTHY


def is_free_of_client_data(source: str) -> bool:
    """True only for a source known to hold no client data."""
    return source in _NOT_CLIENT_DATA


def may_go_to_a_model(source: str) -> bool:
    return is_free_of_client_data(source) or client_evidence_allowed()


def refuse_client_evidence() -> None:
    """Raise unless the prompts of this block may go to a model.

    Raises:
        ClientEvidenceRefusedError: if they hold client evidence, or nobody can say
            that they do not, and the setting is off.
    """
    source = _prompt_source.get()
    if may_go_to_a_model(source):
        return
    reason = (
        "The evidence comes from a real AWS account or a scanner file"
        if source == EvidenceSource.CLIENT
        else "The evidence could not be confirmed to come from the AWS emulator, or an "
        "older version of the app started this audit's fieldwork without recording the "
        "source"
    )
    raise ClientEvidenceRefusedError(
        f"{reason}, so it was not sent to a language model. "
        "ALLOW_CLIENT_EVIDENCE_TO_LLM=1 allows it: user names, bucket names and "
        "findings then go to the drafting model and the QA model. A local model needs "
        "the setting too, because a localhost address can forward to an outside "
        "provider. Demo mode and the AWS emulator do not need it."
    )


# ── Real or simulated AWS ────────────────────────────────────────────────────

# Every service the Fieldwork tools read (swarm.tools.aws_tools, findings_tools).
AWS_SERVICES = (
    "iam",
    "s3",
    "s3control",
    "sts",
    "cloudtrail",
    "kms",
    "guardduty",
    "accessanalyzer",
    "securityhub",
)

# The fixed account IDs of moto and LocalStack.
_EMULATOR_ACCOUNTS = ("123456789012", "000000000000")

_STS_CONFIG = Config(
    connect_timeout=5, read_timeout=5, retries={"total_max_attempts": 1}
)


def _is_emulator_host(host: str) -> bool:
    """A loopback address, or a name without a dot such as a Compose service."""
    if not host.isascii():  # the resolver turns some other digits into ASCII ones
        return False
    try:
        # The resolver reads 167772165 and 0x0a000005 as 10.0.0.5, not as names.
        host = socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        pass
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return bool(host) and "." not in host


def collected_evidence_source() -> EvidenceSource:
    """The source of what the Fieldwork tools would collect now.

    ``SIMULATED`` only if no scanner file is set and either the evaluation harness
    has declared its in-process account, or every AWS service uses one local
    endpoint that names an emulator's account. Real AWS is not called: an endpoint
    that is not local is ``CLIENT`` without a request. Any error is ``UNKNOWN``.
    """
    if os.environ.get("PROWLER_FINDINGS_PATH"):
        return EvidenceSource.CLIENT
    if _prompt_source.get() == EvidenceSource.SIMULATED:
        return EvidenceSource.SIMULATED
    try:
        # The endpoint boto3 resolves, whether set by variable or in a config file.
        endpoint = boto3.client(AWS_SERVICES[0]).meta.endpoint_url
        if not _is_emulator_host(urlsplit(endpoint).hostname or "") or any(
            boto3.client(service).meta.endpoint_url != endpoint
            for service in AWS_SERVICES[1:]
        ):
            return EvidenceSource.CLIENT
        sts = boto3.client("sts", config=_STS_CONFIG)
        account = sts.get_caller_identity()["Account"]
    except Exception as exc:
        logger.warning("Cannot tell the AWS emulator: %s", type(exc).__name__)
        return EvidenceSource.UNKNOWN
    if account in _EMULATOR_ACCOUNTS:
        return EvidenceSource.SIMULATED
    return EvidenceSource.CLIENT
