"""Reversible within-session masking for outbound LLM prompts.

Replaces identifying values (AWS account IDs, ARNs, email addresses,
non-loopback IPv4/IPv6 addresses, AWS resource names in JSON fields, and
caller-supplied ``mask_terms``) with deterministic placeholders before a prompt
leaves the gateway, and restores them verbatim in the model's reply so
``exact_quote_from_evidence`` continues to match the evidence vault.

Credentials, tokens, and URL secrets are redacted non-reversibly first via
:func:`swarm.evidence.redact_secrets` and are never placed in the reverse table.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from swarm.client_evidence import EvidenceSource, current_prompt_source
from swarm.evidence import _ACCOUNT_ID_RE, redact_secrets

logger = logging.getLogger(__name__)

MAX_MASK_TERMS = 50
MAX_MASK_TERM_LENGTH = 200

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

_PLACEHOLDER_PREFIXES = (
    "AWS_ACCOUNT",
    "ARN",
    "EMAIL",
    "IP",
    "USER",
    "BUCKET",
    "RESOURCE",
    "KEY",
    "DETECTOR",
    "TERM",
    "LIT",
)
_PLACEHOLDER_RE = re.compile(r"\[(" + "|".join(_PLACEHOLDER_PREFIXES) + r")_(\d+)\]")

_JSON_FIELD_PREFIXES: dict[str, str] = {
    "UserName": "USER",
    "Bucket": "BUCKET",
    "Name": "RESOURCE",
    "KeyId": "KEY",
    "DetectorId": "DETECTOR",
    "CallerIdentityArn": "USER",
}
_JSON_FIELD_RE = re.compile(
    r'("(UserName|Bucket|Name|KeyId|DetectorId|CallerIdentityArn)"\s*:\s*")((?:[^"\\]|\\.)*)"'
)

# Linear ARN matcher: partition, service, region, account (digits/hyphens or [REDACTED]), resource.
_ARN_RE = re.compile(
    r"(?<![0-9A-Za-z_])arn:([a-z0-9-]+):([a-z0-9-]+):([a-z0-9-]*):([0-9-]*|\[REDACTED\]):([^\s\"'<>(),;{}\[\]]+)"
)

# Linear label-based email matcher (disjoint labels prevent backtracking).
_EMAIL_RE = re.compile(
    r"(?<![0-9A-Za-z._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![0-9A-Za-z.-])"
)

_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z.])"
)
_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:.]{2,45}(?![0-9A-Fa-f:])")

# Trivial literals extracted from JSON resource fields are not propagated to free prose.
_SKIP_LITERAL_LOWER = frozenset(
    {"true", "false", "null", "none", "unknown", "pass", "fail", "n/a", "[redacted]"}
)

_Segment = tuple[str, bool]  # (text, is_protected)

_active_masking_session: ContextVar[MaskingSession | None] = ContextVar(
    "active_masking_session", default=None
)


def normalize_mask_terms(terms: Sequence[str] | None) -> list[str]:
    """Strip, sanitize lone surrogates, deduplicate case-insensitively, and bound terms."""
    if not terms:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for raw in terms:
        if not isinstance(raw, str):
            raise ValueError("each mask_term must be a string")
        cleaned = _SURROGATE_RE.sub("\ufffd", raw).strip()
        if not cleaned:
            continue
        if len(cleaned) > MAX_MASK_TERM_LENGTH:
            raise ValueError(
                f"each mask_term must be at most {MAX_MASK_TERM_LENGTH} characters"
            )
        key = cleaned.casefold()
        if key in seen:
            continue
        seen.add(key)
        result.append(cleaned)
    if len(result) > MAX_MASK_TERMS:
        raise ValueError(f"at most {MAX_MASK_TERMS} mask_terms are allowed")
    return result


def masking_mode() -> str:
    """Return ``"on"``, ``"off"``, or ``"auto"`` from ``MASK_LLM_PROMPTS``."""
    raw = os.environ.get("MASK_LLM_PROMPTS", "").strip().lower()
    if raw in _TRUTHY:
        return "on"
    if raw in _FALSY:
        return "off"
    if raw and raw != "auto":
        logger.warning("Unrecognized MASK_LLM_PROMPTS=%r; defaulting to 'auto'", raw)
    return "auto"


def should_mask(*, source: str | None = None, mask_terms: Sequence[str] = ()) -> bool:
    """Whether outbound LLM prompts should be masked for the given context."""
    mode = masking_mode()
    if mode == "on":
        return True
    if mode == "off":
        return False
    active_source = source if source is not None else current_prompt_source()
    return active_source == EvidenceSource.CLIENT or bool(mask_terms)


def current_masking_session() -> MaskingSession | None:
    """Return the active :class:`MaskingSession`, or ``None`` if masking is inactive."""
    return _active_masking_session.get()


@contextmanager
def masking_context(session: MaskingSession | None) -> Iterator[None]:
    """Activate ``session`` for all LLM gateway calls made inside the block."""
    token = _active_masking_session.set(session)
    try:
        yield
    finally:
        _active_masking_session.reset(token)


def _term_pattern(terms: Sequence[str]) -> re.Pattern[str] | None:
    if not terms:
        return None
    parts: list[str] = []
    for term in sorted(terms, key=len, reverse=True):
        left = r"(?<![0-9A-Za-z])" if term[0].isalnum() else ""
        right = r"(?![0-9A-Za-z])" if term[-1].isalnum() else ""
        parts.append(f"{left}{re.escape(term)}{right}")
    return re.compile("(?:" + "|".join(parts) + ")", re.IGNORECASE)


def _literal_pattern(literals: Sequence[str]) -> re.Pattern[str] | None:
    if not literals:
        return None
    parts: list[str] = []
    for lit in sorted(literals, key=len, reverse=True):
        left = r"(?<![0-9A-Za-z_])" if (lit[0].isalnum() or lit[0] == "_") else ""
        right = r"(?![0-9A-Za-z_])" if (lit[-1].isalnum() or lit[-1] == "_") else ""
        parts.append(f"{left}{re.escape(lit)}{right}")
    return re.compile("(?:" + "|".join(parts) + ")")


def _apply_to_unprotected(
    segments: list[_Segment],
    transform: Callable[[str], list[_Segment]],
) -> list[_Segment]:
    out: list[_Segment] = []
    for text, protected in segments:
        if protected or not text:
            if text:
                out.append((text, protected))
            continue
        out.extend(s for s in transform(text) if s[0])
    return out


class MaskingSession:
    """Thread-safe, deterministic, reversible masker scoped to one audit run."""

    def __init__(self, mask_terms: Sequence[str] = ()) -> None:
        self._lock = threading.Lock()
        self.mask_terms: tuple[str, ...] = tuple(normalize_mask_terms(mask_terms))
        self._term_re = _term_pattern(self.mask_terms)
        self._counters: dict[str, int] = {p: 0 for p in _PLACEHOLDER_PREFIXES}
        self._reserved: dict[str, set[int]] = {p: set() for p in _PLACEHOLDER_PREFIXES}
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._known_literals: dict[str, str] = {}
        self._literal_re: re.Pattern[str] | None = None

    def _allocate(self, prefix: str, original: str) -> str:
        key = (prefix, original)
        existing = self._forward.get(key)
        if existing is not None:
            return existing
        idx = self._counters[prefix] + 1
        reserved = self._reserved[prefix]
        while idx in reserved or f"[{prefix}_{idx}]" in self._reverse:
            idx += 1
        self._counters[prefix] = idx
        placeholder = f"[{prefix}_{idx}]"
        self._forward[key] = placeholder
        self._reverse[placeholder] = original
        return placeholder

    def _record_literal(self, value: str, placeholder: str) -> None:
        if len(value) < 3 or value.lower() in _SKIP_LITERAL_LOWER:
            return
        if value not in self._known_literals:
            self._known_literals[value] = placeholder
            self._literal_re = _literal_pattern(list(self._known_literals))

    def _mask_arn_parts(
        self, partition: str, service: str, region: str, account: str, resource: str
    ) -> str:
        trailing = ""
        stripped = resource.rstrip(".:")
        if stripped and stripped != resource:
            trailing = resource[len(stripped) :]
            resource = stripped
        if account and account != "[REDACTED]" and _ACCOUNT_ID_RE.fullmatch(account):
            masked_account = self._allocate("AWS_ACCOUNT", account)
        else:
            masked_account = account
        known = self._known_literals.get(resource)
        if known is not None:
            masked_resource = known
        else:
            masked_resource = self._allocate("RESOURCE", resource)
        return (
            f"arn:{partition}:{service}:{region}:{masked_account}:"
            f"{masked_resource}{trailing}"
        )

    def _protect_existing_placeholders(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _PLACEHOLDER_RE.finditer(text):
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            token = match.group(0)
            prefix, num_str = match.group(1), match.group(2)
            if token in self._reverse:
                # An earlier call already allocated this token for real data;
                # escape this literal occurrence so unmask restores it verbatim.
                out.append((self._allocate("LIT", token), True))
            else:
                self._reserved[prefix].add(int(num_str))
                out.append((token, True))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_json_fields(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _JSON_FIELD_RE.finditer(text):
            head, key, val = match.group(1), match.group(2), match.group(3)
            if not val or val == "[REDACTED]" or _PLACEHOLDER_RE.fullmatch(val):
                continue
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            out.append((head, False))
            arn_match = _ARN_RE.fullmatch(val) if key == "CallerIdentityArn" else None
            if arn_match is not None:
                out.append((self._mask_arn_parts(*arn_match.groups()), True))
            else:
                placeholder = self._allocate(_JSON_FIELD_PREFIXES[key], val)
                self._record_literal(val, placeholder)
                out.append((placeholder, True))
            out.append(('"', False))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_arns(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _ARN_RE.finditer(text):
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            out.append((self._mask_arn_parts(*match.groups()), True))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_regex(
        self, text: str, pattern: re.Pattern[str], prefix: str
    ) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in pattern.finditer(text):
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            out.append((self._allocate(prefix, match.group(0)), True))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_ipv4(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _IPV4_CANDIDATE_RE.finditer(text):
            raw = match.group(0)
            try:
                addr = ipaddress.IPv4Address(raw)
            except ValueError:
                continue
            if addr.is_loopback:
                continue
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            out.append((self._allocate("IP", raw), True))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_ipv6(self, text: str) -> list[_Segment]:
        if ":" not in text:
            return [(text, False)]
        out: list[_Segment] = []
        cursor = 0
        for match in _IPV6_CANDIDATE_RE.finditer(text):
            raw = match.group(0)
            trailing = ""
            candidate = raw.rstrip(".")
            if candidate != raw:
                trailing = raw[len(candidate) :]
            if candidate.count(":") < 2:
                continue
            try:
                addr = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if addr.is_loopback:
                continue
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            out.append((self._allocate("IP", candidate), True))
            if trailing:
                out.append((trailing, False))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_known_literals(self, text: str) -> list[_Segment]:
        pattern = self._literal_re
        if pattern is None:
            return [(text, False)]
        out: list[_Segment] = []
        cursor = 0
        for match in pattern.finditer(text):
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            raw = match.group(0)
            out.append((self._known_literals[raw], True))
            cursor = match.end()
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def mask(self, text: str) -> str:
        """Redact secrets irreversibly and mask identifiers with reversible placeholders."""
        if not text:
            return text
        sanitized = redact_secrets(text)
        with self._lock:
            segments: list[_Segment] = [(sanitized, False)]
            # First reserve/escape any literal placeholder-shaped tokens.
            segments = _apply_to_unprotected(
                segments, self._protect_existing_placeholders
            )
            segments = _apply_to_unprotected(segments, self._mask_json_fields)
            segments = _apply_to_unprotected(segments, self._mask_arns)
            segments = _apply_to_unprotected(
                segments, lambda s: self._mask_regex(s, _EMAIL_RE, "EMAIL")
            )
            segments = _apply_to_unprotected(
                segments, lambda s: self._mask_regex(s, _ACCOUNT_ID_RE, "AWS_ACCOUNT")
            )
            segments = _apply_to_unprotected(segments, self._mask_ipv4)
            segments = _apply_to_unprotected(segments, self._mask_ipv6)
            if self._term_re is not None:
                term_re = self._term_re
                segments = _apply_to_unprotected(
                    segments, lambda s: self._mask_regex(s, term_re, "TERM")
                )
            if self._literal_re is not None:
                segments = _apply_to_unprotected(segments, self._mask_known_literals)
            return "".join(chunk for chunk, _ in segments)

    def unmask(self, text: str) -> str:
        """Restore placeholders allocated by this session in a single linear pass."""
        if not text or "[" not in text:
            return text
        with self._lock:
            if not self._reverse:
                return text
            reverse = self._reverse
            return _PLACEHOLDER_RE.sub(
                lambda m: reverse.get(m.group(0), m.group(0)), text
            )

    def unmask_json(self, raw_json: str) -> str:
        """Unmask every string inside a JSON document so quotes/escapes stay valid JSON.

        Falls back to :meth:`unmask` if ``raw_json`` is not valid JSON.
        """
        if not raw_json or "[" not in raw_json:
            return raw_json
        try:
            parsed: Any = json.loads(raw_json)
        except ValueError:
            return self.unmask(raw_json)

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return self.unmask(node)
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            return node

        return json.dumps(_walk(parsed), ensure_ascii=False)
