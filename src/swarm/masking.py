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

from swarm.client_evidence import (
    client_evidence_allowed,
    current_prompt_source,
    is_free_of_client_data,
)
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
_PLACEHOLDER_RE = re.compile(
    r"\[(" + "|".join(_PLACEHOLDER_PREFIXES) + r")_(\d{1,12})\]"
)
# ARN slots also accept 13+-digit placeholder-shaped tokens so they never break
# matching or leak trailing resource names; int() is only called for _PLACEHOLDER_RE.
_ARN_PLACEHOLDER_TOKEN_NC = r"\[(?:" + "|".join(_PLACEHOLDER_PREFIXES) + r")_\d+\]"
_ARN_PLACEHOLDER_RE = re.compile(_ARN_PLACEHOLDER_TOKEN_NC)
_ESCAPED_PLACEHOLDER_OPEN_RE = re.compile(
    r"\\[uU]005[bB]((?:" + "|".join(_PLACEHOLDER_PREFIXES) + r")_\d{1,12}\])"
)

# Fixed-width lookbehinds treating JSON-escaped whitespace as left word boundaries.
_JSON_ESC_WS_LB = r"(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<=\\u000[aAdD9])"

_JSON_FIELD_PREFIXES: dict[str, str] = {
    "UserName": "USER",
    "Bucket": "BUCKET",
    "Name": "RESOURCE",
    "KeyId": "KEY",
    "DetectorId": "DETECTOR",
    "CallerIdentityArn": "USER",
}
_JSON_KEYS_ALT = "UserName|Bucket|Name|KeyId|DetectorId|CallerIdentityArn"
_JSON_FIELD_HEAD_RE = re.compile(
    rf'(?:\\"(?P<ekey>{_JSON_KEYS_ALT})\\"|"(?P<rkey>{_JSON_KEYS_ALT})")'
    r"(\s*:\s*)"
    r'(?P<vquote>\\"|")'
)

# Linear ARN matcher: partition, service, region, account (digits/hyphens, [REDACTED],
# or placeholder token), resource (excluding backslash so escaped JSON \" is not swallowed;
# allows ',' for IAM names like user/alice,smith while _mask_arn_parts strips trailing ',').
_ARN_RESOURCE = rf"(?:{_ARN_PLACEHOLDER_TOKEN_NC}|[^\s\"'<>(){{}}\[\]\\;])+"
_ARN_RE = re.compile(
    rf"(?:(?<![0-9A-Za-z_])|{_JSON_ESC_WS_LB})arn:([a-z0-9-]+):([a-z0-9-]+):([a-z0-9-]*):"
    rf"([0-9-]*|\[REDACTED\]|{_ARN_PLACEHOLDER_TOKEN_NC}):"
    rf"({_ARN_RESOURCE})"
)

# Scanner plain-text resource=<value> fields (Prowler / Security Hub summaries).
_RESOURCE_KV_RE = re.compile(
    rf"(?:(?<![0-9A-Za-z_])|{_JSON_ESC_WS_LB})resource="
    r'(?:\\"(?P<evq>[^\s"\\]+)\\"'
    r'|"(?P<dq>[^\s"]+)"'
    r"|'(?P<sq>[^\s']+)'"
    r"|(?P<uq>[^\s\"'<>\\]+))"
)

# Linear label-based email matcher (disjoint labels prevent backtracking).
# Rejects trailing .<alnum> (e.g. partial domain) while allowing trailing sentence punctuation
# or -prod. _mask_emails() checks backslash parity before \n/\r/\t/\u000[aAdD9] so an odd
# run of backslashes (e.g. \\\n) never loses its escape letter into the email local part.
_EMAIL_RE = re.compile(
    rf"(?:(?<![0-9A-Za-z._%+-])|{_JSON_ESC_WS_LB})"
    r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}"
    r"(?![0-9A-Za-z]|\.[0-9A-Za-z])"
)

_IPV4_CANDIDATE_RE = re.compile(
    rf"(?:(?<![0-9A-Za-z.])|{_JSON_ESC_WS_LB})(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?![0-9A-Za-z]|\.[0-9A-Za-z])"
)
_IPV6_RUN_RE = re.compile(r"[0-9A-Fa-f:.]+")
_IPV6_SINGLE_HEXTET_PREFIX_RE = re.compile(r"[0-9A-Fa-f]{1,4}::")

# Trivial literals and common audit/AWS words are not propagated to free prose.
_SKIP_LITERAL_LOWER = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "unknown",
        "pass",
        "fail",
        "n/a",
        "[redacted]",
        "admin",
        "audit",
        "root",
        "user",
        "role",
        "policy",
        "bucket",
        "key",
        "group",
        "default",
        "system",
        "enabled",
        "disabled",
        "active",
        "inactive",
        "public",
        "private",
        "error",
        "warning",
        "info",
        "debug",
        "status",
        "result",
        "summary",
        "name",
        "value",
        "type",
        "data",
        "test",
        "prod",
        "staging",
        "dev",
    }
)

_Segment = tuple[str, bool]  # (text, is_protected)

_active_masking_session: ContextVar[MaskingSession | None] = ContextVar(
    "active_masking_session", default=None
)


def normalize_mask_terms(terms: Sequence[str] | None) -> list[str]:
    """Strip, sanitize lone surrogates, deduplicate case-insensitively, and bound terms."""
    if terms is None:
        return []
    if isinstance(terms, (str, bytes)):
        raise ValueError("mask_terms must be a sequence of strings, not a bare string")
    if not terms:
        return []
    if len(terms) > MAX_MASK_TERMS * 4:
        raise ValueError(
            f"at most {MAX_MASK_TERMS * 4} raw mask_terms entries are allowed"
        )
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
        logger.warning("Unrecognized MASK_LLM_PROMPTS=%r; failing closed to 'on'", raw)
        return "on"
    return "auto"


def should_mask(*, source: str | None = None, mask_terms: Sequence[str] = ()) -> bool:
    """Whether outbound LLM prompts should be masked for the given context."""
    mode = masking_mode()
    if mode == "on":
        return True
    if mode == "off":
        return False
    active_source = source if source is not None else current_prompt_source()
    return (
        (not is_free_of_client_data(active_source))
        or client_evidence_allowed()
        or bool(mask_terms)
    )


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
    ws_pat = r"(?:\s+|(?-i:\\[ntr])|\\u000[aAdD9])+"
    for term in sorted(terms, key=len, reverse=True):
        left = rf"(?:(?<![0-9A-Za-z])|{_JSON_ESC_WS_LB})" if term[0].isalnum() else ""
        right = r"(?![0-9A-Za-z])" if term[-1].isalnum() else ""
        body = ws_pat.join(re.escape(piece) for piece in re.split(r"\s+", term))
        parts.append(f"{left}{body}{right}")
    return re.compile("(?:" + "|".join(parts) + ")", re.IGNORECASE)


def _literal_pattern(literals: Sequence[str]) -> re.Pattern[str] | None:
    if not literals:
        return None
    parts: list[str] = []
    for lit in sorted(literals, key=len, reverse=True):
        left = (
            rf"(?:(?<![0-9A-Za-z_])|{_JSON_ESC_WS_LB})"
            if (lit[0].isalnum() or lit[0] == "_")
            else ""
        )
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
        self._forward: dict[tuple[str, str, str], str] = {}
        self._reverse: dict[str, str] = {}
        # One-level JSON-decoded originals for placeholders captured from JSON fields
        # containing backslashes, keyed separately by variant so raw and escaped fields
        # never collide or double-escape in unmask_json().
        self._reverse_decoded: dict[str, str] = {}
        self._known_literals: dict[str, str] = {}
        self._literal_re: re.Pattern[str] | None = None
        self._literals_dirty: bool = False

    def _allocate(self, prefix: str, original: str, variant: str = "") -> str:
        key = (prefix, original, variant)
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
            self._literals_dirty = True

    def _mask_account_token(self, account: str) -> str:
        if not account or account == "[REDACTED]":
            return account
        if _ACCOUNT_ID_RE.fullmatch(account):
            return self._allocate("AWS_ACCOUNT", account)
        ph_match = _PLACEHOLDER_RE.fullmatch(account)
        if ph_match is not None:
            if account in self._reverse:
                return self._allocate("LIT", account)
            self._reserved[ph_match.group(1)].add(int(ph_match.group(2)))
        elif _ARN_PLACEHOLDER_RE.fullmatch(account):
            # 13+-digit placeholder-shaped token: leave intact without calling int().
            return account
        return account

    def _mask_arn_parts(
        self, partition: str, service: str, region: str, account: str, resource: str
    ) -> str:
        trailing = ""
        stripped = resource.rstrip(".:,")
        if stripped and stripped != resource:
            trailing = resource[len(stripped) :]
            resource = stripped
        masked_account = self._mask_account_token(account)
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

    @staticmethod
    def _count_preceding_backslashes(text: str, pos: int) -> int:
        count = 0
        i = pos - 1
        while i >= 0 and text[i] == "\\":
            count += 1
            i -= 1
        return count

    @staticmethod
    def _scan_json_value_end(text: str, val_start: int, escaped: bool) -> int | None:
        """Linearly scan to the closing quote of a raw or 1-level-escaped JSON string.

        Returns the index right after the closing delimiter, or ``None`` if no
        closing delimiter of the same style exists before EOF (or before an
        enclosing raw quote in escaped mode).
        """
        n = len(text)
        i = val_start
        if not escaped:
            while i < n:
                ch = text[i]
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    return i + 1
                i += 1
            return None
        # Inside a 1-level JSON-escaped string (json.dumps of JSON text):
        #   bs % 4 == 1 (1, 5, ...) -> closing \" delimiter
        #   bs % 4 == 3 (3, 7, ...) -> inner escaped quote (stay inside value)
        #   bs % 2 == 0 (0, 2, ...) -> enclosing raw quote (abort candidate)
        while i < n:
            ch = text[i]
            if ch == "\\":
                bs = 0
                while i + bs < n and text[i + bs] == "\\":
                    bs += 1
                if i + bs < n and text[i + bs] == '"':
                    if bs % 2 == 0:
                        return -1 - (i + bs)  # aborted at raw quote position i + bs
                    if bs % 4 == 1:
                        return i + bs + 1
                    i += bs + 1
                    continue
                i += bs
                continue
            if ch == '"':
                return -1 - i  # aborted at raw quote position i
            i += 1
        return None

    def _mask_json_fields(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        pos = 0
        n = len(text)
        no_raw_close = False
        no_escaped_close = False
        while pos < n:
            match = _JSON_FIELD_HEAD_RE.search(text, pos)
            if match is None:
                break
            ekey = match.group("ekey")
            vquote = match.group("vquote")
            if ekey is not None:
                key = ekey
                escaped = True
                delim = '\\"'
                if vquote != delim or no_escaped_close:
                    pos = match.end()
                    continue
            else:
                key = match.group("rkey")
                escaped = False
                delim = '"'
                if vquote != delim or no_raw_close:
                    pos = match.end()
                    continue
            if self._count_preceding_backslashes(text, match.start()) % 2 != 0:
                pos = match.end()
                continue
            val_start = match.end()
            scan = self._scan_json_value_end(text, val_start, escaped)
            if scan is None:
                if escaped:
                    no_escaped_close = True
                else:
                    no_raw_close = True
                pos = val_start
                continue
            if scan < 0:
                # Hit an enclosing raw quote inside an escaped candidate; skip to it.
                pos = -1 - scan
                continue
            val_end = scan - len(delim)
            val = text[val_start:val_end]
            head = match.group(0)
            if match.start() > cursor:
                out.append((text[cursor : match.start()], False))
            # Protect the JSON key head so mask_terms cannot corrupt field names.
            out.append((head, True))
            if not val or val == "[REDACTED]":
                out.append((val, True))
            elif _PLACEHOLDER_RE.fullmatch(val):
                out.append((val, False))
            else:
                arn_match = (
                    _ARN_RE.fullmatch(val) if key == "CallerIdentityArn" else None
                )
                if arn_match is not None:
                    out.append((self._mask_arn_parts(*arn_match.groups()), True))
                else:
                    variant = "escaped" if escaped else "raw"
                    if "\\" in val:
                        placeholder = self._allocate(
                            _JSON_FIELD_PREFIXES[key], val, variant=variant
                        )
                        if not escaped:
                            self._record_literal(val, placeholder)
                        # Record 1-level-decoded form for unmask_json() so json.loads() +
                        # json.dumps() preserves exact escaping without double-escaping.
                        inner = val
                        for level in range(2 if escaped else 1):
                            if "\\" not in inner:
                                break
                            try:
                                decoded = json.loads(f'"{inner}"')
                            except ValueError:
                                break
                            if not isinstance(decoded, str) or decoded == inner:
                                break
                            if level == 0:
                                self._reverse_decoded[placeholder] = decoded
                            inner = decoded
                            if escaped:
                                inner_ph = self._allocate(
                                    _JSON_FIELD_PREFIXES[key], inner
                                )
                                self._record_literal(inner, inner_ph)
                    else:
                        placeholder = self._allocate(_JSON_FIELD_PREFIXES[key], val)
                        self._record_literal(val, placeholder)
                    out.append((placeholder, True))
            out.append((delim, True))
            cursor = scan
            pos = scan
        if cursor < n:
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

    def _mask_resource_kv(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _RESOURCE_KV_RE.finditer(text):
            group = next(
                g for g in ("evq", "dq", "sq", "uq") if match.group(g) is not None
            )
            raw_val = match.group(group)
            val = raw_val.rstrip(",.;:)") if group == "uq" else raw_val
            if (
                not val
                or val == "[REDACTED]"
                or val.lower() == "unknown"
                or val.startswith("arn:")
                or _PLACEHOLDER_RE.fullmatch(val)
            ):
                continue
            val_start = match.start(group)
            val_end = val_start + len(val)
            if val_start > cursor:
                out.append((text[cursor:val_start], False))
            placeholder = self._allocate("RESOURCE", val)
            self._record_literal(val, placeholder)
            out.append((placeholder, True))
            cursor = val_end
        if cursor < len(text):
            out.append((text[cursor:], False))
        return out

    def _mask_emails(self, text: str) -> list[_Segment]:
        out: list[_Segment] = []
        cursor = 0
        for match in _EMAIL_RE.finditer(text):
            start, end = match.span()
            if self._count_preceding_backslashes(text, start) % 2 == 1:
                if text[start] in "nrt":
                    start += 1
                elif text[start : start + 5].lower() in ("u000a", "u000d", "u0009"):
                    start += 5
            if start >= end or text[start] == "@":
                continue
            if start > cursor:
                out.append((text[cursor:start], False))
            out.append((self._allocate("EMAIL", text[start:end]), True))
            cursor = end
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
        n = len(text)
        for match in _IPV6_RUN_RE.finditer(text):
            start, end = match.span()
            raw = match.group(0)
            if ":" not in raw:
                continue
            leading = ""
            candidate = raw
            # Treat unescaped JSON whitespace escapes (\n, \r, \t, \u000a, \u000d,
            # \u0009) as clean boundaries. For \u000a/\u000d/\u0009, the four hex
            # digits (000a/000d/0009) are absorbed into the match run after \u,
            # so strip them first.
            if (
                start >= 2
                and len(candidate) >= 4
                and text[start - 2 : start + 4].lower()
                in (r"\u000a", r"\u000d", r"\u0009")
                and self._count_preceding_backslashes(text, start - 2) % 2 == 0
            ):
                leading = candidate[:4]
                candidate = candidate[4:]
                is_esc_ws = True
            elif start >= 2 and text[start - 2 : start] in (r"\n", r"\r", r"\t"):
                is_esc_ws = self._count_preceding_backslashes(text, start - 2) % 2 == 0
            else:
                is_esc_ws = False
            if (
                not is_esc_ws
                and start > 0
                and (text[start - 1].isalnum() or text[start - 1] == "_")
            ):
                colon_idx = candidate.find(":")
                if colon_idx < 0:
                    continue
                leading = candidate[: colon_idx + 1]
                candidate = candidate[colon_idx + 1 :]
            # Do not match when immediately followed by a word char (e.g. std::vector).
            if end < n and (text[end].isalnum() or text[end] == "_"):
                continue
            stripped_lead = candidate.lstrip(".")
            if stripped_lead != candidate:
                leading += candidate[: len(candidate) - len(stripped_lead)]
                candidate = stripped_lead
            trailing = ""
            stripped_trail = candidate.rstrip(".")
            if stripped_trail != candidate:
                trailing = candidate[len(stripped_trail) :]
                candidate = stripped_trail
            if (
                len(candidate) < 2
                or len(candidate) > 45
                or candidate.count(":") < 2
                or _IPV6_SINGLE_HEXTET_PREFIX_RE.fullmatch(candidate)
            ):
                continue
            try:
                addr = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_unspecified:
                continue
            if start > cursor:
                out.append((text[cursor:start], False))
            if leading:
                out.append((leading, False))
            out.append((self._allocate("IP", candidate), True))
            if trailing:
                out.append((trailing, False))
            cursor = end
        if cursor < n:
            out.append((text[cursor:], False))
        return out

    def _mask_known_literals(self, text: str) -> list[_Segment]:
        if not self._known_literals:
            return [(text, False)]
        if self._literals_dirty or self._literal_re is None:
            self._literal_re = _literal_pattern(list(self._known_literals))
            self._literals_dirty = False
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
            # Mask structured JSON fields and ARNs before reserving standalone
            # placeholder tokens so placeholder-shaped substrings inside values
            # or ARNs cannot break matching and leak real identifiers.
            segments = _apply_to_unprotected(segments, self._mask_json_fields)
            segments = _apply_to_unprotected(segments, self._mask_arns)
            segments = _apply_to_unprotected(segments, self._mask_resource_kv)
            segments = _apply_to_unprotected(
                segments, self._protect_existing_placeholders
            )
            segments = _apply_to_unprotected(segments, self._mask_emails)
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
            if self._known_literals:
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

    def _unmask_decoded(self, text: str) -> str:
        if not text or "[" not in text:
            return text
        with self._lock:
            if not self._reverse:
                return text
            reverse = self._reverse
            reverse_decoded = self._reverse_decoded
            return _PLACEHOLDER_RE.sub(
                lambda m: reverse_decoded.get(
                    m.group(0), reverse.get(m.group(0), m.group(0))
                ),
                text,
            )

    def _unmask_fallback(self, raw_json: str) -> str:
        if "\\u005b" in raw_json.lower():
            with self._lock:
                reverse = self._reverse
                if not reverse:
                    return raw_json

                def _replace_open(match: re.Match[str]) -> str:
                    if self._count_preceding_backslashes(raw_json, match.start()) % 2:
                        return match.group(0)
                    token = "[" + match.group(1)
                    return token if token in reverse else match.group(0)

                raw_json = _ESCAPED_PLACEHOLDER_OPEN_RE.sub(_replace_open, raw_json)
        return self.unmask(raw_json)

    def unmask_json(self, raw_json: str) -> str:
        """Unmask every string inside a JSON document so quotes/escapes stay valid JSON.

        Falls back to :meth:`unmask` if ``raw_json`` is not valid JSON.
        """
        if not raw_json or ("[" not in raw_json and "\\u005b" not in raw_json.lower()):
            return raw_json
        try:
            parsed: Any = json.loads(raw_json)
        except (ValueError, RecursionError):
            return self._unmask_fallback(raw_json)

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return self._unmask_decoded(node)
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, dict):
                return {self._unmask_decoded(k): _walk(v) for k, v in node.items()}
            return node

        try:
            return json.dumps(_walk(parsed), ensure_ascii=False)
        except RecursionError:
            return self._unmask_fallback(raw_json)
