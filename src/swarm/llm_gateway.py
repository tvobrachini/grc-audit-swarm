"""
Zero-Framework Typed LLM Gateway, Powerpipe 4-State Probes & SWE-Agent ACI Helpers.

Replaces heavy multi-agent frameworks with:
  1. **Powerpipe / Lula Deterministic 4-State Probe Runner** (`ok | alarm | info | skip`):
     Executes read-only collectors in Python (0 tokens) and deterministically resolves
     unmapped (`skip` -> `Not tested`) and unambiguous (`ok` / `alarm`) controls.
  2. **Princeton SWE-Agent ACI Line-Indexed Evidence Formatter**:
     Numbers raw evidence lines (`L001: ...`) so models can reference line spans
     `(vault_id, start_line, end_line)` and Python extracts the byte-exact quote.
  3. **Cryptographic LLMCallReceipt Provenance**:
     Records SHA-256 digests of prompt, JSON schema, and response alongside token
     counts, latency, and USD cost.
  4. **Surgical Single-Control Retry**:
     Re-prompts only the specific `control_id` that failed a linter or cascade check
     instead of re-running the entire phase crew.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, NoReturn, TypeVar
from urllib.parse import quote, unquote

import httpx
from pydantic import BaseModel

from swarm.client_evidence import refuse_client_evidence
from swarm.model_routing import (
    ModelSpec,
    accepts_temperature,
)
from swarm.schema import (
    AuditFindingSchema,
    DesignConclusion,
    FindingResult,
    OperatingConclusion,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)

logger = logging.getLogger(__name__)

# httpx logs the full URL of every request at INFO. A base URL may hold a secret in its path.
logging.getLogger("httpx").setLevel(logging.WARNING)

T = TypeVar("T", bound=BaseModel)


# ── Powerpipe 4-State Probe Tuple (Turbot Powerpipe / Defense Unicorns Lula) ─


class ProbeStatus(StrEnum):
    """Turbot Powerpipe 4-state compliance probe status."""

    OK = "ok"  # Control criterion deterministically satisfied
    ALARM = "alarm"  # Control criterion deterministically violated (exception)
    INFO = "info"  # Evidence collected; requires System-1/System-2 judgment
    SKIP = "skip"  # No collector tool covers this control -> auto 'Not tested'


@dataclass(frozen=True)
class ControlProbeResult:
    """Deterministic probe output for a single RACM control (0 LLM tokens)."""

    control_id: str
    resource: str
    status: ProbeStatus
    reason: str
    vault_id: str = ""
    exact_quote: str = ""
    items_tested: int | None = None
    exceptions_noted: int | None = None
    tod_conclusion: DesignConclusion = DesignConclusion.NOT_TESTED
    toe_conclusion: OperatingConclusion = OperatingConclusion.NOT_TESTED
    toe_basis: str | None = None

    def to_finding(self) -> AuditFindingSchema:
        """Convert a deterministic probe result into a schema-valid AuditFindingSchema."""
        if self.status == ProbeStatus.SKIP:
            return AuditFindingSchema(
                control_id=self.control_id,
                vault_id_reference="",
                exact_quote_from_evidence="",
                tod_conclusion=DesignConclusion.NOT_TESTED,
                toe_conclusion=OperatingConclusion.NOT_TESTED,
                result=FindingResult.NOT_TESTED,
                preliminary_deficiency=False,
                test_conclusion=self.reason
                or f"No automated evidence collector covers {self.control_id}; recorded as Not tested.",
            )
        return AuditFindingSchema(
            control_id=self.control_id,
            vault_id_reference=self.vault_id,
            exact_quote_from_evidence=self.exact_quote,
            tod_conclusion=self.tod_conclusion,
            toe_conclusion=self.toe_conclusion,
            toe_basis=self.toe_basis,
            items_tested=self.items_tested,
            exceptions_noted=self.exceptions_noted,
            test_conclusion=self.reason,
        )


def resolve_unmapped_controls_deterministically(
    racm: RiskControlMatrixSchema,
    mapped_control_ids: set[str],
) -> dict[str, AuditFindingSchema]:
    """Deterministically generate 'Not tested' findings for controls without a collector (0 tokens)."""
    resolved: dict[str, AuditFindingSchema] = {}
    for risk in racm.risks:
        for ctrl in risk.controls:
            if ctrl.control_id not in mapped_control_ids:
                probe = ControlProbeResult(
                    control_id=ctrl.control_id,
                    resource=ctrl.control_id,
                    status=ProbeStatus.SKIP,
                    reason=(
                        f"No automated collector covers control {ctrl.control_id} "
                        f"({ctrl.nature or 'unspecified nature'}); concluded Not tested."
                    ),
                )
                resolved[ctrl.control_id] = probe.to_finding()
    return resolved


# ── Princeton SWE-Agent ACI Line-Indexed Evidence View ──────────────────────


def format_line_indexed_evidence(vault_id: str, raw_payload: str) -> str:
    """Format raw vault evidence with 1-based line numbers (`L001: ...`) for span-bound citation."""
    lines = (raw_payload or "").splitlines()
    indexed = "\n".join(
        f"L{idx:03d}: {line}" for idx, line in enumerate(lines, start=1)
    )
    return f"=== Vault ID: {vault_id} ({len(lines)} lines) ===\n{indexed}"


def extract_quote_by_lines(
    raw_payload: str, start_line: int, end_line: int | None = None
) -> str:
    """Extract the byte-exact substring from ``raw_payload`` for 1-based line range ``[start_line, end_line]``.

    Guarantees ``EvidenceAssuranceProtocol.verify_exact_quote`` passes (`I_span = 1.0`)
    without the model ever having to re-type JSON punctuation.
    """
    lines = (raw_payload or "").splitlines()
    if not lines:
        return ""
    end = end_line if end_line is not None else start_line
    s_idx = max(1, min(start_line, len(lines))) - 1
    e_idx = max(s_idx + 1, min(end, len(lines)))
    return "\n".join(lines[s_idx:e_idx])


# ── Cryptographic LLMCallReceipt Provenance ──────────────────────────────────


def _sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LLMCallReceipt:
    """Immutable cryptographic receipt for a single structured LLM call."""

    call_id: str
    phase: int
    role: str
    model_id: str
    model_family: str
    effort: str
    temperature: float | None  # None: the request carried no temperature
    prompt_sha256: str
    schema_sha256: str
    response_sha256: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    timestamp: str
    served_model: str = ""  # model name in the provider's reply, if it gave one
    tokens_estimated: bool = False  # the provider left out a token count


_PROVIDER_CONFIG: dict[str, tuple[str, tuple[str, ...]]] = {
    "openai": ("https://api.openai.com/v1/chat/completions", ("OPENAI_API_KEY",)),
    "anthropic": ("https://api.anthropic.com/v1/messages", ("ANTHROPIC_API_KEY",)),
    "gemini": (
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        ("GEMINI_API_KEY",),
    ),
    "nvidia_nim": (
        "https://integrate.api.nvidia.com/v1/chat/completions",
        ("NVIDIA_NIM_API_KEY", "NVIDIA_API_KEY"),
    ),
    "openrouter": (
        "https://openrouter.ai/api/v1/chat/completions",
        ("OPENROUTER_API_KEY",),
    ),
    "ollama": ("http://localhost:11434/v1/chat/completions", ()),
    "groq": ("https://api.groq.com/openai/v1/chat/completions", ("GROQ_API_KEY",)),
}

KNOWN_PROVIDERS = tuple(_PROVIDER_CONFIG)


def _resolve_provider_and_model(model_id: str) -> tuple[str, str]:
    """Split a prefixed model string into ``(provider, stripped_model_name)``."""
    raw = (model_id or "").strip()
    for prefix in _PROVIDER_CONFIG:
        token = f"{prefix}/"
        if raw.startswith(token):
            return prefix, raw[len(token) :]
    return "openai", raw


def _resolve_endpoint_url(provider: str, base_url: str | None) -> str:
    if base_url:
        base = base_url.rstrip("/")
        if provider == "anthropic":
            if base.endswith("/messages"):
                return base
            if base.endswith("/v1"):
                return f"{base}/messages"
            return f"{base}/v1/messages"
        if base.endswith("/chat/completions"):
            return base
        if provider == "ollama" and not base.endswith("/v1"):
            return f"{base}/v1/chat/completions"
        return f"{base}/chat/completions"
    return _PROVIDER_CONFIG[provider][0]


def _resolve_api_key(provider: str, api_key: str | None) -> str | None:
    # A key pasted with a trailing newline is an illegal header value.
    if api_key and api_key.strip():
        return api_key.strip()
    for env_var in _PROVIDER_CONFIG[provider][1]:
        val = os.environ.get(env_var, "").strip()
        if val:
            return val
    return None


def _extract_json_text(content: Any) -> str:
    if not isinstance(content, str):
        return json.dumps(content)
    text = content.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


class LLMResponseError(RuntimeError):
    """No usable reply: an error body, cut-off reply or refusal with HTTP 200, a read timeout,
    or an API key or base URL that cannot be used. ``code`` is the provider's error code."""

    code: Any = None


_MAX_PROVIDER_MESSAGE_LEN = 500

# Counts thinking as well as the reply. The request is not streamed, so a full reply also
# has to fit in the read timeout (600 s in llm_factory, about 33 tokens per second).
_ANTHROPIC_MAX_TOKENS = 20_000


_MIN_REDACTED_LEN = 8


def _redact_key(text: str, api_key: str) -> str:
    """Remove every run of 8 or more key characters, also JSON-escaped or percent-encoded."""
    encoded = quote(api_key, safe="")
    forms = (
        api_key,
        api_key.replace("/", "\\/"),
        encoded,
        re.sub(r"%..", lambda m: m[0].lower(), encoded),
    )
    size = min(_MIN_REDACTED_LEN, len(api_key))
    pieces = {form[i : i + size] for form in forms for i in range(len(form) - size + 1)}
    starts = set()
    for piece in pieces:
        start = text.find(piece)
        while start != -1:
            starts.add(start)
            start = text.find(piece, start + 1)
    # Overlapping pieces are one run, replaced once.
    result, end = [], 0
    for start in sorted(starts):
        if start >= end:
            result += [text[end:start], "[redacted]"]
        end = start + size
    return "".join(result) + text[end:]


# Parts of the providers' own paths: never secret, and common words in their messages.
_PUBLIC_PATH_PART = re.compile(r"v\d(beta)?|api|openai|chat|completions|messages")


def _redact_url_parts(text: str, url: str) -> str:
    """Remove the user, password, path and query of ``url``, which may hold a secret."""
    parsed = httpx.URL(url)
    for part in re.split(rb"[/?&=:]", parsed.userinfo + b"/" + parsed.raw_path):
        value = unquote(part.decode())
        if value and not _PUBLIC_PATH_PART.fullmatch(value):
            # A short part goes only where it follows a slash, not inside other words.
            short = len(value) < _MIN_REDACTED_LEN
            text = _redact_key(text, f"/{value}" if short else value)
    return text


def _error_text(error: Any, api_key: str | None, url: str) -> str:
    """The provider's message from an ``error`` value, without the API key, any URL or
    the path of the ``url`` that was called."""
    text = str(error.get("message") or error) if isinstance(error, dict) else str(error)
    # Redact before truncating, so a cut can never leave part of a key or URL.
    if api_key:
        text = _redact_key(text, api_key)
    text = _redact_url_parts(text, url)
    text = re.sub(r"\b\w+://\S+", "[url]", text)
    if len(text) > _MAX_PROVIDER_MESSAGE_LEN:
        text = text[: _MAX_PROVIDER_MESSAGE_LEN - 3] + "..."
    return text


def _raise_if_error(model_id: str, error: Any, api_key: str | None, url: str) -> None:
    if not error:
        return
    exc = LLMResponseError(
        f"Provider returned an error for {model_id}: {_error_text(error, api_key, url)}"
    )
    exc.code = error.get("code") if isinstance(error, dict) else None
    raise exc


def _http_error_text(response: httpx.Response, api_key: str | None, url: str) -> str:
    """The provider's reason for an HTTP error, from a JSON or any other body."""
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, list) and data:  # Gemini may wrap the error in a list
        data = data[0]
    error = data.get("error") if isinstance(data, dict) else None
    return _error_text(
        error or response.text.strip() or response.reason_phrase, api_key, url
    )


def _raise_cut_off(model_id: str, max_tokens: int | None) -> NoReturn:
    limit = (
        f"the max_tokens limit of {max_tokens}"
        if max_tokens is not None
        else "the provider's token limit (no max_tokens was sent)"
    )
    raise LLMResponseError(f"Reply from {model_id} was cut off at {limit}.")


class ZeroFrameworkLLMGateway:
    """Lightweight typed JSON-Schema LLM gateway with direct httpx transport and receipt logging."""

    def __init__(
        self,
        *,
        completion_fn: Callable[..., Any] | None = None,
    ):
        self._completion_fn = completion_fn
        self.receipts: list[LLMCallReceipt] = []

    def invoke_structured(
        self,
        *,
        phase: int,
        role: str,
        spec: ModelSpec,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 120.0,
    ) -> T:
        """Call ``spec.model_id`` enforcing ``response_model`` JSON schema and record an LLMCallReceipt."""
        t0 = time.monotonic()
        schema_json = json.dumps(
            response_model.model_json_schema(), sort_keys=True, separators=(",", ":")
        )
        combined_prompt = f"{system_prompt}\n---\n{user_prompt}"
        prompt_hash = _sha256_text(combined_prompt)
        schema_hash = _sha256_text(schema_json)

        raw_json_str: str
        in_tok = out_tok = 0
        served_model = ""

        if self._completion_fn is not None:
            result = self._completion_fn(
                spec=spec,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_model=response_model,
            )
            if isinstance(result, response_model):
                parsed = result
                raw_json_str = parsed.model_dump_json()
            elif isinstance(result, dict):
                parsed = response_model.model_validate(result)
                raw_json_str = json.dumps(result, sort_keys=True)
            else:
                raw_json_str = str(result)
                parsed = response_model.model_validate_json(raw_json_str)
        else:
            raw_json_str, in_tok, out_tok, served_model = self._invoke_httpx(
                spec=spec,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                schema_json=schema_json,
                api_key=api_key,
                base_url=base_url,
                timeout=timeout,
            )
            parsed = response_model.model_validate_json(raw_json_str)

        tokens_estimated = not (in_tok and out_tok)
        in_tok = in_tok or max(1, len(combined_prompt) // 4)
        out_tok = out_tok or max(1, len(raw_json_str) // 4)

        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        cost_usd = round(
            (in_tok / 1000.0) * spec.cost_per_1k_input_usd
            + (out_tok / 1000.0) * spec.cost_per_1k_output_usd,
            6,
        )
        receipt = LLMCallReceipt(
            call_id=str(uuid.uuid4()),
            phase=phase,
            role=role,
            model_id=spec.model_id,
            model_family=spec.family.value,
            effort=spec.effort.value,
            temperature=(
                spec.temperature if accepts_temperature(spec.model_id) else None
            ),
            prompt_sha256=prompt_hash,
            schema_sha256=schema_hash,
            response_sha256=_sha256_text(raw_json_str),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            timestamp=datetime.datetime.now(datetime.UTC).isoformat(),
            served_model=served_model,
            tokens_estimated=tokens_estimated,
        )
        self.receipts.append(receipt)
        return parsed

    def _invoke_httpx(
        self,
        *,
        spec: ModelSpec,
        system_prompt: str,
        user_prompt: str,
        schema_json: str,
        api_key: str | None,
        base_url: str | None,
        timeout: float,
    ) -> tuple[str, int, int, str]:
        """(reply, input tokens, output tokens, served model); 0 or "" if not reported."""
        provider, model_name = _resolve_provider_and_model(spec.model_id)
        url = _resolve_endpoint_url(provider, base_url)
        resolved_key = _resolve_api_key(provider, api_key)
        # Checked here because httpx puts the whole header value in its own error.
        if resolved_key and not (resolved_key.isascii() and resolved_key.isprintable()):
            raise LLMResponseError(
                f"The API key for {spec.model_id} contains characters that are not "
                "allowed in an HTTP header."
            )
        schema_system = (
            f"{system_prompt}\n\n"
            f"Respond ONLY with valid JSON matching this JSON Schema:\n{schema_json}"
        ).strip()

        if provider == "anthropic":
            headers: dict[str, str] = {
                "content-type": "application/json",
                "anthropic-version": "2023-06-01",
            }
            if resolved_key:
                headers["x-api-key"] = resolved_key
            payload: dict[str, Any] = {
                "model": model_name,
                "max_tokens": _ANTHROPIC_MAX_TOKENS,
                "system": schema_system,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            resp = _post_with_retry(
                url,
                headers=headers,
                payload=payload,
                timeout=timeout,
                model_id=spec.model_id,
                api_key=resolved_key,
            )
            data = resp.json()
            _raise_if_error(spec.model_id, data.get("error"), resolved_key, url)
            blocks = data.get("content") or []
            stop_reason = data.get("stop_reason")
            if stop_reason == "max_tokens":
                _raise_cut_off(spec.model_id, payload["max_tokens"])
            if stop_reason == "model_context_window_exceeded":
                raise LLMResponseError(
                    f"Reply from {spec.model_id} was cut off at the model's context window."
                )
            if stop_reason == "refusal":
                raise LLMResponseError(
                    f"{spec.model_id} refused to answer (stop_reason: refusal)."
                )
            text_parts = [
                b.get("text", "")
                for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            raw_content: Any = "\n".join(text_parts) if text_parts else blocks
            raw_json_str = _extract_json_text(raw_content)
            usage = data.get("usage") or {}
            in_tok = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
            out_tok = int(
                usage.get("output_tokens") or usage.get("completion_tokens") or 0
            )
            return raw_json_str, in_tok, out_tok, str(data.get("model") or "")

        headers = {"content-type": "application/json"}
        if resolved_key:
            headers["Authorization"] = f"Bearer {resolved_key}"
        payload = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": schema_system},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        if accepts_temperature(spec.model_id):
            payload["temperature"] = spec.temperature
        if provider == "openrouter":
            # Prevent OpenRouter from reserving the full context window (HTTP 402 on low balances).
            payload["max_tokens"] = 8192
        resp = _post_with_retry(
            url,
            headers=headers,
            payload=payload,
            timeout=timeout,
            model_id=spec.model_id,
            api_key=resolved_key,
        )
        data = resp.json()
        _raise_if_error(spec.model_id, data.get("error"), resolved_key, url)
        choices = data.get("choices") or []
        if choices:
            finish_reason = choices[0].get("finish_reason")
            error = choices[0].get("error")
            if finish_reason == "error":
                error = error or "no details given"
            _raise_if_error(spec.model_id, error, resolved_key, url)
            if finish_reason == "length":
                _raise_cut_off(spec.model_id, payload.get("max_tokens"))
        message = choices[0].get("message", {}) if choices else {}
        raw_json_str = _extract_json_text(message.get("content", ""))
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens") or 0)
        out_tok = int(usage.get("completion_tokens") or 0)
        if in_tok:  # some providers count thinking in the total only
            out_tok = max(out_tok, int(usage.get("total_tokens") or 0) - in_tok)
        return raw_json_str, in_tok, out_tok, str(data.get("model") or "")


# 529 is Anthropic's "overloaded" status.
_RETRYABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504, 529}
_MAX_RETRY_AFTER_SECONDS = 30.0


def _retry_delay_seconds(attempt: int, response: httpx.Response | None = None) -> float:
    """Return exponential backoff delay, honoring a numeric Retry-After header capped at 30s."""
    if response is not None:
        raw = response.headers.get("Retry-After")
        if raw:
            try:
                parsed = float(raw.strip())
                if parsed >= 0:
                    return min(parsed, _MAX_RETRY_AFTER_SECONDS)
            except ValueError:
                pass
    return float(2 ** (attempt - 1))


def _post_with_retry(
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout: float,
    model_id: str,
    api_key: str | None,
    max_attempts: int = 3,
) -> httpx.Response:
    """POST JSON with bounded retries on transient HTTP statuses and failed connections.

    Read timeouts and errors while reading the response are not retried: the provider may
    already have run, and billed, the call.

    Every request to a model leaves here, so this is the last check for client evidence.
    """
    refuse_client_evidence()
    try:
        host = httpx.URL(url).host
    except httpx.InvalidURL:
        # "from None": the original message quotes the part of the URL it cannot read.
        raise LLMResponseError(
            f"The base URL for {model_id} is not a valid URL."
        ) from None
    for attempt in range(1, max_attempts + 1):
        try:
            resp = httpx.post(url, headers=headers, json=payload, timeout=timeout)
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status not in _RETRYABLE_STATUS_CODES or attempt == max_attempts:
                reason = _http_error_text(exc.response, api_key, url)
                # "from None": the original message holds the URL.
                raise httpx.HTTPStatusError(
                    f"HTTP {status} from {model_id}: {reason}",
                    request=exc.request,
                    response=exc.response,
                ) from None
            delay = _retry_delay_seconds(attempt, exc.response)
            logger.warning(
                "HTTP %s from %s (attempt %d/%d); retrying in %.1fs",
                status,
                host,
                attempt,
                max_attempts,
                delay,
            )
        except httpx.ReadTimeout as exc:
            raise LLMResponseError(
                f"{model_id} sent no data for {timeout:g} seconds. The call was not "
                "retried, because the provider may already have billed it."
            ) from exc
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            if attempt == max_attempts:
                raise
            delay = _retry_delay_seconds(attempt)
            logger.warning(
                "%s from %s (attempt %d/%d); retrying in %.1fs",
                type(exc).__name__,
                host,
                attempt,
                max_attempts,
                delay,
            )
        # Not inside the except blocks: there, Ctrl-C would also print httpx's original
        # error, whose message holds the full URL.
        time.sleep(delay)
    raise RuntimeError("Unreachable retry loop exit")


def merge_surgical_finding_retries(
    original_papers: WorkingPaperSchema,
    repaired_findings: Sequence[AuditFindingSchema],
) -> WorkingPaperSchema:
    """Replace only the repaired control findings in ``original_papers`` while preserving RACM order."""
    by_id = {f.control_id: f for f in repaired_findings}
    merged = [by_id.get(f.control_id, f) for f in original_papers.findings]
    return original_papers.model_copy(update={"findings": merged})
