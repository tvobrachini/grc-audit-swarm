"""
Cross-AI-Family Model Routing.

Detects canonical LLM weight families, tracks temperature support for Claude
and OpenAI reasoning models, and enforces the disjoint-family invariant
(`drafter_family != critic_family`, Panickssery et al., NeurIPS 2024).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

# Gemini models are retired regularly; override with GEMINI_MODEL.
DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"


class ModelFamily(StrEnum):
    """Canonical LLM weight-family taxonomy."""

    ANTHROPIC = "anthropic"
    GOOGLE = "google"
    OPENAI = "openai"
    META = "meta"
    DEEPSEEK = "deepseek"
    QWEN = "qwen"
    MISTRAL = "mistral"
    MICROSOFT = "microsoft"
    XAI = "xai"
    OTHER = "other"


class EffortLevel(StrEnum):
    """Reasoning / token-budget effort tier."""

    LOW = "low"  # Fast/cheap tier, 0 thinking budget
    MEDIUM = "medium"  # Standard analytical tier, ~2,048 thinking budget
    HIGH = "high"  # Deep falsification / Material Weakness tier, ~8,192 thinking budget


class SameFamilyBiasError(ValueError):
    """Raised when a critic shares the same model family as the drafter (Panickssery et al., NeurIPS 2024)."""


@dataclass(frozen=True)
class ModelSpec:
    """Complete model routing specification with family, effort, and cost metadata."""

    model_id: str
    family: ModelFamily
    effort: EffortLevel = EffortLevel.MEDIUM
    temperature: float = 0.0
    thinking_budget_tokens: int = 0
    cost_per_1k_input_usd: float = 0.0005
    cost_per_1k_output_usd: float = 0.0015


# Checked in this order against the model's own name.
_FAMILY_NAME_PATTERNS: tuple[tuple[ModelFamily, re.Pattern[str]], ...] = (
    (ModelFamily.ANTHROPIC, re.compile("claude")),
    (ModelFamily.GOOGLE, re.compile("gemini|gemma")),
    (ModelFamily.OPENAI, re.compile(r"gpt(?!q)|codex|(?:^|:)o\d")),
    (ModelFamily.META, re.compile("llama")),
    (ModelFamily.DEEPSEEK, re.compile("deepseek")),
    (ModelFamily.QWEN, re.compile("qwen|qwq")),
    (ModelFamily.MISTRAL, re.compile("[sx]tral")),
    (ModelFamily.MICROSOFT, re.compile(r"(?<![a-z])phi(?![a-z])")),
    (ModelFamily.XAI, re.compile("grok")),
)

# Prefixes that name a model's maker, as opposed to a server that hosts it.
_MAKER_PREFIXES: dict[str, ModelFamily] = {
    "anthropic": ModelFamily.ANTHROPIC,
    "gemini": ModelFamily.GOOGLE,
    "google": ModelFamily.GOOGLE,
    "openai": ModelFamily.OPENAI,
    "meta": ModelFamily.META,
    "meta-llama": ModelFamily.META,
    "deepseek": ModelFamily.DEEPSEEK,
    "qwen": ModelFamily.QWEN,
    "mistral": ModelFamily.MISTRAL,
    "mistralai": ModelFamily.MISTRAL,
    "x-ai": ModelFamily.XAI,
    "xai": ModelFamily.XAI,
}


def detect_model_family(model_id: str) -> ModelFamily:
    """Classify a provider/model string into its canonical ModelFamily.

    The model's name decides. Only when it says nothing does the prefix count,
    and a leading ``openai/`` never does: any OpenAI-compatible server is
    addressed that way, a local Ollama included.
    """
    *prefixes, name = (model_id or "").strip().lower().split("/")
    for family, pattern in _FAMILY_NAME_PATTERNS:
        if pattern.search(name):
            return family
    if prefixes and prefixes[0] == "openai":
        prefixes = prefixes[1:]
    for prefix in reversed(prefixes):
        if prefix in _MAKER_PREFIXES:
            return _MAKER_PREFIXES[prefix]
    return ModelFamily.OTHER


def _base_name(model_id: str) -> str:
    """The model's name without provider or tag: ``ollama/phi4:latest`` → ``phi4``."""
    return model_id.strip().lower().rsplit("/", 1)[-1].split(":", 1)[0]


def same_model(a: str, b: str) -> bool:
    """True if both strings name one model, whatever its provider or tag."""
    return _base_name(a) == _base_name(b)


# gpt-5 and later, and the o-series; also behind a prefix such as openrouter/openai/.
_OPENAI_REASONING_MODEL = re.compile(r"(?:^|[/:])(?:gpt-(?:[5-9]|1\d)|o\d)")


def accepts_temperature(model_id: str) -> bool:
    """False for Claude and OpenAI reasoning models, which must be called without one."""
    if detect_model_family(model_id) == ModelFamily.ANTHROPIC:
        return False
    return not _OPENAI_REASONING_MODEL.search((model_id or "").strip().lower())


def assert_disjoint_family(drafter_model: str, critic_model: str) -> None:
    """Enforce the hard Panickssery et al. (NeurIPS 2024) disjoint-family invariant."""
    d_fam = detect_model_family(drafter_model)
    c_fam = detect_model_family(critic_model)
    # Two models of unknown family can only be told apart by name.
    if same_model(drafter_model, critic_model) or (
        d_fam == c_fam and d_fam != ModelFamily.OTHER
    ):
        raise SameFamilyBiasError(
            f"Self-preference bias violation (Panickssery et al., NeurIPS 2024): "
            f"Drafter ('{drafter_model}', family={d_fam}) and Critic ('{critic_model}', "
            f"family={c_fam}) belong to the same model family."
        )
