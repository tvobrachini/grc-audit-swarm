import logging
import os

from swarm.crews._compat import LLM
from swarm.llm_gateway import KNOWN_PROVIDERS
from swarm.model_routing import DEFAULT_GEMINI_MODEL, assert_disjoint_family

logger = logging.getLogger(__name__)

_NVIDIA_DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"

# The gateway does not stream, so this has to cover the whole reply, including the
# thinking of a reasoning model. Used for the Gemini drafter and a separate QA model.
_THINKING_TIMEOUT_SECONDS = 600

# Drafting provider, as named in LLM_PROVIDER and the generation record, and the
# variable that configures it.
_PROVIDER_ENV_VARS = {
    "ollama": "OLLAMA_MODEL",
    "nvidia_nim": "NVIDIA_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openai": "OPENAI_API_KEY",
    "groq": "GROQ_API_KEY",
}


class LLMConfigurationError(RuntimeError):
    """Raised when the LLM settings in the environment are missing or contradictory."""


def configured_providers() -> dict[str, str]:
    """Drafting providers whose variable is set, as ``{name: variable}``."""
    return {
        name: var
        for name, var in _PROVIDER_ENV_VARS.items()
        if os.environ.get(var, "").strip()
    }


def _drafting_provider() -> str:
    """The provider named by ``LLM_PROVIDER``, or the only one configured.

    Raises:
        LLMConfigurationError: if ``LLM_PROVIDER`` names an unknown provider or
            one that is not configured, if it is unset and several are
            configured, or if none is.
    """
    configured = configured_providers()
    named = os.environ.get("LLM_PROVIDER", "").strip().lower()
    if named:
        if named not in _PROVIDER_ENV_VARS:
            raise LLMConfigurationError(
                f"LLM_PROVIDER is {named!r}, which is not a drafting provider. Use "
                f"one of: {', '.join(_PROVIDER_ENV_VARS)}."
            )
        if named not in configured:
            raise LLMConfigurationError(
                f"LLM_PROVIDER is {named!r}, but {_PROVIDER_ENV_VARS[named]} is not set."
            )
        return named
    if not configured:
        raise LLMConfigurationError(
            "No LLM provider configured. Set one of: "
            + ", ".join(_PROVIDER_ENV_VARS.values())
            + " (or run with DEMO_MODE=1 to bypass the crews)."
        )
    if len(configured) > 1:
        found = ", ".join(f"{name} ({var})" for name, var in configured.items())
        raise LLMConfigurationError(
            f"More than one LLM provider is configured: {found}. Set LLM_PROVIDER "
            "to the one that drafts, or unset the others."
        )
    return next(iter(configured))


def get_crew_llm(temperature: float = 0.1, prefer_fast: bool = False) -> LLM:
    """
    The LLM of the drafting agents, on the provider :func:`_drafting_provider` picks.

    Credentials are passed to the LLM object directly — this function never
    mutates ``os.environ``, so one provider's key cannot leak into another
    provider's client elsewhere in the process.

    Raises:
        LLMConfigurationError: if no single provider can be determined.
            There is deliberately no silent fallback: a crew run without a real
            model would only fail later with a confusing authentication error,
            and a silent choice could send the audit to the wrong provider.
    """
    provider = _drafting_provider()
    if provider == "ollama":
        ollama_model = os.environ["OLLAMA_MODEL"]
        # Local Ollama integration
        logger.info(f"[LLM Factory] Binding to Local Ollama: {ollama_model}.")
        return LLM(
            model=f"ollama/{ollama_model}",
            base_url=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434"),
            temperature=temperature,
            timeout=120,
        )

    if provider == "nvidia_nim":
        model_name = "meta/llama-3.3-70b-instruct"
        logger.info(f"[LLM Factory] Binding to NVIDIA NIM: {model_name}.")
        return LLM(
            model=f"nvidia_nim/{model_name}",
            api_key=os.environ["NVIDIA_API_KEY"],
            base_url=os.environ.get("NVIDIA_BASE_URL", _NVIDIA_DEFAULT_BASE_URL),
            temperature=temperature,
            timeout=120,
        )

    if provider == "openrouter":
        openrouter_model = os.environ.get(
            "OPENROUTER_MODEL", "meta-llama/llama-3.1-8b-instruct"
        )
        logger.info(f"[LLM Factory] Binding to OpenRouter: {openrouter_model}.")
        return LLM(
            model=f"openrouter/{openrouter_model}",
            api_key=os.environ.get("OPENROUTER_API_KEY"),
            temperature=temperature,
            timeout=120,
        )

    if provider == "gemini":
        gemini_model = os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
        logger.info(f"[LLM Factory] Binding to Gemini: {gemini_model}.")
        return LLM(
            model=f"gemini/{gemini_model}",
            temperature=temperature,
            timeout=_THINKING_TIMEOUT_SECONDS,
        )

    if provider == "openai":
        logger.info("[LLM Factory] Binding to OpenAI GPT-4o-mini.")
        return LLM(model="openai/gpt-4o-mini", temperature=temperature)

    logger.info("[LLM Factory] Binding to Groq Llama 3.3 70B Versatile.")
    return LLM(model="groq/llama-3.3-70b-versatile", temperature=temperature)


def describe_crew_llm() -> dict[str, str]:
    """Non-secret ``{"provider", "model"}`` for what :func:`get_crew_llm` would
    build right now, with no API key, base URL or token in it.

    Uses the same provider as :func:`get_crew_llm`; the model names in the two
    must be kept in sync. Kept a separate, lightweight lookup rather than
    deriving the metadata from a constructed ``LLM`` instance, so describing a
    run never itself makes a network call or constructs a client.

    Raises:
        LLMConfigurationError: if no single provider can be determined.
    """
    provider = _drafting_provider()
    if provider == "ollama":
        return {"provider": "ollama", "model": os.environ["OLLAMA_MODEL"]}
    if provider == "nvidia_nim":
        return {"provider": "nvidia_nim", "model": "meta/llama-3.3-70b-instruct"}
    if provider == "openrouter":
        return {
            "provider": "openrouter",
            "model": os.environ.get(
                "OPENROUTER_MODEL", "meta-llama/llama-3.1-8b-instruct"
            ),
        }
    if provider == "gemini":
        return {
            "provider": "gemini",
            "model": os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        }
    if provider == "openai":
        return {"provider": "openai", "model": "gpt-4o-mini"}
    return {"provider": "groq", "model": "llama-3.3-70b-versatile"}


def describe_qa_llm() -> dict[str, str]:
    """Non-secret ``{"provider", "model"}`` for what :func:`get_qa_llm` would
    build right now. Without ``QA_LLM_MODEL`` this is :func:`describe_crew_llm`
    (the QA reviewer shares the crew's model); with it, the provider is the
    ``QA_LLM_MODEL`` string's ``provider/model`` prefix (LiteLLM convention),
    or ``"custom"`` if it has none. No key, base URL or token is included.
    """
    model = os.environ.get("QA_LLM_MODEL", "").strip()
    if not model:
        return describe_crew_llm()
    provider, _, rest = model.partition("/")
    return {"provider": provider if rest else "custom", "model": model}


def qa_llm_configured() -> bool:
    """True when a separate QA reviewer model is configured (QA_LLM_MODEL)."""
    return bool(os.environ.get("QA_LLM_MODEL", "").strip())


def get_qa_llm(temperature: float = 0.0) -> LLM:
    """The LLM for the QA reviewer agents.

    A reviewer running on the same model as the preparer shares its blind
    spots and training biases, so its approval is not an independent check.
    Set ``QA_LLM_MODEL`` (a LiteLLM model string such as
    ``openai/gpt-4o-mini`` or ``ollama/qwen2.5``) to give the QA agents a
    different provider/model; ``QA_LLM_API_KEY`` and ``QA_LLM_BASE_URL`` are
    passed to that client only (the process environment is not changed).

    Without ``QA_LLM_MODEL`` this is exactly :func:`get_crew_llm` (the
    default, unchanged behaviour). A different model is still not a human
    reviewer: the human gates remain the sign-off.

    Raises:
        LLMConfigurationError: if ``ENFORCE_DISJOINT_QA_FAMILY`` is on and
            ``QA_LLM_MODEL`` is unset, if it is unset and no single drafting
            provider can be determined, or if it has no known provider prefix.
            The gateway would take such a model for OpenAI's and send the QA
            key, and the audit content, to api.openai.com.
        SameFamilyBiasError: if enforcement is on and both models are of one family.
    """
    model = os.environ.get("QA_LLM_MODEL", "").strip()
    enforce_disjoint = os.environ.get("ENFORCE_DISJOINT_QA_FAMILY", "0").strip() in (
        "1",
        "true",
        "yes",
    )
    if not model:
        if enforce_disjoint:
            raise LLMConfigurationError(
                "ENFORCE_DISJOINT_QA_FAMILY is on but QA_LLM_MODEL is not set, so "
                "QA would run on the drafting model. Set QA_LLM_MODEL to a model of "
                "another family, or turn ENFORCE_DISJOINT_QA_FAMILY off."
            )
        return get_crew_llm(temperature=temperature)
    provider, _, name = model.partition("/")
    if provider not in KNOWN_PROVIDERS or not name:
        raise LLMConfigurationError(
            "QA_LLM_MODEL must be written as provider/model, for example "
            "anthropic/claude-sonnet-5-6. Known providers: "
            f"{', '.join(KNOWN_PROVIDERS)}. For another OpenAI-compatible endpoint, "
            "use openai/<model> with QA_LLM_BASE_URL."
        )
    kwargs: dict = {
        "model": model,
        "temperature": temperature,
        "timeout": _THINKING_TIMEOUT_SECONDS,
    }
    api_key = os.environ.get("QA_LLM_API_KEY")
    if api_key:
        kwargs["api_key"] = api_key
    base_url = os.environ.get("QA_LLM_BASE_URL")
    if base_url:
        kwargs["base_url"] = base_url
    logger.info(f"[LLM Factory] QA reviewers bound to separate model: {model}.")
    if enforce_disjoint:
        try:
            drafter = describe_crew_llm()
        except LLMConfigurationError:
            # No drafter to compare with, e.g. a QA-only run (evals/qa_seeding.py).
            # The crews build the drafter first, so there the error is raised.
            pass
        else:
            drafter_full = f"{drafter['provider']}/{drafter['model']}"
            assert_disjoint_family(drafter_full, model)
    return LLM(**kwargs)
