"""
Tests for LLM factory priority order.
Ensures Gemini > OpenAI > Groq selection when multiple keys are set.
"""

import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm.model_routing import SameFamilyBiasError


@pytest.fixture(autouse=True)
def clear_api_keys(monkeypatch):
    for key in (
        "OLLAMA_MODEL",
        "NVIDIA_API_KEY",
        "NVIDIA_NIM_API_KEY",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "GROQ_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)


def _call_factory(monkeypatch_env: dict, temperature: float = 0.1):
    """Set env vars and call get_crew_llm; return the model string passed to LLM."""
    import swarm.llm_factory as factory

    captured = {}

    class FakeLLM:
        def __init__(self, model, temperature, **kwargs):
            captured["model"] = model
            captured["temperature"] = temperature
            captured.update(kwargs)

    with patch.object(factory, "LLM", FakeLLM):
        factory.get_crew_llm(temperature=temperature)

    return captured


class TestLlmFactoryPriority:
    def test_nvidia_preferred_over_all(self, monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-key")
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        result = _call_factory({})
        assert "llama-3.3-70b-instruct" in result["model"]

    def test_gemini_preferred_over_openai_and_groq(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        monkeypatch.setenv("GROQ_API_KEY", "groq-key")
        result = _call_factory({})
        assert result["model"].startswith("gemini/")

    def test_gemini_model_is_overridable(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")
        result = _call_factory({})
        assert result["model"] == "gemini/gemini-test-model"

    def test_gemini_default_is_not_retired_model(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.delenv("GEMINI_MODEL", raising=False)
        result = _call_factory({})
        assert "gemini-2.0-flash" not in result["model"]

    def test_gemini_default_is_current_and_matches_the_record(self, monkeypatch):
        import swarm.llm_factory as factory

        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.delenv("GEMINI_MODEL", raising=False)
        assert _call_factory({})["model"] == "gemini/gemini-3.8-flash"
        assert factory.describe_crew_llm()["model"] == "gemini-3.8-flash"

    def test_gemini_drafter_gets_the_long_timeout(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        assert _call_factory({})["timeout"] == 600

    def test_other_drafters_keep_their_timeout(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        assert "timeout" not in _call_factory({})
        monkeypatch.setenv("OPENROUTER_API_KEY", "openrouter-key")
        assert _call_factory({})["timeout"] == 120

    def test_openai_preferred_over_groq_when_no_gemini(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        monkeypatch.setenv("GROQ_API_KEY", "groq-key")
        result = _call_factory({})
        assert result["model"].startswith("openai/")

    def test_groq_used_as_last_resort(self, monkeypatch):
        monkeypatch.setenv("GROQ_API_KEY", "groq-key")
        result = _call_factory({})
        assert result["model"].startswith("groq/")

    def test_no_keys_raises_configuration_error(self):
        import swarm.llm_factory as factory

        with pytest.raises(factory.LLMConfigurationError, match="No LLM provider"):
            _call_factory({})

    def test_nvidia_does_not_mutate_process_env(self, monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-key")
        result = _call_factory({})
        # The key goes to the LLM object, never into other providers' env vars.
        assert result["api_key"] == "nvapi-key"  # pragma: allowlist secret
        assert result["base_url"].startswith("https://")
        assert "OPENAI_API_KEY" not in os.environ
        assert "NVIDIA_NIM_API_KEY" not in os.environ

    def test_nvidia_does_not_clobber_existing_openai_key(self, monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-key")
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        _call_factory({})
        assert os.environ["OPENAI_API_KEY"] == "openai-key"  # pragma: allowlist secret

    def test_ollama_preferred_over_all(self, monkeypatch):
        monkeypatch.setenv("OLLAMA_MODEL", "llama3")
        monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-key")
        result = _call_factory({})
        assert result["model"] == "ollama/llama3"

    def test_temperature_passed_through(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        result = _call_factory({}, temperature=0.0)
        assert result["temperature"] == 0.0

    def test_gemini_not_selected_without_key(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
        result = _call_factory({})
        assert not result["model"].startswith("gemini/")


class TestQaLlm:
    @pytest.fixture(autouse=True)
    def _clear_qa(self, monkeypatch):
        for key in (
            "QA_LLM_MODEL",
            "QA_LLM_API_KEY",
            "QA_LLM_BASE_URL",
            "ENFORCE_DISJOINT_QA_FAMILY",
        ):
            monkeypatch.delenv(key, raising=False)

    def _call(self):
        import swarm.llm_factory as factory

        captured = {}

        class FakeLLM:
            def __init__(self, model, temperature, **kwargs):
                captured.update(model=model, temperature=temperature, **kwargs)

        with patch.object(factory, "LLM", FakeLLM):
            factory.get_qa_llm()
        return captured

    def test_default_is_the_preparer_model_at_temperature_zero(self, monkeypatch):
        import swarm.llm_factory as factory

        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        assert factory.qa_llm_configured() is False
        result = self._call()
        assert result["model"].startswith("gemini/")
        assert result["temperature"] == 0.0

    def test_separate_qa_model(self, monkeypatch):
        import swarm.llm_factory as factory

        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.setenv("QA_LLM_MODEL", "openai/gpt-4o-mini")
        monkeypatch.setenv("QA_LLM_API_KEY", "qa-key")
        monkeypatch.setenv("QA_LLM_BASE_URL", "https://qa.example")
        assert factory.qa_llm_configured() is True
        result = self._call()
        assert result["model"] == "openai/gpt-4o-mini"
        assert result["api_key"] == "qa-key"  # pragma: allowlist secret
        assert result["base_url"] == "https://qa.example"
        assert "OPENAI_API_KEY" not in os.environ

    def test_qa_model_needs_no_preparer_provider(self, monkeypatch):
        # QA_LLM_MODEL alone is enough for the QA client itself; optional
        # key / base URL are not passed when unset.
        monkeypatch.setenv("QA_LLM_MODEL", "ollama/qwen2.5")
        result = self._call()
        assert result["model"] == "ollama/qwen2.5"
        assert "api_key" not in result
        assert "base_url" not in result

    def test_enforced_family_refuses_the_drafters_own_model(self, monkeypatch):
        import swarm.llm_factory as factory

        monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
        monkeypatch.setenv("ENFORCE_DISJOINT_QA_FAMILY", "1")
        with pytest.raises(factory.LLMConfigurationError, match="QA_LLM_MODEL"):
            self._call()

        monkeypatch.setenv("QA_LLM_MODEL", "gemini/gemini-2.5-pro")
        with pytest.raises(SameFamilyBiasError):
            self._call()

        monkeypatch.setenv("QA_LLM_MODEL", "openai/gpt-4o-mini")
        assert self._call()["model"] == "openai/gpt-4o-mini"

    @pytest.mark.parametrize("model", ["claude-sonnet-5-6", "mistral/large", "openai/"])
    def test_model_without_a_known_provider_is_refused(self, monkeypatch, model):
        # The gateway takes such a model for OpenAI's and would send it the key.
        import swarm.llm_factory as factory

        monkeypatch.setenv("QA_LLM_MODEL", model)
        with pytest.raises(factory.LLMConfigurationError, match="provider/model"):
            self._call()


def test_every_crew_builds_its_qa_reviewer_with_get_qa_llm():
    """QA independence only works if the crews ask for the QA model."""
    import inspect

    from swarm.crews import fieldwork_crew, planning_crew, reporting_crew

    for module in (planning_crew, fieldwork_crew, reporting_crew):
        source = inspect.getsource(module)
        assert "qa_llm = get_qa_llm(" in source, module.__name__
