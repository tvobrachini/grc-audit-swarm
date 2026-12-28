"""Runtime tests for direct httpx ZeroFrameworkLLMGateway, _compat Crew, and PlanningCrew context chaining."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import make_racm  # type: ignore[import-not-found]

from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.crews._compat import LLM, Agent, Crew, Process, Task
from swarm.crews.planning_crew import PlanningCrew
from swarm.llm_factory import get_qa_llm
from swarm.llm_gateway import LLMResponseError, ZeroFrameworkLLMGateway
from swarm.model_routing import EffortLevel, ModelFamily, ModelSpec
from swarm.schema import QA_PushbackSchema, RiskControlMatrixSchema
from swarm.state.repository import FlowRepository


def _mock_httpx_response(payload: dict[str, Any]) -> MagicMock:
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = payload
    return resp


def _invoke(model_id: str, base_url: str | None = None) -> QA_PushbackSchema:
    return ZeroFrameworkLLMGateway().invoke_structured(
        phase=1,
        role="qa",
        spec=ModelSpec(model_id, ModelFamily.OTHER, EffortLevel.LOW),
        system_prompt="Sys",
        user_prompt="Usr",
        response_model=QA_PushbackSchema,
        base_url=base_url,
    )


class TestDirectHttpxGateway:
    def test_openai_compatible_completion_strips_prefix_and_records_usage(
        self, monkeypatch
    ):
        monkeypatch.setenv("OPENAI_API_KEY", "sk-env-openai")
        captured: dict[str, Any] = {}

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            captured["timeout"] = timeout
            return _mock_httpx_response(
                {
                    "choices": [
                        {
                            "message": {
                                "content": '```json\n{"approved": true, "rejection_reason": null}\n```'
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 35},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec("openai/gpt-4o-mini", ModelFamily.OPENAI, EffortLevel.LOW)

        out = gateway.invoke_structured(
            phase=1,
            role="qa_reviewer",
            spec=spec,
            system_prompt="Review carefully.",
            user_prompt="Check artifact.",
            response_model=QA_PushbackSchema,
            timeout=30.0,
        )

        assert out.approved is True
        assert captured["url"] == "https://api.openai.com/v1/chat/completions"
        assert captured["headers"]["Authorization"] == "Bearer sk-env-openai"
        assert captured["json"]["model"] == "gpt-4o-mini"
        assert captured["json"]["response_format"] == {"type": "json_object"}
        assert captured["timeout"] == 30.0
        assert len(gateway.receipts) == 1
        assert gateway.receipts[0].input_tokens == 120
        assert gateway.receipts[0].output_tokens == 35

    @pytest.mark.parametrize(
        ("model_id", "env_var", "expected_url", "expected_model"),
        [
            (
                "gemini/gemini-2.5-flash",
                "GEMINI_API_KEY",
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                "gemini-2.5-flash",
            ),
            (
                "openrouter/meta-llama/llama-3.1-8b-instruct",
                "OPENROUTER_API_KEY",
                "https://openrouter.ai/api/v1/chat/completions",
                "meta-llama/llama-3.1-8b-instruct",
            ),
            (
                "nvidia_nim/meta/llama-3.3-70b-instruct",
                "NVIDIA_NIM_API_KEY",
                "https://integrate.api.nvidia.com/v1/chat/completions",
                "meta/llama-3.3-70b-instruct",
            ),
            (
                "ollama/qwen2.5",
                None,
                "http://localhost:11434/v1/chat/completions",
                "qwen2.5",
            ),
        ],
    )
    def test_provider_routing_and_prefix_stripping(
        self,
        monkeypatch,
        model_id: str,
        env_var: str | None,
        expected_url: str,
        expected_model: str,
    ):
        if env_var:
            monkeypatch.setenv(env_var, f"key-for-{env_var}")
        captured: dict[str, Any] = {}

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return _mock_httpx_response(
                {
                    "choices": [{"message": {"content": '{"approved": true}'}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(model_id, ModelFamily.OTHER, EffortLevel.LOW)

        out = gateway.invoke_structured(
            phase=2,
            role="critic",
            spec=spec,
            system_prompt="Sys",
            user_prompt="Usr",
            response_model=QA_PushbackSchema,
        )

        assert out.approved is True
        assert captured["url"] == expected_url
        assert captured["json"]["model"] == expected_model
        if env_var:
            assert captured["headers"]["Authorization"] == f"Bearer key-for-{env_var}"
        else:
            assert "Authorization" not in captured["headers"]

    def test_anthropic_messages_endpoint_and_usage_extraction(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        captured: dict[str, Any] = {}

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return _mock_httpx_response(
                {
                    "content": [
                        {
                            "type": "text",
                            "text": '{"approved": false, "rejection_reason": "Missing IPE."}',
                        }
                    ],
                    "usage": {"input_tokens": 210, "output_tokens": 45},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "anthropic/claude-3-5-haiku-latest", ModelFamily.ANTHROPIC, EffortLevel.LOW
        )

        out = gateway.invoke_structured(
            phase=1,
            role="qa",
            spec=spec,
            system_prompt="System prompt",
            user_prompt="User prompt",
            response_model=QA_PushbackSchema,
        )

        assert out.approved is False
        assert out.rejection_reason == "Missing IPE."
        assert captured["url"] == "https://api.anthropic.com/v1/messages"
        assert captured["headers"]["x-api-key"] == "sk-ant-test"
        assert captured["headers"]["anthropic-version"] == "2023-06-01"
        assert captured["json"]["model"] == "claude-3-5-haiku-latest"
        assert gateway.receipts[0].input_tokens == 210
        assert gateway.receipts[0].output_tokens == 45

    def test_openrouter_sets_max_tokens_while_openai_reasoning_omits_it(
        self, monkeypatch
    ):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-test")
        captured: list[dict[str, Any]] = []

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            captured.append(json)
            return _mock_httpx_response(
                {
                    "choices": [{"message": {"content": '{"approved": true}'}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 5},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()

        or_spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )
        o3_spec = ModelSpec("openai/o3-mini", ModelFamily.OPENAI, EffortLevel.LOW)

        assert (
            gateway.invoke_structured(
                phase=1,
                role="qa",
                spec=or_spec,
                system_prompt="Sys",
                user_prompt="Usr",
                response_model=QA_PushbackSchema,
            ).approved
            is True
        )
        assert (
            gateway.invoke_structured(
                phase=1,
                role="qa",
                spec=o3_spec,
                system_prompt="Sys",
                user_prompt="Usr",
                response_model=QA_PushbackSchema,
            ).approved
            is True
        )
        assert captured[0]["max_tokens"] == 8192
        assert "max_tokens" not in captured[1]

    @pytest.mark.parametrize("status_code", [408, 429, 500, 502, 503, 504, 529])
    def test_transient_http_errors_retry_and_succeed(
        self, monkeypatch, status_code: int
    ):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        calls = 0

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(status_code, request=httpx.Request("POST", url))
            return _mock_httpx_response(
                {
                    "choices": [{"message": {"content": '{"approved": true}'}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 5},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )

        out = gateway.invoke_structured(
            phase=1,
            role="qa",
            spec=spec,
            system_prompt="Sys",
            user_prompt="Usr",
            response_model=QA_PushbackSchema,
        )

        assert out.approved is True
        assert calls == 2
        assert sleeps == [1.0]

    def test_retry_exhaustion_raises_after_three_attempts(self, monkeypatch):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        calls = 0

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            nonlocal calls
            calls += 1
            return httpx.Response(503, request=httpx.Request("POST", url))

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            gateway.invoke_structured(
                phase=1,
                role="qa",
                spec=spec,
                system_prompt="Sys",
                user_prompt="Usr",
                response_model=QA_PushbackSchema,
            )

        assert exc_info.value.response.status_code == 503
        assert calls == 3
        assert sleeps == [1.0, 2.0]

    @pytest.mark.parametrize("status_code", [400, 402])
    def test_non_retryable_client_errors_fail_fast(self, monkeypatch, status_code: int):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        calls = 0

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            nonlocal calls
            calls += 1
            return httpx.Response(status_code, request=httpx.Request("POST", url))

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            gateway.invoke_structured(
                phase=1,
                role="qa",
                spec=spec,
                system_prompt="Sys",
                user_prompt="Usr",
                response_model=QA_PushbackSchema,
            )

        assert exc_info.value.response.status_code == status_code
        assert calls == 1
        assert sleeps == []

    @pytest.mark.parametrize(
        "model_id", ["gemini/gemini-3.8-flash", "anthropic/claude-sonnet-5-6"]
    )
    def test_read_timeout_names_the_model_and_the_seconds(self, monkeypatch, model_id):
        original = httpx.ReadTimeout("The read operation timed out")
        post = MagicMock(side_effect=original)
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        with pytest.raises(LLMResponseError) as exc_info:
            _invoke(model_id)

        assert f"{model_id} sent no data for 120 seconds" in str(exc_info.value)
        assert exc_info.value.__cause__ is original
        assert post.call_count == 1

    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            ({"json": {"error": {"message": "Bad field"}}}, "Bad field"),
            ({"json": [{"error": {"message": "Bad field"}}]}, "Bad field"),
            ({"json": {"error": "Bad field"}}, "Bad field"),
            ({"json": {"detail": "Bad field"}}, '{"detail":"Bad field"}'),
            ({"text": "<html>Bad gateway</html>"}, "<html>Bad gateway</html>"),
            ({"content": b"\xff\xfe"}, "\ufffd\ufffd"),
            ({"json": []}, "[]"),
            ({}, "Bad Request"),
        ],
    )
    @pytest.mark.parametrize(
        "model_id", ["gemini/gemini-3.8-flash", "anthropic/claude-sonnet-5-6"]
    )
    def test_http_error_shows_the_provider_reason(
        self, monkeypatch, model_id: str, body: dict[str, Any], expected: str
    ):
        request = httpx.Request("POST", "https://host.example/v1")
        post = MagicMock(return_value=httpx.Response(400, request=request, **body))
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            _invoke(model_id)

        assert str(exc_info.value) == f"HTTP 400 from {model_id}: {expected}"
        assert exc_info.value.response.status_code == 400
        assert post.call_count == 1

    @pytest.mark.parametrize("as_json", [True, False])
    def test_http_error_reason_is_redacted_and_truncated(
        self, monkeypatch, as_json: bool
    ):
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        url = "https://user:pw@host.example/x"  # pragma: allowlist secret
        message = f"Bad test-key, see {url} " + "x" * 5000
        body = (
            {"json": {"error": {"message": message}}} if as_json else {"text": message}
        )
        request = httpx.Request("POST", "https://host.example/v1")
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=httpx.Response(401, request=request, **body)),
        )

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            _invoke("openai/gpt-4o-mini")

        text = str(exc_info.value)
        assert text.startswith(
            "HTTP 401 from openai/gpt-4o-mini: Bad [redacted], see [url] xxx"
        )
        assert text.endswith("...")
        assert len(text) < 600
        # The original error, whose message holds the URL, is not shown in logs.
        assert exc_info.value.__suppress_context__ is True

    @pytest.mark.parametrize(
        ("exc_cls", "expected_calls", "expected_sleeps"),
        [
            (httpx.ConnectError, 2, [1.0]),
            (httpx.ConnectTimeout, 2, [1.0]),
            (httpx.ReadTimeout, 1, []),
            (httpx.ReadError, 1, []),
            (httpx.RemoteProtocolError, 1, []),
            (httpx.UnsupportedProtocol, 1, []),
        ],
    )
    def test_transport_exception_retry_boundaries(
        self,
        monkeypatch,
        exc_cls: type[httpx.TransportError],
        expected_calls: int,
        expected_sleeps: list[float],
    ):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        calls = 0

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise exc_cls("boom")
            return _mock_httpx_response(
                {
                    "choices": [{"message": {"content": '{"approved": true}'}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 5},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )

        if expected_calls == 1:
            # A read timeout is reported as LLMResponseError; the rest pass through.
            is_timeout = exc_cls is httpx.ReadTimeout
            with pytest.raises(LLMResponseError if is_timeout else exc_cls):
                gateway.invoke_structured(
                    phase=1,
                    role="qa",
                    spec=spec,
                    system_prompt="Sys",
                    user_prompt="Usr",
                    response_model=QA_PushbackSchema,
                )
        else:
            out = gateway.invoke_structured(
                phase=1,
                role="qa",
                spec=spec,
                system_prompt="Sys",
                user_prompt="Usr",
                response_model=QA_PushbackSchema,
            )
            assert out.approved is True

        assert calls == expected_calls
        assert sleeps == expected_sleeps

    @pytest.mark.parametrize(
        ("header_val", "expected_sleep"),
        [("5", 5.0), ("90", 30.0), ("not-a-number", 1.0)],
    )
    def test_retry_after_header_is_honored_capped_and_validated(
        self, monkeypatch, header_val: str, expected_sleep: float
    ):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        calls = 0

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(
                    429,
                    headers={"Retry-After": header_val},
                    request=httpx.Request("POST", url),
                )
            return _mock_httpx_response(
                {
                    "choices": [{"message": {"content": '{"approved": true}'}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 5},
                }
            )

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)
        gateway = ZeroFrameworkLLMGateway()
        spec = ModelSpec(
            "openrouter/meta-llama/llama-3.1-8b-instruct",
            ModelFamily.OTHER,
            EffortLevel.LOW,
        )

        out = gateway.invoke_structured(
            phase=1,
            role="qa",
            spec=spec,
            system_prompt="Sys",
            user_prompt="Usr",
            response_model=QA_PushbackSchema,
        )

        assert out.approved is True
        assert calls == 2
        assert sleeps == [expected_sleep]

    @pytest.mark.parametrize(
        ("model_id", "expected"),
        [
            ("openrouter/meta-llama/llama-3.1-8b-instruct", 8192),
            ("gemini/gemini-2.5-flash", None),
            ("openai/gpt-4o-mini", None),
            ("nvidia_nim/meta/llama-3.3-70b-instruct", None),
            ("groq/llama-3.3-70b-versatile", None),
            ("ollama/qwen2.5", None),
        ],
    )
    def test_max_tokens_is_sent_only_to_openrouter(
        self, monkeypatch, model_id: str, expected: int | None
    ):
        post = MagicMock(
            return_value=_mock_httpx_response(
                {"choices": [{"message": {"content": '{"approved": true}'}}]}
            )
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        assert _invoke(model_id).approved is True
        assert post.call_args.kwargs["json"].get("max_tokens") == expected

    @pytest.mark.parametrize("status_code", [503, 529])
    def test_anthropic_path_retries(self, monkeypatch, status_code: int):
        sleeps: list[float] = []
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", sleeps.append)
        request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
        post = MagicMock(
            side_effect=[
                httpx.Response(status_code, request=request),
                _mock_httpx_response(
                    {
                        "content": [{"type": "text", "text": '{"approved": true}'}],
                        "stop_reason": "end_turn",
                    }
                ),
            ]
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        assert _invoke("anthropic/claude-3-5-haiku-latest").approved is True
        assert post.call_count == 2
        assert sleeps == [1.0]

    # The replies hold complete JSON, so only the stop reason can fail the call.
    @pytest.mark.parametrize(
        ("model_id", "body", "expected_limit"),
        [
            (
                "openrouter/meta-llama/llama-3.1-8b-instruct",
                {
                    "choices": [
                        {
                            "message": {"content": '{"approved": true}'},
                            "finish_reason": "length",
                        }
                    ]
                },
                "max_tokens limit of 8192",
            ),
            (
                "gemini/gemini-2.5-flash",
                {
                    "choices": [
                        {
                            "message": {"content": '{"approved": true}'},
                            "finish_reason": "length",
                        }
                    ]
                },
                "no max_tokens was sent",
            ),
            (
                "anthropic/claude-3-5-haiku-latest",
                {
                    "content": [{"type": "text", "text": '{"approved": true}'}],
                    "stop_reason": "max_tokens",
                },
                "max_tokens limit of 20000",
            ),
            (
                "anthropic/claude-3-5-haiku-latest",
                {
                    "content": [{"type": "text", "text": '{"approved": true}'}],
                    "stop_reason": "model_context_window_exceeded",
                },
                "at the model's context window.",
            ),
        ],
    )
    def test_cut_off_reply_raises_naming_model_and_limit(
        self, monkeypatch, model_id: str, body: dict[str, Any], expected_limit: str
    ):
        post = MagicMock(return_value=_mock_httpx_response(body))
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        with pytest.raises(LLMResponseError, match="was cut off") as exc_info:
            _invoke(model_id)

        assert model_id in str(exc_info.value)
        assert expected_limit in str(exc_info.value)
        assert post.call_count == 1

    def test_anthropic_cut_off_while_thinking_is_reported_as_cut_off(self, monkeypatch):
        body = {
            "content": [{"type": "thinking", "thinking": "", "signature": "s"}],
            "stop_reason": "max_tokens",
        }
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError, match="max_tokens limit of 20000"):
            _invoke("anthropic/claude-sonnet-5-6")

    @pytest.mark.parametrize(
        "content", [[], [{"type": "text", "text": '{"approved": true}'}]]
    )
    def test_anthropic_refusal_is_a_response_error(self, monkeypatch, content):
        body = {"content": content, "stop_reason": "refusal"}
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError, match="claude-sonnet-5-6 refused"):
            _invoke("anthropic/claude-sonnet-5-6")

    @pytest.mark.parametrize(
        ("model_id", "sent"),
        [
            ("anthropic/claude-sonnet-5-6", False),
            ("anthropic/claude-haiku-5-5", False),
            ("openrouter/anthropic/claude-sonnet-5-6", False),
            ("openai/gpt-6.1-sol", False),
            ("openai/gpt-5-mini", False),
            ("openai/o3-mini", False),
            ("gpt-6.1-sol", False),
            ("openrouter/openai/gpt-6.1-sol", False),
            ("openrouter/openai/o4-mini", False),
            ("gemini/gemini-3.8-flash", True),
            ("openai/gpt-4o-mini", True),
            ("openai/gpt-4.1", True),
            ("openrouter/openai/gpt-4o", True),
            ("openrouter/meta-llama/llama-3.1-8b-instruct", True),
            ("groq/openai/gpt-oss-120b", True),
            ("ollama/qwen2.5", True),
        ],
    )
    def test_temperature_is_sent_only_to_models_that_take_one(
        self, monkeypatch, model_id: str, sent: bool
    ):
        reply = '{"approved": true}'
        post = MagicMock(
            return_value=_mock_httpx_response(
                {
                    "choices": [{"message": {"content": reply}}],
                    "content": [{"type": "text", "text": reply}],
                }
            )
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
        gateway = ZeroFrameworkLLMGateway()

        gateway.invoke_structured(
            phase=1,
            role="qa",
            spec=ModelSpec(model_id, ModelFamily.OTHER, temperature=0.3),
            system_prompt="Sys",
            user_prompt="Usr",
            response_model=QA_PushbackSchema,
        )

        expected = 0.3 if sent else None
        payload = post.call_args.kwargs["json"]
        assert ("temperature" in payload) is sent
        assert payload.get("temperature") == expected
        assert gateway.receipts[0].temperature == expected

    def test_cut_off_reply_ends_the_phase_as_an_error(self, monkeypatch):
        for var in ("OLLAMA_MODEL", "NVIDIA_API_KEY", "OPENROUTER_MODEL", "DEMO_MODE"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        body = {
            "choices": [
                {
                    "message": {"content": '{"content": "Scope'},
                    "finish_reason": "length",
                }
            ]
        }
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )
        flow = AuditFlow()

        flow.generate_planning()

        assert flow.state.status == "ERROR_PHASE_1"
        assert flow.state.racm_plan is None
        assert "was cut off" in (flow.state.qa_rejection_reason or "")

    @pytest.mark.parametrize(
        ("model_id", "env_var"),
        [
            ("openrouter/meta-llama/llama-3.1-8b-instruct", "OPENROUTER_API_KEY"),
            ("anthropic/claude-3-5-haiku-latest", "ANTHROPIC_API_KEY"),
        ],
    )
    @pytest.mark.parametrize("as_object", [True, False])
    def test_error_body_with_http_200_raises_provider_message(
        self, monkeypatch, model_id: str, env_var: str, as_object: bool
    ):
        monkeypatch.setenv(env_var, "test-key")
        message = "No capacity for test-key, see https://user:pw@host.example/x?q=1"  # pragma: allowlist secret
        body = {"error": {"code": 502, "message": message} if as_object else message}
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError) as exc_info:
            _invoke(model_id)

        assert str(exc_info.value) == (
            f"Provider returned an error for {model_id}: "
            "No capacity for [redacted], see [url]"
        )

    # Each body also holds a reply that would validate as an approval.
    @pytest.mark.parametrize(
        ("model_id", "top_level", "choice", "expected"),
        [
            ("openai/gpt-4o-mini", {"error": {"message": "Boom"}}, {}, "Boom"),
            (
                "openai/gpt-4o-mini",
                {},
                {"finish_reason": "error", "error": {"message": "Boom"}},
                "Boom",
            ),
            ("openai/gpt-4o-mini", {}, {"error": {"message": "Boom"}}, "Boom"),
            (
                "openai/gpt-4o-mini",
                {},
                {"finish_reason": "error"},
                "no details given",
            ),
            (
                "anthropic/claude-3-5-haiku-latest",
                {"error": {"message": "Boom"}},
                {},
                "Boom",
            ),
        ],
    )
    def test_error_beside_a_valid_reply_is_not_accepted(
        self,
        monkeypatch,
        model_id: str,
        top_level: dict[str, Any],
        choice: dict[str, Any],
        expected: str,
    ):
        reply = '{"approved": true}'
        body = {
            "choices": [{"message": {"content": reply}, **choice}],
            "content": [{"type": "text", "text": reply}],
            **top_level,
        }
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError, match=expected):
            _invoke(model_id)

    @pytest.mark.parametrize(
        "model_id", ["openai/gpt-4o-mini", "anthropic/claude-3-5-haiku-latest"]
    )
    def test_null_error_is_not_an_error(self, monkeypatch, model_id: str):
        reply = '{"approved": true}'
        body = {
            "error": None,
            "choices": [{"message": {"content": reply}, "error": None}],
            "content": [{"type": "text", "text": reply}],
        }
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        assert _invoke(model_id).approved is True

    def test_long_provider_message_is_redacted_then_truncated(self, monkeypatch):
        fake_key = "k" * 19
        monkeypatch.setenv("OPENAI_API_KEY", fake_key)
        # The key straddles the 500-character bound.
        message = "x" * 490 + fake_key + "x" * 40_000
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(
                return_value=_mock_httpx_response({"error": {"message": message}})
            ),
        )

        started = time.process_time()
        with pytest.raises(LLMResponseError) as exc_info:
            _invoke("openai/gpt-4o-mini")

        assert time.process_time() - started < 2.0
        assert "kk" not in str(exc_info.value)
        assert str(exc_info.value).endswith("...")
        assert len(str(exc_info.value)) < 600

    @pytest.mark.parametrize("failure", ["status", "connect"])
    def test_retry_log_names_only_the_host(self, monkeypatch, caplog, failure: str):
        monkeypatch.setattr("swarm.llm_gateway.time.sleep", lambda _: None)
        base_url = "https://user:pw@proxy.example/v1/chat/completions?token=abc"  # pragma: allowlist secret
        first = (
            httpx.Response(503, request=httpx.Request("POST", base_url))
            if failure == "status"
            else httpx.ConnectError("boom")
        )
        ok = _mock_httpx_response(
            {"choices": [{"message": {"content": '{"approved": true}'}}]}
        )
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post", MagicMock(side_effect=[first, ok])
        )

        _invoke("openai/gpt-4o-mini", base_url=base_url)

        assert "from proxy.example (attempt 1/3)" in caplog.text
        for leaked in ("user", "pw", "/v1", "token", "abc"):
            assert leaked not in caplog.text


class TestCompatCredentialForwardingAndTokenUsage:
    def test_crew_kickoff_forwards_llm_credentials_and_aggregates_token_usage(
        self, monkeypatch
    ):
        calls: list[dict[str, Any]] = []
        responses = [
            _mock_httpx_response(
                {
                    "choices": [
                        {"message": {"content": json.dumps({"content": "Memo body"})}}
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 40},
                }
            ),
            _mock_httpx_response(
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"approved": True, "rejection_reason": None}
                                )
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 250, "completion_tokens": 60},
                }
            ),
        ]

        def fake_post(
            url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float
        ):
            calls.append(
                {"url": url, "headers": headers, "json": json, "timeout": timeout}
            )
            return responses[len(calls) - 1]

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", fake_post)

        llm = LLM(
            model="nvidia_nim/meta/llama-3.3-70b-instruct",
            temperature=0.05,
            api_key="explicit-nim-key",  # pragma: allowlist secret
            base_url="https://custom-nim.example/v1",
            timeout=45.0,
        )
        agent = Agent(role="Auditor", goal="Test", backstory="Experienced", llm=llm)
        t1 = Task(
            description="Draft memo", expected_output="Text", name="memo", agent=agent
        )
        t2 = Task(
            description="Review memo",
            expected_output="Verdict",
            name="review",
            agent=agent,
            output_pydantic=QA_PushbackSchema,
        )

        crew = Crew(agents=[agent], tasks=[t1, t2], process=Process.sequential)
        out = crew.kickoff()

        assert len(calls) == 2
        for call in calls:
            assert call["url"] == "https://custom-nim.example/v1/chat/completions"
            assert call["headers"]["Authorization"] == "Bearer explicit-nim-key"
            assert call["json"]["model"] == "meta/llama-3.3-70b-instruct"
            assert call["timeout"] == 45.0

        assert out.token_usage == {
            "prompt_tokens": 350,
            "completion_tokens": 100,
            "total_tokens": 450,
        }
        # Also verify eval harness compatibility (.model_dump())
        assert getattr(out.token_usage, "model_dump")() == {
            "prompt_tokens": 350,
            "completion_tokens": 100,
            "total_tokens": 450,
        }


_FAKE_KEY = "fake-key/for-tests+only"  # pragma: allowlist secret


def _assert_no_key_part(text: str, key: str = _FAKE_KEY) -> None:
    for start in range(len(key) - 7):
        assert key[start : start + 8] not in text


@pytest.fixture
def local_provider(monkeypatch):
    """A real HTTP server that answers 400, so httpx itself handles the headers."""
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers["Authorization"])
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for var in ("OLLAMA_MODEL", "DEMO_MODE", "QA_LLM_MODEL", "NVIDIA_NIM_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("NVIDIA_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
    yield seen
    server.shutdown()
    server.server_close()


class TestApiKeyNeverLeaks:
    @pytest.mark.parametrize(
        ("key", "sent", "expected"),
        [
            (f"{_FAKE_KEY}\n", True, "HTTP 400 from"),
            (f" {_FAKE_KEY}\r\n", True, "HTTP 400 from"),
            (f"{_FAKE_KEY}\n{_FAKE_KEY}", False, "characters that are not allowed"),
            (f"{_FAKE_KEY}\x01x", False, "characters that are not allowed"),
            (f"{_FAKE_KEY}\u00e9", False, "characters that are not allowed"),
            (f"{_FAKE_KEY}\u200b", False, "characters that are not allowed"),
        ],
    )
    def test_malformed_key_is_not_in_saved_state_or_logs(
        self, monkeypatch, tmp_path, caplog, local_provider, key, sent, expected
    ):
        monkeypatch.setenv("NVIDIA_API_KEY", key)
        sessions = tmp_path / "audit_sessions.json"
        monkeypatch.setattr(session_manager, "SESSIONS_PATH", str(sessions))
        caplog.set_level("DEBUG")
        flow = AuditFlow()

        flow.generate_planning()
        session_manager.save_session("s1", "Test", "scope", status=flow.state.status)
        assert FlowRepository().save("s1", flow) is True

        saved = sessions.read_text()
        assert flow.state.status == "ERROR_PHASE_1"
        assert expected in (flow.state.qa_rejection_reason or "")
        assert expected in saved
        assert "nvidia_nim/meta/llama-3.3-70b-instruct" in saved
        assert "crew failed" in caplog.text  # the traceback was captured
        _assert_no_key_part(saved)
        _assert_no_key_part(caplog.text)
        assert local_provider == ([f"Bearer {_FAKE_KEY}"] if sent else [])

    @pytest.mark.parametrize("bad", ["\n", "\u00e9"])
    def test_refused_key_is_in_no_chained_exception(self, monkeypatch, bad: str):
        monkeypatch.setenv("ANTHROPIC_API_KEY", f"{_FAKE_KEY}{bad}x")
        with pytest.raises(LLMResponseError) as exc_info:
            # Nothing listens here: the key must be refused before any connection.
            _invoke("anthropic/claude-sonnet-5-6", base_url="http://127.0.0.1:9")
        assert str(exc_info.value) == (
            "The API key for anthropic/claude-sonnet-5-6 contains characters that "
            "are not allowed in an HTTP header."
        )
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize("explicit", [True, False])
    def test_key_is_stripped_for_argument_and_environment(self, monkeypatch, explicit):
        key = f"\t{_FAKE_KEY} \n"
        monkeypatch.setenv("ANTHROPIC_API_KEY", "other" if explicit else key)
        post = MagicMock(
            return_value=_mock_httpx_response(
                {"content": [{"type": "text", "text": '{"approved": true}'}]}
            )
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)

        ZeroFrameworkLLMGateway().invoke_structured(
            phase=1,
            role="qa",
            spec=ModelSpec("anthropic/claude-sonnet-5-6", ModelFamily.ANTHROPIC),
            system_prompt="Sys",
            user_prompt="Usr",
            response_model=QA_PushbackSchema,
            api_key=key if explicit else None,
        )

        assert post.call_args.kwargs["headers"]["x-api-key"] == _FAKE_KEY

    @pytest.mark.parametrize(
        "echoed",
        [
            _FAKE_KEY,
            _FAKE_KEY[:8],
            _FAKE_KEY[:15],
            _FAKE_KEY.replace("/", "\\/"),
            _FAKE_KEY.replace("/", "\\/")[:15],
            "fake-key%2Ffor-tests%2Bonly",
            "fake-key%2ffor-tests%2bonly",
            "fake-key%2Ffor-te",
            _FAKE_KEY[-8:],
            _FAKE_KEY[5:16],
            "fake-key/for-tests%2Bonly",
        ],
    )
    def test_echoed_key_is_redacted_in_every_form(self, monkeypatch, echoed: str):
        monkeypatch.setenv("OPENAI_API_KEY", _FAKE_KEY)
        request = httpx.Request("POST", "https://host.example/v1")
        response = httpx.Response(401, request=request, text=f"Bad key <{echoed}>.")
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post", MagicMock(return_value=response)
        )

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            _invoke("openai/gpt-4o-mini")

        assert str(exc_info.value) == (
            "HTTP 401 from openai/gpt-4o-mini: Bad key <[redacted]>."
        )

    def test_masked_key_keeps_only_the_mask(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", _FAKE_KEY)
        body = {"error": {"message": f"Bad key {_FAKE_KEY[:9]}***{_FAKE_KEY[-9:]}."}}
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(
            LLMResponseError, match=r"Bad key \[redacted\]\*\*\*\[redacted\]\.$"
        ):
            _invoke("openai/gpt-4o-mini")

    def test_partial_key_is_redacted_before_truncation(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", _FAKE_KEY)
        # The partial key straddles the 500-character bound.
        body = {"error": {"message": "x" * 488 + " " + _FAKE_KEY[:15] + "." * 50}}
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError) as exc_info:
            _invoke("openai/gpt-4o-mini")

        assert "fake" not in str(exc_info.value)

    def test_text_that_shares_less_than_eight_characters_is_kept(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", _FAKE_KEY)
        body = {"error": {"message": "Unknown field fake-ke"}}
        monkeypatch.setattr(
            "swarm.llm_gateway.httpx.post",
            MagicMock(return_value=_mock_httpx_response(body)),
        )

        with pytest.raises(LLMResponseError, match="Unknown field fake-ke$"):
            _invoke("openai/gpt-4o-mini")


_URL_SECRET = "s3cret-path+token"  # pragma: allowlist secret


class TestBaseUrlNeverLeaks:
    """A base URL may carry a secret, as a local bridge's path does."""

    @pytest.mark.parametrize("status", [200, 404])
    @pytest.mark.parametrize("provider", ["openai", "anthropic"])
    @pytest.mark.parametrize(
        ("base_path", "message", "expected"),
        [
            (
                f"/{_URL_SECRET}/v1",
                f"No route for /{_URL_SECRET}/v1/chat",
                "No route for /[redacted]/v1/chat",
            ),
            (
                f"/{_URL_SECRET}",
                "Unknown bridge token s3cret-path%2Btoken",
                "Unknown bridge token [redacted]",
            ),
            ("/ab12/v1", "No /ab12/v1 for lab12", "No [redacted]/v1 for lab12"),
            (
                "/v1",
                "/v1/chat/completions: no openai model v1 for messages",
                "/v1/chat/completions: no openai model v1 for messages",
            ),
        ],
    )
    def test_base_url_path_is_not_in_errors(
        self, monkeypatch, status, provider, base_path, message, expected
    ):
        def post(url: str, **_: Any) -> httpx.Response:
            body = {"error": {"message": message}}
            return httpx.Response(status, json=body, request=httpx.Request("POST", url))

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
        with pytest.raises((httpx.HTTPStatusError, LLMResponseError)) as exc_info:
            _invoke(f"{provider}/m", base_url=f"http://127.0.0.1:9{base_path}")
        assert str(exc_info.value).endswith(f"{provider}/m: {expected}")

    def test_an_unreadable_base_url_is_not_quoted(self):
        with pytest.raises(LLMResponseError) as exc_info:
            _invoke("ollama/m", base_url=f"http://127.0.0.1:{_URL_SECRET}/v1")
        assert str(exc_info.value) == "The base URL for ollama/m is not a valid URL."
        assert exc_info.value.__suppress_context__ is True

    @pytest.mark.parametrize("failure", ["status", "connect"])
    def test_ctrl_c_during_the_retry_wait_does_not_print_the_url(
        self, monkeypatch, failure: str
    ):
        base_url = f"http://127.0.0.1:9/{_URL_SECRET}/v1"

        def post(url: str, **_: Any) -> httpx.Response:
            request = httpx.Request("POST", url)
            if failure == "connect":
                raise httpx.ConnectError(f"no route to {url}", request=request)
            return httpx.Response(503, request=request)

        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
        monkeypatch.setattr(
            "swarm.llm_gateway.time.sleep", MagicMock(side_effect=KeyboardInterrupt)
        )
        with pytest.raises(KeyboardInterrupt) as exc_info:
            _invoke("ollama/m", base_url=base_url)
        printed = "".join(traceback.format_exception(exc_info.value))
        assert "KeyboardInterrupt" in printed
        assert _URL_SECRET not in printed
        assert exc_info.value.__context__ is None

    def test_request_log_does_not_hold_the_url(
        self, monkeypatch, caplog, local_provider
    ):
        caplog.set_level("DEBUG")
        base_url = os.environ["NVIDIA_BASE_URL"].replace("/v1", f"/{_URL_SECRET}/v1")
        with pytest.raises(httpx.HTTPStatusError):
            _invoke("ollama/m", base_url=base_url)
        assert len(local_provider) == 1  # the request was sent
        assert _URL_SECRET not in caplog.text


class TestAgentWithoutAnLlm:
    def test_falls_back_to_the_current_gemini_default(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-test-key")
        post = MagicMock(
            return_value=_mock_httpx_response(
                {"choices": [{"message": {"content": '{"content": "Memo"}'}}]}
            )
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
        agent = Agent(role="Auditor", goal="Test", backstory="None")
        task = Task(description="Memo", expected_output="Text", agent=agent)

        Crew(agents=[agent], tasks=[task]).kickoff()

        assert post.call_args.kwargs["json"]["model"] == "gemini-3.8-flash"


class TestGeminiDraftingWithClaudeReview:
    def test_qa_request_is_one_the_anthropic_api_accepts(self, monkeypatch):
        for var in ("OLLAMA_MODEL", "NVIDIA_API_KEY", "OPENROUTER_API_KEY"):
            monkeypatch.delenv(var, raising=False)
        for var in ("ANTHROPIC_API_KEY", "QA_LLM_BASE_URL"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("GEMINI_API_KEY", "gemini-test-key")
        monkeypatch.setenv("GEMINI_MODEL", "gemini-3.8-flash")
        monkeypatch.setenv("QA_LLM_MODEL", "anthropic/claude-sonnet-5-6")
        monkeypatch.setenv("QA_LLM_API_KEY", "qa-test-key")
        monkeypatch.setenv("ENFORCE_DISJOINT_QA_FAMILY", "1")
        post = MagicMock(
            return_value=_mock_httpx_response(
                {
                    "content": [
                        {"type": "thinking", "thinking": "", "signature": "s"},
                        {"type": "text", "text": '{"approved": true}'},
                    ],
                    "stop_reason": "end_turn",
                }
            )
        )
        monkeypatch.setattr("swarm.llm_gateway.httpx.post", post)
        agent = Agent(role="QA", goal="Review", backstory="None", llm=get_qa_llm())
        task = Task(
            description="Review",
            expected_output="Verdict",
            name="review",
            agent=agent,
            output_pydantic=QA_PushbackSchema,
        )

        out = Crew(agents=[agent], tasks=[task]).kickoff()

        assert isinstance(out.pydantic, QA_PushbackSchema)
        assert out.pydantic.approved is True
        assert post.call_args.args == ("https://api.anthropic.com/v1/messages",)
        sent = post.call_args.kwargs
        assert sent["headers"]["x-api-key"] == "qa-test-key"
        assert sent["timeout"] == 600.0
        assert set(sent["json"]) == {"model", "max_tokens", "system", "messages"}
        assert sent["json"]["model"] == "claude-sonnet-5-6"
        assert sent["json"]["max_tokens"] == 20000


class TestTaskContextChainingAndPlanningCrew:
    def test_context_none_chains_previous_task_while_empty_list_omits_context(self):
        seen_prompts: dict[str, str] = {}

        def fake_completion(*, spec, system_prompt, user_prompt, response_model):
            if user_prompt.startswith("STEP_1"):
                seen_prompts["t1"] = user_prompt
                return {"content": "OUTPUT_FROM_STEP_1"}
            if user_prompt.startswith("STEP_2"):
                seen_prompts["t2"] = user_prompt
                return {"content": "OUTPUT_FROM_STEP_2"}
            seen_prompts["t3"] = user_prompt
            return {"content": "OUTPUT_FROM_STEP_3"}

        llm = LLM(model="openai/gpt-4o-mini")
        agent = Agent(role="Worker", goal="Work", backstory="None", llm=llm)
        t1 = Task(description="STEP_1", expected_output="1", name="t1", agent=agent)
        t2 = Task(
            description="STEP_2",
            expected_output="2",
            name="t2",
            agent=agent,
            context=None,
        )
        t3 = Task(
            description="STEP_3",
            expected_output="3",
            name="t3",
            agent=agent,
            context=[],
        )

        assert t1.context is None
        assert t2.context is None
        assert t3.context == []

        crew = Crew(
            agents=[agent],
            tasks=[t1, t2, t3],
            gateway=ZeroFrameworkLLMGateway(completion_fn=fake_completion),
        )
        crew.kickoff()

        assert "=== Context from" not in seen_prompts["t1"]
        assert "=== Context from t1 ===" in seen_prompts["t2"]
        assert "OUTPUT_FROM_STEP_1" in seen_prompts["t2"]
        assert "=== Context from" not in seen_prompts["t3"]
        assert "OUTPUT_FROM_STEP_2" not in seen_prompts["t3"]

    def test_planning_crew_chains_context_and_crosswalk_into_weighting(
        self, monkeypatch
    ):
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.delenv("OLLAMA_MODEL", raising=False)
        monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)

        crew = PlanningCrew("test-session").crew()
        by_name = {t.name: t for t in crew.tasks}

        assert by_name["crosswalk_task"].context == [by_name["context_task"]]
        assert by_name["weighting_task"].context == [
            by_name["context_task"],
            by_name["crosswalk_task"],
        ]

        prompts_by_role: dict[str, str] = {}

        def fake_completion(*, spec, system_prompt, user_prompt, response_model):
            if response_model is RiskControlMatrixSchema:
                prompts_by_role["racm"] = user_prompt
                return make_racm()
            if response_model is QA_PushbackSchema:
                prompts_by_role["qa"] = user_prompt
                return QA_PushbackSchema(approved=True)
            if "context_task" not in prompts_by_role:
                prompts_by_role["context_task"] = user_prompt
                return {"content": "SCOPE_MEMO_PAYLOAD"}
            if "crosswalk_task" not in prompts_by_role:
                prompts_by_role["crosswalk_task"] = user_prompt
                return {"content": "CROSSWALK_TABLE_PAYLOAD"}
            prompts_by_role["weighting_task"] = user_prompt
            return {"content": "RANKED_RISKS_PAYLOAD"}

        crew.gateway = ZeroFrameworkLLMGateway(completion_fn=fake_completion)
        crew.kickoff(
            inputs={
                "theme": "AWS IAM",
                "business_context": "Fintech",
                "audit_period": "FY2025",
                "frameworks": "CIS AWS",
                "evidence_tools": "- Tool: reads",
                "qa_feedback": "",
            }
        )

        assert "SCOPE_MEMO_PAYLOAD" in prompts_by_role["crosswalk_task"]
        assert "SCOPE_MEMO_PAYLOAD" in prompts_by_role["weighting_task"]
        assert "CROSSWALK_TABLE_PAYLOAD" in prompts_by_role["weighting_task"]
        assert "RANKED_RISKS_PAYLOAD" in prompts_by_role["racm"]
