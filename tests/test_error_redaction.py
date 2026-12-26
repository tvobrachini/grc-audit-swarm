"""Tests for shared error and log redaction across evidence, audit_flow, and sessions."""

import logging
import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (
    crew_result,
    make_flow,
    make_racm,
    make_verified_papers,
    run_phase,
)

from swarm.schema import QA_PushbackSchema

# Build synthetic secret-shaped fixtures without contiguous literals that trip
# secret scanners.
_AKIA = "AKIA" + "IOSFODNN7EXAMPLE"
_ASIA = "ASIA" + "QWER1234TYUI5678"
_SECRET_VAL = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLE"  # pragma: allowlist secret
_TOKEN_VAL = "IQoJb3JpZ2luX2VjE" + "Ba890123456789=="
_SK_KEY = "sk-" + "proj1234567890abcdef"
_GSK_KEY = "gsk_" + "1234567890abcdef1234"  # pragma: allowlist secret
_NVAPI_KEY = "nvapi-" + "1234567890abcdef1234"  # pragma: allowlist secret
_AIZA_KEY = "AIza" + "SyD1234567890abcdef123456"
_BEARER_TOK = "eyJhbGciOiJIUzI1NiJ9." + "payload.signature"


class TestRedactErrorText:
    def test_aws_account_ids_standalone_and_in_arns(self):
        from swarm.evidence import redact_error_text

        text = (
            "Caller arn:aws:iam::123456789012:user/alice failed in account "
            "987654321098 (alt 1234-5678-9012)"
        )
        out = redact_error_text(text)
        assert "123456789012" not in out
        assert "987654321098" not in out
        assert "1234-5678-9012" not in out
        assert "arn:aws:iam::[REDACTED]:user/alice" in out
        assert out.count("[REDACTED]") == 3

    @pytest.mark.parametrize("key", [_AKIA, _ASIA])
    def test_aws_access_key_ids_redacted(self, key):
        from swarm.evidence import redact_error_text

        out = redact_error_text(f"InvalidClientTokenId for {key} in request")
        assert key not in out
        assert "[REDACTED]" in out

    @pytest.mark.parametrize(
        "raw,expected_key",
        [
            (f"aws_secret_access_key={_SECRET_VAL}", "aws_secret_access_key="),
            (f"SecretAccessKey={_SECRET_VAL}", "SecretAccessKey="),
            (f"aws_session_token={_TOKEN_VAL}", "aws_session_token="),
            (f"SessionToken={_TOKEN_VAL}", "SessionToken="),
            (
                f'{{"aws_secret_access_key": "{_SECRET_VAL}"}}',
                '"aws_secret_access_key": "[REDACTED]"',
            ),
            (
                f'{{"SecretAccessKey": "{_SECRET_VAL}"}}',
                '"SecretAccessKey": "[REDACTED]"',
            ),
            (
                f'{{"aws_session_token": "{_TOKEN_VAL}"}}',
                '"aws_session_token": "[REDACTED]"',
            ),
            (f'{{"SessionToken": "{_TOKEN_VAL}"}}', '"SessionToken": "[REDACTED]"'),
            (
                f"{{'SecretAccessKey': '{_SECRET_VAL}'}}",
                "'SecretAccessKey': '[REDACTED]'",
            ),
            (
                f"SessionToken: {_TOKEN_VAL}, next=ok",
                "SessionToken: [REDACTED], next=ok",
            ),
        ],
    )
    def test_aws_labelled_secrets_preserve_key_and_redact_value(
        self, raw, expected_key
    ):
        from swarm.evidence import redact_error_text

        out = redact_error_text(raw)
        assert _SECRET_VAL not in out
        assert _TOKEN_VAL not in out
        assert expected_key in out
        assert "[REDACTED]" in out

    def test_aws_labelled_secret_empty_value_unchanged(self):
        from swarm.evidence import redact_error_text

        raw = '{"SessionToken": ""}'
        assert redact_error_text(raw) == raw

    @pytest.mark.parametrize(
        "raw,secret",
        [
            (f"key {_SK_KEY} rejected", _SK_KEY),
            (f"key {_GSK_KEY} rejected", _GSK_KEY),
            (f"key {_NVAPI_KEY} rejected", _NVAPI_KEY),
            (f"key {_AIZA_KEY} rejected", _AIZA_KEY),
            (f"Authorization: Bearer {_BEARER_TOK}", _BEARER_TOK),
        ],
    )
    def test_provider_api_keys_and_bearer_tokens_redacted(self, raw, secret):
        from swarm.evidence import redact_error_text

        out = redact_error_text(raw)
        assert secret not in out
        assert "[REDACTED]" in out

    def test_url_userinfo_redacted_preserving_host_and_plain_urls(self):
        from swarm.evidence import redact_error_text

        text = (
            "Connect failed to https://admin:s3cr3tPass@db.internal:5432/audit; "  # pragma: allowlist secret
            "token url http://mysecret@proxy.local/api; "
            "docs https://docs.aws.amazon.com/iam/ email alice@example.com"
        )
        out = redact_error_text(text)
        assert "admin:s3cr3tPass" not in out
        assert "mysecret@" not in out
        assert "https://[REDACTED]@db.internal:5432/audit" in out
        assert "http://[REDACTED]@proxy.local/api" in out
        assert "https://docs.aws.amazon.com/iam/" in out
        assert "alice@example.com" in out

    @pytest.mark.parametrize(
        "param", ["api_key", "token", "key", "access_token", "secret"]
    )
    def test_url_sensitive_query_params_redacted(self, param):
        from swarm.evidence import redact_error_text

        val = "supersecretvalue99"
        url = f"https://api.example.com/v1/models?page=1&{param}={val}&sort=asc"
        out = redact_error_text(url)
        assert val not in out
        assert f"&{param}=[REDACTED]&sort=asc" in out
        assert "page=1" in out

    def test_url_first_query_param_redacted(self):
        from swarm.evidence import redact_error_text

        val = "topsecretvalue"
        out = redact_error_text(f"https://api.example.com/v1?api_key={val}#top")
        assert val not in out
        assert out == "https://api.example.com/v1?api_key=[REDACTED]#top"

    def test_ordinary_audit_text_preserved(self):
        from swarm.evidence import redact_error_text

        text = (
            'CTRL-01 (CC6.1): Missing MFA evidence for "MinimumPasswordLength": 14 '
            "in vault 550e8400-e29b-41d4-a716-44665544a1b2. "
            "See https://docs.aws.amazon.com/iam/latest/userguide/id_credentials_mfa.html. "
            "Explain the sampling basis and primary key=id mapping."
        )
        assert redact_error_text(text) == text

    def test_idempotent(self):
        from swarm.evidence import redact_error_text

        raw = (
            f"arn:aws:iam::123456789012:user/bob {_AKIA} "
            f'{{"SecretAccessKey": "{_SECRET_VAL}"}} '
            f"aws_secret_access_key={_SECRET_VAL} "
            f"https://user:pw@host/v1?token=tok123"  # pragma: allowlist secret
        )
        once = redact_error_text(raw)
        assert redact_error_text(once) == once


class TestAuditFlowErrorRedaction:
    def _assert_no_secrets(self, text: str) -> None:
        for secret in (
            "123456789012",
            _AKIA,
            _SECRET_VAL,
            _TOKEN_VAL,
            _SK_KEY,
            "user:pw",
            "tok999",
        ):
            assert secret not in text, f"Leaked {secret!r} in: {text!r}"

    def test_fail_phase_redacts_stored_reason_and_dossier(self):
        flow = make_flow(1)
        flow.machine.start_phase_1()
        flow.fail_phase(
            1,
            f"Crew error on arn:aws:iam::123456789012:root key={_AKIA} "
            f"aws_secret_access_key={_SECRET_VAL} "
            f"https://user:pw@api.example.com/v1?token=tok999",  # pragma: allowlist secret
        )
        self._assert_no_secrets(flow.state.qa_rejection_reason or "")
        self._assert_no_secrets(flow.state.current_human_dossier)
        assert "[REDACTED]" in (flow.state.qa_rejection_reason or "")
        assert "[REDACTED]" in flow.state.current_human_dossier

    def test_qa_rejection_redacts_state_dossier_and_logs(self, caplog):
        caplog.set_level(logging.WARNING)
        flow = make_flow(1)
        flow.machine.start_phase_1()
        bad_reason = (
            f"Bad key {_AKIA} with aws_session_token={_TOKEN_VAL} "
            f"for account 123456789012 using {_SK_KEY} "
            f"at https://user:pw@api.example.com/v1?token=tok999"  # pragma: allowlist secret
        )
        rejected = QA_PushbackSchema(approved=False, rejection_reason=bad_reason)
        mock_crew, _ = run_phase(
            flow,
            1,
            [
                crew_result(1, rejected, make_racm()),
                crew_result(1, rejected, make_racm()),
            ],
        )
        assert flow.state.status == "QA_REJECTED_PHASE_1"
        self._assert_no_secrets(flow.state.qa_rejection_reason or "")
        self._assert_no_secrets(flow.state.current_human_dossier)
        self._assert_no_secrets(caplog.text)
        assert "[REDACTED]" in (flow.state.qa_rejection_reason or "")
        assert "[REDACTED]" in flow.state.current_human_dossier
        # Auto-retry feedback passed into the second attempt should also be redacted.
        second_call_inputs = mock_crew.kickoff.call_args_list[1].kwargs["inputs"]
        self._assert_no_secrets(str(second_call_inputs))

    def test_crew_exception_redacts_logs_and_stored_error(self, caplog):
        caplog.set_level(logging.ERROR)
        flow = make_flow(1)
        flow.machine.start_phase_1()
        err = RuntimeError(
            f"HTTP 401 with {_SK_KEY}, {_AKIA}, "
            f"aws_secret_access_key={_SECRET_VAL}, account 123456789012"
        )
        with patch("swarm.audit_flow.PlanningCrew") as mock_crew_cls:
            mock_crew_cls.return_value.crew.return_value.kickoff.side_effect = err
            flow.generate_planning()

        assert flow.state.status == "ERROR_PHASE_1"
        self._assert_no_secrets(flow.state.qa_rejection_reason or "")
        self._assert_no_secrets(flow.state.current_human_dossier)
        self._assert_no_secrets(caplog.text)
        assert "crew failed" in caplog.text

    def test_evidence_rejection_exception_fallback_redacts_log_and_message(
        self, caplog
    ):
        caplog.set_level(logging.ERROR)
        flow = make_flow(2)
        papers = make_verified_papers()
        err = RuntimeError(
            f"Vault read failed for {_AKIA} SecretAccessKey={_SECRET_VAL} "
            f"account 123456789012"
        )
        with patch("swarm.audit_flow.unverified_findings", side_effect=err):
            msg = flow._evidence_rejection(2, papers)

        assert msg is not None
        self._assert_no_secrets(msg)
        self._assert_no_secrets(caplog.text)
        assert "[REDACTED]" in msg

    def test_retry_and_override_trail_entries_redact_legacy_reason(self):
        legacy = (
            f"Legacy rejection: account 123456789012 {_AKIA} "
            f"aws_secret_access_key={_SECRET_VAL} {_SK_KEY}"
        )

        # Retry path
        retry_flow = make_flow(1)
        retry_flow.machine.start_phase_1()
        retry_flow.machine.reject_phase(1)
        retry_flow.state.qa_rejection_reason = legacy
        retry_flow.retry_phase(1, "Alice Auditor")
        retry_entry = retry_flow.state.approval_trail[-1]
        self._assert_no_secrets(retry_entry["previous_reason"])
        assert "[REDACTED]" in retry_entry["previous_reason"]

        # Override path
        override_flow = make_flow(1)
        override_flow.machine.start_phase_1()
        override_flow.state.racm_plan = make_racm()
        override_flow.machine.reject_phase(1)
        override_flow.state.qa_rejection_reason = legacy
        override_flow.override_qa_rejection(1, "Bob Supervisor", "Accepted for demo")
        override_entry = override_flow.state.approval_trail[-1]
        self._assert_no_secrets(override_entry["qa_rejection_reason"])
        assert "[REDACTED]" in override_entry["qa_rejection_reason"]


class TestSessionsSafeErrorDelegation:
    def test_safe_error_reason_uses_shared_redact_error_text(self):
        from api.routers import sessions

        exc = RuntimeError(
            f"Failed calling https://user:pw@api.example.com/v1?api_key=tok999 "  # pragma: allowlist secret
            f"for /home/alice/.aws/credentials account 123456789012 "
            f"aws_secret_access_key={_SECRET_VAL} {_AIZA_KEY}"
        )
        out = sessions._safe_error_reason(exc)
        assert "123456789012" not in out
        assert "user:pw" not in out
        assert "tok999" not in out
        assert _SECRET_VAL not in out
        assert _AIZA_KEY not in out
        assert "/home/alice/.aws/credentials" not in out
        assert "<path>" in out
        assert "[REDACTED]" in out

    def test_sessions_delegates_to_redact_error_text(self, monkeypatch):
        from api.routers import sessions

        called_with = []

        def fake_redact(text: str) -> str:
            called_with.append(text)
            return "CLEANED"

        monkeypatch.setattr(sessions, "redact_error_text", fake_redact)
        out = sessions._safe_error_reason(ValueError("boom"))
        assert called_with == ["boom"]
        assert out == "ValueError: CLEANED"
