"""Tests for shared error and log redaction across evidence, audit_flow, and sessions."""

import json
import logging
import os
import sys
import time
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


def _assert_linear(function, half, full):
    """Twice the text takes about twice the time; quadratic code takes four times.

    A ratio, because the time itself depends on the machine and its load. The
    two sizes take turns, and the fastest run of each counts."""
    times = {half: [], full: []}
    for _ in range(5):
        for text, runs in times.items():
            start = time.process_time()
            function(text)
            runs.append(time.process_time() - start)
    assert min(times[full]) < 0.5
    assert min(times[full]) < 3 * min(times[half])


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
        flow._commit_status()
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
        flow._commit_status()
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
        flow._commit_status()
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

    def test_run_phase_redacts_phase_and_stop_exception_logs(self, caplog):
        from api.routers import sessions

        caplog.set_level(logging.ERROR)
        flow = make_flow(1)
        flow.machine.start_phase_1()
        flow._commit_status()
        phase_err = RuntimeError(
            f"Phase boom {_AKIA} aws_secret_access_key={_SECRET_VAL} "
            f"https://user:pw@api.example.com/v1?x-amz-signature=sig12345"  # pragma: allowlist secret
        )
        stop_err = RuntimeError(
            f"Stop boom {_SK_KEY} session_token={_TOKEN_VAL} account 123456789012"
        )
        with (
            patch("api.routers.sessions._get_or_load_flow", return_value=flow),
            patch("api.routers.sessions._repo"),
            patch.object(flow, "generate_planning", side_effect=phase_err),
            patch("api.routers.sessions._stop_phase", side_effect=stop_err),
        ):
            sessions._run_phase("sess-redact", "job-redact", 1)

        for secret in (
            _AKIA,
            _SECRET_VAL,
            "user:pw",
            "sig12345",
            _SK_KEY,
            _TOKEN_VAL,
            "123456789012",
        ):
            assert secret not in caplog.text, f"Leaked {secret!r} in logs"
        assert "Phase 1 failed for session sess-redact" in caplog.text
        assert "Error status of session sess-redact not saved" in caplog.text


class TestReviewHardeningRegressions:
    def test_url_userinfo_redos_is_linear_and_fast(self):
        from swarm.evidence import redact_error_text

        text = "https://" + "a:" * 20000 + "noatsign"
        half = "https://" + "a:" * 10000 + "noatsign"
        assert redact_error_text(text) == text
        _assert_linear(redact_error_text, half, text)

    def test_url_userinfo_literal_at_in_password_and_slashless_emails(self):
        from swarm.evidence import redact_error_text

        pw_url = "https://user:p@ssword@api.internal/v1"  # pragma: allowlist secret
        assert redact_error_text(pw_url) == "https://[REDACTED]@api.internal/v1"
        assert (
            redact_error_text("https://api.example.com?email=alice@example.com")
            == "https://api.example.com?email=alice@example.com"
        )
        assert (
            redact_error_text("https://api.example.com#contact=alice@example.com")
            == "https://api.example.com#contact=alice@example.com"
        )

    @pytest.mark.parametrize(
        "text",
        [
            "risk-assessment-2026",
            "risk-control-matrix",
            "task-verification",
            "disk-encryption",
            "mask-credentials",
            "desk-review_2026",
            "flask-authentication",
            "KeyBearer token",
            "Role AROA1234567890ABCDEF",
        ],
    )
    def test_ordinary_grc_words_and_role_ids_preserved(self, text):
        from swarm.evidence import redact_error_text

        assert redact_error_text(text) == text

    @pytest.mark.parametrize("prefix", ["AKIA", "ASIA", "ABIA", "ACCA"])
    def test_aws_access_key_prefixes_redacted(self, prefix):
        from swarm.evidence import redact_error_text

        key = prefix + "IOSFODNN7EXAMPLE"
        out = redact_error_text(f"bad key {key}")
        assert key not in out
        assert out == "bad key [REDACTED]"

    def test_bearer_case_quotes_brackets_and_session_token_combo(self):
        from swarm.evidence import redact_error_text

        assert redact_error_text(f"bearer {_BEARER_TOK}") == "[REDACTED]"
        assert redact_error_text(f'BEARER "{_BEARER_TOK}"') == "[REDACTED]"
        assert redact_error_text(f"Bearer '{_BEARER_TOK}'") == "[REDACTED]"
        assert redact_error_text("Bearer [REDACTED]") == "[REDACTED]"
        assert redact_error_text("Bearer [REDACTED]tailsecret") == "[REDACTED]"
        assert redact_error_text("Bearer abc]def") == "[REDACTED]"
        assert redact_error_text(f"[Authorization: Bearer {_BEARER_TOK}]") == (
            "[Authorization: [REDACTED]]"
        )
        assert (
            redact_error_text(f"SessionToken: Bearer {_BEARER_TOK}")
            == "SessionToken: [REDACTED]"
        )

    @pytest.mark.parametrize(
        "raw,expected",
        [
            (
                f'{{\\"SecretAccessKey\\": \\"{_SECRET_VAL}\\"}}',
                '{\\"SecretAccessKey\\": \\"[REDACTED]\\"}',
            ),
            (
                '{\\"SecretAccessKey\\": \\"abc\\\\\\"def\\"}',
                '{\\"SecretAccessKey\\": \\"[REDACTED]\\"}',
            ),
            (
                '{\\"SecretAccessKey\\": \\"\\"}',
                '{\\"SecretAccessKey\\": \\"\\"}',
            ),
            (
                f'{{"SecretAccessKey": "a\'b\\"{_SECRET_VAL}"}}',
                '{"SecretAccessKey": "[REDACTED]"}',
            ),
            (
                f'{{"SecretAccessKey": "{_SECRET_VAL}',
                '{"SecretAccessKey": "[REDACTED]',
            ),
            (
                '{"SecretAccessKey": "abc\'def',
                '{"SecretAccessKey": "[REDACTED]',
            ),
            (
                f"secret_access_key={_SECRET_VAL}",
                "secret_access_key=[REDACTED]",
            ),
            (
                f"session_token={_TOKEN_VAL}",
                "session_token=[REDACTED]",
            ),
            (
                "aws_secret_access_key=\nTraceback (most recent call last):",
                "aws_secret_access_key=\nTraceback (most recent call last):",
            ),
            (
                "aws_secret_access_key=[REDACTED]REAL_SECRET",
                "aws_secret_access_key=[REDACTED]",
            ),
            (
                "aws_secret_access_key=[REDACTED]",
                "aws_secret_access_key=[REDACTED]",
            ),
        ],
    )
    def test_aws_labelled_secret_edge_cases(self, raw, expected):
        from swarm.evidence import redact_error_text

        once = redact_error_text(raw)
        assert once == expected
        assert redact_error_text(once) == once

    @pytest.mark.parametrize(
        "param",
        [
            "api_key",
            "apikey",
            "x-api-key",
            "x_api_key",
            "access_token",
            "auth_token",
            "session_token",
            "refresh_token",
            "token",
            "client_secret",
            "secret",
            "private_key",
            "key",
            "x-amz-security-token",
            "x-amz-signature",
            "x-amz-credential",
            "sig",
            "password",
        ],
    )
    def test_expanded_url_query_params_and_redacted_tail(self, param):
        from swarm.evidence import redact_error_text

        url = f"https://api.example.com/v1?page=1&{param}=secretval99&ok=true"
        expected = f"https://api.example.com/v1?page=1&{param}=[REDACTED]&ok=true"
        assert redact_error_text(url) == expected
        assert redact_error_text(expected) == expected

        tail_url = f"https://api.example.com/v1?{param}=[REDACTED]REAL_SECRET&ok=true"
        assert redact_error_text(tail_url) == (
            f"https://api.example.com/v1?{param}=[REDACTED]&ok=true"
        )

    def test_carried_feedback_redacts_legacy_previous_reason(self):
        flow = make_flow(1)
        flow.state.approval_trail.append(
            {
                "action": "retry",
                "gate": "Retry (Planning)",
                "previous_status": "QA_REJECTED_PHASE_1",
                "previous_reason": (
                    f"Legacy {_AKIA} secret_access_key={_SECRET_VAL} "
                    f"https://user:pw@api.example.com/v1?x-amz-signature=sig999"  # pragma: allowlist secret
                ),
            }
        )
        feedback = flow._carried_feedback(1) or ""
        assert feedback
        for secret in (_AKIA, _SECRET_VAL, "user:pw", "sig999"):
            assert secret not in feedback
        assert "[REDACTED]" in feedback

    def test_idempotent_all_new_patterns(self):
        from swarm.evidence import redact_error_text

        samples = [
            f"https://user:p@ssword@api.internal/v1?x-amz-security-token={_TOKEN_VAL}&sig=abc123",  # pragma: allowlist secret
            "ABIA" + "IOSFODNN7EXAMPLE",
            "ACCA" + "IOSFODNN7EXAMPLE",
            f"bearer '{_BEARER_TOK}'",
            "Bearer abc]def",
            f"SessionToken: Bearer {_BEARER_TOK}",
            f'{{\\"secret_access_key\\": \\"{_SECRET_VAL}\\"}}',
            f'{{"session_token": "{_TOKEN_VAL}',
            "aws_secret_access_key=[REDACTED]LEAK",
            "https://api.example.com?password=[REDACTED]LEAK&ok=1",
            "aws_secret_access_key=\nTraceback line",
        ]
        for sample in samples:
            once = redact_error_text(sample)
            assert redact_error_text(once) == once, (
                f"Not idempotent: {sample!r} -> {once!r}"
            )

    @pytest.mark.parametrize(
        "payload",
        [
            "a." * 20000 + "x",
            "a+" * 10000 + "x",
            "a-" * 10000 + "x",
        ],
    )
    def test_url_userinfo_scheme_prefix_redos_is_linear(self, payload):
        from swarm.evidence import redact_error_text

        half = payload[len(payload) // 2 :]
        assert redact_error_text(payload) == payload
        _assert_linear(redact_error_text, half, payload)

    @pytest.mark.parametrize(
        "raw,expected",
        [
            (
                'Authorization: Bearer "my-secret-jwt-value',
                "Authorization: [REDACTED]",
            ),
            (
                "Authorization: Bearer 'my-secret-jwt-value",
                "Authorization: [REDACTED]",
            ),
            (
                'Bearer "abc\\"',
                "[REDACTED]",
            ),
            (
                'Authorization: Bearer \\"my-secret-jwt-value',
                "Authorization: [REDACTED]",
            ),
            (
                'Authorization: Bearer "my-secret-jwt-value next',
                "Authorization: [REDACTED] next",
            ),
            (
                "Bearer [REDACTED]a]b",
                "[REDACTED]",
            ),
            (
                "https://x?auth=Bearer tok123&next=/home",
                "https://x?auth=[REDACTED]&next=/home",
            ),
        ],
    )
    def test_bearer_edge_cases_and_idempotency(self, raw, expected):
        from swarm.evidence import redact_error_text

        once = redact_error_text(raw)
        assert once == expected
        assert redact_error_text(once) == once

    def test_bearer_inside_json_and_double_encoded_json(self):
        from swarm.evidence import redact_error_text

        raw_embedded = json.dumps({"Authorization": 'Bearer abc"SECRET'})
        out_embedded = redact_error_text(raw_embedded)
        assert json.loads(out_embedded) == {"Authorization": "[REDACTED]"}
        assert "SECRET" not in out_embedded
        assert redact_error_text(out_embedded) == out_embedded

        raw_double = json.dumps(json.dumps({"Authorization": "Bearer supersecret"}))
        out_double = redact_error_text(raw_double)
        assert json.loads(json.loads(out_double)) == {"Authorization": "[REDACTED]"}
        assert "supersecret" not in out_double
        assert redact_error_text(out_double) == out_double

        raw_double_bs = json.dumps(json.dumps({"Authorization": "Bearer abc\\"}))
        out_double_bs = redact_error_text(raw_double_bs)
        assert json.loads(json.loads(out_double_bs)) == {"Authorization": "[REDACTED]"}
        assert redact_error_text(out_double_bs) == out_double_bs

        raw_empty = json.dumps({"Authorization": "Bearer "})
        assert redact_error_text(raw_empty) == raw_empty

    def test_aws_labelled_secret_double_encoded_trailing_backslash(self):
        from swarm.evidence import redact_error_text

        raw = json.dumps(
            json.dumps(
                {
                    "SecretAccessKey": "abc\\",  # pragma: allowlist secret
                    "region": "us-east-1",
                }
            )
        )
        out = redact_error_text(raw)
        parsed = json.loads(json.loads(out))
        assert parsed == {"SecretAccessKey": "[REDACTED]", "region": "us-east-1"}
        assert "abc" not in out
        assert redact_error_text(out) == out

        raw_single = json.dumps({"SecretAccessKey": "abc\\", "region": "us-east-1"})
        out_single = redact_error_text(raw_single)
        assert json.loads(out_single) == {
            "SecretAccessKey": "[REDACTED]",
            "region": "us-east-1",
        }
        assert redact_error_text(out_single) == out_single

    @pytest.mark.parametrize(
        "unit,count,suffix",
        [
            (r"\\\"Bearer ", 1600, ""),
            (r"\"Bearer ", 14400, ""),
            ('"Bearer ', 14400, ""),
            ("a.", 20000, "x"),
        ],
    )
    def test_scanner_redos_is_linear(self, unit, count, suffix):
        from swarm.evidence import redact_error_text

        half_payload = unit * (count // 2) + suffix
        full_payload = unit * count + suffix

        start_half = time.process_time()
        redact_error_text(half_payload)
        half_elapsed = time.process_time() - start_half

        start_full = time.process_time()
        redact_error_text(full_payload)
        full_elapsed = time.process_time() - start_full

        assert full_elapsed < 1.0
        assert full_elapsed < max(half_elapsed * 3.5, 0.25)

    def test_double_encoded_empty_bearer_and_sibling_secret(self):
        from swarm.evidence import redact_error_text

        raw_empty = json.dumps(
            json.dumps({"Authorization": "Bearer ", "region": "us-east-1"})
        )
        out_empty = redact_error_text(raw_empty)
        assert json.loads(json.loads(out_empty)) == {
            "Authorization": "Bearer ",
            "region": "us-east-1",
        }
        assert redact_error_text(out_empty) == out_empty

        raw_pair = r"\"Bearer \" \"Bearer secret\""
        out_pair = redact_error_text(raw_pair)
        assert out_pair == r"\"Bearer \" \"[REDACTED]\""
        assert redact_error_text(out_pair) == out_pair

        raw_secret = json.dumps(
            json.dumps(
                {
                    "SecretAccessKey": "Bearer ",  # pragma: allowlist secret
                    "region": "us-east-1",
                }
            )
        )
        out_secret = redact_error_text(raw_secret)
        assert json.loads(json.loads(out_secret)) == {
            "SecretAccessKey": "[REDACTED]",
            "region": "us-east-1",
        }
        assert redact_error_text(out_secret) == out_secret

    @pytest.mark.parametrize("prefix", ["...", "--", "++", "1.", "see..."])
    def test_url_userinfo_with_punctuation_or_text_prefix(self, prefix):
        from swarm.evidence import redact_error_text

        raw = f"{prefix}https://user:pass@host/path"  # pragma: allowlist secret
        expected = f"{prefix}https://[REDACTED]@host/path"
        assert redact_error_text(raw) == expected
        assert redact_error_text(expected) == expected

    def test_three_backslash_non_quote_and_single_quote_bearer(self):
        from swarm.evidence import redact_error_text

        raw_bs = r"\"SecretAccessKey\": \"abc\\\x\", \"region\": \"us-east-1\""  # pragma: allowlist secret
        out_bs = redact_error_text(raw_bs)
        assert (
            out_bs == r"\"SecretAccessKey\": \"[REDACTED]\", \"region\": \"us-east-1\""
        )
        assert redact_error_text(out_bs) == out_bs

        raw_sq = r"Authorization: 'Bearer abc\'SECRET'"
        out_sq = redact_error_text(raw_sq)
        assert out_sq == "Authorization: '[REDACTED]'"
        assert redact_error_text(out_sq) == out_sq

        raw_double_redacted = "Bearer [REDACTED][REDACTED]"
        assert redact_error_text(raw_double_redacted) == "[REDACTED]"
        assert redact_error_text("[REDACTED]") == "[REDACTED]"

    @pytest.mark.parametrize(
        "payload,expected",
        [
            (
                {"msg": "Authorization: Bearer abc\\", "region": "us-east-1"},
                {"msg": "Authorization: [REDACTED]", "region": "us-east-1"},
            ),
            (
                {"msg": "Authorization: Bearer abc\\\\", "region": "us-east-1"},
                {"msg": "Authorization: [REDACTED]", "region": "us-east-1"},
            ),
            (
                {
                    "msg": "SecretAccessKey=abc\\",
                    "region": "us-east-1",
                },  # pragma: allowlist secret
                {
                    "msg": "SecretAccessKey=[REDACTED]",
                    "region": "us-east-1",
                },  # pragma: allowlist secret
            ),
            (
                {"msg": "Authorization: Bearer abc\\"},
                {"msg": "Authorization: [REDACTED]"},
            ),
            (
                {"msg": "SecretAccessKey=abc\\"},  # pragma: allowlist secret
                {"msg": "SecretAccessKey=[REDACTED]"},  # pragma: allowlist secret
            ),
        ],
    )
    def test_single_encoded_json_unquoted_trailing_backslash(self, payload, expected):
        from swarm.evidence import redact_error_text

        raw = json.dumps(payload)
        out = redact_error_text(raw)
        assert json.loads(out) == expected
        assert redact_error_text(out) == out

    def test_unclosed_quote_preceded_bearer_stops_at_delimiter(self):
        from swarm.evidence import redact_error_text

        for msg, expected_msg in [
            ('foo "Bearer secret', 'foo "[REDACTED]'),
            ("foo 'Bearer secret", "foo '[REDACTED]"),
        ]:
            raw = json.dumps({"msg": msg, "region": "us-east-1"})
            out = redact_error_text(raw)
            assert json.loads(out) == {"msg": expected_msg, "region": "us-east-1"}
            assert redact_error_text(out) == out

        comma_raw = 'foo "Bearer secret, next=ok'
        comma_out = redact_error_text(comma_raw)
        assert comma_out == 'foo "[REDACTED], next=ok'
        assert redact_error_text(comma_out) == comma_out

    def test_unclosed_double_encoded_aws_secret_is_idempotent(self):
        from swarm.evidence import redact_error_text

        raw_quote = r'\"SecretAccessKey\": \"abc" error: \"timeout\"'  # pragma: allowlist secret
        out_quote = redact_error_text(raw_quote)
        assert " error: " in out_quote
        assert redact_error_text(out_quote) == out_quote

        raw_even = r'\"SecretAccessKey\": \"abc\\\\"SECRET\", \"region\": \"us-east-1\"'  # pragma: allowlist secret
        out_even = redact_error_text(raw_even)
        assert (
            out_even
            == r"\"SecretAccessKey\": \"[REDACTED]\", \"region\": \"us-east-1\""  # pragma: allowlist secret
        )
        assert "SECRET" not in out_even
        assert r" \"region\"" in out_even
        assert redact_error_text(out_even) == out_even

    @pytest.mark.parametrize(
        "tail",
        [
            "abc,SECRET",
            "abc&SECRET",
            "abc;SECRET",
            r"abc\'SECRET",
            "abc}SECRET",
            "abc)SECRET",
            r'abc"SECRET\"',
        ],
    )
    def test_unclosed_double_encoded_aws_secret_delimiter_tails_redacted(self, tail):
        from swarm.evidence import redact_error_text

        raw = rf"\"SecretAccessKey\": \"{tail}"  # pragma: allowlist secret
        out = redact_error_text(raw)
        assert "SECRET" not in out
        assert "[REDACTED]" in out
        assert redact_error_text(out) == out
