"""Tests for outbound LLM prompt masking, scope masking, and scope confirmation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel
from speed import best_times  # type: ignore[import-not-found]

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.client_evidence import EvidenceSource
from swarm.llm_gateway import ZeroFrameworkLLMGateway
from swarm.model_routing import EffortLevel, ModelFamily, ModelSpec

AUTH = {"Authorization": "Bearer test-token"}


def _test_spec(model_id: str = "openai/gpt-4o-mini") -> ModelSpec:
    family = (
        ModelFamily.ANTHROPIC
        if model_id.startswith("anthropic/")
        else ModelFamily.OPENAI
    )
    return ModelSpec(
        model_id=model_id,
        family=family,
        effort=EffortLevel.LOW,
        temperature=0.0,
        cost_per_1k_input_usd=0.001,
        cost_per_1k_output_usd=0.002,
    )


class _QuoteReply(BaseModel):
    exact_quote: str
    summary: str


class TestMaskingSessionUnit:
    def test_aws_account_ids_bare_and_hyphenated(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = "Account 123456789012 and 1234-5678-9012 and again 123456789012"
        masked = s.mask(text)
        assert "123456789012" not in masked
        assert "1234-5678-9012" not in masked
        assert (
            masked
            == "Account [AWS_ACCOUNT_1] and [AWS_ACCOUNT_2] and again [AWS_ACCOUNT_1]"
        )
        assert s.unmask(masked) == text

    def test_arns_preserve_service_and_round_trip(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = (
            "IAM: arn:aws:iam::123456789012:user/alice.smith "
            "Redacted: arn:aws:iam::[REDACTED]:user/bob.jones "
            "S3: arn:aws:s3:::acme-prod-data/logs/2026 "
            "Gov: arn:aws-us-gov:kms:us-gov-west-1:1234-5678-9012:key/1234-abcd."
        )
        masked = s.mask(text)
        assert "123456789012" not in masked
        assert "alice.smith" not in masked
        assert "bob.jones" not in masked
        assert "acme-prod-data" not in masked
        assert "1234-abcd" not in masked
        assert "arn:aws:iam::" in masked
        assert "arn:aws:iam::[REDACTED]:" in masked
        assert "arn:aws:s3:::" in masked
        assert "arn:aws-us-gov:kms:us-gov-west-1:" in masked
        assert s.unmask(masked) == text

    def test_emails_and_non_loopback_ips(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = (
            "Contact alice@acme.com or 203.0.113.42 / 2001:db8::1 / ::ffff:192.0.2.1; "
            "skip 127.0.0.1, ::1, 999.999.999.999, 12:34:56."
        )
        masked = s.mask(text)
        assert "alice@acme.com" not in masked
        assert "203.0.113.42" not in masked
        assert "2001:db8::1" not in masked
        assert "192.0.2.1" not in masked
        assert "[EMAIL_1]" in masked
        assert "[IP_1]" in masked
        assert "127.0.0.1" in masked
        assert "::1" in masked
        assert "999.999.999.999" in masked
        assert "12:34:56" in masked
        assert s.unmask(masked) == text

    def test_json_resource_fields_and_prose_propagation(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        payload = json.dumps(
            {
                "UserName": "alice-prod",
                "Bucket": "acme-payroll-bucket",
                "Name": "prod-trail-eu",
                "KeyId": "key-abcd-1234",
                "DetectorId": "det-99887766",
                "CallerIdentityArn": "arn:aws:iam::123456789012:user/auditor-bot",
                "Empty": "",
                "Notes": "User alice-prod accessed bucket acme-payroll-bucket.",
            },
            indent=2,
        )
        masked = s.mask(payload)
        for secret in (
            "alice-prod",
            "acme-payroll-bucket",
            "prod-trail-eu",
            "key-abcd-1234",
            "det-99887766",
            "auditor-bot",
            "123456789012",
        ):
            assert secret not in masked
        assert '"UserName": "[USER_1]"' in masked
        assert '"Bucket": "[BUCKET_1]"' in masked
        assert '"Name": "[RESOURCE_1]"' in masked
        assert '"KeyId": "[KEY_1]"' in masked
        assert '"DetectorId": "[DETECTOR_1]"' in masked
        assert "arn:aws:iam::[AWS_ACCOUNT_1]:" in masked
        assert "User [USER_1] accessed bucket [BUCKET_1]." in masked
        assert s.unmask(masked) == payload

    def test_bucket_inside_arn_and_mask_terms_overlap(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme", "Acme Corp", "C++", "acme.io"])
        text = json.dumps(
            {
                "Bucket": "acme-secret-bucket",
                "Arn": "arn:aws:s3:::acme-secret-bucket",
                "Notes": "Acme Corp and acme corp own AcmeCorp, C++, and acme.io.",
            }
        )
        masked = s.mask(text)
        assert "acme-secret-bucket" not in masked
        assert "Acme Corp" not in masked
        assert "acme corp" not in masked
        assert "C++" not in masked
        assert "acme.io" not in masked
        # Word boundary prevents matching "Acme" inside "AcmeCorp"
        assert "AcmeCorp" in masked
        assert s.unmask(masked) == text

    def test_collision_safety_preexisting_placeholders(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        first = "Literal [EMAIL_1] alongside alice@corp.com"
        masked_first = s.mask(first)
        assert "alice@corp.com" not in masked_first
        assert "[EMAIL_1]" in masked_first
        assert "[EMAIL_2]" in masked_first
        assert s.unmask("[EMAIL_1]") == "[EMAIL_1]"
        assert s.unmask(masked_first) == first

        # Now [EMAIL_2] IS allocated to alice@corp.com; literal [EMAIL_2] in next call
        # must NOT unmask to alice@corp.com.
        second = "Second literal [EMAIL_2] and alice@corp.com"
        masked_second = s.mask(second)
        assert "alice@corp.com" not in masked_second
        assert s.unmask(masked_second) == second

    def test_secret_redaction_is_non_reversible(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        sk_key = "sk-" + "abc123def456ghi789"
        text = (
            f"Account 123456789012 key={aws_key} openai={sk_key} "
            "aws_secret_access_key=superSecretValue123 "
            "Authorization: Bearer tok_secret_9876543210 "
            "url=https://admin:pw@example.com/api?api_key=querySecret"  # pragma: allowlist secret
        )
        masked = s.mask(text)
        unmasked = s.unmask(masked)
        for leak in (
            aws_key,
            sk_key,
            "superSecretValue123",
            "tok_secret_9876543210",
            "admin:pw",
            "querySecret",
        ):
            assert leak not in masked
            assert leak not in unmasked
        assert "[REDACTED]" in masked
        # Account ID remains reversible
        assert "123456789012" not in masked
        assert "123456789012" in unmasked

    def test_unmask_json_handles_quotes_and_preserves_exact_quote(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=['Acme "HQ"'])
        s.mask('Audit for Acme "HQ" and "UserName": "alice-prod"')
        reply_json = json.dumps(
            {
                "exact_quote": '"UserName": "[USER_1]"',
                "summary": "Reviewed [TERM_1]",
            }
        )
        unmasked_json = s.unmask_json(reply_json)
        parsed = _QuoteReply.model_validate_json(unmasked_json)
        assert parsed.exact_quote == '"UserName": "alice-prod"'
        assert parsed.summary == 'Reviewed Acme "HQ"'

        # Non-JSON falls back cleanly to plain unmask
        assert s.unmask_json("not json [USER_1]") == "not json alice-prod"

    def test_verify_exact_quote_against_vault_after_unmask(self, tmp_path, monkeypatch):
        from swarm import evidence as ev_mod
        from swarm.masking import MaskingSession

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path / "vault"))
        raw = json.dumps(
            {
                "UserName": "alice-prod",
                "Bucket": "acme-payroll-bucket",
                "CallerIdentityArn": "arn:aws:iam::123456789012:user/alice-prod",
            }
        )
        record = ev_mod.EvidenceAssuranceProtocol.register_evidence(
            raw, "s3:list_buckets", session_id="s-vault-mask"
        )
        view = ev_mod.read_evidence(
            record["vault_id"], session_id="s-vault-mask", cited=True
        )
        assert view is not None and view.text is not None
        s = MaskingSession()
        masked = s.mask(view.text)
        assert "alice-prod" not in masked
        assert "acme-payroll-bucket" not in masked

        # Model quotes the masked JSON line verbatim.
        reply = json.dumps(
            {
                "exact_quote": '"Bucket": "[BUCKET_1]"',
                "summary": "Reviewed [USER_1]",
            }
        )
        parsed = _QuoteReply.model_validate_json(s.unmask_json(reply))
        assert ev_mod.EvidenceAssuranceProtocol.verify_exact_quote(
            record["vault_id"], parsed.exact_quote, session_id="s-vault-mask"
        )

    def test_thread_safety_concurrent_mask_and_unmask(self):
        from concurrent.futures import ThreadPoolExecutor

        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["AcmeCorp"])

        def worker(idx: int) -> tuple[str, str]:
            text = (
                f"AcmeCorp user{idx}@acme.com 203.0.113.{idx % 250} 123456789{idx:03d}"
            )
            masked = s.mask(text)
            assert f"user{idx}@acme.com" not in masked
            return text, s.unmask(masked)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(64)))

        assert all(orig == restored for orig, restored in results)

    def test_linear_time_no_redos(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["acme"])
        adversarial = (
            "1:" * 5000
            + " "
            + "a." * 5000
            + "@bad "
            + "arn:aws:s3:::"
            + "x" * 10000
            + " "
            + "9" * 10000
        )
        t0 = time.process_time()
        masked = s.mask(adversarial)
        elapsed = time.process_time() - t0
        assert elapsed < 1.0
        assert s.unmask(masked) == adversarial

    def test_normalize_mask_terms(self):
        from swarm.masking import normalize_mask_terms

        assert normalize_mask_terms([" Acme ", "acme", "", "  ", "Beta\ud800"]) == [
            "Acme",
            "Beta\ufffd",
        ]
        with pytest.raises(ValueError, match="50"):
            normalize_mask_terms([f"t{i}" for i in range(51)])
        with pytest.raises(ValueError, match="200"):
            normalize_mask_terms(["x" * 201])

    def test_masking_mode_and_should_mask(self, monkeypatch):
        from swarm.masking import masking_mode, should_mask

        monkeypatch.delenv("MASK_LLM_PROMPTS", raising=False)
        assert masking_mode() == "auto"
        assert should_mask(source=EvidenceSource.NONE, mask_terms=()) is False
        assert should_mask(source=EvidenceSource.CLIENT, mask_terms=()) is True
        assert should_mask(source=EvidenceSource.NONE, mask_terms=("Acme",)) is True

        for val in ("1", "true", "on"):
            monkeypatch.setenv("MASK_LLM_PROMPTS", val)
            assert masking_mode() == "on"
            assert should_mask(source=EvidenceSource.NONE, mask_terms=()) is True

        for val in ("0", "false", "off"):
            monkeypatch.setenv("MASK_LLM_PROMPTS", val)
            assert masking_mode() == "off"
            assert (
                should_mask(source=EvidenceSource.CLIENT, mask_terms=("Acme",)) is False
            )

        # Unrecognized MASK_LLM_PROMPTS fails closed to "on"
        monkeypatch.setenv("MASK_LLM_PROMPTS", "enabled")
        assert masking_mode() == "on"
        assert should_mask(source=EvidenceSource.NONE, mask_terms=()) is True

        # ALLOW_CLIENT_EVIDENCE_TO_LLM=1 enables masking in auto mode (even for Planning)
        monkeypatch.delenv("MASK_LLM_PROMPTS", raising=False)
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        assert masking_mode() == "auto"
        assert should_mask(source=EvidenceSource.NONE, mask_terms=()) is True

    def test_json_escaped_whitespace_boundaries(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        cases = [
            (r'{"rationale": "x\nAcme Corp policy"}', ("Acme Corp",)),
            (r'{"msg": "hi\nalice@acme.com"}', ("alice@acme.com",)),
            (r'{"msg": "hi\talice@acme.com"}', ("alice@acme.com",)),
            (r'{"msg": "hi\ralice@acme.com"}', ("alice@acme.com",)),
            (
                r'{"arn": "x\narn:aws:iam::123456789012:user/bob"}',
                ("123456789012", "bob"),
            ),
            (r'{"ip": "x\n203.0.113.42"}', ("203.0.113.42",)),
            (r'{"ip6": "x\n2001:db8::1"}', ("2001:db8::1",)),
        ]
        for raw, secrets in cases:
            masked = s.mask(raw)
            for secret in secrets:
                assert secret not in masked, f"{secret!r} leaked in {masked!r}"
            assert s.unmask(masked) == raw

        # Ensure \n was NOT consumed into [EMAIL_1]
        email_masked = s.mask(r'{"msg": "hi\nalice@acme.com"}')
        assert r"\n[EMAIL_" in email_masked

    def test_scanner_resource_kv_masked_and_propagated(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = (
            '    [FAIL] severity=high region=us-east-1 resource=my-secret-bucket (+3 more resource(s)) status_detail="check"\n'
            '    [FAIL] severity=low region=us-east-1 resource=unknown resource status_detail="none"\n'
            '    [FAIL] severity=low region=us-east-1 resource=[REDACTED] status_detail="r"\n'
            '    [FAIL] severity=high region=us-east-1 resource=arn:aws:iam::123456789012:user/bob status_detail="a"\n'
            '    [FAIL] severity=high region=us-east-1 resource=alice-[USER_1]-prod status_detail="p"\n'
            "    Note: my-secret-bucket needs review."
        )
        masked = s.mask(text)
        assert "my-secret-bucket" not in masked
        assert "123456789012" not in masked
        assert "bob" not in masked
        assert "alice-[USER_1]-prod" not in masked
        assert "resource=unknown resource" in masked
        assert "resource=[REDACTED]" in masked
        assert "(+3 more resource(s))" in masked
        assert "resource=arn:aws:iam::" in masked
        assert s.unmask(masked) == text

    def test_arn_13_digit_placeholders_and_iam_commas(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        s.mask("Account 123456789012")
        arn_text = (
            "arn:aws:iam::[AWS_ACCOUNT_9999999999999]:user/dave-secret "
            "arn:aws:iam::[AWS_ACCOUNT_1]:user/bob-secret "
            "arn:aws:s3:::acme-[BUCKET_9999999999999]-secret "
            "arn:aws:iam::123456789012:user/alice,smith, next"
        )
        masked = s.mask(arn_text)
        for leak in ("dave-secret", "bob-secret", "acme-", "alice,smith"):
            assert leak not in masked
        assert "[IP_" not in masked
        assert ", next" in masked
        assert s.unmask(masked) == arn_text

    def test_escaped_json_unmask_json_round_trip(self):
        from swarm.masking import MaskingSession

        for value in ('acme "west"', "acme\nwest", "dir\\sub"):
            s = MaskingSession()
            inner = json.dumps({"Name": value})
            outer = json.dumps({"exact_quote_from_evidence": inner})
            masked = s.mask(outer)
            assert "acme" not in masked and "dir" not in masked
            assert s.unmask(masked) == outer
            assert s.unmask_json(masked) == outer
            assert (
                json.loads(s.unmask_json(masked))["exact_quote_from_evidence"] == inner
            )

    def test_skip_common_audit_words_in_literal_propagation(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        payload = json.dumps(
            [
                {"Name": "admin"},
                {"Name": "default"},
                {"Name": "alice-prod"},
            ]
        )
        tail = " Check admin default policy and alice-prod."
        masked = s.mask(payload + tail)
        assert "alice-prod" not in masked
        assert "Check admin default policy" in masked
        assert s.unmask(masked) == payload + tail

    def test_mask_terms_collapse_whitespace_and_json_escapes(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        for variant in (
            "Acme Corp",
            "Acme  Corp",
            "Acme\nCorp",
            r"Acme\nCorp",
            r"Acme\tCorp",
            r"Acme\rCorp",
        ):
            masked = s.mask(f"Audit for {variant} done.")
            assert "Acme" not in masked, f"leaked for {variant!r}: {masked!r}"
            assert "Corp" not in masked, f"leaked for {variant!r}: {masked!r}"
            assert s.unmask(masked) == f"Audit for {variant} done."

    def test_unmask_json_recursion_fallback_decodes_u005b(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        s.mask("Acme Corp")
        deep = "[" * 2000 + r'"\u005bTERM_1] \u005BTERM_1]"' + "]" * 2000
        restored = s.unmask_json(deep)
        assert "Acme Corp Acme Corp" in restored
        assert r"\u005b" not in restored
        assert r"\u005B" not in restored

    def test_email_odd_backslash_parity_and_uppercase_unicode_ws(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        cases = [
            (r'{"msg": "hi\\\nalice@acme.com"}', r"hi\\\n[EMAIL_"),
            (r'{"msg": "hi\\\talice@acme.com"}', r"hi\\\t[EMAIL_"),
            (r'{"msg": "hi\u000Aalice@acme.com"}', r"hi\u000A[EMAIL_"),
            (r'{"msg": "hi\u000Dalice@acme.com"}', r"hi\u000D[EMAIL_"),
            (r'{"msg": "hi\\\u000Aalice@acme.com"}', r"hi\\\u000A[EMAIL_"),
        ]
        for raw, expected_fragment in cases:
            masked = s.mask(raw)
            assert "alice@acme.com" not in masked
            assert expected_fragment in masked, f"got {masked!r}"
            assert r"\\\[EMAIL_" not in masked
            assert s.unmask(masked) == raw
            json.loads(masked)

    def test_reverse_decoded_cross_depth_no_collision(self):
        from swarm.masking import MaskingSession

        raw_doc = json.dumps({"Name": "acme\nwest"})
        escaped_doc = json.dumps({"msg": json.dumps({"Name": r"acme\nwest"})})

        # Order 1: raw first, escaped second
        s1 = MaskingSession()
        m_raw_1 = s1.mask(raw_doc)
        m_esc_1 = s1.mask(escaped_doc)
        assert s1.unmask(m_raw_1) == raw_doc
        assert s1.unmask_json(m_raw_1) == raw_doc
        assert s1.unmask(m_esc_1) == escaped_doc
        assert s1.unmask_json(m_esc_1) == escaped_doc

        # Order 2: escaped first, raw second
        s2 = MaskingSession()
        m_esc_2 = s2.mask(escaped_doc)
        m_raw_2 = s2.mask(raw_doc)
        assert s2.unmask(m_esc_2) == escaped_doc
        assert s2.unmask_json(m_esc_2) == escaped_doc
        assert s2.unmask(m_raw_2) == raw_doc
        assert s2.unmask_json(m_raw_2) == raw_doc

    def test_ipv6_unicode_escaped_ws_and_parity(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        for esc in (r"\u000a", r"\u000A", r"\u000d", r"\u000D", r"\u0009"):
            raw = f'{{"ip6": "x{esc}2001:db8::1"}}'
            masked = s.mask(raw)
            assert "2001:" not in masked, f"leaked prefix for {esc!r}: {masked!r}"
            assert "2001:db8::1" not in masked
            assert s.unmask(masked) == raw

    def test_resource_kv_trailing_punct_and_quotes(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = (
            "resource=bucket-a, resource=bucket-b; resource=bucket-c. "
            "resource=bucket-d) resource=unknown, resource=[REDACTED]; "
            'resource="bucket-e" resource=\'bucket-f\' resource=\\"bucket-g\\"'
        )
        masked = s.mask(text)
        for name in (
            "bucket-a",
            "bucket-b",
            "bucket-c",
            "bucket-d",
            "bucket-e",
            "bucket-f",
            "bucket-g",
        ):
            assert name not in masked, f"{name!r} leaked in {masked!r}"
        assert "resource=unknown," in masked
        assert "resource=[REDACTED];" in masked
        assert s.unmask(masked) == text

    def test_unmask_fallback_parity_and_allocated_only(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        s.mask("Acme Corp")
        deep = (
            "[" * 2000 + r'"\u005bTERM_1] \\u005bTERM_1] \u005bTERM_999]"' + "]" * 2000
        )
        restored = s.unmask_json(deep)
        assert '"Acme Corp ' in restored
        assert r"\\u005bTERM_1]" in restored
        assert r"\u005bTERM_999]" in restored

    def test_term_pattern_unicode_ws_and_lowercase_ntr(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        for variant in (
            r"Acme\u000aCorp",
            r"Acme\u000ACorp",
            r"Acme\u000dCorp",
            r"Acme\u000DCorp",
            r"Acme\u0009Corp",
        ):
            masked = s.mask(f"Audit {variant} done")
            assert "Acme" not in masked and "Corp" not in masked
            assert s.unmask(masked) == f"Audit {variant} done"
        # Uppercase \N must NOT be treated as whitespace.
        untouched = r"Audit Acme\NCorp done"
        assert s.mask(untouched) == untouched

    def test_should_mask_fails_closed_for_unknown_source(self, monkeypatch):
        from swarm.masking import should_mask

        monkeypatch.delenv("MASK_LLM_PROMPTS", raising=False)
        assert should_mask(source=EvidenceSource.UNKNOWN, mask_terms=()) is True
        assert should_mask(source="unexpected-legacy-value", mask_terms=()) is True
        assert should_mask(source=EvidenceSource.SIMULATED, mask_terms=()) is False
        assert should_mask(source=EvidenceSource.DEMO, mask_terms=()) is False

    def test_many_distinct_json_names_is_fast(self):
        from swarm.masking import MaskingSession

        def _names(n: int) -> str:
            return json.dumps(
                [{"Name": f"resource-prod-{i:04d}-secret"} for i in range(n)]
            )

        payload = _names(400)

        def _mask(text: str) -> str:
            # Python keeps compiled patterns; after the first run they cost nothing.
            re.purge()
            return MaskingSession().mask(text)

        half, full = best_times(_mask, _names(200), payload)
        s = MaskingSession()
        masked = s.mask(payload)
        # O(N^2) recompilation hits ~15s at N=400 (>5x ratio vs N=200).
        assert full < 5.0, f"N=400 took {full:.3f}s (N=200 took {half:.3f}s)"
        assert full < max(half * 3.5, 1.0), (
            f"super-linear scaling: N=200 took {half:.3f}s, N=400 took {full:.3f}s"
        )
        assert "resource-prod-0399-secret" not in masked
        assert s.unmask(masked) == payload

    def test_placeholder_substrings_inside_json_and_arns(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        json_text = json.dumps(
            {
                "UserName": "alice-secret-[USER_1]",
                "Bucket": "corp-[AWS_ACCOUNT_1]-backups",
                "Name": "client-[TERM_1]-prod",
            }
        )
        masked_json = s.mask(json_text)
        for leak in ("alice-secret", "corp-", "-backups", "client-", "-prod"):
            assert leak not in masked_json
        assert s.unmask(masked_json) == json_text

        s2 = MaskingSession()
        assert "[AWS_ACCOUNT_1]" in s2.mask("Account 123456789012")
        arn_text = (
            "arn:aws:iam::[AWS_ACCOUNT_1]:user/bob-secret "
            "arn:aws:iam::999988887777:user/[USER_1]alice-secret"
        )
        masked_arn = s2.mask(arn_text)
        assert "bob-secret" not in masked_arn
        assert "alice-secret" not in masked_arn
        assert "999988887777" not in masked_arn
        assert "[IP_" not in masked_arn
        assert "arn:aws:iam::" in masked_arn
        assert s2.unmask(masked_arn) == arn_text

    def test_escaped_json_fields_and_arn_trailing_backslash(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        inner = json.dumps(
            {
                "UserName": "alice-prod",
                "Name": 'acme "west"',
                "Note": "saw arn:aws:iam::123456789012:user/charlie-ops",
            }
        )
        outer = json.dumps({"exact_quote_from_evidence": inner}) + ' prose acme "west"'
        masked = s.mask(outer)
        for leak in ("alice-prod", "west", "123456789012", "charlie-ops"):
            assert leak not in masked
        assert '\\"UserName\\": \\"[USER_1]\\"' in masked
        # ARN stopped before \" so the escaped JSON string stays valid JSON.
        json.loads(masked.split(" prose ", 1)[0])
        assert s.unmask(masked) == outer

        # Escaped ARN directly before closing \"
        direct = r'{"q":"arn:aws:s3:::acme-secret-bucket\"}"}'
        masked_direct = s.mask(direct)
        assert "acme-secret-bucket" not in masked_direct
        assert '\\"' in masked_direct
        assert s.unmask(masked_direct) == direct

        # Linear-time scanning on repeated unclosed \"Name\": \" patterns.
        rep1 = '\\"Name\\": \\"' * 5000
        rep2 = '\\"Name\\": \\"aaaa' * 2000

        def _round_trip(texts: tuple[str, str]) -> None:
            re.purge()
            s = MaskingSession()
            for text in texts:
                assert s.unmask(s.mask(text)) == text

        assert best_times(_round_trip, ("", ""), (rep1, rep2))[1] < 1.0

    def test_trailing_punctuation_emails_and_ipv4(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = (
            "Contact alice@acme.com. Source IP was 203.0.113.42. IPv6 2001:db8::1. "
            "a+b@sub.example.com. backup: bob@acme.com.au. owner: alice@acme.com-prod "
            "uk: foo@bar.co.uk skip: 1.2.3.4.5"
        )
        masked = s.mask(text)
        for leak in (
            "alice@acme.com",
            "203.0.113.42",
            "2001:db8::1",
            "a+b@sub.example.com",
            "bob@acme.com.au",
            "foo@bar.co.uk",
        ):
            assert leak not in masked
        assert "-prod" in masked
        assert "1.2.3.4.5" in masked
        assert "[EMAIL_" in masked
        assert "[IP_" in masked
        assert s.unmask(masked) == text

    def test_ipv6_colon_prefixed_and_std_vector(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        text = "ip:2001:db8::1 src:fe80::1 client:2001:db8::2 addr:2001:db8::3"
        masked = s.mask(text)
        for leak in ("2001:db8::1", "fe80::1", "2001:db8::2", "2001:db8::3"):
            assert leak not in masked
        assert "src:[IP_" in masked
        assert "sr[IP_" not in masked
        assert "ip:[IP_" in masked
        assert "client:[IP_" in masked
        assert "addr:[IP_" in masked
        assert s.unmask(masked) == text

        untouched = "std::vector and d:: and a:b:c and 0:0:0:0:0:0:0:0 and ::"
        assert s.mask(untouched) == untouched

    def test_unbounded_placeholder_digits_do_not_crash(self):
        from swarm.masking import MaskingSession

        s = MaskingSession()
        huge = "[EMAIL_" + "9" * 4500 + "]"
        assert s.mask(huge) == huge
        assert s.unmask(huge) == huge

    def test_unmask_json_handles_recursion_unicode_escape_and_dict_keys(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Acme Corp"])
        s.mask("Acme Corp")

        # \u005b is JSON-escaped '['
        escaped_json = r'{"\u005bTERM_1]": "ok", "msg": "\u005bTERM_1]"}'
        parsed = json.loads(s.unmask_json(escaped_json))
        assert parsed == {"Acme Corp": "ok", "msg": "Acme Corp"}

        # Deeply nested JSON must not raise RecursionError.
        deep = "[" * 2000 + '"[TERM_1]"' + "]" * 2000
        restored = s.unmask_json(deep)
        assert "Acme Corp" in restored

    def test_normalize_mask_terms_rejects_bare_str_and_excess_raw(self):
        from swarm.masking import MAX_MASK_TERMS, normalize_mask_terms

        with pytest.raises(ValueError, match="bare string"):
            normalize_mask_terms("Acme")
        with pytest.raises(ValueError, match="bare string"):
            normalize_mask_terms(b"Acme")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match=str(MAX_MASK_TERMS * 4)):
            normalize_mask_terms([""] * (MAX_MASK_TERMS * 4 + 1))

    def test_mask_terms_do_not_corrupt_json_field_keys(self):
        from swarm.masking import MaskingSession

        s = MaskingSession(mask_terms=["Bucket"])
        payload = json.dumps({"Bucket": "secret-bucket", "Note": "Bucket review"})
        masked = s.mask(payload)
        assert '"Bucket": "[BUCKET_1]"' in masked
        assert "secret-bucket" not in masked
        assert '"[TERM_1] review"' in masked
        assert s.unmask(masked) == payload

    def test_masking_context_resets(self):
        from swarm.masking import (
            MaskingSession,
            current_masking_session,
            masking_context,
        )

        assert current_masking_session() is None
        s = MaskingSession()
        with masking_context(s):
            assert current_masking_session() is s
        assert current_masking_session() is None


class TestGatewayMasking:
    @pytest.mark.parametrize(
        "model_id,reply_fn",
        [
            (
                "openai/gpt-4o-mini",
                lambda content: {"choices": [{"message": {"content": content}}]},
            ),
            (
                "anthropic/claude-3-5-sonnet-20241022",
                lambda content: {
                    "content": [{"type": "text", "text": content}],
                    "stop_reason": "end_turn",
                },
            ),
        ],
    )
    def test_httpx_payload_is_masked_and_reply_unmasked(self, model_id, reply_fn):
        from swarm.masking import MaskingSession, masking_context

        captured: list[dict] = []

        def fake_post(url, headers=None, json=None, timeout=None):
            captured.append(json)
            req = httpx.Request("POST", url)
            reply_content = (
                '{"exact_quote": "\\"Bucket\\": \\"[BUCKET_1]\\" \\"UserName\\": \\"[USER_1]\\"", '
                '"summary": "Checked [TERM_1] at [IP_1] for [EMAIL_1]"}'
            )
            return httpx.Response(200, json=reply_fn(reply_content), request=req)

        raw_sys = "Audit for Acme Corp (security@acme.com)"
        raw_user = (
            '{"Bucket": "acme-vault-prod", "UserName": "svc-deploy"} from 203.0.113.10'
        )
        session = MaskingSession(mask_terms=["Acme Corp"])
        gateway = ZeroFrameworkLLMGateway()

        with (
            patch("swarm.llm_gateway.httpx.post", side_effect=fake_post),
            masking_context(session),
        ):
            parsed = gateway.invoke_structured(
                phase=2,
                role="tester",
                spec=_test_spec(model_id),
                system_prompt=raw_sys,
                user_prompt=raw_user,
                response_model=_QuoteReply,
                api_key="test-key",  # pragma: allowlist secret
            )

        assert len(captured) == 1
        sent_blob = json.dumps(captured[0])
        for leak in (
            "acme-vault-prod",
            "svc-deploy",
            "Acme Corp",
            "security@acme.com",
            "203.0.113.10",
        ):
            assert leak not in sent_blob

        assert (
            parsed.exact_quote == '"Bucket": "acme-vault-prod" "UserName": "svc-deploy"'
        )
        assert (
            parsed.summary == "Checked Acme Corp at 203.0.113.10 for security@acme.com"
        )

        receipt = gateway.receipts[0]
        assert receipt.masked is True
        assert (
            receipt.prompt_sha256
            != hashlib.sha256(f"{raw_sys}\n---\n{raw_user}".encode()).hexdigest()
        )
        # Verify the hashed prompt equals the exact masked system + user sent over HTTP.
        sent_user = captured[0]["messages"][-1]["content"]
        if model_id.startswith("anthropic/"):
            sent_schema_system = captured[0]["system"]
        else:
            sent_schema_system = captured[0]["messages"][0]["content"]
        sent_sys = sent_schema_system.split("\n\nRespond ONLY with valid JSON", 1)[0]
        assert (
            receipt.prompt_sha256
            == hashlib.sha256(f"{sent_sys}\n---\n{sent_user}".encode()).hexdigest()
        )
        assert "[BUCKET_1]" in sent_user
        assert "[USER_1]" in sent_user
        assert "[IP_1]" in sent_user
        assert "[TERM_1]" in sent_sys
        assert "[EMAIL_1]" in sent_sys

    def test_completion_fn_path_masks_and_unmasks(self):
        from swarm.masking import MaskingSession, masking_context

        seen = {}

        def fake_completion(*, spec, system_prompt, user_prompt, response_model):
            seen["system"] = system_prompt
            seen["user"] = user_prompt
            return _QuoteReply(
                exact_quote='"Bucket": "[BUCKET_1]"',
                summary="Owner [EMAIL_1] term [TERM_1]",
            )

        gateway = ZeroFrameworkLLMGateway(completion_fn=fake_completion)
        session = MaskingSession(mask_terms=["Globex"])
        with masking_context(session):
            parsed = gateway.invoke_structured(
                phase=2,
                role="tester",
                spec=_test_spec(),
                system_prompt="Globex audit",
                user_prompt='{"Bucket": "globex-data"} owner ops@globex.test',
                response_model=_QuoteReply,
            )

        assert "globex-data" not in seen["user"]
        assert "ops@globex.test" not in seen["user"]
        assert "Globex" not in seen["system"]
        assert parsed.exact_quote == '"Bucket": "globex-data"'
        assert parsed.summary == "Owner ops@globex.test term Globex"
        assert gateway.receipts[0].masked is True

    def test_unmasked_call_sets_receipt_masked_false(self):
        gateway = ZeroFrameworkLLMGateway(
            completion_fn=lambda **_: _QuoteReply(exact_quote="ok", summary="ok")
        )
        gateway.invoke_structured(
            phase=1,
            role="planner",
            spec=_test_spec(),
            system_prompt="sys",
            user_prompt="user",
            response_model=_QuoteReply,
        )
        assert gateway.receipts[0].masked is False

    def test_system_prompt_masked_after_user_prompt(self):
        from swarm.masking import MaskingSession, masking_context

        seen = {}

        def fake_completion(*, spec, system_prompt, user_prompt, response_model):
            seen["system"] = system_prompt
            seen["user"] = user_prompt
            return _QuoteReply(exact_quote="[BUCKET_1]", summary="ok")

        gateway = ZeroFrameworkLLMGateway(completion_fn=fake_completion)
        with masking_context(MaskingSession()):
            parsed = gateway.invoke_structured(
                phase=2,
                role="tester",
                spec=_test_spec(),
                system_prompt="Do not leak acme-payroll-bucket in output.",
                user_prompt='{"Bucket": "acme-payroll-bucket"}',
                response_model=_QuoteReply,
            )

        assert "acme-payroll-bucket" not in seen["user"]
        assert "acme-payroll-bucket" not in seen["system"]
        assert "[BUCKET_1]" in seen["system"]
        assert parsed.exact_quote == "acme-payroll-bucket"

    def test_gateway_validation_error_is_masked_and_strips_input(self):
        from swarm.llm_gateway import LLMResponseError
        from swarm.masking import MaskingSession, masking_context

        def bad_completion(*, spec, system_prompt, user_prompt, response_model):
            return '{"wrong_field": "acme-secret-bucket", "email": "alice@acme.com"}'

        gateway = ZeroFrameworkLLMGateway(completion_fn=bad_completion)
        with masking_context(MaskingSession(mask_terms=["acme-secret-bucket"])):
            with pytest.raises(LLMResponseError) as exc_info:
                gateway.invoke_structured(
                    phase=2,
                    role="tester",
                    spec=_test_spec(),
                    system_prompt="sys",
                    user_prompt='{"Bucket": "acme-secret-bucket"}',
                    response_model=_QuoteReply,
                )

        msg = str(exc_info.value)
        assert "acme-secret-bucket" not in msg
        assert "alice@acme.com" not in msg
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__suppress_context__ is True

    def test_gateway_validation_error_with_value_error_validators(self):
        from pydantic import field_validator

        from swarm.llm_gateway import LLMResponseError
        from swarm.masking import MaskingSession, masking_context
        from swarm.schema import AuditFindingSchema

        class _CustomValidated(BaseModel):
            owner: str

            @field_validator("owner")
            @classmethod
            def _check_owner(cls, v: str) -> str:
                raise ValueError(f"bad owner {v} on acme-secret-bucket")

        gateway = ZeroFrameworkLLMGateway(
            completion_fn=lambda **_: '{"owner": "alice@acme.com"}'
        )
        with masking_context(MaskingSession(mask_terms=["acme-secret-bucket"])):
            with pytest.raises(LLMResponseError) as exc_info:
                gateway.invoke_structured(
                    phase=2,
                    role="tester",
                    spec=_test_spec(),
                    system_prompt="sys",
                    user_prompt='{"Bucket": "acme-secret-bucket"}',
                    response_model=_CustomValidated,
                )
        msg = str(exc_info.value)
        assert "alice@acme.com" not in msg
        assert "acme-secret-bucket" not in msg
        assert exc_info.value.__cause__ is None

        # Real AuditFindingSchema contradiction (model_validator raising ValueError)
        contradictory = json.dumps(
            {
                "control_id": "IAM-1",
                "title": "MFA check",
                "tod_conclusion": "Effective",
                "toe_conclusion": "Effective",
                "exceptions_noted": 2,
                "exact_quote_from_evidence": "alice@acme.com",
            }
        )
        gateway2 = ZeroFrameworkLLMGateway(completion_fn=lambda **_: contradictory)
        with masking_context(MaskingSession()):
            with pytest.raises(LLMResponseError) as exc_info2:
                gateway2.invoke_structured(
                    phase=2,
                    role="tester",
                    spec=_test_spec(),
                    system_prompt="sys",
                    user_prompt="user",
                    response_model=AuditFindingSchema,
                )
        assert "alice@acme.com" not in str(exc_info2.value)
        assert exc_info2.value.__cause__ is None

    def test_gateway_fails_closed_when_masking_required_without_context(
        self, monkeypatch
    ):
        from swarm.llm_gateway import MaskingRequiredError

        monkeypatch.setenv("MASK_LLM_PROMPTS", "1")
        gateway = ZeroFrameworkLLMGateway(
            completion_fn=lambda **_: _QuoteReply(exact_quote="ok", summary="ok")
        )
        with pytest.raises(MaskingRequiredError):
            gateway.invoke_structured(
                phase=1,
                role="planner",
                spec=_test_spec(),
                system_prompt="sys",
                user_prompt="user",
                response_model=_QuoteReply,
            )

        # Also triggers on httpx path when ALLOW_CLIENT_EVIDENCE_TO_LLM=1 and no context.
        monkeypatch.delenv("MASK_LLM_PROMPTS", raising=False)
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        http_gateway = ZeroFrameworkLLMGateway()
        with pytest.raises(MaskingRequiredError):
            http_gateway.invoke_structured(
                phase=1,
                role="planner",
                spec=_test_spec(),
                system_prompt="sys",
                user_prompt="user",
                response_model=_QuoteReply,
            )


class TestAuditFlowMasking:
    def test_record_preparer_stores_flags_and_counts_not_raw_terms(self):
        flow = AuditFlow()
        flow.record_preparer(
            "Pat",
            scope_no_client_data_confirmed=True,
            mask_terms=["SecretClient", "secretclient", "ProjectZephyr"],
        )
        assert flow.state.scope_no_client_data_confirmed is True
        assert flow.state.mask_terms == ["SecretClient", "ProjectZephyr"]
        entry = flow.state.approval_trail[0]
        assert entry["scope_no_client_data_confirmed"] == "true"
        assert entry["mask_terms_count"] == "2"
        assert "SecretClient" not in json.dumps(entry)
        assert "ProjectZephyr" not in json.dumps(entry)

    def test_planning_activates_masking_for_mask_terms_and_records_run(self):
        from flow_builders import make_racm  # type: ignore[import-not-found]

        from swarm.masking import current_masking_session
        from swarm.schema import QA_PushbackSchema

        flow = AuditFlow()
        flow.state.theme = "AcmeCorp IAM"
        flow.state.business_context = "Review AcmeCorp account"
        flow.state.frameworks = ["COSO 2013"]
        flow.record_preparer(
            "Pat",
            scope_no_client_data_confirmed=True,
            mask_terms=["AcmeCorp"],
        )

        seen_sessions = []

        class _FakeCrew:
            def kickoff(self, inputs):
                sess = current_masking_session()
                seen_sessions.append(sess)
                assert sess is not None
                masked_theme = sess.mask(inputs["theme"])
                assert "AcmeCorp" not in masked_theme
                return {
                    "racm_drafting_task": MagicMock(pydantic=make_racm()),
                    "qa_gate_task": MagicMock(
                        pydantic=QA_PushbackSchema(approved=True)
                    ),
                }

        with patch.object(flow, "_build_crew", return_value=_FakeCrew()):
            flow.generate_planning()

        assert len(seen_sessions) == 1
        assert flow.state.generation_runs[0].prompts_masked is True

    def test_demo_mode_does_not_mark_prompts_masked(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "1")
        monkeypatch.setenv("MASK_LLM_PROMPTS", "1")
        flow = AuditFlow()
        flow.state.theme = "Demo IAM"
        flow.state.business_context = "Demo scope"
        flow.state.frameworks = ["COSO 2013"]
        flow.record_preparer("Pat", scope_no_client_data_confirmed=True)
        flow.generate_planning()
        assert flow.state.generation_runs[0].demo_mode is True
        assert flow.state.generation_runs[0].prompts_masked is False

    def test_phase_masking_session_normalizes_state_terms(self):
        flow = AuditFlow()
        flow.state.mask_terms = ["Acme", "acme", "  Beta  "]
        s1 = flow._phase_masking_session(EvidenceSource.NONE)
        assert s1 is not None
        assert s1.mask_terms == ("Acme", "Beta")
        flow.state.mask_terms = [" Beta ", "ACME"]
        s2 = flow._phase_masking_session(EvidenceSource.NONE)
        assert s2 is not None
        assert s2.mask_terms == ("Beta", "ACME")


class TestScopeConfirmationAPI:
    @pytest.fixture
    def client(self, monkeypatch, tmp_path):
        monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
        monkeypatch.setenv("TRAIL_ANCHORS_PATH", str(tmp_path / "anchors.json"))
        monkeypatch.delenv("DEMO_MODE", raising=False)
        monkeypatch.delenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", raising=False)
        monkeypatch.setattr(
            session_manager, "SESSIONS_PATH", str(tmp_path / "sessions.json")
        )
        from api.main import app

        return TestClient(app)

    def test_config_exposes_scope_confirmation_and_allow_client_evidence(
        self, client, monkeypatch
    ):
        monkeypatch.delenv("MASK_LLM_PROMPTS", raising=False)
        data = client.get("/api/config", headers=AUTH).json()
        assert data["demo_mode"] is False
        assert data["allow_client_evidence"] is False
        assert data["scope_confirmation_required"] is True
        assert data["mask_llm_prompts"] == "auto"

        monkeypatch.setenv("DEMO_MODE", "1")
        monkeypatch.setenv("MASK_LLM_PROMPTS", "1")
        data = client.get("/api/config", headers=AUTH).json()
        assert data["scope_confirmation_required"] is False
        assert data["mask_llm_prompts"] == "on"

        monkeypatch.delenv("DEMO_MODE", raising=False)
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.setenv("MASK_LLM_PROMPTS", "0")
        data = client.get("/api/config", headers=AUTH).json()
        assert data["allow_client_evidence"] is True
        assert data["scope_confirmation_required"] is False
        assert data["mask_llm_prompts"] == "off"

    def test_create_session_requires_confirmation_when_non_demo_and_client_off(
        self, client
    ):
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            r = client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM Review",
                    "business_context": "Scope text",
                    "prepared_by": "Pat",
                },
            )
            assert r.status_code == 422
            assert "client" in r.json()["detail"].lower()

            r_doc = client.post(
                "/api/sessions/with-document",
                headers=AUTH,
                data={
                    "theme": "IAM Review",
                    "prepared_by": "Pat",
                },
                files={"document": ("scope.txt", b"IAM scope", "text/plain")},
            )
            assert r_doc.status_code == 422

    def test_create_session_succeeds_with_confirmation_and_mask_terms(self, client):
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            r = client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM Review",
                    "business_context": "Scope text",
                    "prepared_by": "Pat",
                    "scope_no_client_data_confirmed": True,
                    "mask_terms": ["Acme Corp", "acme corp", "ProjectAlpha"],
                },
            )
            assert r.status_code == 201
            sid = r.json()["session_id"]
            detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
            assert detail["scope_no_client_data_confirmed"] is True
            assert detail["mask_terms"] == ["Acme Corp", "ProjectAlpha"]
            created = detail["approval_trail"][0]
            assert created["scope_no_client_data_confirmed"] == "true"
            assert created["mask_terms_count"] == "2"
            assert "Acme Corp" not in json.dumps(created)

            r_doc = client.post(
                "/api/sessions/with-document",
                headers=AUTH,
                data={
                    "theme": "Doc Review",
                    "prepared_by": "Pat",
                    "scope_no_client_data_confirmed": "true",
                    "mask_terms": ["Globex", "ProjectBeta"],
                },
                files={"document": ("scope.txt", b"IAM scope", "text/plain")},
            )
            assert r_doc.status_code == 201
            doc_sid = r_doc.json()["session_id"]
            doc_detail = client.get(f"/api/sessions/{doc_sid}", headers=AUTH).json()
            assert doc_detail["scope_no_client_data_confirmed"] is True
            assert doc_detail["mask_terms"] == ["Globex", "ProjectBeta"]

    def test_create_session_optional_in_demo_or_client_evidence_mode(
        self, client, monkeypatch
    ):
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            monkeypatch.setenv("DEMO_MODE", "1")
            r = client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "Demo Review",
                    "business_context": "Scope text",
                    "prepared_by": "Pat",
                },
            )
            assert r.status_code == 201

            monkeypatch.delenv("DEMO_MODE", raising=False)
            monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
            r2 = client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "Client Allowed Review",
                    "business_context": "Scope text",
                    "prepared_by": "Pat",
                },
            )
            assert r2.status_code == 201

    def test_mask_terms_validation_on_api(self, client):
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            r = client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM",
                    "business_context": "Scope",
                    "prepared_by": "Pat",
                    "scope_no_client_data_confirmed": True,
                    "mask_terms": [f"t{i}" for i in range(51)],
                },
            )
            assert r.status_code == 422

    def test_generation_run_summary_exposes_prompts_masked(self):
        from api.models import GenerationRunSummary

        summary = GenerationRunSummary(
            run_id="r1",
            phase=1,
            provider="openai",
            model="gpt-4o-mini",
            qa_provider="anthropic",
            qa_model="claude-3-5-sonnet",
            temperature=0.1,
            qa_temperature=0.0,
            crewai_version="zero-framework",
            app_version="0.1.0",
            prompt_fingerprint="abc",
            started_at="2026-01-01T00:00:00+00:00",
            prompts_masked=True,
        )
        assert summary.prompts_masked is True
