"""Tests for outbound LLM prompt masking, scope masking, and scope confirmation."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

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
        t0 = time.monotonic()
        masked = s.mask(adversarial)
        elapsed = time.monotonic() - t0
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
