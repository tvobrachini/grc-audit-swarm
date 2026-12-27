"""Tests for PR 6a: AWS account fingerprint binding and Phase 2 pre-flight check."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, NoCredentialsError
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from api.exports import (
    ExportContext,
    oscal_json,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from api.main import app
from api.models import CreateSessionRequest, SessionDetail, SessionSummary
from swarm.audit_flow import AuditFlow
from swarm.evidence import derive_labelled_key, redact_error_text
from swarm.schema import (
    AuditFindingSchema,
    Control,
    ControlFrequency,
    ControlNature,
    ControlTesting,
    ControlTestStep,
    ControlType,
    DeficiencyScale,
    DesignConclusion,
    FinalReportSchema,
    FindingResult,
    OperatingConclusion,
    Risk,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)
from swarm.state.machine import AuditStatus
from swarm.state.schema import AuditState

TEST_ACCOUNT = "987654321098"
TEST_ACCOUNT_HYPHEN = "9876-5432-1098"
OTHER_ACCOUNT = "111122223333"
TEST_KEY_B64 = base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
PREPARER = "Alice Preparer"
REVIEWER_1 = "Bob Reviewer"
REVIEWER_2 = "Carol Manager"
AUTH_HEADERS = {"Authorization": "Bearer test-token"}


def _expected_sha256_fp(digits: str) -> str:
    digest = hashlib.sha256(
        f"grc-audit-swarm:aws-account:{digits}".encode()
    ).hexdigest()
    return f"sha256:{digest[:16]}"


def _expected_hmac_fp(digits: str) -> str:
    from swarm.aws_identity import ACCOUNT_FINGERPRINT_KEY_LABEL

    key = derive_labelled_key(ACCOUNT_FINGERPRINT_KEY_LABEL)
    assert key is not None
    digest = hmac.new(
        key, f"grc-audit-swarm:aws-account:{digits}".encode(), hashlib.sha256
    ).hexdigest()
    return f"hmac-sha256:{digest[:16]}"


def _sample_racm() -> RiskControlMatrixSchema:
    return RiskControlMatrixSchema(
        theme="AWS IAM",
        risks=[
            Risk(
                risk_id="RISK-01",
                description="Weak MFA enforcement",
                likelihood="High",
                impact="High",
                regulatory_mapping=["NIST SP 800-53 IA-2(1)"],
                controls=[
                    Control(
                        control_id="CTRL-01",
                        description="Require MFA for IAM users",
                        control_owner="IAM Team",
                        frequency=ControlFrequency.CONTINUOUS,
                        nature=ControlNature.AUTOMATED,
                        control_type=ControlType.PREVENTIVE,
                        key_control=True,
                        testing_procedures=ControlTesting(
                            test_of_design=[
                                ControlTestStep(
                                    step_description="Inspect MFA config",
                                    expected_result="MFA enforced",
                                )
                            ],
                            test_of_effectiveness=[
                                ControlTestStep(
                                    step_description="Sample IAM users",
                                    expected_result="All users have MFA",
                                )
                            ],
                        ),
                    )
                ],
            )
        ],
    )


def _sample_papers() -> WorkingPaperSchema:
    return WorkingPaperSchema(
        theme="AWS IAM",
        findings=[
            AuditFindingSchema(
                control_id="CTRL-01",
                tod_conclusion=DesignConclusion.EFFECTIVE,
                toe_conclusion=OperatingConclusion.NOT_TESTED,
                result=FindingResult.NO_EXCEPTION,
                test_conclusion="MFA policy configured.",
                vault_id_reference="00000000-0000-0000-0000-000000000001",
                exact_quote_from_evidence="MFAEnabled: true for all sampled IAM users",
            )
        ],
    )


def _sample_report() -> FinalReportSchema:
    return FinalReportSchema(
        executive_summary="Summary text.",
        detailed_report="Detailed text.",
        compliance_tone_approved=True,
        deficiency_scale=DeficiencyScale.RISK_RATING,
        deficiency_evaluations=[],
    )


def _flow_ready_for_phase_2(*, expected_fp: str = "", monkeypatch=None) -> AuditFlow:
    flow = AuditFlow()
    flow.state.theme = "AWS IAM"
    flow.state.business_context = "Prod AWS"
    flow.state.frameworks = ["NIST SP 800-53"]
    flow.record_preparer(PREPARER, expected_account_fingerprint=expected_fp)
    flow.begin_phase_1()
    flow.state.racm_plan = _sample_racm()
    flow.machine.complete_phase_1()
    flow._commit_status()
    flow.begin_phase_2(REVIEWER_1)
    assert flow.state.status == AuditStatus.RUNNING_PHASE_2.value
    return flow


def _fake_sts(account: str):
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:iam::{account}:user/auditor",
    }
    return sts


def _fake_sts_error(exc: Exception):
    sts = MagicMock()
    sts.get_caller_identity.side_effect = exc
    return sts


def _xlsx_info_dict(data: bytes) -> dict[str, str]:
    wb = load_workbook(io.BytesIO(data), data_only=True)
    ws = wb["Export Info"]
    return {
        str(row[0]): "" if row[1] is None else str(row[1])
        for row in ws.iter_rows(min_row=2, values_only=True)
        if row and row[0] is not None
    }


@pytest.fixture
def api_client(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
    return TestClient(app)


class TestAwsIdentityHelper:
    def test_valid_account_id_formats_normalize_identically(self, monkeypatch):
        from swarm.aws_identity import (
            account_fingerprint,
            resolve_expected_account_fingerprint,
        )

        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        fp_plain = account_fingerprint(TEST_ACCOUNT)
        fp_hyphen = account_fingerprint(TEST_ACCOUNT_HYPHEN)
        fp_resolved = resolve_expected_account_fingerprint(
            expected_account_id=TEST_ACCOUNT_HYPHEN
        )

        assert fp_plain == _expected_sha256_fp(TEST_ACCOUNT)
        assert fp_plain == fp_hyphen == fp_resolved
        assert TEST_ACCOUNT not in fp_plain
        assert TEST_ACCOUNT_HYPHEN not in fp_plain

    def test_keyed_hmac_fingerprint_when_vault_key_set(self, monkeypatch):
        from swarm.aws_identity import account_fingerprint

        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        unkeyed = account_fingerprint(TEST_ACCOUNT)
        assert unkeyed.startswith("sha256:")

        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", TEST_KEY_B64)
        keyed = account_fingerprint(TEST_ACCOUNT)
        assert keyed.startswith("hmac-sha256:")
        assert keyed == _expected_hmac_fp(TEST_ACCOUNT)
        assert keyed != unkeyed
        assert TEST_ACCOUNT not in keyed

    @pytest.mark.parametrize(
        "bad",
        [
            "12345678901",
            "1234567890123",
            "1234-5678-901a",
            "12-3456-789012",
            "1234 5678 9012",
            "not-an-account",
            "123456789012\n",
            "\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff10\uff11\uff12",
        ],
    )
    def test_invalid_expected_account_id_rejected_without_echoing(self, bad):
        from swarm.aws_identity import resolve_expected_account_fingerprint

        with pytest.raises(ValueError) as exc_info:
            resolve_expected_account_fingerprint(expected_account_id=bad)
        assert bad.strip() not in str(exc_info.value)

    @pytest.mark.parametrize(
        "valid_fp",
        [
            "sha256:0123456789abcdef",
            "hmac-sha256:fedcba9876543210",
        ],
    )
    def test_valid_expected_account_fingerprint(self, valid_fp):
        from swarm.aws_identity import (
            resolve_expected_account_fingerprint,
            validate_account_fingerprint,
        )

        assert validate_account_fingerprint(valid_fp) == valid_fp
        assert (
            resolve_expected_account_fingerprint(expected_account_fingerprint=valid_fp)
            == valid_fp
        )

    @pytest.mark.parametrize(
        "bad_fp",
        [
            "md5:0123456789abcdef",
            "sha256:0123456789abcde",
            "sha256:0123456789abcdef0",
            "sha256:0123456789ABCDEF",
            "sha256:zzzzzzzzzzzzzzzz",
            "123456789012",
            "hmac-sha256:0123456789abcdef\n",
        ],
    )
    def test_invalid_expected_account_fingerprint_rejected(self, bad_fp):
        from swarm.aws_identity import validate_account_fingerprint

        with pytest.raises(ValueError):
            validate_account_fingerprint(bad_fp)

    def test_both_supplied_rejected(self):
        from swarm.aws_identity import resolve_expected_account_fingerprint

        with pytest.raises(ValueError, match="at most one"):
            resolve_expected_account_fingerprint(
                expected_account_id=TEST_ACCOUNT,
                expected_account_fingerprint="sha256:0123456789abcdef",
            )

    def test_fetch_caller_account_fingerprint_uses_sts_and_redacts_errors(
        self, monkeypatch
    ):
        from swarm.aws_identity import (
            AccountFingerprintError,
            fetch_caller_account_fingerprint,
        )

        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        fp = fetch_caller_account_fingerprint(sts_client=_fake_sts(TEST_ACCOUNT))
        assert fp == _expected_sha256_fp(TEST_ACCOUNT)
        assert TEST_ACCOUNT not in fp

        err = ClientError(
            {
                "Error": {
                    "Code": "ExpiredToken",
                    "Message": f"Token expired for arn:aws:iam::{TEST_ACCOUNT}:user/a",
                }
            },
            "GetCallerIdentity",
        )
        with pytest.raises(AccountFingerprintError) as exc_info:
            fetch_caller_account_fingerprint(sts_client=_fake_sts_error(err))
        assert TEST_ACCOUNT not in str(exc_info.value)

    def test_compare_algorithm_mismatch_and_missing_key_fail_closed(self, monkeypatch):
        from swarm.aws_identity import (
            AccountFingerprintError,
            account_fingerprint,
            verify_account_fingerprint,
        )

        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", TEST_KEY_B64)
        hmac_fp = account_fingerprint(TEST_ACCOUNT)
        assert hmac_fp.startswith("hmac-sha256:")

        # Missing VAULT_ENCRYPTION_KEY for hmac-sha256 expected fingerprint.
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        with pytest.raises(AccountFingerprintError, match="VAULT_ENCRYPTION_KEY"):
            verify_account_fingerprint(hmac_fp, account_fingerprint(TEST_ACCOUNT))

        # Key present, but expected is unkeyed sha256 -> algorithm mismatch fails closed.
        unkeyed_fp = account_fingerprint(TEST_ACCOUNT)
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", TEST_KEY_B64)
        with pytest.raises(AccountFingerprintError, match="algorithm"):
            verify_account_fingerprint(unkeyed_fp, account_fingerprint(TEST_ACCOUNT))


class TestAuditStateAndPhase2Preflight:
    def test_state_defaults_and_authoritative_trail(self, monkeypatch):
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        assert AuditState().expected_account_fingerprint == ""
        assert AuditState().aws_account_fingerprint == ""

        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = AuditFlow()
        flow.record_preparer(PREPARER, expected_account_fingerprint=expected_fp)
        assert flow.state.expected_account_fingerprint == expected_fp
        assert (
            flow.state.approval_trail[0]["expected_account_fingerprint"] == expected_fp
        )

        # Tampering with state does not change authoritative value.
        flow.state.expected_account_fingerprint = ""
        assert flow.expected_account_fingerprint() == expected_fp

        # Blank expected fingerprint is also sealed so state tampering cannot invent one.
        blank_flow = AuditFlow()
        blank_flow.record_preparer(PREPARER)
        assert blank_flow.state.approval_trail[0]["expected_account_fingerprint"] == ""
        blank_flow.state.expected_account_fingerprint = expected_fp
        assert blank_flow.expected_account_fingerprint() == ""

        # Legacy audit_created without key falls back to state.
        legacy_flow = AuditFlow()
        legacy_flow.record_preparer(PREPARER)
        legacy_flow.state.approval_trail[0].pop("expected_account_fingerprint", None)
        legacy_flow.state.expected_account_fingerprint = expected_fp
        assert legacy_flow.expected_account_fingerprint() == expected_fp

    def test_phase_2_skipped_in_demo_mode(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)

        with patch("swarm.aws_identity.fetch_caller_account_fingerprint") as mock_fetch:
            flow.generate_fieldwork()
            mock_fetch.assert_not_called()

        assert flow.state.aws_account_fingerprint == ""

    def test_phase_2_match_records_observed_fingerprint(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)

        fake_crew = MagicMock()
        fake_crew.kickoff.return_value = SimpleNamespace(
            tasks_output=[
                SimpleNamespace(
                    name="eval_qa_gate_task", pydantic=SimpleNamespace(approved=True)
                ),
                SimpleNamespace(
                    name="execution_evaluation_task", pydantic=_sample_papers()
                ),
            ]
        )

        with (
            patch(
                "swarm.audit_flow.collected_evidence_source",
                return_value="client",
            ),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts(TEST_ACCOUNT),
            ),
            patch.object(flow, "_build_crew", return_value=fake_crew),
            patch.object(flow, "_evidence_rejection", return_value=None),
            patch.object(flow, "_completeness_violations", return_value=[]),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.WAITING_HUMAN_GATE_2.value
        assert flow.state.aws_account_fingerprint == expected_fp
        assert TEST_ACCOUNT not in json.dumps(flow.state.model_dump(mode="json"))
        checked = [
            e
            for e in flow.state.approval_trail
            if e.get("action") == "aws_account_checked"
        ]
        assert len(checked) == 1
        assert checked[0]["aws_account_fingerprint"] == expected_fp
        assert checked[0]["expected_account_fingerprint"] == expected_fp
        assert checked[0]["result"] == "matched"
        assert flow.verify_trail()["ok"] is True

    def test_phase_2_mismatch_fails_closed_with_zero_crew_calls(
        self, monkeypatch, caplog
    ):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        other_fp = _expected_sha256_fp(OTHER_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)
        build_crew = MagicMock()

        with (
            caplog.at_level(logging.WARNING),
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts(OTHER_ACCOUNT),
            ),
            patch.object(flow, "_build_crew", build_crew),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        build_crew.assert_not_called()
        assert expected_fp in (flow.state.qa_rejection_reason or "")
        assert other_fp in (flow.state.qa_rejection_reason or "")
        assert TEST_ACCOUNT not in (flow.state.qa_rejection_reason or "")
        assert OTHER_ACCOUNT not in (flow.state.qa_rejection_reason or "")
        assert TEST_ACCOUNT not in caplog.text
        assert OTHER_ACCOUNT not in caplog.text
        assert OTHER_ACCOUNT not in json.dumps(flow.state.model_dump(mode="json"))

    def test_phase_2_missing_key_for_hmac_fails_closed(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", TEST_KEY_B64)
        from swarm.aws_identity import account_fingerprint

        expected_fp = account_fingerprint(TEST_ACCOUNT)
        assert expected_fp.startswith("hmac-sha256:")

        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)
        build_crew = MagicMock()

        with (
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts(TEST_ACCOUNT),
            ),
            patch.object(flow, "_build_crew", build_crew),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        build_crew.assert_not_called()
        assert "VAULT_ENCRYPTION_KEY" in (flow.state.qa_rejection_reason or "")
        assert TEST_ACCOUNT not in (flow.state.qa_rejection_reason or "")

    def test_phase_2_sts_failure_with_expected_fails_closed(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)
        build_crew = MagicMock()

        with (
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts_error(NoCredentialsError()),
            ),
            patch.object(flow, "_build_crew", build_crew),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        build_crew.assert_not_called()

    def test_phase_2_sts_failure_without_expected_degrades_cleanly(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        flow = _flow_ready_for_phase_2(expected_fp="")

        fake_crew = MagicMock()
        fake_crew.kickoff.return_value = SimpleNamespace(
            tasks_output=[
                SimpleNamespace(
                    name="eval_qa_gate_task", pydantic=SimpleNamespace(approved=True)
                ),
                SimpleNamespace(
                    name="execution_evaluation_task", pydantic=_sample_papers()
                ),
            ]
        )

        with (
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts_error(NoCredentialsError()),
            ),
            patch.object(flow, "_build_crew", return_value=fake_crew),
            patch.object(flow, "_evidence_rejection", return_value=None),
            patch.object(flow, "_completeness_violations", return_value=[]),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.WAITING_HUMAN_GATE_2.value
        assert flow.state.aws_account_fingerprint == ""

    def test_phase_2_tampered_state_cannot_bypass_sealed_expected_fp(self, monkeypatch):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)
        flow.state.expected_account_fingerprint = ""
        build_crew = MagicMock()

        with (
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch(
                "swarm.aws_identity.boto3.client",
                return_value=_fake_sts(OTHER_ACCOUNT),
            ),
            patch.object(flow, "_build_crew", build_crew),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        build_crew.assert_not_called()

    def test_carried_feedback_skips_aws_account_checked_entry(self, monkeypatch):
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=expected_fp)
        flow._stamp_trail(
            "Return for rework (Fieldwork)",
            REVIEWER_1,
            "return_for_rework",
            notes="Fix CTRL-01 evidence",
        )
        flow._stamp_trail(
            "AWS account check (Fieldwork)",
            "",
            "aws_account_checked",
            expected_account_fingerprint=expected_fp,
            aws_account_fingerprint=expected_fp,
            result="matched",
        )
        fb = flow._carried_feedback(2)
        assert fb is not None
        assert "Fix CTRL-01 evidence" in fb


class TestApiAndExports:
    def test_api_converts_account_id_and_never_stores_or_returns_raw_id(
        self, api_client, caplog
    ):
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        with caplog.at_level(logging.DEBUG):
            resp = api_client.post(
                "/api/sessions",
                headers=AUTH_HEADERS,
                json={
                    "theme": "AWS Security",
                    "business_context": "Prod account",
                    "prepared_by": PREPARER,
                    "expected_account_id": TEST_ACCOUNT_HYPHEN,
                },
            )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["expected_account_fingerprint"] == expected_fp
        assert body["aws_account_fingerprint"] == ""
        assert TEST_ACCOUNT not in resp.text
        assert TEST_ACCOUNT_HYPHEN not in resp.text
        assert TEST_ACCOUNT not in caplog.text
        assert TEST_ACCOUNT_HYPHEN not in caplog.text

        detail_resp = api_client.get(
            f"/api/sessions/{body['session_id']}", headers=AUTH_HEADERS
        )
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["expected_account_fingerprint"] == expected_fp
        assert detail["aws_account_fingerprint"] == ""
        assert TEST_ACCOUNT not in detail_resp.text
        assert TEST_ACCOUNT_HYPHEN not in detail_resp.text
        assert (
            detail["approval_trail"][0]["expected_account_fingerprint"] == expected_fp
        )

    def test_api_with_document_and_validation_errors(self, api_client):
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        ok_doc = api_client.post(
            "/api/sessions/with-document",
            headers=AUTH_HEADERS,
            data={
                "theme": "AWS Security",
                "business_context": "Scope",
                "prepared_by": PREPARER,
                "expected_account_id": TEST_ACCOUNT,
            },
            files={"document": ("scope.txt", b"scope document text", "text/plain")},
        )
        assert ok_doc.status_code == 201, ok_doc.text
        assert ok_doc.json()["expected_account_fingerprint"] == expected_fp
        assert TEST_ACCOUNT not in ok_doc.text

        # Supplying both fails with 422.
        both = api_client.post(
            "/api/sessions",
            headers=AUTH_HEADERS,
            json={
                "theme": "AWS Security",
                "business_context": "Prod",
                "prepared_by": PREPARER,
                "expected_account_id": TEST_ACCOUNT,
                "expected_account_fingerprint": expected_fp,
            },
        )
        assert both.status_code == 422
        assert TEST_ACCOUNT not in both.text

        # Malformed expected_account_id fails with 422 without echoing it.
        bad_id = api_client.post(
            "/api/sessions",
            headers=AUTH_HEADERS,
            json={
                "theme": "AWS Security",
                "business_context": "Prod",
                "prepared_by": PREPARER,
                "expected_account_id": "1234-bad-9012",
            },
        )
        assert bad_id.status_code == 422
        assert "1234-bad-9012" not in bad_id.text

        # Malformed expected_account_fingerprint fails with 422.
        bad_fp = api_client.post(
            "/api/sessions",
            headers=AUTH_HEADERS,
            json={
                "theme": "AWS Security",
                "business_context": "Prod",
                "prepared_by": PREPARER,
                "expected_account_fingerprint": "sha1:0123456789abcdef",
            },
        )
        assert bad_fp.status_code == 422

    def test_exports_include_fingerprints_and_omit_when_empty(self):
        expected_fp = _expected_sha256_fp(TEST_ACCOUNT)
        observed_fp = _expected_sha256_fp(TEST_ACCOUNT)
        ctx = ExportContext(
            session_id="sess-fp-1",
            session_name="AWS Audit",
            status="COMPLETED",
            approvals=frozenset({1, 2, 3}),
            expected_account_fingerprint=expected_fp,
            aws_account_fingerprint=observed_fp,
        )
        trail = [
            {
                "gate": "Audit created",
                "human": PREPARER,
                "timestamp": "2026-12-27T10:00:00+00:00",
                "action": "audit_created",
                "expected_account_fingerprint": expected_fp,
            },
            {
                "gate": "AWS account check (Fieldwork)",
                "human": "",
                "timestamp": "2026-12-27T10:05:00+00:00",
                "action": "aws_account_checked",
                "expected_account_fingerprint": expected_fp,
                "aws_account_fingerprint": observed_fp,
                "result": "matched",
            },
        ]
        racm = _sample_racm()
        papers = _sample_papers()
        report = _sample_report()

        md = report_markdown(report, trail, ctx)
        assert f"Expected AWS account fingerprint: {expected_fp}" in md
        assert f"Observed AWS account fingerprint: {observed_fp}" in md
        assert f"expected AWS account fingerprint: {expected_fp}" in md
        assert TEST_ACCOUNT not in md

        oscal = json.loads(
            oscal_json(report, papers, racm, trail, ctx, theme="AWS IAM").decode()
        )
        meta_props = {
            p["name"]: p["value"]
            for p in oscal["assessment-results"]["metadata"]["props"]
        }
        assert meta_props["expected-account-fingerprint"] == expected_fp
        assert meta_props["aws-account-fingerprint"] == observed_fp
        assert TEST_ACCOUNT not in json.dumps(oscal)

        # Ensure aws_account_checked with empty human does not add a fake person party.
        parties = oscal["assessment-results"]["metadata"].get("parties", [])
        assert all(p["name"] != "" for p in parties)

        racm_info = _xlsx_info_dict(racm_xlsx(racm, ctx))
        assert racm_info["Expected AWS account fingerprint"] == expected_fp
        assert racm_info["Observed AWS account fingerprint"] == observed_fp

        wp_info = _xlsx_info_dict(working_papers_xlsx(papers, ctx, racm=racm))
        assert wp_info["Expected AWS account fingerprint"] == expected_fp
        assert wp_info["Observed AWS account fingerprint"] == observed_fp

        # A check that could not cover the whole Prowler file says so.
        part = replace(
            ctx, aws_account_fingerprint="", account_check_result="credentials_only"
        )
        assert "Observed AWS account fingerprint: Not established" in report_markdown(
            report, trail, part
        )
        assert _xlsx_info_dict(racm_xlsx(racm, part))[
            "Observed AWS account fingerprint"
        ].startswith("Not established")

        # Empty fingerprints are omitted from exports.
        empty_ctx = ExportContext(
            session_id="sess-fp-2",
            session_name="Legacy Audit",
            status="COMPLETED",
            approvals=frozenset({1, 2, 3}),
        )
        empty_md = report_markdown(report, [], empty_ctx)
        assert "AWS account fingerprint" not in empty_md
        empty_oscal = json.loads(
            oscal_json(report, papers, racm, [], empty_ctx, theme="AWS IAM").decode()
        )
        empty_meta_props = {
            p["name"]: p["value"]
            for p in empty_oscal["assessment-results"]["metadata"]["props"]
        }
        assert "expected-account-fingerprint" not in empty_meta_props
        assert "aws-account-fingerprint" not in empty_meta_props
        empty_info = _xlsx_info_dict(racm_xlsx(racm, empty_ctx))
        assert "Expected AWS account fingerprint" not in empty_info
        assert "Observed AWS account fingerprint" not in empty_info

    def test_request_and_response_models_expose_only_fingerprints(self):
        req = CreateSessionRequest(
            theme="IAM",
            business_context="Prod",
            expected_account_id=TEST_ACCOUNT,
        )
        assert req.expected_account_id == TEST_ACCOUNT
        assert "expected_account_id" not in SessionSummary.model_fields
        assert "expected_account_id" not in SessionDetail.model_fields
        assert "expected_account_fingerprint" in SessionSummary.model_fields
        assert "aws_account_fingerprint" in SessionSummary.model_fields
        assert "expected_account_fingerprint" in SessionDetail.model_fields
        assert "aws_account_fingerprint" in SessionDetail.model_fields


FIXTURES = Path(__file__).parent / "fixtures" / "findings"
FIXTURE_ACCOUNT = "123456789012"


@pytest.fixture
def live(monkeypatch):
    """Phase 2 against a (fake) real account, with client evidence allowed."""
    monkeypatch.setenv("DEMO_MODE", "0")
    monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
    monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("PROWLER_FINDINGS_PATH", raising=False)


def _run_phase_2(flow: AuditFlow, *accounts, qa=(True,), source="client") -> MagicMock:
    """Run fieldwork. ``accounts``: what STS answers per attempt (ID or exception);
    ``qa``: the QA verdict per attempt. Returns the crew builder."""
    crews = [
        MagicMock(
            kickoff=MagicMock(
                return_value=SimpleNamespace(
                    tasks_output=[
                        SimpleNamespace(
                            name="eval_qa_gate_task",
                            pydantic=SimpleNamespace(
                                approved=ok, rejection_reason="Redo it"
                            ),
                        ),
                        SimpleNamespace(
                            name="execution_evaluation_task", pydantic=_sample_papers()
                        ),
                    ]
                )
            )
        )
        for ok in qa
    ]
    sts = MagicMock()
    sts.get_caller_identity.side_effect = [
        a if isinstance(a, Exception) else {"Account": a} for a in accounts
    ]
    build_crew = MagicMock(side_effect=crews)
    with (
        patch("swarm.audit_flow.collected_evidence_source", return_value=source),
        patch("swarm.aws_identity.boto3.client", return_value=sts),
        patch.object(flow, "_build_crew", build_crew),
        patch.object(flow, "_evidence_rejection", return_value=None),
        patch.object(flow, "_completeness_violations", return_value=[]),
    ):
        flow.generate_fieldwork()
    return build_crew


def _checks(flow: AuditFlow) -> list[dict[str, str]]:
    return [
        e for e in flow.state.approval_trail if e["action"] == "aws_account_checked"
    ]


def _results(flow: AuditFlow) -> list[str]:
    return [e["result"] for e in _checks(flow)]


def _observed(flow: AuditFlow) -> str:
    from swarm.aws_identity import observed_account_fingerprint

    return observed_account_fingerprint(flow.state.approval_trail)


def _rework(flow: AuditFlow) -> None:
    flow.return_for_rework(2, REVIEWER_1, "Again")
    assert flow.state.status == AuditStatus.RUNNING_PHASE_2.value


class TestValidationErrorsNeverEchoInput:
    @pytest.mark.parametrize(
        "path, kwargs, kind",
        [
            (
                "",
                {
                    "json": {
                        "theme": "T",
                        "business_context": "C",
                        "expected_account_id": int(TEST_ACCOUNT),
                    }
                },
                "string_type",
            ),
            (
                "",
                {"json": {"theme": "T", "expected_account_id": TEST_ACCOUNT}},
                "missing",
            ),
            (
                "",
                {
                    "json": {
                        "theme": "T",
                        "business_context": "C",
                        "expected_account_id": TEST_ACCOUNT + " " * 60,
                    }
                },
                "string_too_long",
            ),
            (
                "/with-document",
                {
                    "data": {
                        "theme": "T",
                        "business_context": "C",
                        "expected_account_id": TEST_ACCOUNT + " " * 60,
                    },
                    "files": {"document": ("s.txt", b"text", "text/plain")},
                },
                "string_too_long",
            ),
            (
                "/with-document",
                {
                    "data": {"expected_account_id": TEST_ACCOUNT},
                    "files": {"document": ("s.txt", b"text", "text/plain")},
                },
                "missing",
            ),
            # A JSON body sent to the form endpoint.
            (
                "/with-document",
                {"json": {"expected_account_id": int(TEST_ACCOUNT)}},
                "missing",
            ),
        ],
    )
    def test_422_has_only_loc_msg_and_type(self, api_client, path, kwargs, kind):
        resp = api_client.post(f"/api/sessions{path}", headers=AUTH_HEADERS, **kwargs)
        assert resp.status_code == 422
        assert TEST_ACCOUNT not in resp.text
        detail = resp.json()["detail"]
        assert kind in [e["type"] for e in detail]
        assert all(set(e) == {"loc", "msg", "type"} for e in detail)

    def test_client_chosen_key_is_redacted_in_the_message(self, api_client):
        resp = api_client.post(
            "/api/sessions/any/decisions",
            headers=AUTH_HEADERS,
            json={
                "decision_type": "sign_off",
                "subject_type": "finding",
                "subject_id": "CTRL-01",
                "rationale": "ok",
                "values": {TEST_ACCOUNT: 1},
            },
        )
        assert resp.status_code == 422
        assert "values.[REDACTED] must be a string" in resp.text
        assert TEST_ACCOUNT not in resp.text


class TestObservedAccountComesFromTheTrail:
    def test_edited_state_does_not_change_api_or_export(self, api_client):
        from api.job_store import set_flow
        from api.routers.sessions import _aws_account_fingerprint, _repo

        body = api_client.post(
            "/api/sessions",
            headers=AUTH_HEADERS,
            json={
                "theme": "AWS",
                "business_context": "Prod",
                "prepared_by": PREPARER,
            },
        ).json()
        sid = body["session_id"]
        flow = _repo.load(sid).flow
        flow.state.racm_plan = _sample_racm()
        flow._stamp_account_check(
            "observed", _expected_sha256_fp(TEST_ACCOUNT), attempt=1
        )
        flow.state.aws_account_fingerprint = _expected_sha256_fp(OTHER_ACCOUNT)
        set_flow(sid, flow)

        sealed = _expected_sha256_fp(TEST_ACCOUNT)
        detail = api_client.get(f"/api/sessions/{sid}", headers=AUTH_HEADERS).json()
        assert detail["aws_account_fingerprint"] == sealed
        stored = {"state_snapshot": flow.state.model_dump(mode="json")}
        assert _aws_account_fingerprint(stored, None) == sealed
        xlsx = api_client.get(
            f"/api/sessions/{sid}/export/racm.xlsx", headers=AUTH_HEADERS
        )
        assert xlsx.status_code == 200, xlsx.text
        info = _xlsx_info_dict(xlsx.content)
        assert info["Observed AWS account fingerprint"] == sealed

    def test_later_run_that_cannot_check_hides_the_earlier_account(self, live):
        flow = _flow_ready_for_phase_2()
        _run_phase_2(flow, TEST_ACCOUNT)
        assert _observed(flow) == _expected_sha256_fp(TEST_ACCOUNT)

        _rework(flow)
        _run_phase_2(flow, NoCredentialsError())
        assert _results(flow) == ["observed", "unavailable"]
        assert _observed(flow) == flow.state.aws_account_fingerprint == ""

    def test_later_run_that_skips_the_check_hides_the_earlier_account(
        self, live, monkeypatch
    ):
        flow = _flow_ready_for_phase_2()
        _run_phase_2(flow, TEST_ACCOUNT)
        _rework(flow)
        monkeypatch.setenv(
            "PROWLER_FINDINGS_PATH", str(FIXTURES / "prowler_ocsf_sample.json")
        )
        _run_phase_2(flow)
        assert _results(flow) == ["observed", "skipped"]
        assert _observed(flow) == ""

    def test_later_demo_run_hides_the_earlier_account(self, live, monkeypatch):
        flow = _flow_ready_for_phase_2()
        _run_phase_2(flow, TEST_ACCOUNT)
        _rework(flow)
        monkeypatch.setenv("DEMO_MODE", "1")
        _run_phase_2(flow)
        assert _results(flow) == ["observed", "skipped"]
        assert _observed(flow) == ""

    def test_retry_is_not_compared_with_an_earlier_run(self, live):
        flow = _flow_ready_for_phase_2()
        _run_phase_2(flow, OTHER_ACCOUNT)
        _rework(flow)
        _run_phase_2(flow, NoCredentialsError(), TEST_ACCOUNT, qa=(False, True))
        assert flow.state.status == AuditStatus.WAITING_HUMAN_GATE_2.value
        assert _results(flow) == ["observed", "unavailable", "observed"]
        assert _observed(flow) == _expected_sha256_fp(TEST_ACCOUNT)

    def test_account_that_changes_within_a_run_stops_it(self, live):
        flow = _flow_ready_for_phase_2()
        crew = _run_phase_2(flow, TEST_ACCOUNT, OTHER_ACCOUNT, qa=(False, True))
        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        assert crew.call_count == 1
        assert _results(flow) == ["observed", "mismatch"]
        assert _observed(flow) == ""

    def test_retry_with_the_same_outcome_adds_no_entry(self, live):
        flow = _flow_ready_for_phase_2(expected_fp=_expected_sha256_fp(TEST_ACCOUNT))
        _run_phase_2(flow, TEST_ACCOUNT, TEST_ACCOUNT, qa=(False, True))
        assert _results(flow) == ["matched"]


class TestScannerFileAccount:
    def _bound(self) -> AuditFlow:
        return _flow_ready_for_phase_2(expected_fp=_expected_sha256_fp(FIXTURE_ACCOUNT))

    @pytest.mark.parametrize(
        "name", ["prowler_ocsf_sample.json", "prowler_legacy_sample.json"]
    )
    @pytest.mark.parametrize("skipped", [False, True])
    def test_file_from_the_expected_account_matches_if_all_of_it_was_read(
        self, live, monkeypatch, tmp_path, name, skipped
    ):
        records = json.loads((FIXTURES / name).read_text())
        file = tmp_path / "scan.json"
        # The last record of both samples is one the parser skips.
        file.write_text(json.dumps(records if skipped else records[:-1]))
        monkeypatch.setenv("PROWLER_FINDINGS_PATH", str(file))
        flow = self._bound()
        crew = _run_phase_2(flow, FIXTURE_ACCOUNT)
        assert _results(flow) == ["credentials_only" if skipped else "matched"]
        crew.assert_called_once()

    @pytest.mark.parametrize(
        "arn, result",
        [
            (f"arn:aws:iam::{OTHER_ACCOUNT}:user/x", "scanner_file_mismatch"),
            (f"arn:aws:iam::{FIXTURE_ACCOUNT}:user/x", "credentials_only"),
            ("arn:aws:iam::aws:policy/ReadOnlyAccess", "credentials_only"),
            ("arn:aws:s3:::a-bucket", "credentials_only"),
        ],
    )
    def test_arn_of_a_finding_without_an_account(
        self, live, monkeypatch, tmp_path, arn, result
    ):
        records = json.loads((FIXTURES / "prowler_legacy_sample.json").read_text())[:1]
        del records[0]["AccountId"]
        records[0]["ResourceArn"] = arn
        file = tmp_path / "scan.json"
        file.write_text(json.dumps(records))
        monkeypatch.setenv("PROWLER_FINDINGS_PATH", str(file))
        flow = self._bound()
        _run_phase_2(flow, FIXTURE_ACCOUNT)
        assert _results(flow) == [result]

    @pytest.mark.parametrize(
        "name, path",
        [
            ("prowler_ocsf_sample.json", ("cloud", "account", "uid")),
            ("prowler_legacy_sample.json", ("AccountId",)),
        ],
    )
    @pytest.mark.parametrize(
        "account, result",
        [
            (OTHER_ACCOUNT, "scanner_file_mismatch"),
            ("not-an-aws-account", "scanner_file_mismatch"),
            (None, "credentials_only"),
        ],
    )
    def test_one_finding_decides(
        self, live, monkeypatch, tmp_path, caplog, name, path, account, result
    ):
        records = json.loads((FIXTURES / name).read_text())[:-1]
        target = records[1]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = account
        file = tmp_path / "scan.json"
        file.write_text(json.dumps(records))
        monkeypatch.setenv("PROWLER_FINDINGS_PATH", str(file))
        flow = self._bound()
        crew = _run_phase_2(flow, FIXTURE_ACCOUNT)

        assert _results(flow) == [result]
        assert _observed(flow) == ""
        if account is None:
            crew.assert_called_once()
        else:
            crew.assert_not_called()
            assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
            assert "not from the expected AWS account" in (
                flow.state.qa_rejection_reason or ""
            )
        text = json.dumps(flow.state.model_dump(mode="json")) + caplog.text
        assert OTHER_ACCOUNT not in text
        assert FIXTURE_ACCOUNT not in text

    @pytest.mark.parametrize("name", ["missing.json", "prowler_malformed.json"])
    def test_file_that_cannot_be_read_fails_closed(self, live, monkeypatch, name):
        monkeypatch.setenv("PROWLER_FINDINGS_PATH", str(FIXTURES / name))
        flow = self._bound()
        crew = _run_phase_2(flow, FIXTURE_ACCOUNT)
        crew.assert_not_called()
        assert _results(flow) == ["error"]
        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value

    def test_security_hub_summary_counts_accounts_without_naming_them(self):
        from swarm.tools.findings_checks import (
            build_securityhub_summary,
            parse_asff_records,
        )

        records = json.loads((FIXTURES / "securityhub_asff_sample.json").read_text())
        records[0]["AwsAccountId"] = OTHER_ACCOUNT
        text = build_securityhub_summary(
            parse_asff_records(records), filters={}, truncated=False
        )
        assert "Distinct AWS accounts named in these findings: 2" in text.split("\n")


class TestAutomatedEntries:
    def test_entry_is_marked_system_and_verifies(self, live):
        fp = _expected_sha256_fp(TEST_ACCOUNT)
        flow = _flow_ready_for_phase_2(expected_fp=fp)
        _run_phase_2(flow, TEST_ACCOUNT)
        entry = _checks(flow)[0]
        assert set(entry) == {
            "gate",
            "human",
            "timestamp",
            "action",
            "identity_source",
            "result",
            "expected_account_fingerprint",
            "aws_account_fingerprint",
            "hash_alg",
            "prev_hash",
            "entry_hash",
        }
        assert (entry["human"], entry["identity_source"]) == ("", "system")
        assert flow.verify_trail()["ok"] is True

        ctx = ExportContext(session_id="s", session_name="n", status="COMPLETED")
        doc = oscal_json(
            _sample_report(),
            _sample_papers(),
            _sample_racm(),
            flow.state.approval_trail,
            ctx,
            theme="AWS IAM",
        ).decode()
        assert "aws_account_checked by system" in doc
        assert "by unknown" not in doc

    def test_no_reviewer_action_can_claim_to_be_the_system(self):
        with pytest.raises(ValueError, match="identity_source"):
            AuditFlow().record_preparer(PREPARER, identity_source="system")

    def test_failed_save_after_a_check_still_ends_in_error(self, live):
        from api.routers.sessions import _reviewer_entries, _stop_phase

        flow = _flow_ready_for_phase_2()
        entries = _reviewer_entries(flow)
        _run_phase_2(flow, TEST_ACCOUNT)
        with patch("api.routers.sessions._repo"):
            _stop_phase("sid", flow, 2, "not saved", entries)
        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value


class TestTrailAndKey:
    @pytest.mark.parametrize("edit", ["remove", "blank"])
    def test_changed_trail_cannot_unbind_an_audit(self, live, edit):
        flow = _flow_ready_for_phase_2(expected_fp=_expected_sha256_fp(TEST_ACCOUNT))
        assert flow.state.approval_trail[0]["action"] == "audit_created"
        if edit == "remove":
            del flow.state.approval_trail[0]
        else:
            flow.state.approval_trail[0]["expected_account_fingerprint"] = ""
        flow.state.expected_account_fingerprint = ""
        crew = _run_phase_2(flow, OTHER_ACCOUNT)
        crew.assert_not_called()
        assert flow.state.status == AuditStatus.ERROR_PHASE_2.value
        assert _results(flow) == []  # nothing is added to a broken trail
        assert "does not verify" in (flow.state.qa_rejection_reason or "")

    @pytest.mark.parametrize("new_key", [None, "x"])
    def test_replaced_or_removed_key_stops_a_bound_audit(
        self, live, monkeypatch, new_key
    ):
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", TEST_KEY_B64)
        flow = _flow_ready_for_phase_2(expected_fp=_expected_hmac_fp(TEST_ACCOUNT))
        if new_key:
            other = base64.urlsafe_b64encode(new_key.encode() * 32).decode("ascii")
            monkeypatch.setenv("VAULT_ENCRYPTION_KEY", other)
        else:
            monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
        crew = _run_phase_2(flow, TEST_ACCOUNT)
        crew.assert_not_called()
        assert _results(flow) == ([] if new_key else ["error"])
        assert "VAULT_ENCRYPTION_KEY" in (flow.state.qa_rejection_reason or "")

    def test_mismatch_mentions_a_changed_key(self):
        from swarm.aws_identity import (
            AccountFingerprintError,
            verify_account_fingerprint,
        )

        with pytest.raises(AccountFingerprintError, match="KEY changed since"):
            verify_account_fingerprint(
                "hmac-sha256:" + "a" * 16, "hmac-sha256:" + "b" * 16
            )
        with pytest.raises(AccountFingerprintError) as plain:
            verify_account_fingerprint("sha256:" + "a" * 16, "sha256:" + "b" * 16)
        assert "KEY" not in str(plain.value)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("saw sha256:ab123456789012cd.", None),
        ("saw hmac-sha256:123456789012abcd", None),
        # Anything that is not exactly a fingerprint is still redacted.
        ("sha256:123456789012", "sha256:[REDACTED]"),
        ("sha256:123456789012ab", "sha256:[REDACTED]ab"),
        ("sha256:ab123456789012cdef", "sha256:ab[REDACTED]cdef"),
        ("ab123456789012cd", "ab[REDACTED]cd"),  # pragma: allowlist secret
        ("sha256:1234-5678-9012ab", "sha256:[REDACTED]ab"),
        (
            "sha256:ab123456789012cd 123456789012",
            "sha256:ab123456789012cd [REDACTED]",
        ),
    ],
)
def test_error_text_keeps_whole_fingerprints_only(text, expected):
    assert redact_error_text(text) == (expected or text)
