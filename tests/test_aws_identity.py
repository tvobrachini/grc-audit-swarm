"""Tests for PR 6a: AWS account fingerprint binding and Phase 2 pre-flight check."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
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
from swarm.evidence import derive_labelled_key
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
