"""A denied read never supports "No exception" (ADR-002).

The AWS account is simulated with moto; selected calls are then denied, and the
findings go through the real tools, vault, QA retry path and Gate 2.
"""

import io
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from flow_builders import (
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_flow,
    make_racm,
    make_report,
    run_phase,
)
from openpyxl import load_workbook
from test_oscal_ar import SCHEMA_PATH, _OscalValidator

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals.aws_sim import simulated_account
from swarm import evidence
from swarm.audit_flow import AuditFlow, UnverifiedEvidenceError
from swarm.evidence import (
    WHOLE_LINES,
    EvidenceAssuranceProtocol,
    collection_status,
    failing_members,
    failure_note,
    incomplete_collections,
    pass_notes,
    pass_objection,
    quoted_check_failures,
    unsupported_passes,
    unverified_findings,
)
from swarm.schema import AuditFindingSchema, WorkingPaperSchema
from swarm.tools import aws_tools, findings_checks, findings_tools
from swarm.tools.aws_checks import BPA_FLAGS, NO_PASSWORD_POLICY_FINDING
from swarm.tools.findings_checks import (
    _ASFF_STATUSES,
    _PROWLER_STATUSES,
    build_securityhub_summary,
    parse_asff_records,
)
from swarm.trail import verify_trail

SID = "5f0c1c1e-0000-4000-8000-000000000001"
GATE_2 = "WAITING_HUMAN_GATE_2"
BUCKET = "acme-payroll-2026"
NAME_ONLY = f'"Bucket": "{BUCKET}"'
# Denied operation -> the one resource it is denied for, or None for all.
S3_READS = {
    "get_public_access_block": None,
    "get_bucket_policy_status": None,
    "get_bucket_acl": None,
}


class _Denying:
    """boto3 client (or paginator) that refuses the ``denied`` calls."""

    def __init__(self, client, denied):
        self._client, self._denied = client, denied

    def __getattr__(self, name):
        call = getattr(self._client, name)
        if name == "get_paginator":
            return lambda op: _Denying(
                call(op), {"paginate": self._denied[op]} if op in self._denied else {}
            )
        if name not in self._denied:
            return call

        def refuse(**kwargs):
            if self._denied[name] in (None, *kwargs.values()):
                error = {"Code": "AccessDenied", "Message": "not authorized"}
                raise ClientError({"Error": error}, name)
            return call(**kwargs)

        return refuse


def _record_path(record):
    return f"{EvidenceAssuranceProtocol._evidence_dir()}/{record['vault_id']}.json"


def _collect(tool, aws, denied=None):
    """Run one tool against a simulated account; return its vault record.

    ``denied``: service -> refused calls (see ``_Denying``).
    """
    with simulated_account(aws):
        real = aws_tools._boto_client
        with patch.object(
            aws_tools,
            "_boto_client",
            side_effect=lambda s: _Denying(real(s), (denied or {}).get(s, {})),
        ):
            output = getattr(aws_tools, tool).run("")
    vault_id = output.split("Vault ID: ")[1].split("\n")[0]
    with open(_record_path({"vault_id": vault_id}), encoding="utf-8") as f:
        return json.load(f)


def _buckets(*names):
    return {"buckets": [{"name": n} for n in names]}


def _denied_account():
    """The readiness review's case: only the bucket list could be read."""
    return _collect(
        "list_public_s3_buckets",
        _buckets(BUCKET),
        {"s3": S3_READS, "s3control": S3_READS},
    )


def _papers(record, quote, tod="Effective", toe="Not tested"):
    return WorkingPaperSchema(
        theme="AWS S3",
        findings=[
            AuditFindingSchema(
                control_id="CTRL-01",
                vault_id_reference=record["vault_id"],
                exact_quote_from_evidence=quote,
                tod_conclusion=tod,
                toe_conclusion=toe,
                test_conclusion="Tested.",
            )
        ],
    )


def _gate_2_flow(papers, status=GATE_2):
    flow = AuditFlow(initial_status=status)
    flow.state.racm_plan = make_racm()
    flow.state.working_papers = papers
    approve_earlier_gates(flow, 2)
    return flow


def _refusal(record, quote, **conclusions):
    """Why Gate 2 refuses a finding with this quote, or "" if it is approved.

    The quote itself is always in the record and verifies.
    """
    assert EvidenceAssuranceProtocol.verify_exact_quote(record["vault_id"], quote)
    flow = _gate_2_flow(_papers(record, quote, **conclusions))
    try:
        flow.begin_phase_3("Reviewer")
    except UnverifiedEvidenceError as exc:
        assert flow.state.status == GATE_2
        return str(exc)
    assert flow.state.status == "RUNNING_PHASE_3"
    return ""


class TestPassOnAPartialRecord:
    def test_review_case_is_refused_and_the_crew_told_why(self):
        record = _denied_account()
        assert record["metadata"]["collection_status"] == "partial"
        papers = _papers(record, NAME_ONLY)
        flow = make_flow(2)
        crew, _ = run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        assert crew.kickoff.call_count == 2
        assert flow.state.status == "QA_REJECTED_PHASE_2"
        feedback = crew.kickoff.call_args_list[1].kwargs["inputs"]["qa_feedback"]
        for text in (feedback, flow.state.qa_rejection_reason):
            assert "CTRL-01" in text
            assert "partial" in text
            assert "conclude 'Not tested', or 'Exception'" in text
            # Naming the Verdict only taught the model to quote that instead.
            assert "Verdict" not in text

    def test_crew_can_correct_itself_before_a_human_sees_it(self):
        record = _denied_account()
        not_tested = _papers(record, NAME_ONLY, tod="Not tested")
        flow = make_flow(2)
        run_phase(
            flow,
            2,
            [
                crew_result(2, APPROVED, _papers(record, NAME_ONLY)),
                crew_result(2, APPROVED, not_tested),
            ],
        )
        assert flow.state.status == "WAITING_HUMAN_GATE_2"

    def test_gate_2_refuses_it_too(self):
        assert "CTRL-01" in _refusal(_denied_account(), NAME_ONLY)

    def _overridden(self, papers):
        flow = make_flow(2)
        approve_earlier_gates(flow, 2)
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        flow.override_qa_rejection(2, "Supervisor", "Read in the console")
        return flow

    def test_override_is_recorded_and_lets_the_gate_be_approved(self):
        flow = self._overridden(_papers(_denied_account(), NAME_ONLY))
        entry = flow.state.approval_trail[-1]
        assert entry["unsupported_passes"] == "CTRL-01"
        assert "unverified_controls" not in entry
        assert "partial" in entry["qa_rejection_reason"]
        dossier = flow.state.current_human_dossier
        assert "against the evidence check for: CTRL-01" in dossier
        assert "unverified evidence" not in dossier
        assert verify_trail(flow.state.approval_trail)["status"] != "broken"
        flow.begin_phase_3("Reviewer")
        assert flow.state.status == "RUNNING_PHASE_3"

    @pytest.mark.parametrize("change", ["deleted", "altered"])
    def test_override_of_the_pass_does_not_waive_the_quote_check(self, change):
        record = _denied_account()
        flow = self._overridden(_papers(record, NAME_ONLY))
        path = Path(_record_path(record))
        if change == "deleted":
            path.unlink()
        else:
            path.write_text(json.dumps(record | {"mcp_source": "x", "sha256": "0"}))
        with pytest.raises(UnverifiedEvidenceError, match="do not verify"):
            flow.begin_phase_3("Reviewer")

    def test_override_of_the_quote_does_not_waive_the_pass_check(self):
        record = _denied_account()
        path = Path(_record_path(record))
        away = path.rename(path.with_suffix(".away"))
        flow = self._overridden(_papers(record, NAME_ONLY))
        entry = flow.state.approval_trail[-1]
        assert entry["unverified_controls"] == "CTRL-01"
        assert "unsupported_passes" not in entry
        assert "unverified evidence for: CTRL-01" in flow.state.current_human_dossier
        away.rename(path)
        with pytest.raises(UnverifiedEvidenceError, match="partial"):
            flow.begin_phase_3("Reviewer")

    def test_wrong_quote_from_a_partial_record_fails_both_checks(self):
        papers = _papers(_denied_account(), '"Bucket": "not-in-the-record"')
        entry = self._overridden(papers).state.approval_trail[-1]
        assert entry["unverified_controls"] == "CTRL-01"
        assert entry["unsupported_passes"] == "CTRL-01"

    def test_pass_that_a_reviewer_withdrew_does_not_block_gate_2(self):
        flow = _gate_2_flow(_papers(_denied_account(), NAME_ONLY))
        flow.record_decision(
            decision_type="challenge",
            subject_id="CTRL-01",
            decided_by="Reviewer",
            values={"tod_conclusion": "Not tested"},
            rationale="The reads were denied.",
        )
        flow.begin_phase_3("Reviewer")
        assert flow.state.status == "RUNNING_PHASE_3"

    def test_challenge_that_leaves_the_pass_does_not_lift_the_check(self):
        flow = _gate_2_flow(_papers(_denied_account(), NAME_ONLY))
        flow.record_decision(
            decision_type="challenge",
            subject_id="CTRL-01",
            decided_by="Reviewer",
            rationale="Thin.",
        )
        with pytest.raises(UnverifiedEvidenceError, match="partial"):
            flow.begin_phase_3("Reviewer")

    @pytest.mark.parametrize(
        "quote", ['"Verdict": "NOT_PUBLIC"', '"PolicyIsPublic": false']
    )
    def test_values_that_were_read_do_not_support_a_pass_either(self, quote):
        # The policy and the ACL decide the verdict; the account-level Block
        # Public Access that the control is about was denied.
        record = _collect(
            "list_public_s3_buckets", _buckets(BUCKET), {"s3control": S3_READS}
        )
        assert record["metadata"]["collection_status"] == "partial"
        assert "partial" in _refusal(record, quote)

    def test_one_undecided_bucket_leaves_the_others_without_a_pass(self):
        record = _collect(
            "list_public_s3_buckets",
            _buckets(BUCKET, "acme-web"),
            {"s3": {"get_bucket_acl": "acme-web"}},
        )
        assert '"Verdict": "UNKNOWN"' in record["raw_payload"]
        assert "partial" in _refusal(record, '"Verdict": "NOT_PUBLIC"')

    def test_record_without_a_verdict_never_supports_a_pass(self):
        aws = {"users": {"count": 3, "without_mfa": 0}}
        denied = {"iam": {"list_mfa_devices": "user-00"}}
        record = _collect("list_iam_users_with_mfa", aws, denied)
        assert "partial" in _refusal(record, '"MFA_Enabled": "Yes"')

    @pytest.mark.parametrize(
        "conclusions",
        [{"tod": "Ineffective"}, {"toe": "Exceptions noted"}],
        ids=str,
    )
    def test_exception_on_a_partial_record_is_not_blocked(self, conclusions):
        aws = {"users": {"count": 3, "without_mfa": 3}}
        denied = {"iam": {"list_mfa_devices": "user-00"}}
        record = _collect("list_iam_users_with_mfa", aws, denied)
        assert record["metadata"]["collection_status"] == "partial"
        assert _refusal(record, '"MFA_Enabled": "No"', **conclusions) == ""


class _Account:
    """boto3 stand-in for an account where every tool finds nothing wrong, with
    two of each resource. Logs each call; refuses those in ``denied``. A callable
    read gets the call's text arguments, to answer per resource."""

    READS = {
        "get_account_password_policy": {
            "PasswordPolicy": {"MinimumPasswordLength": 14}
        },
        "get_account_summary": {
            "SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}
        },
        "list_users": {"Users": [{"UserName": "ann"}, {"UserName": "bob"}]},
        "list_mfa_devices": {"MFADevices": [{"SerialNumber": "mfa"}]},
        "list_access_keys": {
            "AccessKeyMetadata": [
                {
                    "AccessKeyId": "AKIAEXAMPLE",
                    "Status": "Active",
                    "CreateDate": datetime.now(UTC),
                }
            ]
        },
        "list_buckets": {"Buckets": [{"Name": "payroll"}, {"Name": "website"}]},
        "get_public_access_block": {
            "PublicAccessBlockConfiguration": dict.fromkeys(BPA_FLAGS, True)
        },
        "get_bucket_policy_status": {"PolicyStatus": {"IsPublic": False}},
        "get_bucket_acl": {"Grants": []},
        "get_caller_identity": {"Account": "1", "Arn": "arn:aws:iam::1:user/auditor"},
        "describe_trails": {
            "trailList": [
                {
                    "Name": name,
                    "TrailARN": f"arn:aws:cloudtrail:::trail/{name}",
                    "HomeRegion": "sa-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
                for name in ("main", "second")
            ]
        },
        "get_trail_status": {"IsLogging": True},
        "get_event_selectors": {
            "EventSelectors": [
                {"ReadWriteType": "All", "IncludeManagementEvents": True}
            ]
        },
        "list_keys": {"Keys": [{"KeyId": "key-1"}, {"KeyId": "key-2"}]},
        "describe_key": {
            "KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled"}
        },
        "get_key_rotation_status": {"KeyRotationEnabled": True},
        "list_detectors": {"DetectorIds": ["detector-1", "detector-2"]},
        "get_detector": {"Status": "ENABLED"},
        "list_analyzers": {
            "analyzers": [
                {"name": n, "arn": f"arn:{n}", "type": "ACCOUNT", "status": "ACTIVE"}
                for n in ("one", "two")
            ]
        },
        "list_findings": {"findings": []},
    }

    def __init__(self, denied=()):
        self.meta = SimpleNamespace(region_name="sa-east-1")
        self.denied, self.calls = denied, []

    def _read(self, operation, kwargs):
        call = (operation, *(str(v) for v in kwargs.values() if isinstance(v, str)))
        self.calls.append(call)
        if call in self.denied or operation in self.denied:
            error = {"Code": "AccessDenied", "Message": "not authorized"}
            raise ClientError({"Error": error}, operation)
        answer = self.READS[operation]
        return answer(*call[1:]) if callable(answer) else answer

    def get_paginator(self, operation):
        return SimpleNamespace(paginate=lambda **kw: [self._read(operation, kw)])

    def __getattr__(self, operation):
        if operation not in self.READS:
            raise AttributeError(operation)
        return lambda **kw: self._read(operation, kw)


def test_no_denied_read_supports_a_pass_in_any_tool():
    """Deny each call a tool makes, for one resource and for all of them, and
    try every line of the record as the quote of a "No exception"."""
    accepted, tried = [], 0
    for tool in aws_tools._test_tools:
        healthy = _Account()
        with patch.object(aws_tools, "_boto_client", return_value=healthy):
            output = tool.run("")
        assert output.startswith("Vault ID: "), tool.name
        denials = {*healthy.calls, *(call[0] for call in healthy.calls)}
        for denied in denials:
            tried += 1
            with patch.object(
                aws_tools, "_boto_client", return_value=_Account({denied})
            ):
                output = tool.run("")
            (vault_id,) = re.findall(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-\w{12}", output)
            record = {"vault_id": vault_id}
            payload = json.loads(Path(_record_path(record)).read_text())["raw_payload"]
            findings = [
                f
                for line in {payload, *payload.split("\n")}
                for f in _papers(record, line).findings
            ]
            if not all(
                unverified_findings([f]) or unsupported_passes([f]) for f in findings
            ):
                accepted.append((tool.name, denied))
    assert tried >= 40
    assert accepted == []


class TestQuoteOnACompleteRecord:
    @pytest.mark.parametrize(
        "quote",
        [
            NAME_ONLY,
            BUCKET,
            "Covers bucket policies",
            f'{{\n      {NAME_ONLY},\n      "Verdict": "',
            '"CallerIdentityArn": "arn:aws:sts::',
            '"Unknowns": [],\n      "Notes": []',
        ],
    )
    def test_without_a_tested_value_is_refused(self, quote):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert record["metadata"]["collection_status"] == "complete"
        assert "no tested value" in _refusal(record, quote)

    @pytest.mark.parametrize(
        "quote",
        [
            '"Verdict": "NOT_PUBLIC"',
            f'{NAME_ONLY},\n      "Verdict": "NOT_PUBLIC"',
            '"PublicAclGrants": []',
        ],
    )
    def test_any_value_beside_the_name_is_enough(self, quote):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert _refusal(record, quote) == ""

    @pytest.mark.parametrize(
        ("tool", "client", "quote"),
        [
            ("list_iam_users_with_mfa", {}, "The AWS account root user is not"),
            ("get_kms_key_rotation", {}, "Only region sa-east-1 was read"),
            ("get_access_key_age", {}, '"MaxAgeThresholdDays": 90'),
        ],
    )
    def test_fixed_text_of_a_tool_is_refused(self, tool, client, quote):
        assert "no tested value" in _refusal(self._record(tool, client), quote)

    @pytest.mark.parametrize(
        ("tool", "reads", "quote", "verdict"),
        [
            ("get_kms_key_rotation", {"list_keys": {"Keys": []}}, None, "UNKNOWN"),
            (
                "get_root_account_summary",
                {},
                None,
                "PASS",
            ),
            (
                "get_root_account_summary",
                {"get_account_summary": {"SummaryMap": {"AccountMFAEnabled": 0}}},
                None,
                "FAIL",
            ),
            ("get_root_account_summary", {"get_account_summary": {}}, None, "UNKNOWN"),
            (
                "get_root_account_summary",
                {"get_account_summary": {"SummaryMap": {"AccountMFAEnabled": 0}}},
                'dict": "FAIL",\n  "Reasons',
                "FAIL",
            ),
            (
                "list_public_s3_buckets",
                {
                    "get_bucket_policy_status": {"PolicyStatus": {"IsPublic": True}},
                    "get_public_access_block": {},
                },
                None,
                "PUBLIC",
            ),
        ],
    )
    def test_verdict_that_does_not_pass_is_refused(self, tool, reads, quote, verdict):
        record = self._record(tool, reads)
        refusal = _refusal(record, quote or f'"Verdict": "{verdict}"')
        if verdict == "PASS":
            assert refusal == ""
        else:
            assert f"the Verdict {verdict}" in refusal

    def _record(self, tool, reads):
        account = _Account()
        account.READS = account.READS | reads
        with patch.object(aws_tools, "_boto_client", return_value=account):
            output = getattr(aws_tools, tool).run("")
        record = json.loads(Path(_record_path({"vault_id": output[10:46]})).read_text())
        assert record["metadata"]["collection_status"] == "complete"
        return record

    def test_exception_may_quote_only_the_name(self):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert _refusal(record, NAME_ONLY, tod="Ineffective") == ""

    def test_encrypted_record(self, monkeypatch):
        from cryptography.fernet import Fernet

        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", Fernet.generate_key().decode())
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert BUCKET not in record["raw_payload"]
        assert "no tested value" in _refusal(record, NAME_ONLY)
        assert _refusal(record, '"Verdict": "NOT_PUBLIC"') == ""


def _read(tool, reads):
    """The complete record of a tool where the account answers with ``reads``."""
    account = _Account()
    account.READS = account.READS | reads
    with patch.object(aws_tools, "_boto_client", return_value=account):
        output = getattr(aws_tools, tool).run("")
    record = json.loads(Path(_record_path({"vault_id": output[10:46]})).read_text())
    assert record["metadata"]["collection_status"] == "complete"
    return record


def _accepted_lines(record):
    """The lines of a record that support a "No exception", and the whole of it."""
    payload = record["raw_payload"]
    findings = {
        quote: _papers(record, quote).findings
        for quote in {payload, *payload.split("\n")}
        if quote.strip()
    }
    return {
        quote.strip()
        for quote, found in findings.items()
        if not unverified_findings(found) and not unsupported_passes(found)
    }


_OLD_KEY = {
    "AccessKeyId": "AKIAEXAMPLE",
    "Status": "Active",
    "CreateDate": datetime.now(UTC) - timedelta(days=400),
}


class TestRecordWhoseVerdictDoesNotPass:
    @pytest.mark.parametrize(
        ("tool", "reads", "verdict"),
        [
            (
                "get_access_key_age",
                {"list_access_keys": {"AccessKeyMetadata": [_OLD_KEY]}},
                "FAIL",
            ),
            (
                "get_cloudtrail_trails",
                {"get_trail_status": {"IsLogging": False}},
                "FAIL",
            ),
            ("get_cloudtrail_trails", {"describe_trails": {}}, "FAIL"),
            (
                "get_kms_key_rotation",
                {"get_key_rotation_status": {"KeyRotationEnabled": False}},
                "FAIL",
            ),
            ("get_kms_key_rotation", {"list_keys": {"Keys": []}}, "UNKNOWN"),
            (
                "get_guardduty_detectors",
                {"get_detector": {"Status": "DISABLED"}},
                "FAIL",
            ),
            (
                "get_guardduty_detectors",
                {"get_detector": {"Status": "SUSPENDED"}},
                "UNKNOWN",
            ),
            (
                "get_iam_access_analyzer",
                {"list_findings": {"findings": [{"id": "f"}]}},
                "FAIL",
            ),
            ("get_iam_access_analyzer", {"list_analyzers": {}}, "FAIL"),
        ],
    )
    def test_no_quote_supports_a_pass(self, tool, reads, verdict):
        record = _read(tool, reads)
        assert f'\n  "Verdict": "{verdict}"' in record["raw_payload"]
        assert _accepted_lines(record) == set()

    def test_gate_2_names_the_verdict(self):
        reads = {"get_key_rotation_status": {"KeyRotationEnabled": False}}
        record = _read("get_kms_key_rotation", reads)
        refusal = _refusal(record, '"KeyRotationEnabled": false')
        assert "CTRL-01: the 'No exception' cites a record with the Verdict" in refusal
        assert _refusal(record, '"KeyRotationEnabled": false', tod="Ineffective") == ""

    def test_crew_is_told_that_no_other_quote_helps(self):
        record = _read("get_kms_key_rotation", {"list_keys": {"Keys": []}})
        papers = _papers(record, '"rotation_disabled": 0,')
        flow = make_flow(2)
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        reason = flow.state.qa_rejection_reason
        assert "the record or scanner finding does not pass, no other quote" in reason
        assert "conclude 'Not tested', or 'Exception' if what was read fails" in reason
        assert "root account summary" in reason

    def test_one_scoped_region_is_judged_the_same(self):
        account = _Account()
        account.READS = account.READS | {"get_detector": {"Status": "DISABLED"}}
        with (
            patch.object(aws_tools, "_boto_client", return_value=account),
            aws_tools.aws_regions_context(["sa-east-1"]),
        ):
            output = aws_tools.get_guardduty_detectors.run("")
        path = Path(_record_path({"vault_id": output[10:46]}))
        assert _accepted_lines(json.loads(path.read_text())) == set()

    @pytest.mark.parametrize(
        ("mfa", "keys", "accepted"),
        [
            (0, 0, {'"AccountAccessKeysPresent": 0,'}),
            (1, 2, {'"AccountMFAEnabled": 1,', '"RootMFAStatus": "Enabled",'}),
            (0, 1, set()),
        ],
    )
    def test_root_summary_supports_only_the_control_that_passes(
        self, mfa, keys, accepted
    ):
        """One Verdict over two controls: root MFA and root access keys."""
        summary = {"AccountMFAEnabled": mfa, "AccountAccessKeysPresent": keys}
        record = _read(
            "get_root_account_summary", {"get_account_summary": {"SummaryMap": summary}}
        )
        assert '"Verdict": "FAIL"' in record["raw_payload"]
        assert _accepted_lines(record) == accepted

    @pytest.mark.parametrize(
        ("summary", "verdict", "accepted"),
        [
            ({}, "UNKNOWN", set()),
            (
                {"AccountMFAEnabled": 1},
                "UNKNOWN",
                {'"AccountMFAEnabled": 1,', '"RootMFAStatus": "Enabled",'},
            ),
            ({"AccountMFAEnabled": 0}, "FAIL", set()),
            (
                {"AccountAccessKeysPresent": 0},
                "UNKNOWN",
                {'"AccountAccessKeysPresent": 0,'},
            ),
            ({"AccountAccessKeysPresent": 1}, "FAIL", set()),
        ],
    )
    def test_root_value_that_aws_left_out_is_unknown(self, summary, verdict, accepted):
        """Not 0: "no root access keys" would pass on a value nobody read."""
        reads = {"get_account_summary": {"SummaryMap": summary}}
        record = _read("get_root_account_summary", reads)
        payload = json.loads(record["raw_payload"])
        assert payload["Verdict"] == verdict
        for key in ("AccountMFAEnabled", "AccountAccessKeysPresent"):
            assert payload[key] == summary.get(key)
            left_out = f"GetAccountSummary returned no {key}, so it is unknown"
            assert (left_out in payload["Reasons"]) == (key not in summary)
        assert (payload["RootMFAStatus"] == "Unknown") == (
            "AccountMFAEnabled" not in summary
        )
        assert _accepted_lines(record) == accepted

    def test_root_summary_quote_with_a_failing_value(self):
        summary = {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}
        record = _read(
            "get_root_account_summary", {"get_account_summary": {"SummaryMap": summary}}
        )
        both = '"AccountAccessKeysPresent": 0,\n  "RootMFAStatus": "Disabled"'
        assert "quotes RootMFAStatus Disabled" in _refusal(record, both)


def _only(name, answer, otherwise):
    """A read that gives ``answer`` for one resource and ``otherwise`` for others."""
    return lambda *args: answer if any(name in arg for arg in args) else otherwise


_NO_MFA_FOR_BOB = {"list_mfa_devices": _only("bob", {}, {"MFADevices": [{}]})}
_NO_BPA = {"get_public_access_block": {}}
_PUBLIC_POLICY = {"PolicyStatus": {"IsPublic": True}}
_PRIVATE_POLICY = {"PolicyStatus": {"IsPublic": False}}
_WEBSITE_IS_PUBLIC = _NO_BPA | {
    "get_bucket_policy_status": _only("website", _PUBLIC_POLICY, _PRIVATE_POLICY)
}


class TestValueThatFails:
    """Values the tool knows to fail, in records whose Verdict does not say so."""

    @pytest.mark.parametrize(
        ("tool", "reads", "failing"),
        [
            (
                "list_iam_users_with_mfa",
                _NO_MFA_FOR_BOB,
                ['"MFA_Enabled": "No"', '"MFADeviceCount": 0', '"without_mfa": 1'],
            ),
            (
                "list_public_s3_buckets",
                _WEBSITE_IS_PUBLIC,
                ['"EffectivePublic": true', '"PolicyIsPublic": true'],
            ),
            (
                "list_public_s3_buckets",  # public, but restricted
                {"get_bucket_policy_status": _PUBLIC_POLICY},
                ['"PolicyIsPublic": true'],
            ),
            (
                "get_guardduty_detectors",
                {
                    "get_detector": _only(
                        "detector-2", {"Status": "DISABLED"}, {"Status": "ENABLED"}
                    )
                },
                ['"Status": "DISABLED"', '"disabled_detectors": 1'],
            ),
            (
                "get_guardduty_detectors",
                {
                    "get_detector": _only(
                        "detector-2", {"Status": "SUSPENDED"}, {"Status": "ENABLED"}
                    )
                },
                ['"Status": "SUSPENDED"', '"unknown_detectors": 1'],
            ),
            (
                "get_cloudtrail_trails",
                {
                    "get_trail_status": _only(
                        "second", {"IsLogging": False}, {"IsLogging": True}
                    )
                },
                ['"IsLogging": false'],
            ),
            (
                "get_cloudtrail_trails",
                {
                    "get_event_selectors": _only(
                        "second",
                        {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]},
                        {"EventSelectors": [{}]},
                    )
                },
                ['"ManagementEvents": "PARTIAL"'],
            ),
            (
                "get_iam_access_analyzer",
                {
                    "list_analyzers": {
                        "analyzers": [
                            {"name": "one", "arn": "arn:one", "status": "ACTIVE"},
                            {"name": "two", "arn": "arn:two", "status": "DISABLED"},
                        ]
                    }
                },
                ['"Status": "DISABLED"'],
            ),
        ],
    )
    def test_is_not_the_quote_for_a_pass(self, tool, reads, failing):
        record = _read(tool, reads)
        for quote in failing:
            key, value = quote.replace('"', "").split(": ")
            assert f"quotes {key} {value}, which " in _refusal(record, quote)
            assert _refusal(record, quote, tod="Ineffective") == ""

    def test_unvalidated_trail(self):
        trails = [
            _Account.READS["describe_trails"]["trailList"][0],
            _Account.READS["describe_trails"]["trailList"][1]
            | {"LogFileValidationEnabled": False},
        ]
        record = _read(
            "get_cloudtrail_trails", {"describe_trails": {"trailList": trails}}
        )
        quote = '"LogFileValidationEnabled": false'
        assert "which does not pass" in _refusal(record, quote)
        # The same trail still supports a control on logging alone.
        named = record["raw_payload"].split('"Name": "second"')[1]
        named = '"Name": "second"' + named.split(',\n      "LogFile')[0]
        assert named.endswith('"IsLogging": true')
        assert _refusal(record, named) == ""

    @pytest.mark.parametrize(
        ("tool", "reads", "quotes"),
        [
            (
                "get_guardduty_detectors",
                {
                    "get_detector": _only(
                        "detector-2", {"Status": "DISABLED"}, {"Status": "ENABLED"}
                    )
                },
                ['"Status": "ENABLED"', '"enabled_detectors": 1', '"Verdict": "PASS"'],
            ),
            (
                "get_cloudtrail_trails",
                {
                    "get_trail_status": _only(
                        "second", {"IsLogging": False}, {"IsLogging": True}
                    )
                },
                ['"IsLogging": true', '"logging_trails": 1', '"Verdict": "PASS"'],
            ),
        ],
    )
    def test_one_that_passes_is_enough_where_the_tool_needs_one(
        self, tool, reads, quotes
    ):
        record = _read(tool, reads)
        assert [_refusal(record, quote) for quote in quotes] == [""] * 3

    def test_a_restricted_public_policy_with_its_verdict(self):
        """The bucket is not public: its whole entry supports the pass."""
        record = _read(
            "list_public_s3_buckets", {"get_bucket_policy_status": _PUBLIC_POLICY}
        )
        payload = record["raw_payload"]
        start = payload.index('"Bucket": "payroll"')
        policy = '"PolicyIsPublic": true'
        first = payload[start : payload.index(policy) + len(policy)]
        assert _refusal(record, first) == ""
        alone = _refusal(record, policy)
        assert "in one quote with the bucket's own Verdict NOT_PUBLIC" in alone
        # The next bucket's name and verdict do not vouch for this one.
        both = payload[payload.index(policy) : payload.index('"Bucket": "website"')]
        both += '"Bucket": "website",\n      "Verdict": "NOT_PUBLIC"'
        assert "quotes PolicyIsPublic true" in _refusal(record, both)


_PUBLIC_ACL = {
    "get_bucket_acl": {
        "Grants": [
            {
                "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                "Permission": "READ",
            }
        ]
    }
}


class TestListThatFails:
    """The elements of a list stand on lines of their own, without the field."""

    @pytest.mark.parametrize(
        ("tool", "reads", "start", "end", "failing"),
        [
            (
                "list_public_s3_buckets",
                _NO_BPA | _PUBLIC_ACL,
                '"Bucket": "payroll"',
                '"Bucket": "website"',
                ('"Reasons": [', "ACL grants", '"PublicAclGrants": [', '"AllUsers'),
            ),
            (
                "list_public_s3_buckets",
                _NO_BPA | {"get_bucket_policy_status": _PUBLIC_POLICY},
                '"Bucket": "payroll"',
                '"Bucket": "website"',
                ('"Reasons": [', "public bucket policy", '"PolicyIsPublic": true'),
            ),
            (
                "get_cloudtrail_trails",
                {
                    "get_event_selectors": _only(
                        "main",
                        {
                            "EventSelectors": [
                                {"ExcludeManagementEventSources": ["kms.amazonaws.com"]}
                            ]
                        },
                        {"EventSelectors": [{}]},
                    )
                },
                '"Name": "main"',
                '"LogFileValidationEnabled": true,\n      "ManagementEvents": "ALL"',
                ('"ExcludedManagementEventSources": [', "kms.amazonaws.com"),
            ),
        ],
    )
    def test_no_quote_that_shows_it_supports_a_pass(
        self, tool, reads, start, end, failing
    ):
        """Every run of lines from the failing entry on, wherever it begins."""
        record = _read(tool, reads)
        payload = record["raw_payload"]
        lines = payload[payload.index(start) : payload.index(end)].split("\n")
        assert all(any(text in line for line in lines) for text in failing)
        accepted = []
        for first in range(len(lines)):
            for last in range(first, len(lines)):
                run = lines[first : last + 1]
                quote = "\n".join(run)
                if any(t in line for t in failing for line in run) and (
                    EvidenceAssuranceProtocol.verify_exact_quote(
                        record["vault_id"], quote
                    )
                    and pass_objection(record["vault_id"], quote) is None
                ):
                    accepted.append(quote)
        assert accepted == []

    @pytest.mark.parametrize(
        ("quote", "reason"),
        [
            (
                '"PolicyIsPublic": false,\n      "PublicAclGrants": [\n'
                '        "AllUsers READ"',
                "quotes a PublicAclGrants list that is not empty",
            ),
            (
                '"Reasons": [\n        "ACL grants AllUsers READ"\n      ],\n'
                '      "Unknowns": [],',
                "quotes a Reasons list that is not empty",
            ),
            (
                'AllUsers READ"\n      ],\n      "Unknowns": [],',
                "quotes a Reasons list that is not empty",
            ),
        ],
    )
    def test_gate_2_names_the_list(self, quote, reason):
        record = _read("list_public_s3_buckets", _NO_BPA | _PUBLIC_ACL)
        assert reason in _refusal(record, quote)

    def test_ignored_public_grants_with_the_verdict(self):
        """IgnorePublicAcls is on: the bucket's whole entry supports the pass."""
        record = _read("list_public_s3_buckets", _PUBLIC_ACL)
        payload = record["raw_payload"]
        grants = '"PublicAclGrants": [\n        "AllUsers READ"\n      ]'
        end = payload.index(grants) + len(grants)
        assert _refusal(record, payload[payload.index('"Bucket"') : end]) == ""
        alone = _refusal(record, f'"PolicyIsPublic": false,\n      {grants}')
        assert "in one quote with the bucket's own Verdict NOT_PUBLIC" in alone


class TestOneGoodMemberOfAFailingPopulation:
    @pytest.mark.parametrize(
        ("tool", "reads", "unnamed", "named"),
        [
            (
                "list_iam_users_with_mfa",
                _NO_MFA_FOR_BOB,
                [
                    '"MFA_Enabled": "Yes"',
                    '"MFADeviceCount": 1',
                    '"with_mfa": 1,\n    "without',
                    '"users": 2,\n    "with_mfa": 1',
                    'nn",\n      "MFA_Enabled": "Yes"',
                ],
                '"UserName": "ann",\n      "MFA_Enabled": "Yes"',
            ),
            (
                "list_public_s3_buckets",
                _WEBSITE_IS_PUBLIC,
                [
                    '"Verdict": "NOT_PUBLIC"',
                    '"EffectivePublic": false',
                    '"Reasons": [],\n      "Unknowns": []',
                    '"not_public": 1,',
                ],
                '"Bucket": "payroll",\n      "Verdict": "NOT_PUBLIC"',
            ),
        ],
    )
    def test_has_to_be_named(self, tool, reads, unnamed, named):
        """A control can be about one bucket or some users, so the pass stays
        possible, but the quote says whom it is about."""
        record = _read(tool, reads)
        for quote in unnamed:
            assert "while another one in the record fails" in _refusal(record, quote)
        assert _refusal(record, named) == ""

    def test_without_a_failing_member_no_name_is_needed(self):
        users = _read("list_iam_users_with_mfa", {})
        assert _refusal(users, '"MFA_Enabled": "Yes"') == ""
        assert _refusal(users, '"without_mfa": 0') == ""
        buckets = _read("list_public_s3_buckets", {})
        assert _refusal(buckets, '"Verdict": "NOT_PUBLIC"') == ""
        assert _refusal(buckets, '"EffectivePublic": false') == ""

    def test_controls_on_another_setting_are_not_affected(self):
        """No bucket has a public ACL; one is public by its policy."""
        record = _read("list_public_s3_buckets", _WEBSITE_IS_PUBLIC)
        assert _refusal(record, '"PublicAclGrants": []') == ""

    def test_the_crew_is_told_to_quote_the_name(self):
        record = _read("list_public_s3_buckets", _WEBSITE_IS_PUBLIC)
        papers = _papers(record, '"Verdict": "NOT_PUBLIC"')
        flow = make_flow(2)
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        reason = flow.state.qa_rejection_reason
        assert "quotes Verdict NOT_PUBLIC without its Bucket" in reason
        assert "from its name to the value" in reason
        assert "unless the expected result states a numeric limit" in reason
        assert "keep the quote of the totals, and a supervisor decides" in reason

    def test_control_that_allows_some_failures(self):
        """ "At least 95% of users have MFA", 19 of 20: the totals show the user
        without it, so they are quoted, and a supervisor decides. A count in
        exceptions_noted would make it an Exception."""
        users = [{"UserName": f"user-{i:02}"} for i in range(20)]
        record = _read(
            "list_iam_users_with_mfa",
            {
                "list_users": {"Users": users},
                "list_mfa_devices": _only("user-07", {}, {"MFADevices": [{}]}),
            },
        )
        totals = '"users": 20,\n    "with_mfa": 19,\n    "without_mfa": 1'
        papers = _papers(record, totals)
        flow = make_flow(2)
        approve_earlier_gates(flow, 2)
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        assert flow.state.status == "QA_REJECTED_PHASE_2"
        flow.override_qa_rejection(2, "Supervisor", "The control allows 5%")
        assert flow.state.approval_trail[-1]["unsupported_passes"] == "CTRL-01"
        flow.begin_phase_3("Reviewer")
        assert flow.state.status == "RUNNING_PHASE_3"
        counted = papers.findings[0].model_dump() | {"exceptions_noted": 1}
        counted.pop("result")
        assert AuditFindingSchema(**counted).result == "Exception"


_NOT_COUNTED = (
    "failures not counted: the cited record cannot be read, or does not say that "
    "it was collected in full"
)


_SCAN = (
    "failures of the check quoted here not counted; the cited scan covers many checks; {} of its findings did not pass, on this or "
    "other checks"
)
_TRUNCATED = " (truncated at the configured limit; more findings exist)"


class TestFailingMembersOfTheCitedRecord:
    """Stated for every pass, from the record and not from the quote."""

    @pytest.mark.parametrize(
        ("tool", "reads", "text"),
        [
            ("list_iam_users_with_mfa", _NO_MFA_FOR_BOB, "1 user without MFA"),
            (
                "list_iam_users_with_mfa",
                {"list_mfa_devices": {}},
                "2 users without MFA",
            ),
            ("list_public_s3_buckets", _WEBSITE_IS_PUBLIC, "1 public bucket"),
            (
                "get_guardduty_detectors",
                {
                    "get_detector": _only(
                        "detector-2", {"Status": "SUSPENDED"}, {"Status": "ENABLED"}
                    )
                },
                "1 GuardDuty detector that is not enabled",
            ),
            (
                "get_cloudtrail_trails",
                {
                    "get_trail_status": _only(
                        "second", {"IsLogging": False}, {"IsLogging": True}
                    ),
                    "get_event_selectors": _only(
                        "second",
                        {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]},
                        {"EventSelectors": [{}]},
                    ),
                },
                "1 trail that is not logging, 1 trail that does not log all "
                "management events",
            ),
            (
                "get_iam_access_analyzer",
                {
                    "list_analyzers": {
                        "analyzers": [
                            {"name": "one", "arn": "arn:one", "status": "ACTIVE"},
                            {"name": "two", "arn": "arn:two", "status": "DISABLED"},
                        ]
                    }
                },
                "1 access analyzer that is not active",
            ),
            (
                "get_kms_key_rotation",
                {"get_key_rotation_status": {"KeyRotationEnabled": False}},
                "2 KMS keys without automatic rotation",
            ),
            (
                "get_access_key_age",
                {"list_access_keys": {"AccessKeyMetadata": [_OLD_KEY]}},
                "2 access keys older than the limit",
            ),
            (
                "get_root_account_summary",
                {
                    "get_account_summary": {
                        "SummaryMap": {
                            "AccountMFAEnabled": 1,
                            "AccountAccessKeysPresent": 2,
                        }
                    }
                },
                "root access keys present",
            ),
            (
                "get_root_account_summary",
                {
                    "get_account_summary": {
                        "SummaryMap": {
                            "AccountMFAEnabled": 0,
                            "AccountAccessKeysPresent": 0,
                        }
                    }
                },
                "root user without MFA",
            ),
        ],
    )
    def test_counts_without_names(self, tool, reads, text):
        record = _read(tool, reads)
        assert failing_members(record["vault_id"]) == text
        [finding] = _papers(record, "a quote that shows no failure").findings
        shown = f"the cited record also shows {text}"
        assert pass_notes([finding]) == {"CTRL-01": shown}
        finding.result = "Exception"
        assert pass_notes([finding]) == {}

    @pytest.mark.parametrize("tool", aws_tools._test_tools, ids=lambda t: t.name)
    def test_nothing_fails(self, tool):
        with patch.object(aws_tools, "_boto_client", return_value=_Account()):
            vault_id = tool.run("")[10:46]
        assert failing_members(vault_id) == ""

    def test_every_region_counts(self):
        account = _Account()
        account.READS = account.READS | {"get_detector": {"Status": "DISABLED"}}
        with (
            patch.object(aws_tools, "_boto_client", return_value=account),
            aws_tools.aws_regions_context(["sa-east-1", "us-east-1"]),
        ):
            vault_id = aws_tools.get_guardduty_detectors.run("")[10:46]
        assert failing_members(vault_id) == "4 GuardDuty detectors that are not enabled"

    @pytest.mark.parametrize(
        ("summary", "text"),
        [
            ({"AccountMFAEnabled": 1}, None),
            ({"AccountAccessKeysPresent": 0}, None),
            (
                {"AccountAccessKeysPresent": 1},
                "root access keys present; the MFA value was not returned",
            ),
            (
                {"AccountMFAEnabled": 0},
                "root user without MFA; the number of access keys was not returned",
            ),
        ],
    )
    def test_root_value_that_aws_left_out(self, summary, text):
        reads = {"get_account_summary": {"SummaryMap": summary}}
        record = _read("get_root_account_summary", reads)
        assert failing_members(record["vault_id"]) == text

    def test_scanner_findings(self, tmp_path, monkeypatch):
        findings = [("c1", "PASS"), ("c1", "FAIL"), ("c2", "FAIL"), ("c3", "MANUAL")]
        record = _prowler_record(tmp_path, monkeypatch, findings)
        assert failure_note(record["vault_id"], "") == _SCAN.format("3")
        clean = _prowler_record(tmp_path, monkeypatch, [("c1", "PASS")])
        assert failure_note(clean["vault_id"], "") == ""
        hub = _security_hub_record(["PASSED", "FAILED"], ["sa-east-1"])
        assert failure_note(hub["vault_id"], "") == _SCAN.format("1")
        for scan in (record, clean, hub):
            assert failing_members(scan["vault_id"]) == ""

    @pytest.mark.parametrize(
        ("summaries", "status", "count"),
        [
            # v0.2.0 kept the status text of the file.
            (["3 findings parsed, 1 FAIL, MUTED, 2 PASS"], None, "1"),
            (["2 findings parsed, 1 ACME PAYROLL, 1 PASS"], None, "1"),
            # Such a text can look like a total: then the counts do not add up.
            (["1 findings parsed, 1 FAIL, 7 PASS"], None, None),
            ([f"1 findings parsed, {'9' * 5000} FAIL"], None, None),
            (["2 findings parsed"], None, None),
            # A region without findings was read in full.
            (["0 findings read", "1 findings read, 1 FAILED"], "complete", "1"),
            (
                ["1 findings parsed, 1 PASS, 1 unparseable record(s) skipped"],
                None,
                None,
            ),
            (
                ["2 findings parsed, 1 FAIL, 1 PASS, 1 unparseable record(s) skipped"],
                None,
                "at least 1",
            ),
            ([f"1 findings read{_TRUNCATED}, 1 PASSED"], None, None),
            ([f"1 findings read{_TRUNCATED}, 1 FAILED"], None, "at least 1"),
            # Every region has to be complete, not only the last.
            (
                [f"1 findings read{_TRUNCATED}, 1 PASSED", "1 findings read, 1 PASSED"],
                "complete",
                None,
            ),
            (["", "1 findings read, 1 PASSED"], "complete", None),
            (["", "1 findings read, 1 FAILED"], "complete", "at least 1"),
            (
                ["1 findings read, 1 FAILED", "3 findings read, 2 FAILED, 1 PASSED"],
                "complete",
                "3",
            ),
            (["1 findings read, 1 PASSED"], "partial", None),
            (["1 findings read, 1 FAILED"], "partial", "at least 1"),
            (["1 findings read, 1 PASSED"], "damaged", None),
        ],
    )
    def test_scanner_totals(self, summaries, status, count):
        text = "\n".join(
            f"=== Region: r-{i} ===\n" * (len(summaries) > 1)
            + (f"Summary: {summary}" if summary else "Error reading findings")
            for i, summary in enumerate(summaries)
        )
        metadata = {"tool": "get_securityhub_findings"}
        if status:
            metadata["collection_status"] = status
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata=metadata
        )
        expected = _NOT_COUNTED if count is None else _SCAN.format(count)
        assert failure_note(record["vault_id"], "") == expected

    def test_password_policy_has_no_line(self):
        """It has no members, and code does not know the standard."""
        new = _read("get_iam_password_policy", {})
        old = EvidenceAssuranceProtocol.register_evidence(
            new["raw_payload"], "aws.iam", metadata={"tool": "get_iam_password_policy"}
        )
        assert (
            failure_note(new["vault_id"], "") == failure_note(old["vault_id"], "") == ""
        )

    @pytest.mark.parametrize(
        ("tool", "text", "status", "other_kind"),
        [
            (
                "get_iam_password_policy",
                NO_PASSWORD_POLICY_FINDING,
                "complete",
                True,
            ),
            ("get_iam_password_policy", "damaged", "complete", False),
            ("get_vpc_flow_logs", "{}", "complete", True),
            (None, "{}", "complete", True),
            ("get_vpc_flow_logs", "{}", "partial", False),
            ("get_vpc_flow_logs", "{}", None, False),
            ("list_iam_users_with_mfa", "{}", "complete", False),
        ],
    )
    def test_complete_record_of_another_kind(self, tool, text, status, other_kind):
        metadata = {"tool": tool, "collection_status": status}
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "aws", metadata={k: v for k, v in metadata.items() if v}
        )
        expected = (
            "failures not counted: the cited record was collected in full, but code "
            "does not count failures in this kind of record"
        )
        assert failure_note(record["vault_id"], "") == (
            expected if other_kind else _NOT_COUNTED
        )

    def test_no_record_breaks_an_export(self, monkeypatch, caplog):
        def breaks(*_):
            raise RuntimeError("payroll of ACME")

        record = _read("list_iam_users_with_mfa", _NO_MFA_FOR_BOB)
        monkeypatch.setattr(evidence, "_aws_failures", breaks)
        assert failure_note(record["vault_id"], "") == _NOT_COUNTED
        assert "RuntimeError" in caplog.text
        assert "ACME" not in caplog.text

    @pytest.mark.parametrize("tool", aws_tools._test_tools, ids=lambda t: t.name)
    def test_damaged_records(self, tool):
        """Each value replaced, and each line left out, in a record that says it
        is complete."""
        with patch.object(aws_tools, "_boto_client", return_value=_Account()):
            vault_id = tool.run("")[10:46]
        record = json.loads(Path(_record_path({"vault_id": vault_id})).read_text())
        lines = record["raw_payload"].split("\n")
        texts = ["", "null", "[]", "7", "[" * 5000]
        for i, line in enumerate(lines):
            key = line.partition(": ")[0]
            for new in ("null", "7", '"x"', "[7]", "{}"):
                texts.append("\n".join([*lines[:i], f"{key}: {new},", *lines[i + 1 :]]))
            texts.append("\n".join(lines[:i] + lines[i + 1 :]))
        for text in texts:
            damaged = EvidenceAssuranceProtocol.register_evidence(
                text, "aws", metadata=record["metadata"]
            )
            note = failure_note(damaged["vault_id"], "")
            assert isinstance(note, str)
            try:
                readable = isinstance(json.loads(text), dict)
            except (ValueError, RecursionError):
                readable = False
            assert readable or note == _NOT_COUNTED

    def test_what_cannot_be_counted_is_not_read_as_no_failure(self):
        partial = _denied_account()
        old = EvidenceAssuranceProtocol.register_evidence(NAME_ONLY, "aws.s3")
        other_audit = EvidenceAssuranceProtocol.register_evidence(
            NAME_ONLY, "aws.s3", session_id="another"
        )
        deleted = _read("list_iam_users_with_mfa", _NO_MFA_FOR_BOB)
        Path(_record_path(deleted)).unlink()
        damaged = _read("list_iam_users_with_mfa", _NO_MFA_FOR_BOB)
        Path(_record_path(damaged)).write_text("{")
        for record in (partial, old, other_audit, deleted, damaged):
            assert failing_members(record["vault_id"], session_id=SID) is None
            [finding] = _papers(record, NAME_ONLY).findings
            notes = pass_notes([finding], session_id=SID)
            assert notes == {"CTRL-01": _NOT_COUNTED}

    def test_partial_record_that_shows_a_failure(self):
        aws = {"users": {"count": 3, "without_mfa": 2}}
        denied = {"iam": {"list_mfa_devices": "user-00"}}
        record = _collect("list_iam_users_with_mfa", aws, denied)
        assert record["metadata"]["collection_status"] == "partial"
        assert re.fullmatch(
            r"at least \d users? without MFA", failing_members(record["vault_id"])
        )

    def test_region_that_failed(self):
        """What the other region shows is still stated."""
        off = json.dumps({"Detectors": [{"Status": "DISABLED"}]}, indent=2)
        record = EvidenceAssuranceProtocol.register_evidence(
            f"=== Region: a ===\nGuardDuty failed: denied\n=== Region: b ===\n{off}",
            "aws",
            metadata={
                "tool": "get_guardduty_detectors",
                "collection_status": "partial",
                "regions": ["a", "b"],
            },
        )
        text = "at least 1 GuardDuty detector that is not enabled"
        assert failing_members(record["vault_id"]) == text

    def test_older_record_that_shows_a_failure(self):
        """Without a collection status a count is stated, but not its absence."""
        for reads, text in (
            (_NO_MFA_FOR_BOB, "at least 1 user without MFA"),
            ({}, None),
        ):
            new = _read("list_iam_users_with_mfa", reads)
            old = EvidenceAssuranceProtocol.register_evidence(
                new["raw_payload"],
                "aws.iam",
                metadata={"tool": "list_iam_users_with_mfa"},
            )
            assert failing_members(old["vault_id"]) == text


def _prowler_record(tmp_path, monkeypatch, findings, form="ocsf"):
    """The record of a Prowler file with these (check, status) findings."""
    if form == "ocsf":
        data = [
            {
                "metadata": {"event_code": check},
                "status_code": status,
                "severity": "low",
                "unmapped": {"compliance": {"CIS-1.4": ["2.1.1"]}},
            }
            for check, status in findings
        ]
    else:
        data = [
            {
                "CheckID": check,
                "Status": status,
                "Severity": "low",
                "Compliance": {"CIS-1.4": ["2.1.1"]},
            }
            for check, status in findings
        ]
    path = tmp_path / "prowler.json"
    path.write_text(json.dumps(data))
    monkeypatch.setenv("PROWLER_FINDINGS_PATH", str(path))
    output = findings_tools.import_prowler_findings.run("")
    return json.loads(Path(_record_path({"vault_id": output[10:46]})).read_text())


def _security_hub_record(statuses, regions):
    findings = [
        {
            "Id": f"finding-{i}",
            "GeneratorId": "cis-1.1",
            "Compliance": {
                "Status": status,
                "RelatedRequirements": ["CIS AWS Foundations 1.1"],
            },
        }
        for i, status in enumerate(statuses)
    ]
    pages = SimpleNamespace(paginate=lambda **_: [{"Findings": findings}])
    client = SimpleNamespace(
        meta=SimpleNamespace(region_name="sa-east-1"), get_paginator=lambda _: pages
    )
    with (
        patch.object(findings_tools, "_boto_client", return_value=client),
        aws_tools.aws_regions_context(regions),
    ):
        output = findings_tools.get_securityhub_findings.run("")
    return json.loads(Path(_record_path({"vault_id": output[10:46]})).read_text())


_PASS_LINE = (
    "[PASS] severity=low region=unknown region resource=unknown resource "
    'status_detail=""'
)
_QUOTED = "the check quoted here also has {} in this scan"
_OLD_PASS = "[PASS] severity=low region=x resource=website"


class TestFailuresOfTheQuotedCheck:
    """A pass that quotes one finding, while its check has others."""

    def _note(self, record, quote, check, others="1"):
        """``check``: the failures, "" for none, None if they cannot be told."""
        args = (record["vault_id"], quote)
        assert EvidenceAssuranceProtocol.verify_exact_quote(*args)
        assert quoted_check_failures(*args) == check
        general = _SCAN.format(others)
        if check:
            assert failure_note(*args) == _QUOTED.format(check)
        elif check is None:
            assert failure_note(*args) == general
        else:
            assert failure_note(*args) == general.partition("; ")[2]

    @pytest.mark.parametrize(
        ("findings", "check", "others"),
        [
            (
                "c1 PASS, c1 FAIL, c1 FAIL, c1 FAIL, c2 FAIL",
                "3 findings with the status FAIL",
                "",
            ),
            (
                "c1 PASS, c1 FAIL, c1 MUTED",
                "1 finding with the status FAIL, 1 with the status MUTED",
                "",
            ),
            ("c1 PASS, c2 FAIL", "", "1"),
            # The line has no check in it: two checks can have the same one.
            ("c1 PASS, c2 PASS, c2 FAIL", None, "1"),
            (
                "c1 PASS, c1 FAIL, c2 PASS, c2 FAIL",
                "1 finding with the status FAIL",
                "",
            ),
            # The list ends after 300 lines, the header counts them all.
            (
                ", ".join(["c1 PASS"] * 300 + ["c1 MUTED"] * 5),
                "5 findings with the status MUTED",
                "",
            ),
        ],
    )
    def test_prowler(self, tmp_path, monkeypatch, findings, check, others):
        pairs = [tuple(f.split()) for f in findings.split(", ")]
        record = _prowler_record(tmp_path, monkeypatch, pairs)
        self._note(record, _PASS_LINE, check, others)

    @pytest.mark.parametrize(
        ("quote", "header", "status", "check"),
        [
            (
                _OLD_PASS,
                "c1 (t): 1 FAIL, 1 PASS",
                "FAIL",
                "1 finding with the status FAIL",
            ),
            (
                _OLD_PASS,
                "c1 (t): 1 ACME, MUTED, 1 PASS",
                "ACME, MUTED",
                "1 finding with another status",
            ),
            (
                _OLD_PASS,
                "c1 (ACME): 9 PASS): 1 FAIL, 1 PASS",
                "FAIL",
                "1 finding with the status FAIL",
            ),
            # The header does not agree with the lines below it.
            (_OLD_PASS, "c1 (t): 1 FAIL, 9 PASS", "FAIL", None),
            (_OLD_PASS, "c1 (t): 2 PASS", "FAIL", None),
            (_OLD_PASS, "c1 (t)", "FAIL", None),
            ("Summary: 3 findings", "c1 (t): 1 FAIL, 1 PASS", "FAIL", None),
            # Lines of two checks.
            (f"{_OLD_PASS}\n- c2 (t): 1 PASS", "c1 (t): 1 FAIL, 1 PASS", "FAIL", None),
        ],
    )
    def test_older_prowler_record(self, quote, header, status, check):
        text = (
            f"Summary: 3 findings parsed, 1 {status}, 2 PASS\n\n- {header}\n"
            f"    [{status}] severity=low region=x resource=other\n    {_OLD_PASS}\n"
            "- c2 (t): 1 PASS\n    [PASS] severity=low region=x resource=third"
        )
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata={"tool": "import_prowler_findings"}
        )
        self._note(record, quote, check)

    @pytest.mark.parametrize(
        ("regions", "truncated", "check", "others"),
        [
            (
                ["g1:t PASSED, g1:t FAILED, g2:t FAILED"],
                False,
                "1 finding with the status FAILED",
                "",
            ),
            # Another check with the same title.
            (["g1:t PASSED, g2:t FAILED"], False, "", "1"),
            # A generator that stands for several checks.
            (["g1:t PASSED, g1:u FAILED"], False, None, "1"),
            (
                ["g1:t PASSED", "g1:t FAILED"],
                False,
                "1 finding with the status FAILED",
                "",
            ),
            (
                ["g1:t PASSED, g1:t FAILED"],
                True,
                "at least 1 finding with the status FAILED",
                "",
            ),
            (["g1:t PASSED, g2:t FAILED"], True, None, "at least 1"),
            # What the list leaves out is counted by generator only.
            ([", ".join(["g2:t FAILED"] + ["g1:t PASSED"] * 400)], False, "", "1"),
            ([", ".join(["g1:t PASSED"] * 300 + ["g1:t WARNING"])], False, None, "1"),
            # Generators (_ for a space) that hold what ends one in the line.
            (
                [", ".join(["g1_(EU):t PASSED"] * 300 + ["g1_(EU):t WARNING"])],
                False,
                None,
                "1",
            ),
            (
                [", ".join(["g2:t FAILED"] + ["g1_(EU):t PASSED"] * 400)],
                False,
                "",
                "1",
            ),
            (["g1_severity=x:t PASSED, g1_severity=x:t FAILED"], False, None, "1"),
        ],
    )
    def test_security_hub(self, regions, truncated, check, others):
        sections = []
        for i, findings in enumerate(regions):
            records = []
            for n, finding in enumerate(findings.split(", ")):
                name, status = finding.split()
                generator, title = name.split(":")
                records.append(
                    {
                        "Id": f"f-{i}-{n:03}",
                        "GeneratorId": generator.replace("_", " "),
                        "Title": title,
                        "Compliance": {"Status": status, "RelatedRequirements": ["1"]},
                    }
                )
            sections.append(
                f"=== Region: r-{i} ===\n"
                + build_securityhub_summary(
                    parse_asff_records(records), filters={}, truncated=truncated
                )
            )
        text = "\n".join(sections)
        record = EvidenceAssuranceProtocol.register_evidence(
            text,
            "hub",
            metadata={"tool": "get_securityhub_findings", "quote_rule": WHOLE_LINES},
        )
        lines = text.split("\n")
        at = next(i for i, line in enumerate(lines) if "[PASSED] g1" in line)
        for quote in (lines[at], "\n".join(lines[at : at + 2])):
            self._note(record, quote, check, others)

    def test_quote_of_an_aws_record(self):
        record = _read("list_iam_users_with_mfa", _NO_MFA_FOR_BOB)
        assert quoted_check_failures(record["vault_id"], '"MFA_Enabled": "Yes"') == ""


class TestScannerLines:
    @pytest.mark.parametrize("form", ["ocsf", "legacy"])
    @pytest.mark.parametrize("status", sorted(_PROWLER_STATUSES))
    def test_prowler(self, tmp_path, monkeypatch, status, form):
        record = _prowler_record(tmp_path, monkeypatch, [("s3_check", status)], form)
        assert f"[{status}] compliance: CIS-1.4" in record["raw_payload"]
        accepted = _accepted_lines(record)
        if status == "PASS":
            # The finding, and the whole text that holds it.
            assert len(accepted) == 2
            assert any(line.startswith("[PASS] severity=low") for line in accepted)
        else:
            assert accepted == set()

    @pytest.mark.parametrize("regions", [[], ["sa-east-1"]], ids=["unscoped", "scoped"])
    @pytest.mark.parametrize("status", sorted(_ASFF_STATUSES))
    def test_security_hub(self, status, regions):
        record = _security_hub_record([status], regions)
        assert f"[{status}] related requirements: CIS" in record["raw_payload"]
        accepted = {line for line in _accepted_lines(record) if "\n" not in line}
        if status == "PASSED":
            (finding,) = accepted
            assert finding.startswith("[PASSED] cis-1.1")
        else:
            assert accepted == set()

    def test_pass_beside_a_failure(self, tmp_path, monkeypatch):
        findings = [("s3_check", "FAIL"), ("s3_check", "PASS")]
        record = _prowler_record(tmp_path, monkeypatch, findings)
        lines = record["raw_payload"].split("\n")
        passed = next(line for line in lines if "[PASS] severity" in line)
        assert _refusal(record, passed) == ""
        failed = lines.index(next(line for line in lines if "[FAIL] severity" in line))
        both = "\n".join(lines[failed : lines.index(passed) + 1])
        assert "a scanner finding with the status FAIL" in _refusal(record, both)
        assert lines[3].startswith("Summary: ")
        assert "a scanner finding with the status FAIL" in _refusal(record, lines[3])
        assert _refusal(record, both, tod="Ineffective") == ""

    @pytest.mark.parametrize("form", ["ocsf", "legacy"])
    @pytest.mark.parametrize("status", sorted(_PROWLER_STATUSES - {"PASS"}))
    def test_pass_beside_the_total_of_another_check(
        self, tmp_path, monkeypatch, status, form
    ):
        """The quote stops at the next check's header, before its findings."""
        findings = [("c1", "PASS"), ("c2", status)]
        if status == "FAIL":  # listed first, so two such checks and a pass between
            findings = [("c1", "FAIL"), ("c1", "PASS"), ("c2", "FAIL")]
        record = _prowler_record(tmp_path, monkeypatch, findings, form)
        lines = record["raw_payload"].split("\n")
        first = next(i for i, line in enumerate(lines) if "[PASS] severity" in line)
        last = lines.index(f"- [1 {status}] check c2 (c2)")
        assert _refusal(record, lines[first]) == ""
        refusal = _refusal(record, "\n".join(lines[first : last + 1]))
        assert f"a scanner finding with the status {status}" in refusal

    @pytest.mark.parametrize("form", ["ocsf", "legacy"])
    @pytest.mark.parametrize("status", sorted(_PROWLER_STATUSES))
    def test_pass_below_the_summary_line(self, tmp_path, monkeypatch, status, form):
        """The quote starts at the overall totals and stops at the first pass."""
        findings = [("c1", "PASS"), ("c2", status)]
        record = _prowler_record(tmp_path, monkeypatch, findings, form)
        lines = record["raw_payload"].split("\n")
        first = next(i for i, x in enumerate(lines) if x.startswith("Summary: "))
        last = next(i for i, x in enumerate(lines) if "[PASS] severity" in x)
        refusal = _refusal(record, "\n".join(lines[first : last + 1]))
        if status == "PASS":
            assert refusal == ""
        else:
            assert f"a scanner finding with the status {status}" in refusal
            assert f"with the status {status}" in _refusal(record, lines[first])

    @pytest.mark.parametrize("regions", [[], ["sa-east-1"]], ids=["unscoped", "scoped"])
    @pytest.mark.parametrize("status", sorted(_ASFF_STATUSES - {"PASSED"}))
    def test_security_hub_summary_line(self, status, regions):
        record = _security_hub_record(["PASSED", status], regions)
        summary = next(
            x for x in record["raw_payload"].split("\n") if x.startswith("Summary: ")
        )
        assert f"with the status {status}" in _refusal(record, summary)

    @pytest.mark.parametrize(
        ("summary", "status"),
        [
            ("Summary: 3 findings parsed, 1 FAIL (MUTED), 2 PASS", "FAIL (MUTED)"),
            (
                "Summary: 9 findings read (truncated at the configured limit; more "
                "findings exist), 8 PASSED, 1 WARNING, 2 unparseable record(s) skipped",
                "WARNING",
            ),
            ("Summary: 2 findings parsed, 2 PASS, 1 unparseable record(s) skipped", ""),
        ],
    )
    def test_other_forms_of_the_summary_line(self, summary, status):
        text = f"{summary}\n\n    [PASS] severity=low region=x resource=website"
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata={"tool": "import_prowler_findings"}
        )
        refusal = _refusal(record, text)
        assert (f"with the status {status}." in refusal) if status else refusal == ""

    def test_pass_beside_a_total_that_passes(self, tmp_path, monkeypatch):
        findings = [("c1", "PASS"), ("c2", "PASS")]
        record = _prowler_record(tmp_path, monkeypatch, findings)
        lines = record["raw_payload"].split("\n")
        first = next(i for i, line in enumerate(lines) if "[PASS] severity" in line)
        last = lines.index("- [1 PASS] check c2 (c2)")
        assert _refusal(record, "\n".join(lines[first : last + 1])) == ""

    def test_title_that_looks_like_a_total(self, tmp_path, monkeypatch):
        """Only a header of an older record ends in its totals."""
        record = _prowler_record(tmp_path, monkeypatch, [("c1", "PASS")])
        text = record["raw_payload"].replace("c1 (c1)", "c1 (Rotate keys: 90 DAYS)")
        lines = text.split("\n")
        first = next(i for i, x in enumerate(lines) if "Rotate keys" in x)
        quote = "\n".join(lines[first : first + 2])
        assert "[PASS] severity" in quote
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata=record["metadata"]
        )
        assert _refusal(record, quote) == ""

    # A FAIL is listed first, so it cannot be left out next to a listed pass.
    @pytest.mark.parametrize("status", sorted(_PROWLER_STATUSES - {"FAIL"}))
    def test_pass_beside_the_checks_not_listed(self, tmp_path, monkeypatch, status):
        monkeypatch.setattr(findings_checks, "MAX_CHECKS", 1)
        findings = [("c1", "PASS"), ("c2", "PASS"), ("c3", status)]
        record = _prowler_record(tmp_path, monkeypatch, findings)
        lines = record["raw_payload"].split("\n")
        first = next(i for i, x in enumerate(lines) if "further check(s)" in x)
        last = next(i for i, x in enumerate(lines) if "[PASS] severity" in x)
        assert f" {status}" in lines[first]
        refusal = _refusal(record, "\n".join(lines[first : last + 1]))
        if status == "PASS":
            assert refusal == ""
        else:
            assert f"a scanner finding with the status {status}." in refusal

    @pytest.mark.parametrize("status", sorted(_ASFF_STATUSES - {"FAILED"}))
    def test_pass_beside_the_generators_not_listed(self, monkeypatch, status):
        monkeypatch.setattr(findings_checks, "MAX_CHECKS", 0)
        monkeypatch.setattr(findings_checks, "MAX_DETAIL_LINES", 1)
        record = _security_hub_record(["PASSED", status], [])
        lines = record["raw_payload"].split("\n")
        first = next(i for i, x in enumerate(lines) if "[PASSED] " in x)
        last = next(i for i, x in enumerate(lines) if "further generator(s)" in x)
        assert f"1 {status}" in lines[last]
        refusal = _refusal(record, "\n".join(lines[first : last + 1]))
        if status == "PASSED":
            assert refusal == ""
        else:
            assert f"a scanner finding with the status {status}." in refusal

    @pytest.mark.parametrize(
        ("line", "status"),
        [
            ("    [FAIL (MUTED)] severity=low region=x", "FAIL (MUTED)"),
            ("- [NOT-RUN] cis-1.2 (Root keys) severity=LOW", "NOT-RUN"),
            ("- c2 (Block: 3 settings): 1 FAIL, 2 PASS", "FAIL"),
            ("- c2 (Block Public Access): 2 PASS, 1 FAIL (MUTED)", "FAIL (MUTED)"),
            ("  - cis-1.2: 2 WARNING", "WARNING"),
            # A check ID that imitates a finding.
            ("- [PASS] severity=low (c2): 1 FAIL", "FAIL"),
        ],
    )
    def test_older_line_beside_a_pass(self, line, status):
        passed = "    [PASS] severity=low region=x resource=website"
        record = EvidenceAssuranceProtocol.register_evidence(
            f"{passed}\n{line}\n- c3 (Encryption): 2 PASS",
            "scanner",
            metadata={"tool": "import_prowler_findings"},
        )
        assert _refusal(record, passed) == ""
        refusal = _refusal(record, f"{passed}\n{line}")
        assert f"a scanner finding with the status {status};" in refusal.replace(
            ". Return", ";"
        )
        assert "no scanner finding that passed" in _refusal(
            record, "(Encryption): 2 PASS"
        )

    @pytest.mark.parametrize(
        "tool", ["import_prowler_findings", "get_securityhub_findings"]
    )
    def test_record_from_before_whole_lines(self, tool):
        """v0.2.0 text: any part of a line verifies, so its line is judged."""
        text = (
            "Summary: 2 findings parsed, 1 FAIL, 1 PASS\n\n"
            "- s3_check (Block Public Access): 1 FAIL, 1 PASS\n"
            "    [FAIL] severity=high region=sa-east-1 resource=payroll\n"
            "    [PASS] severity=high region=sa-east-1 resource=website\n"
            "- [PASSED] cis-1.1 (Root MFA) severity=LOW product=x\n"
            "- [FAILED] cis-1.2 (Root keys) severity=LOW product=x"
        )
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata={"tool": tool}
        )
        assert _refusal(record, "sa-east-1 resource=website") == ""
        assert _refusal(record, "cis-1.1 (Root MFA)") == ""
        for quote in ("sa-east-1 resource=payroll", "cis-1.2 (Root keys)"):
            assert "a scanner finding with the status FAIL" in _refusal(record, quote)
        # The quote is on the line that failed too.
        assert "status FAIL" in _refusal(record, "severity=high region=sa-east-1")
        assert "status FAIL" in _refusal(record, "s3_check (Block Public Access)")
        assert "status FAIL" in _refusal(record, "Summary: 2 findings parsed")


@pytest.mark.parametrize("metadata", [None, {"tool": "list_public_s3_buckets"}])
def test_record_without_collection_status_is_treated_as_before(metadata):
    payload = json.dumps({"Bucket": BUCKET, "Verdict": "UNKNOWN"}, indent=2)
    record = EvidenceAssuranceProtocol.register_evidence(
        payload, "aws.s3.list_public_buckets", metadata=metadata
    )
    assert _refusal(record, NAME_ONLY) == ""
    assert collection_status(record["vault_id"]) is None


class TestCollectionStatus:
    def _record(self, status, session_id=None):
        return EvidenceAssuranceProtocol.register_evidence(
            NAME_ONLY,
            "aws.s3",
            metadata={"collection_status": status},
            session_id=session_id,
        )

    def test_only_a_record_that_verifies_for_the_session_has_one(self):
        record = self._record("partial", SID)
        assert collection_status(record["vault_id"], session_id=SID) == "partial"
        assert collection_status(record["vault_id"], session_id=SID[::-1]) is None
        path = Path(_record_path(record))
        path.write_text(path.read_text().replace('"partial"', '"complete"'))
        assert collection_status(record["vault_id"], session_id=SID) is None
        assert collection_status("../etc/passwd") is None

    @pytest.mark.parametrize("order", [1, -1])
    def test_worst_status_of_a_control_wins(self, order):
        findings = [
            f
            for status in ("complete", "failed", "partial")[::order]
            for f in _papers(self._record(status), NAME_ONLY).findings
        ]
        assert incomplete_collections(findings) == {"CTRL-01": "failed"}


class TestReviewerSeesIt:
    @pytest.fixture
    def client(self, monkeypatch, tmp_path):
        from swarm import session_manager

        monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
        monkeypatch.setattr(
            session_manager, "SESSIONS_PATH", str(tmp_path / "audit_sessions.json")
        )
        from api.main import app

        return TestClient(app, headers={"Authorization": "Bearer test-token"})

    def _session(self, papers, *, overridden=False, decision=None):
        from swarm import session_manager
        from swarm.state.repository import FlowRepository

        flow = _gate_2_flow(papers, "QA_REJECTED_PHASE_2" if overridden else GATE_2)
        if overridden:
            flow.override_qa_rejection(2, "Supervisor", "Read in the console")
        if decision:
            flow.record_decision(**decision)
        flow.begin_phase_3("Reviewer")
        run_phase(flow, 3, [crew_result(3, APPROVED, make_report())])
        assert flow.state.status == "WAITING_HUMAN_GATE_3"
        session_manager.save_session(SID, "S3 audit", "ctx")
        FlowRepository().save(SID, flow)
        return SID

    def test_verify_endpoint(self, client):
        partial = _denied_account()
        complete = _collect("list_public_s3_buckets", _buckets(BUCKET))
        old = EvidenceAssuranceProtocol.register_evidence(NAME_ONLY, "aws.s3")
        no_value = "quotes only names or fixed text, which show no tested value"
        for record, quote, status in (
            (
                partial,
                NAME_ONLY,
                {
                    "collection_status": "partial",
                    "pass_objection": "cites a record whose collection was partial",
                },
            ),
            (
                complete,
                NAME_ONLY,
                {"collection_status": "complete", "pass_objection": no_value},
            ),
            (
                complete,
                '"Verdict": "NOT_PUBLIC"',
                {"collection_status": "complete"},
            ),
            (old, NAME_ONLY, {}),
            (
                _read("list_public_s3_buckets", _WEBSITE_IS_PUBLIC),
                '"Bucket": "payroll",\n      "Verdict": "NOT_PUBLIC"',
                {"collection_status": "complete"},
            ),
        ):
            body = {"vault_id": record["vault_id"], "exact_quote": quote}
            assert (
                client.post("/api/evidence/verify", json=body).json()
                == {
                    "vault_id": record["vault_id"],
                    "verified": True,
                }
                | status
            )

    def test_verify_endpoint_counts_only_for_an_audit(self, client):
        failing = _read("list_public_s3_buckets", _WEBSITE_IS_PUBLIC)
        clean = _read("list_public_s3_buckets", {})
        old = EvidenceAssuranceProtocol.register_evidence(NAME_ONLY, "aws.s3")
        scan = _security_hub_record(["PASSED", "FAILED"], [])
        gone = {"vault_id": SID}
        for record, expected in (
            (failing, {"failing_members": "1 public bucket"}),
            (clean, {}),
            (scan, {"failures_not_counted": True}),
            (old, {"failures_not_counted": True}),
            (gone, {"failures_not_counted": True}),
        ):
            body = {"vault_id": record["vault_id"], "exact_quote": "x"}
            for session, fields in (({}, {}), ({"session_id": SID}, expected)):
                r = client.post("/api/evidence/verify", json=body | session)
                keys = {"failing_members", "failures_not_counted"} & set(r.json())
                assert {key: r.json()[key] for key in keys} == fields

    def test_failures_of_the_quoted_check(self, client, tmp_path, monkeypatch):
        findings = [("c1", "PASS"), ("c1", "FAIL")]
        record = _prowler_record(tmp_path, monkeypatch, findings)
        body = {"vault_id": record["vault_id"], "exact_quote": _PASS_LINE}
        r = client.post("/api/evidence/verify", json=body | {"session_id": SID})
        assert r.json()["quoted_check_failures"] == "1 finding with the status FAIL"
        assert "failures_not_counted" not in r.json()
        assert "pass_objection" not in r.json()  # stated, not refused
        r = client.post("/api/evidence/verify", json=body)
        assert "quoted_check_failures" not in r.json()

        sid = self._session(_papers(record, _PASS_LINE))
        get = f"/api/sessions/{sid}/export/"
        text = _QUOTED.format("1 finding with the status FAIL")
        assert text in client.get(get + "report.md").text
        book = load_workbook(
            io.BytesIO(client.get(get + "working-papers.xlsx").content)
        )
        cells = [
            c for ws in book for row in ws.iter_rows(values_only=True) for c in row
        ]
        assert text in cells
        assert text[1:] in client.get(get + "oscal.json").text

    def test_older_scanner_record_does_not_break_an_audit(self, client):
        """v0.2.0: a status with a comma."""
        text = (
            "Summary: 2 findings parsed, 1 FAIL, MUTED, 1 PASS\n\n"
            "    [PASS] severity=low region=x resource=website"
        )
        record = EvidenceAssuranceProtocol.register_evidence(
            text, "scanner", metadata={"tool": "import_prowler_findings"}
        )
        quote = "[PASS] severity=low region=x resource=website"
        sid = self._session(_papers(record, quote))
        for name in ("working-papers.xlsx", "report.md", "oscal.json"):
            assert client.get(f"/api/sessions/{sid}/export/{name}").status_code == 200
        body = {"vault_id": record["vault_id"], "exact_quote": quote, "session_id": sid}
        assert client.post("/api/evidence/verify", json=body).json()["verified"]

    def test_exports(self, client):
        record = _denied_account()
        sid = self._session(_papers(record, NAME_ONLY), overridden=True)
        url = f"/api/sessions/{sid}/export"

        book = load_workbook(
            io.BytesIO(client.get(f"{url}/working-papers.xlsx").content)
        )
        header, row = list(book["Findings"].iter_rows(values_only=True))[:2]
        assert dict(zip(header, row))["Evidence Collection"] == "partial"

        text = client.get(f"{url}/report.md").text
        assert "## Evidence Quotes Not Verified" not in text
        passes = text.split("## Passes the Evidence Check Does Not Accept")[1].split(
            "## "
        )[0]
        assert (
            "- **CTRL-01** — the 'No exception' cites a record whose collection was "
            "partial; it was accepted by QA override (see Approval Trail)." in passes
        )
        assert (
            "- **CTRL-01** — partial: some of the reads behind the cited record "
            "failed." in text
        )

        oscal = client.get(f"{url}/oscal.json").json()["assessment-results"]
        evidence = oscal["results"][0]["observations"][0]["relevant-evidence"][0]
        props = {p["name"]: p["value"] for p in evidence["props"]}
        assert props["evidence-collection-status"] == "partial"
        log = json.dumps(oscal["results"][0]["assessment-log"])
        assert "Passes accepted against the evidence check: CTRL-01" in log
        assert "Unverified controls accepted" not in log

    @pytest.mark.parametrize("deleted", [False, True])
    def test_exports_state_the_failing_members(self, client, deleted):
        record = _read("list_public_s3_buckets", _WEBSITE_IS_PUBLIC)
        quote = '"Bucket": "payroll",\n      "Verdict": "NOT_PUBLIC"'
        sid = self._session(_papers(record, quote))
        trail = client.get(f"/api/sessions/{sid}").json()["trail_verification"]
        note = "the cited record also shows 1 public bucket"
        if deleted:
            Path(_record_path(record)).unlink()
            note = _NOT_COUNTED
        url = f"/api/sessions/{sid}/export"

        book = load_workbook(
            io.BytesIO(client.get(f"{url}/working-papers.xlsx").content)
        )
        header, row = list(book["Findings"].iter_rows(values_only=True))[:2]
        cell = dict(zip(header, row))["Failures in the Cited Record"]
        assert cell == note
        text = client.get(f"{url}/report.md").text
        section = text.split("## Failures in the Records That Passes Cite")[1]
        assert section.split("## ")[0].strip().endswith(f"- **CTRL-01** — {note}.")
        oscal = client.get(f"{url}/oscal.json").json()
        _OscalValidator(json.loads(SCHEMA_PATH.read_text())).validate(oscal)
        [result] = oscal["assessment-results"]["results"]
        assert f"{note[0].upper()}{note[1:]}." in result["observations"][0]["remarks"]
        assert "website" not in cell + section + result["observations"][0]["remarks"]
        after = client.get(f"/api/sessions/{sid}").json()["trail_verification"]
        assert after == trail

    def test_design_only_pass_shows_both_gaps(self, client):
        """What was not tested and what could not be read are separate gaps."""
        decision = {
            "decision_type": "sign_off",
            "subject_id": "CTRL-01",
            "decided_by": "Reviewer",
        }
        papers = _papers(_denied_account(), NAME_ONLY)
        sid = self._session(papers, overridden=True, decision=decision)
        url = f"/api/sessions/{sid}/export"
        shown = "No exception (design only; operation not tested)"

        book = load_workbook(
            io.BytesIO(client.get(f"{url}/working-papers.xlsx").content)
        )
        header, row = list(book["Findings"].iter_rows(values_only=True))[:2]
        cells = dict(zip(header, row))
        assert (cells["Result"], cells["Evidence Collection"]) == (shown, "partial")

        text = client.get(f"{url}/report.md").text
        assert f"| CTRL-01 | {shown} | Signed off" in text
        assert "## Passes the Evidence Check Does Not Accept\n\n- **CTRL-01**" in text
        assert "- **CTRL-01** — partial" in text

        oscal = client.get(f"{url}/oscal.json").json()["assessment-results"]
        [result] = oscal["results"]
        assert result["findings"][0]["title"] == f"CTRL-01: {shown}"
        evidence = result["observations"][0]["relevant-evidence"][0]
        props = {p["name"]: p["value"] for p in evidence["props"]}
        assert props["evidence-collection-status"] == "partial"

    def test_report_lists_partial_evidence_of_any_finding(self, client):
        papers = _papers(_denied_account(), NAME_ONLY, tod="Not tested")
        text = client.get(f"/api/sessions/{self._session(papers)}/export/report.md")
        assert "## Partial or Failed Evidence Collection" in text.text
        assert "## Evidence Quotes Not Verified" not in text.text
        assert "## Passes the Evidence Check Does Not Accept" not in text.text

    def test_pass_that_a_reviewer_withdrew_is_not_listed_as_one(self, client):
        papers = _papers(_denied_account(), NAME_ONLY)
        decision = {
            "decision_type": "challenge",
            "subject_id": "CTRL-01",
            "decided_by": "Reviewer",
            "values": {"tod_conclusion": "Not tested"},
            "rationale": "The reads were denied.",
        }
        sid = self._session(papers, overridden=True, decision=decision)
        text = client.get(f"/api/sessions/{sid}/export/report.md").text
        assert "## Passes the Evidence Check Does Not Accept" not in text
        assert "- **CTRL-01** — partial" in text

    def test_nothing_is_shown_for_complete_evidence(self, client):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        papers = _papers(record, '"Verdict": "NOT_PUBLIC"')
        text = client.get(f"/api/sessions/{self._session(papers)}/export/report.md")
        assert "# GRC Audit Report" in text.text
        assert "## Failures in the Records That Passes Cite" not in text.text
        assert "## Partial or Failed Evidence Collection" not in text.text
