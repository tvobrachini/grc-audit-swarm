"""A denied read never supports "No exception" (ADR-002).

The AWS account is simulated with moto; selected calls are then denied, and the
findings go through the real tools, vault, QA retry path and Gate 2.
"""

import json
import os
import sys
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from flow_builders import (
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_flow,
    make_racm,
    run_phase,
)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals.aws_sim import simulated_account
from swarm.audit_flow import AuditFlow, UnverifiedEvidenceError
from swarm.evidence import EvidenceAssuranceProtocol, vault_metadata
from swarm.schema import AuditFindingSchema, WorkingPaperSchema
from swarm.tools import aws_tools
from swarm.trail import verify_trail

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
    path = f"{EvidenceAssuranceProtocol._evidence_dir()}/{vault_id}.json"
    with open(path, encoding="utf-8") as f:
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
            assert "'Not tested'" in text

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

    def test_override_is_recorded_and_lets_the_gate_be_approved(self):
        papers = _papers(_denied_account(), NAME_ONLY)
        flow = make_flow(2)
        approve_earlier_gates(flow, 2)
        run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
        flow.override_qa_rejection(2, "Supervisor", "Read in the console")
        entry = flow.state.approval_trail[-1]
        assert entry["unverified_controls"] == "CTRL-01"
        assert "partial" in entry["qa_rejection_reason"]
        assert verify_trail(flow.state.approval_trail)["status"] != "broken"
        flow.begin_phase_3("Reviewer")
        assert flow.state.status == "RUNNING_PHASE_3"

    def test_verdict_that_complete_inputs_decide_supports_a_pass(self):
        # Account-level Block Public Access was denied; the policy and the ACL
        # were read and are enough for NOT_PUBLIC.
        record = _collect(
            "list_public_s3_buckets",
            _buckets(BUCKET),
            {"s3control": S3_READS},
        )
        assert record["metadata"]["collection_status"] == "partial"
        assert _refusal(record, '"Verdict": "NOT_PUBLIC"') == ""
        # Another value of the same record does not rest on the verdict.
        assert "partial" in _refusal(record, '"PolicyIsPublic": false')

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


class TestQuoteThatOnlyNamesAResource:
    @pytest.mark.parametrize(
        "quote",
        [
            NAME_ONLY,
            BUCKET,
            f'{{\n      {NAME_ONLY},\n      "Verdict": "',
            '"CallerIdentityArn": "arn:aws:sts::',
        ],
    )
    def test_is_refused_on_a_complete_record(self, quote):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert record["metadata"]["collection_status"] == "complete"
        assert "only names a resource" in _refusal(record, quote)

    @pytest.mark.parametrize(
        "quote",
        [
            '"Verdict": "NOT_PUBLIC"',
            f'{NAME_ONLY},\n      "Verdict": "NOT_PUBLIC"',
            '"PublicAclGrants": []',
            "Covers bucket policies",
        ],
    )
    def test_any_value_beside_the_name_is_enough(self, quote):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert _refusal(record, quote) == ""

    def test_exception_may_quote_only_the_name(self):
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert _refusal(record, NAME_ONLY, tod="Ineffective") == ""

    def test_encrypted_record(self, monkeypatch):
        from cryptography.fernet import Fernet

        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", Fernet.generate_key().decode())
        record = _collect("list_public_s3_buckets", _buckets(BUCKET))
        assert BUCKET not in record["raw_payload"]
        assert "only names a resource" in _refusal(record, NAME_ONLY)
        assert _refusal(record, '"Verdict": "NOT_PUBLIC"') == ""


@pytest.mark.parametrize("metadata", [None, {"tool": "list_public_s3_buckets"}])
def test_record_without_collection_status_is_treated_as_before(metadata):
    payload = json.dumps({"Bucket": BUCKET, "Verdict": "UNKNOWN"}, indent=2)
    record = EvidenceAssuranceProtocol.register_evidence(
        payload, "aws.s3.list_public_buckets", metadata=metadata
    )
    assert _refusal(record, NAME_ONLY) == ""
    meta = vault_metadata(record["vault_id"])
    assert meta is not None
    assert meta.collection_status is None
