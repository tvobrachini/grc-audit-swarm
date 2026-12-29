"""The code-written block with the failures in the record of a pass, and the limit."""

import io
import json

import pytest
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
from pydantic import ValidationError
from test_oscal_ar import SCHEMA_PATH, _OscalValidator

from api.exports import (
    RACM_CROSSWALK_HEADERS,
    WORKING_PAPER_HEADERS,
    ExportContext,
    oscal_json,
    report_markdown,
    working_papers_xlsx,
)
from swarm import linters
from swarm.audit_flow import UnverifiedEvidenceError
from swarm.evidence import EvidenceAssuranceProtocol, population_counts
from swarm.schema import (
    AuditFindingSchema,
    CountedFailures,
    Tolerance,
    WorkingPaperSchema,
)
from swarm.tolerance import within_limit
from swarm.trail import artifact_digest, changed_since_approval

BASIS = "at least 95% of IAM users must have MFA"
# Working papers as stored before the block existed, and the digest their approval
# sealed, computed by the code of commit 450e450.
SEALED = """{"theme": "IAM", "findings": [{"control_id": "C1", "vault_id_reference": "v",
"exact_quote_from_evidence": "q", "tod_conclusion": "Effective",
"toe_conclusion": "Not tested", "exceptions_noted": 0, "test_conclusion": "t"},
{"control_id": "C2", "vault_id_reference": "v", "exact_quote_from_evidence": "q",
"tod_conclusion": "Effective", "toe_conclusion": "Exceptions noted",
"items_tested": 9, "exceptions_noted": 2, "test_conclusion": "t"}]}"""
SEALED_DIGEST = "8425d096a2d3764561242550a9487818785e77dd07ed162a0329ad93c7516c9d"  # pragma: allowlist secret
ONE_OF_20 = {"failed": 1, "total": 20, "limit": "5%", "above_limit": False}
TWO_OF_20 = {"failed": 2, "total": 20, "limit": "5%", "above_limit": True}


def _users(failed=1, total=20, unknown=0, status="complete", **changes):
    states = ["No"] * failed + ["Unknown"] * unknown
    states += ["Yes"] * (total - len(states))
    result = {
        "Users": [
            {"UserName": f"u{i}", "MFA_Enabled": s} for i, s in enumerate(states)
        ],
        "Summary": {"users": total, "without_mfa": failed},
    }
    metadata = {"tool": "list_iam_users_with_mfa", "collection_status": status}
    return EvidenceAssuranceProtocol.register_evidence(
        json.dumps(result | changes, indent=2), "aws.iam", metadata=metadata
    )["vault_id"]


def _buckets():
    verdicts = ["PUBLIC"] + ["NOT_PUBLIC"] * 19
    result = {
        "Buckets": [
            {"Bucket": f"b{i}", "Verdict": v, "Reasons": []}
            for i, v in enumerate(verdicts)
        ],
        "Summary": {"buckets": 20, "public": 1, "not_public": 19, "unknown": 0},
    }
    metadata = {"tool": "list_public_s3_buckets", "collection_status": "complete"}
    return EvidenceAssuranceProtocol.register_evidence(
        json.dumps(result, indent=2), "aws.s3", metadata=metadata
    )["vault_id"]


def _finding(vault_id, **fields):
    return AuditFindingSchema.model_validate(
        {
            "control_id": "CTRL-01",
            "vault_id_reference": vault_id,
            "exact_quote_from_evidence": '"without_mfa": 1',
            "tod_conclusion": "Effective",
            "toe_conclusion": "Not tested",
            "test_conclusion": "Within the tolerance.",
        }
        | fields
    )


def _flow(
    finding,
    tolerance=True,
    context=f"Policy: {BASIS}.",
    basis=BASIS,
    measure="iam_users_without_mfa",
):
    """The flow after Fieldwork drafted ``finding``."""
    flow = make_flow(2)
    flow.state.business_context = context
    flow.state.racm_plan = make_racm()
    if tolerance:
        flow.state.racm_plan.risks[0].controls[0].tolerance = Tolerance(
            max_failed_percent=5, basis=basis, measure=measure
        )
    papers = WorkingPaperSchema(theme="IAM", findings=[finding])
    run_phase(flow, 2, [crew_result(2, APPROVED, papers)] * 2)
    return flow


def _drafted(flow):
    [finding] = flow.state.working_papers.findings
    return finding


def test_papers_sealed_before_the_block_existed():
    papers = WorkingPaperSchema.model_validate_json(SEALED)
    assert artifact_digest(papers) == SEALED_DIGEST
    approval = {
        "action": "gate_approval",
        "gate": "Gate 2 (Fieldwork)",
        "artifact": "working_papers",
        "artifact_digest": SEALED_DIGEST,
    }
    assert changed_since_approval([approval], {"working_papers": papers}) == []
    # The version of the OSCAL export is a digest of the repr.
    schema = json.dumps(papers.model_json_schema())
    for text in (papers.model_dump_json(), schema, repr(papers)):
        assert "counted_failures" not in text


@pytest.mark.parametrize("failed", [0, 1])
def test_without_a_tolerance_nothing_changes(failed):
    finding = _finding(_users(failed), exceptions_noted=0, items_tested=2)
    before = finding.model_dump_json()
    assert _drafted(_flow(finding, tolerance=False)).model_dump_json() == before


def test_block_has_the_numbers_of_the_record():
    flow = _flow(_finding(_users(), exceptions_noted=0, items_tested=2))
    finding = _drafted(flow)
    assert finding.counted_failures.model_dump() == ONE_OF_20
    assert (finding.exceptions_noted, finding.items_tested) == (1, 20)
    assert finding.result == "No exception"
    # Shown, not accepted: the evidence check refuses the pass.
    assert flow.state.status == "QA_REJECTED_PHASE_2"
    assert "CTRL-01" in flow.unsupported_passes()
    stored = WorkingPaperSchema.model_validate_json(
        flow.state.working_papers.model_dump_json()
    )
    assert artifact_digest(stored) == artifact_digest(flow.state.working_papers)
    # A sign-off does not turn it into an exception.
    [view] = flow.effective_view().findings
    assert view.effective.result == "No exception"


@pytest.mark.parametrize(
    ("record", "context"),
    [
        ({"failed": 0}, BASIS),
        ({"unknown": 1}, BASIS),
        ({"status": "partial"}, BASIS),
        ({"Summary": {"users": 21}}, BASIS),  # not the whole list
        ({"Users": None}, BASIS),
        # The basis is proven again: the approval of the plan is no proof.
        ({}, "Fintech"),
    ],
)
def test_a_block_from_the_model_is_not_kept(record, context):
    """Without it the model contradicts itself, as in any other finding."""
    forged = {
        "counted_failures": ONE_OF_20,
        "exceptions_noted": 1,
        "items_tested": 20,
    }
    flow = _flow(_finding(_users(**record), **forged), context=context)
    assert flow.state.status == "ERROR_PHASE_2"
    assert "CTRL-01: counted failures" in flow.state.current_human_dossier
    assert flow.state.working_papers is None


def test_a_block_on_an_exception_is_removed():
    forged = {
        "counted_failures": ONE_OF_20,
        "exceptions_noted": 1,
        "toe_conclusion": "Exceptions noted",
    }
    finding = _drafted(_flow(_finding(_users(), **forged)))
    assert (finding.result, finding.counted_failures) == ("Exception", None)
    assert finding.exceptions_noted == 1


BUCKET_BASIS = "at most 5% of S3 buckets may be public"
ONE_GOOD_MEMBER = [
    (_users, '"UserName": "u7",\n      "MFA_Enabled": "Yes"', {}),
    (
        _buckets,
        '"Bucket": "b7",\n      "Verdict": "NOT_PUBLIC"',
        {
            "context": BUCKET_BASIS,
            "basis": BUCKET_BASIS,
            "measure": "public_s3_buckets",
        },
    ),
]


@pytest.mark.parametrize("strict", ["0", "1"])
@pytest.mark.parametrize(("record", "quote", "tolerance"), ONE_GOOD_MEMBER)
def test_quoting_one_good_member_does_not_pass_the_others(
    monkeypatch, record, quote, tolerance, strict
):
    monkeypatch.setenv("AUDIT_STRICT_LINTER", strict)
    flow = _flow(_finding(record(), exact_quote_from_evidence=quote), **tolerance)
    assert _drafted(flow).counted_failures.model_dump() == ONE_OF_20
    reason = "the 'No exception' has 1 of 20 failures, within the limit of 5%"
    assert flow.unsupported_passes() == {"CTRL-01": reason}
    assert flow.state.status == "QA_REJECTED_PHASE_2"
    assert reason in flow.state.qa_rejection_reason
    flow.override_qa_rejection(2, "Lea", "Accepted: within the policy")
    override = flow.state.approval_trail[-1]
    assert override["unsupported_passes"] == "CTRL-01"
    approve_earlier_gates(flow, 2)
    # The override that names it is what lets it through Gate 2.
    del override["unsupported_passes"]
    with pytest.raises(UnverifiedEvidenceError, match="1 of 20 failures"):
        flow._check_evidence_for_gate_2()
    override["unsupported_passes"] = "CTRL-01"
    flow._check_evidence_for_gate_2()


@pytest.mark.parametrize(("record", "quote", "tolerance"), ONE_GOOD_MEMBER)
def test_one_good_member_without_a_tolerance(record, quote, tolerance):
    """As before the block: the quote says which one the control is about."""
    finding = _finding(record(), exact_quote_from_evidence=quote)
    flow = _flow(finding, tolerance=False)
    assert flow.unsupported_passes() == {}
    assert flow.state.status == "WAITING_HUMAN_GATE_2"


OVER = "the 'No exception' has 2 of 20 failures, more than the limit of 5%"
GOOD_MEMBER = ONE_GOOD_MEMBER[0][1]


def _over_limit(**fields):
    return _finding(_users(2), exact_quote_from_evidence=GOOD_MEMBER, **fields)


@pytest.mark.parametrize("strict", ["0", "1"])
@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"toe_conclusion": "Effective", "toe_basis": "test of one"},
        {"counted_failures": ONE_OF_20, "exceptions_noted": 1},
    ],
)
def test_more_failures_than_the_limit_are_refused(monkeypatch, fields, strict):
    monkeypatch.setenv("AUDIT_STRICT_LINTER", strict)
    draft = _over_limit(**fields)
    flow = _flow(draft)
    finding = _drafted(flow)
    assert finding.counted_failures.model_dump() == TWO_OF_20
    # Only the numbers are from code; the conclusions stay as the model drafted them.
    numbers = {"counted_failures", "exceptions_noted", "items_tested"}
    assert finding.model_dump(exclude=numbers) == draft.model_dump(exclude=numbers)
    assert (finding.exceptions_noted, finding.items_tested) == (2, 20)
    assert flow.state.status == "QA_REJECTED_PHASE_2"
    assert flow.unsupported_passes() == {"CTRL-01": OVER}
    assert OVER in flow.state.qa_rejection_reason
    AuditFindingSchema.model_validate(finding.model_dump())


def test_the_retry_is_told_the_numbers():
    flow = make_flow(2)
    flow.state.business_context = BASIS
    flow.state.racm_plan = make_racm()
    flow.state.racm_plan.risks[0].controls[0].tolerance = Tolerance(
        max_failed_percent=5, basis=BASIS, measure="iam_users_without_mfa"
    )
    exception = _over_limit(toe_conclusion="Exceptions noted", exceptions_noted=2)
    results = [
        crew_result(2, APPROVED, WorkingPaperSchema(theme="IAM", findings=[finding]))
        for finding in (_over_limit(), exception)
    ]
    crew, _ = run_phase(flow, 2, results)
    assert crew.kickoff.call_count == 2
    assert OVER in crew.kickoff.call_args.kwargs["inputs"]["qa_feedback"]
    assert flow.state.status == "WAITING_HUMAN_GATE_2"
    assert _drafted(flow).result == "Exception"


def test_an_override_by_name_accepts_a_result_above_the_limit():
    """The way out for a tolerance on the wrong control."""
    flow = _flow(_over_limit())
    flow.override_qa_rejection(2, "Lea", "The limit is not about this control")
    assert "CTRL-01: 2 of 20 failures, more than the limit of 5%" in (
        flow.state.current_human_dossier
    )
    approve_earlier_gates(flow, 2)
    override = next(
        e for e in flow.state.approval_trail if e["action"] == "qa_override"
    )
    assert override["unsupported_passes"] == "CTRL-01"
    assert OVER in override["qa_rejection_reason"]
    for other in (None, "CTRL-02"):
        override["unsupported_passes"] = other or ""
        with pytest.raises(UnverifiedEvidenceError, match="more than the limit"):
            flow._check_evidence_for_gate_2()
    override["unsupported_passes"] = "CTRL-01"
    flow._check_evidence_for_gate_2()
    assert _drafted(flow).result == "No exception"


def test_forged_numbers_are_replaced():
    forged = {"counted_failures": ONE_OF_20 | {"failed": 3}, "exceptions_noted": 3}
    finding = _drafted(_flow(_finding(_users(), **forged)))
    assert finding.counted_failures.model_dump() == ONE_OF_20
    assert finding.exceptions_noted == 1


def test_other_record_has_no_counts():
    record = EvidenceAssuranceProtocol.register_evidence("{}", "x", metadata={})
    for vault_id in (record["vault_id"], "gone", ""):
        assert population_counts(vault_id, "iam_users_without_mfa") is None
    assert population_counts(_users(), "public_s3_buckets") is None


@pytest.mark.parametrize(
    ("change", "refused"),
    [(None, False), ("record", True), ("block", True), ("scope", True)],
)
def test_gate_2_counts_again(change, refused):
    flow = _flow(_finding(_users()))
    if change == "block":
        finding = _drafted(flow)
        finding.counted_failures.total = 40
    flow.override_qa_rejection(2, "Lea", "Accepted: within the policy")
    approve_earlier_gates(flow, 2)
    if change == "record":
        _drafted(flow).vault_id_reference = _users(0)
    if change == "scope":
        flow.state.business_context = "Fintech"
    if refused:
        with pytest.raises(UnverifiedEvidenceError, match="CTRL-01.*tolerance"):
            flow.begin_phase_3("Lea")
    else:
        flow.begin_phase_3("Lea")


@pytest.mark.parametrize(("failed", "refused"), [(0, False), (1, True), (2, True)])
def test_gate_2_refuses_a_pass_whose_block_is_missing(failed, refused):
    """Papers drafted before the block existed, or with the block taken out."""
    flow = _flow(
        _finding(_users(failed), exact_quote_from_evidence=GOOD_MEMBER), tolerance=False
    )
    flow.state.racm_plan.risks[0].controls[0].tolerance = Tolerance(
        max_failed_percent=5, basis=BASIS, measure="iam_users_without_mfa"
    )
    assert flow.state.status == "WAITING_HUMAN_GATE_2"
    approve_earlier_gates(flow, 2)
    if refused:
        with pytest.raises(UnverifiedEvidenceError, match="CTRL-01.*tolerance") as e:
            flow.begin_phase_3("Lea")
        # Withdrawn as it is, the pass would leave no number of failures.
        assert str(e.value).endswith("Return the fieldwork for rework.")
    else:
        flow.begin_phase_3("Lea")


def test_gate_2_refuses_a_false_block_on_an_exception():
    flow = _flow(_over_limit(toe_conclusion="Exceptions noted", exceptions_noted=2))
    approve_earlier_gates(flow, 2)
    flow._check_evidence_for_gate_2()
    _drafted(flow).counted_failures = CountedFailures.model_validate(
        TWO_OF_20 | {"total": 900, "above_limit": False}
    )
    with pytest.raises(UnverifiedEvidenceError, match="CTRL-01.*tolerance"):
        flow._check_evidence_for_gate_2()


@pytest.mark.parametrize(
    ("limit", "failed", "within"),
    [
        ({"max_failed_count": 2}, 2, True),
        ({"max_failed_count": 2}, 3, False),
        ({"max_failed_percent": 2.5}, 1, True),
        ({"max_failed_percent": 2.4}, 1, False),
    ],
)
def test_the_limit_itself_is_within(limit, failed, within):
    tolerance = Tolerance(basis=BASIS, measure="iam_users_without_mfa", **limit)
    assert within_limit(tolerance, failed, 40) is within


def test_schema_needs_the_real_number():
    for wrong in ({"exceptions_noted": 2}, {"exceptions_noted": None}):
        with pytest.raises(ValidationError):
            _finding("v", counted_failures=ONE_OF_20, **wrong)
    with pytest.raises(ValidationError):
        _finding("v", exceptions_noted=1, result="No exception")


@pytest.mark.parametrize(("percent", "rule"), [(5, None), (4, "D12")])
def test_linters_use_the_limit(percent, rule):
    racm = make_racm()
    racm.risks[0].controls[0].tolerance = Tolerance(
        max_failed_percent=percent, basis=BASIS, measure="iam_users_without_mfa"
    )
    fields = {"counted_failures": ONE_OF_20, "exceptions_noted": 1, "items_tested": 20}
    finding = _finding("v", toe_conclusion="Effective", **fields)
    report = linters.lint_working_papers(
        WorkingPaperSchema(theme="IAM", findings=[finding]),
        racm=racm,
        verify_vault_quotes=False,
    )
    rules = {v.rule_id for v in report.violations}
    assert ("D12" in rules) == (rule == "D12")
    assert "D2" not in rules
    # The whole population read once is still a point-in-time read.
    assert "TRAP-3" in rules


@pytest.mark.parametrize("failed", [1, 2])
def test_a_withdrawn_pass_is_an_exception(failed):
    """So withdrawing 2 of 20 is not milder than withdrawing 1 of 20."""
    quote = {"exact_quote_from_evidence": GOOD_MEMBER}
    flow = _flow(_finding(_users(failed), **quote))
    flow.override_qa_rejection(2, "Lea", "Accepted: within the policy")
    flow.record_decision(
        decision_type="challenge",
        subject_id="CTRL-01",
        decided_by="Lea",
        rationale="The policy does not cover administrators.",
        values={"tod_conclusion": "Not tested"},
    )
    flow.state.business_context = "Fintech"
    papers = flow.effective_working_papers()
    [finding] = papers.findings
    assert (finding.result, finding.counted_failures) == ("Exception", None)
    assert finding.exceptions_noted == failed
    assert finding.preliminary_deficiency is True
    AuditFindingSchema.model_validate(finding.model_dump())
    [view] = flow.effective_view().findings
    assert view.effective.preliminary_deficiency is True
    flow._check_evidence_for_gate_2()  # nothing left to count again

    context = ExportContext(flow.session_id, "Audit", flow.state.status)
    data = working_papers_xlsx(
        flow.state.working_papers, context, flow.effective_view()
    )
    header, row = load_workbook(io.BytesIO(data))["Findings"].iter_rows(
        values_only=True
    )
    cells = dict(zip(header, row, strict=True))
    assert (cells["Result"], cells["Preliminary Deficiency"]) == ("Exception", "Yes")
    assert (cells["Exceptions Noted"], cells["Items Tested"]) == (str(failed), "20")


def _exports(flow):
    """The sheets of working-papers.xlsx, report.md, and the OSCAL observation."""
    context = ExportContext("audit-1", "Audit", flow.state.status)
    papers, racm = flow.state.working_papers, flow.state.racm_plan
    view, trail = flow.effective_view(), flow.state.approval_trail
    book = load_workbook(
        io.BytesIO(working_papers_xlsx(papers, context, view, racm=racm))
    )
    sheets = {
        name: dict(zip(*book[name].iter_rows(values_only=True), strict=True))
        for name in ("Findings", "RACM Crosswalk")
    }
    explained = any(
        str(value).startswith("Failures and Tolerance is counted by code")
        for _, value in book["Export Info"].iter_rows(values_only=True)
    )
    assert explained == ("Failures and Tolerance" in sheets["Findings"])
    markdown = report_markdown(
        make_report(),
        trail,
        context,
        view,
        unsupported=flow.unsupported_passes(),
        accepted_passes=flow._accepted_by_override("unsupported_passes"),
        pass_notes=flow.pass_notes(),
    )
    oscal = json.loads(
        oscal_json(make_report(), papers, racm, trail, context, view=view)
    )
    _OscalValidator(json.loads(SCHEMA_PATH.read_text())).validate(oscal)
    [result] = oscal["assessment-results"]["results"]
    props = {p["name"]: p["value"] for p in result["observations"][0]["props"]}
    return sheets, markdown, props


@pytest.mark.parametrize("withdrawn", [False, True])
@pytest.mark.parametrize(
    ("failed", "text"),
    [
        (1, "1 of 20 failures, within the limit of 5%"),
        (2, "2 of 20 failures, more than the limit of 5%"),
    ],
)
def test_the_limit_is_shown_with_the_failures(failed, text, withdrawn):
    """After an override as well, and after the pass is withdrawn."""
    flow = _flow(_finding(_users(failed), exact_quote_from_evidence=GOOD_MEMBER))
    flow.override_qa_rejection(2, "Lea", "Accepted: within the policy")
    if withdrawn:
        flow.record_decision(
            decision_type="challenge",
            subject_id="CTRL-01",
            decided_by="Lea",
            rationale="The policy does not cover administrators.",
            values={"tod_conclusion": "Not tested"},
        )
    sheets, markdown, props = _exports(flow)
    for cells in sheets.values():
        assert cells["Exceptions Noted"] == str(failed)
        assert cells["Failures and Tolerance"] == text
    assert props["exceptions-noted"] == str(failed)
    assert props["failures-and-tolerance"] == text
    # The report shows no number of exceptions, only the passes that were refused.
    accepted = f"has {text}; it was accepted by QA override (see Approval Trail)."
    assert (accepted in markdown) is not withdrawn
    [view] = flow.effective_view().findings
    assert view.counted_failures == text


def test_exports_without_a_tolerance_have_no_limit():
    finding = _finding(_users(2), exact_quote_from_evidence=GOOD_MEMBER)
    flow = _flow(finding, tolerance=False)
    sheets, markdown, props = _exports(flow)
    assert list(sheets["Findings"]) == WORKING_PAPER_HEADERS
    assert list(sheets["RACM Crosswalk"]) == RACM_CROSSWALK_HEADERS
    assert "failures-and-tolerance" not in props
    assert "the limit of" not in markdown
