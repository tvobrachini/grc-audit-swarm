"""Run one scenario through the real AuditFlow and record everything.

The flow is the application's own ``AuditFlow``: state machine, QA retry,
deterministic evidence check, human gates and approval trail all run as in
production. Only two things are substituted:

* the **reviewers**: an automated (synthetic) reviewer approves every gate
  (and, by default, overrides a QA rejection so later phases can still be
  measured; the rejection is recorded and reported). Before Gates 2 and 3
  it records the minimum reviewer decisions the gate requires (ADR-011),
  each accepting the AI draft unchanged, under a declared identity that
  names it as the harness's automated reviewer;
* in **replay** mode, the **crews**: canned outputs from a fixture stand in
  for the model. The Fieldwork stand-in still runs the real evidence tools
  against the simulated account, so vault records and quote checks are real.

AWS is always a fresh moto account seeded from the scenario (see
``evals.aws_sim``); the evidence vault is a directory inside the run's
output folder, unencrypted so the raw evidence can be read back.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol

import httpx

import evals  # noqa: F401  (puts src/ on sys.path)
from evals import mapping as mapping_mod
from evals import metrics
from evals.answer_key import AnswerKey, Scenario
from evals.aws_sim import simulated_account
from swarm.audit_flow import AuditFlow
from swarm.crews.result_adapter import CrewResultAdapter
from swarm.demo import scale_from_guidance
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.linters import LintReport, LintViolation
from swarm.schema import (
    Control,
    ControlTestStep,
    DeficiencyEvaluationSetSchema,
    QA_PushbackSchema,
    Risk,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)

logger = logging.getLogger(__name__)

PREPARER = "eval-harness (preparer)"
REVIEWER = "eval-harness automated reviewer (in-charge)"
MANAGER = "eval-harness automated reviewer (manager)"
OVERRIDE_REASON = (
    "Evaluation harness: QA rejection accepted by the automated reviewer so "
    "the later phases can be measured. The rejection is recorded in the "
    "results; this is not a review decision."
)
# Rationales of the decisions the automated reviewer records before Gates 2
# and 3 (ADR-011). They accept the AI draft unchanged, so the scored output
# is the model's; none of them is an audit judgement.
_AUTOMATED = "Recorded by the evaluation harness's automated reviewer, not a person"
AUTOMATED_SIGN_OFF = (
    f"{_AUTOMATED}: accepts the AI draft unchanged so the model's conclusion "
    "is what the harness scores."
)
AUTOMATED_CLASSIFY = (
    f"{_AUTOMATED}: keeps the AI-drafted classification unchanged so the "
    "model's evaluation is what the harness scores."
)
AUTOMATED_SCOPE_LIMITATION = (
    f"{_AUTOMATED}: the draft concluded this key control, or its design or "
    "operation, Not tested; recorded as a scope limitation only so Gate 3 can be "
    "approved."
)
AUTOMATED_CONCLUSION = (
    f"{_AUTOMATED}: set mechanically (Needs improvement if the draft has any "
    "deficiency evaluation, else Satisfactory) only so Gate 3 can be "
    "approved. Not scored."
)

QA_TASK = {1: "qa_gate_task", 2: "eval_qa_gate_task", 3: "tone_qa_task"}
ARTIFACT_TASK = {1: "racm_drafting_task", 2: "execution_evaluation_task"}
# Every AWS read the Fieldwork agent has. A tool missing here, or one whose
# evidence no area of the answer key cites, fails tests/test_answer_key_v1_1.py.
EVIDENCE_TOOLS = (
    "get_iam_password_policy",
    "list_iam_users_with_mfa",
    "list_public_s3_buckets",
    "get_root_account_summary",
    "get_access_key_age",
    "get_cloudtrail_trails",
    "get_kms_key_rotation",
    "get_guardduty_detectors",
    "get_iam_access_analyzer",
)
_TOOL_PLACEHOLDER = re.compile(r"^@tool:(\w+)$")


class CrewSource(Protocol):
    """Builds the crew (or stand-in) for a phase."""

    label: str
    kickoffs: list[dict[str, Any]]

    def build(self, phase: int, flow: AuditFlow) -> Any: ...


# ── Crew wrappers ────────────────────────────────────────────────────────────


def model_calls(crew: Any) -> list[dict[str, Any]]:
    """The crew's call receipts, without ``cost_usd`` (placeholder prices)."""
    receipts = getattr(getattr(crew, "gateway", None), "receipts", [])
    return [
        {k: v for k, v in asdict(r).items() if k not in ("cost_usd", "phase")}
        for r in receipts
    ]


def error_entry(exc: BaseException) -> dict[str, Any]:
    """How an error is recorded. ``refused`` is the HTTP status when the provider
    refused the request, as it does for a bad key or no credit: later calls would
    most likely fail as well. Some send it as an error code in an HTTP 200 reply."""
    entry: dict[str, Any] = {"error": f"{type(exc).__name__}: {exc}"}
    status = getattr(exc, "code", None)
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
    if str(status) in ("401", "402", "403"):
        entry["refused"] = int(str(status))
    return entry


def _outputs(tasks_output: list[Any]) -> dict[str, Any]:
    return {
        t.name: _dump(getattr(t, "pydantic", None)) or getattr(t, "raw", None)
        for t in tasks_output
    }


class RecordingCrew:
    """Wraps a crew; records each kickoff's outputs, model calls, QA verdict or
    crash. A draft that was rejected, or whose crew crashed, is only kept here."""

    def __init__(self, crew: Any, phase: int, log: list[dict[str, Any]]):
        self._crew = crew
        self._phase = phase
        self._log = log

    def kickoff(self, inputs: dict[str, Any]) -> Any:
        entry: dict[str, Any] = {"phase": self._phase}
        self._log.append(entry)
        try:
            result = self._crew.kickoff(inputs=inputs)
        except BaseException as exc:  # Ctrl-C too: that call may be billed
            entry.update(error_entry(exc))
            entry["outputs"] = _outputs(getattr(self._crew, "tasks_output", []))
            raise
        finally:
            entry["calls"] = model_calls(self._crew)
        entry["outputs"] = _outputs(result.tasks_output)
        try:
            qa = CrewResultAdapter(result).get(QA_TASK[self._phase]).pydantic
            entry["qa_approved"] = getattr(qa, "approved", None)
            entry["qa_reason"] = getattr(qa, "rejection_reason", None)
        except Exception as exc:  # recorded; the flow stops on it as an error
            entry["error"] = f"{type(exc).__name__}: {exc}"
        return result


class RealCrews:
    """The application's real crews (LLM calls) for every phase."""

    label = "real"

    def __init__(self) -> None:
        self.kickoffs: list[dict[str, Any]] = []

    def build(self, phase: int, flow: AuditFlow) -> Any:
        crew = AuditFlow._build_crew(flow, phase)
        return RecordingCrew(crew, phase, self.kickoffs)


def _step(description: str, expected: str) -> ControlTestStep:
    return ControlTestStep(step_description=description, expected_result=expected)


def expand_racm(spec: dict[str, Any], theme: str) -> RiskControlMatrixSchema:
    """A RACM from a fixture: full schema (``risks``) or the compact form
    ``{"controls": [{control_id, risk_id, description, tod?}], "risks": {id:
    description}}``."""
    if isinstance(spec.get("risks"), list):
        return RiskControlMatrixSchema.model_validate({"theme": theme, **spec})
    risk_text = dict(spec.get("risks") or {})
    grouped: dict[str, list[Control]] = {}
    for c in spec.get("controls") or []:
        tod = c.get("tod") or f"Inspect the evidence for: {c['description']}"
        control = Control.model_validate(
            {
                "control_id": c["control_id"],
                "description": c["description"],
                "testing_procedures": {
                    "test_of_design": [
                        _step(tod, "The control is designed and in place.")
                    ],
                    "test_of_effectiveness": [
                        _step(
                            "Test operation over the period of reliance.",
                            "The control operated throughout the period.",
                        )
                    ],
                },
            }
        )
        grouped.setdefault(c.get("risk_id", "RISK-01"), []).append(control)
    return RiskControlMatrixSchema(
        theme=theme,
        risks=[
            Risk.model_validate(
                {
                    "risk_id": rid,
                    "description": risk_text.get(rid, f"Replay risk {rid}"),
                    "regulatory_mapping": ["(replay fixture)"],
                    "controls": controls,
                }
            )
            for rid, controls in grouped.items()
        ],
    )


def _qa_for_attempt(spec: Any, attempt: int) -> QA_PushbackSchema:
    if isinstance(spec, list):
        spec = spec[min(attempt, len(spec) - 1)] if spec else None
    return QA_PushbackSchema.model_validate(spec or {"approved": True})


def collect_evidence(
    tools: tuple[str, ...] = EVIDENCE_TOOLS,
) -> dict[str, dict[str, str]]:
    """Run each evidence tool once (the real agent tools, against whatever
    AWS the tools are wired to); return tool name -> {vault_id, output}. The
    vault ID is empty when a failed read gave the agent nothing to cite."""
    from swarm.tools import aws_tools

    collected: dict[str, dict[str, str]] = {}
    for name in tools:
        output = getattr(aws_tools, name).run("")
        first = output.split("\n", 1)[0]
        collected[name] = {
            "vault_id": first.removeprefix("Vault ID: ").strip()
            if first.startswith("Vault ID: ")
            else "",
            "output": output,
        }
    return collected


def run_evidence_tools() -> dict[str, str]:
    """Run every evidence tool once; return tool name -> vault ID."""
    return {name: c["vault_id"] for name, c in collect_evidence().items()}


def resolve_placeholders(
    papers: dict[str, Any], vault_ids: dict[str, str]
) -> dict[str, Any]:
    """Replace ``"@tool:<name>"`` vault references with this run's vault IDs."""
    out = json.loads(json.dumps(papers))
    for f in out.get("findings") or []:
        ref = str(f.get("vault_id_reference") or "")
        m = _TOOL_PLACEHOLDER.match(ref)
        if m:
            if m.group(1) not in vault_ids:
                raise KeyError(f"unknown evidence tool placeholder {ref!r}")
            f["vault_id_reference"] = vault_ids[m.group(1)]
    return out


class ReplayCrew:
    """A fixed-output stand-in for one phase crew (same contract as DemoCrew)."""

    def __init__(self, phase: int, run: dict[str, Any], attempts: dict[int, int]):
        self.phase = phase
        self._run = run
        self._attempts = attempts

    def _outputs(self, inputs: dict[str, Any]) -> list[SimpleNamespace]:
        theme = str(inputs.get("theme", ""))
        if self.phase == 1:
            racm = expand_racm(self._run["planning"]["racm"], theme)
            return [SimpleNamespace(name=ARTIFACT_TASK[1], pydantic=racm)]
        if self.phase == 2:
            vault_ids = run_evidence_tools()
            papers = resolve_placeholders(
                self._run["fieldwork"]["working_papers"], vault_ids
            )
            papers.setdefault("theme", theme)
            return [
                SimpleNamespace(
                    name=ARTIFACT_TASK[2],
                    pydantic=WorkingPaperSchema.model_validate(papers),
                )
            ]
        spec = self._run.get("reporting") or {}
        text = "[EVAL REPLAY] Canned report for harness tests."
        return [
            SimpleNamespace(
                name="deficiency_evaluation_task",
                pydantic=DeficiencyEvaluationSetSchema.model_validate(
                    {
                        "deficiency_scale": spec.get("deficiency_scale")
                        or scale_from_guidance(
                            str(inputs.get("deficiency_scale_guidance", ""))
                        ),
                        "evaluations": spec.get("deficiency_evaluations") or [],
                    }
                ),
            ),
            SimpleNamespace(name="drafting_task", raw=text),
            SimpleNamespace(name="executive_summary_task", raw=text),
            SimpleNamespace(name="generate_oscal_sar_task", pydantic=None),
        ]

    def kickoff(self, inputs: dict[str, Any]) -> Any:
        attempt = self._attempts.get(self.phase, 0)
        self._attempts[self.phase] = attempt + 1
        key = {1: "planning", 2: "fieldwork", 3: "reporting"}[self.phase]
        qa = _qa_for_attempt((self._run.get(key) or {}).get("qa"), attempt)
        return SimpleNamespace(
            tasks_output=[
                *self._outputs(inputs),
                SimpleNamespace(name=QA_TASK[self.phase], pydantic=qa),
            ],
        )


class ReplayCrews:
    """Crews replaced by one run of a replay fixture."""

    label = "replay"

    def __init__(self, run: dict[str, Any]) -> None:
        self._run = run
        self._attempts: dict[int, int] = {}
        self.kickoffs: list[dict[str, Any]] = []

    def build(self, phase: int, flow: AuditFlow) -> Any:
        return RecordingCrew(
            ReplayCrew(phase, self._run, self._attempts), phase, self.kickoffs
        )


class EvalAuditFlow(AuditFlow):
    """AuditFlow whose crews come from a CrewSource.

    It also notes, per crew attempt, what the flow's own code checks said:
    the flow merges their text with the QA model's reason.
    """

    def __init__(self, crews: CrewSource) -> None:
        super().__init__()
        self._crews = crews

    def _build_crew(self, phase: int, event_callback: Any = None) -> Any:
        return self._crews.build(phase, self)

    def _note_check(self, phase: int, check: str, reason: str | None) -> None:
        # setdefault: overrides and gate approvals run the same checks again.
        log = self._crews.kickoffs
        if log and log[-1]["phase"] == phase:
            log[-1].setdefault("code_checks", {}).setdefault(check, reason or None)

    def _evidence_rejection(self, phase: int, artifact: Any) -> str | None:
        reason = super()._evidence_rejection(phase, artifact)
        self._note_check(phase, "evidence", reason)
        return reason

    def _completeness_violations(
        self, phase: int, artifact: Any, *, approved: bool = False
    ) -> list[LintViolation]:
        found = super()._completeness_violations(phase, artifact, approved=approved)
        self._note_check(phase, "completeness", LintReport(found).to_feedback())
        return found

    def lint_phase_artifact(self, phase: int, artifact: Any = None) -> Any:
        report = super().lint_phase_artifact(phase, artifact)
        strict = os.environ.get("AUDIT_STRICT_LINTER", "").strip() == "1"
        self._note_check(phase, "linter", report.to_feedback() if strict else None)
        if self._crews.kickoffs:
            self._crews.kickoffs[-1]["linter"] = {
                "ran": report.ran,
                "violations": [asdict(v) for v in report.violations],
            }
        return report


# ── Environment ──────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _env(**values: str | None) -> Iterator[None]:
    saved = {k: os.environ.get(k) for k in values}
    try:
        for k, v in values.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def read_vault(vault_dir: Path) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    if not vault_dir.is_dir():
        return records
    for path in sorted(vault_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        records[data["vault_id"]] = {
            "source": data.get("mcp_source"),
            "timestamp": data.get("timestamp"),
            "sha256": data.get("sha256"),
            "payload": data.get("raw_payload"),
        }
    return records


def _dump(model: Any) -> dict[str, Any] | None:
    return None if model is None else model.model_dump(mode="json")


def _dumps(models: list[Any]) -> list[dict[str, Any]]:
    return [m.model_dump(mode="json") for m in models]


def _decision_body(flow: AuditFlow, missing: Any) -> dict[str, Any]:
    """The minimum decision that satisfies one missing gate precondition,
    accepting the AI draft unchanged so the model's output is what is scored."""
    subject = missing.subject_id
    dtype = missing.required[0]
    body: dict[str, Any] = {"decision_type": dtype, "subject_id": subject}
    if dtype == "sign_off":
        body["rationale"] = AUTOMATED_SIGN_OFF
    elif dtype == "classify":
        view = flow.effective_view().deficiency(subject)
        draft = view.draft if view is not None else None
        body["values"] = {"classification": str(getattr(draft, "classification", ""))}
        body["rationale"] = AUTOMATED_CLASSIFY
    elif dtype == "scope_limitation":
        body["rationale"] = AUTOMATED_SCOPE_LIMITATION
    elif dtype == "engagement_conclusion":
        view = flow.effective_view()
        conclusion = "Needs improvement" if view.deficiencies else "Satisfactory"
        body["values"] = {"conclusion": conclusion}
        body["rationale"] = AUTOMATED_CONCLUSION
    return body


def record_required_decisions(
    flow: AuditFlow, gate: int, reviewer: str
) -> tuple[int, list[dict[str, Any]]]:
    """Record the reviewer decisions ``gate`` still needs, as ``reviewer``.

    Returns (decisions recorded, problems). Each decision is the minimum
    the gate requires (ADR-011): a sign-off for each finding needing review
    at Gate 2; at Gate 3 a classification equal to the AI draft per
    deficiency, a scope limitation per untested key control and the
    engagement conclusion. Every decision is recorded with a declared
    identity and a rationale naming the automated reviewer.
    """
    missing = flow.effective_view().missing_for_gate.get(str(gate), [])
    recorded, problems = 0, []
    for m in missing:
        body = _decision_body(flow, m)
        try:
            flow.record_decision(decided_by=reviewer, **body)
            recorded += 1
        except Exception as exc:
            problems.append(
                {
                    "phase": gate,
                    "event": "decision_failed",
                    "decision_type": body["decision_type"],
                    "subject_id": body["subject_id"],
                    "error": str(exc),
                }
            )
    return recorded, problems


def _drive(
    flow: EvalAuditFlow, on_qa_reject: str, events: list[dict[str, Any]]
) -> dict[str, Any]:
    """Phase 1 -> Gate 1 -> Phase 2 -> Gate 2 -> Phase 3 -> Gate 3.

    The audit requires reviewer decisions, as one created through the API
    does; the automated reviewer records the minimum each gate needs. What
    happens is added to ``events``, which the caller keeps if this raises.
    """
    decisions: dict[str, int] = {}
    flow.record_preparer(PREPARER, require_review_decisions=True)
    flow.begin_phase_1()
    steps: list[tuple[int, Callable[[], None], Callable[[str], None], str]] = [
        (1, flow.generate_planning, flow.begin_phase_2, REVIEWER),
        (2, flow.generate_fieldwork, flow.begin_phase_3, REVIEWER),
        (3, flow.generate_reporting, flow.finalize_audit, MANAGER),
    ]
    stopped_at: str | None = None
    for phase, generate, approve, approver in steps:
        generate()
        status = flow.state.status
        if status == f"QA_REJECTED_PHASE_{phase}":
            events.append(
                {
                    "phase": phase,
                    "event": "qa_rejected_after_retry",
                    "reason": flow.state.qa_rejection_reason,
                }
            )
            if on_qa_reject != "override":
                stopped_at = status
                break
            try:
                flow.override_qa_rejection(phase, REVIEWER, OVERRIDE_REASON)
            except Exception as exc:
                events.append(
                    {"phase": phase, "event": "override_failed", "error": str(exc)}
                )
                stopped_at = status
                break
            events.append({"phase": phase, "event": "qa_overridden"})
        elif status != f"WAITING_HUMAN_GATE_{phase}":
            events.append(
                {
                    "phase": phase,
                    "event": "error",
                    "reason": flow.state.qa_rejection_reason,
                }
            )
            stopped_at = status
            break
        if phase in (2, 3):
            count, problems = record_required_decisions(flow, phase, approver)
            decisions[str(phase)] = count
            events.extend(problems)
        try:
            approve(approver)
        except Exception as exc:
            events.append({"phase": phase, "event": "gate_refused", "error": str(exc)})
            stopped_at = f"WAITING_HUMAN_GATE_{phase}"
            break
        events.append({"phase": phase, "event": "gate_approved", "by": approver})
    return {
        "final_status": flow.state.status,
        "completed": flow.state.status == "COMPLETED",
        "stopped_at": stopped_at,
        "events": events,
        "decisions_recorded": decisions,
    }


def run_scenario(
    scenario: Scenario,
    run_index: int,
    crews: CrewSource,
    run_dir: Path,
    *,
    on_qa_reject: str = "override",
) -> dict[str, Any]:
    """Run the pipeline once for ``scenario``; return the raw run record."""
    run_dir.mkdir(parents=True, exist_ok=True)
    vault_dir = run_dir / "vault"
    record: dict[str, Any] = {
        "scenario": scenario.id,
        "run": run_index,
        "mode": crews.label,
    }
    with (
        _env(
            EVIDENCE_VAULT_PATH=str(vault_dir),
            VAULT_ENCRYPTION_KEY=None,
            DEMO_MODE="0",
        ),
        simulated_account(scenario.aws),
    ):
        flow = EvalAuditFlow(crews)
        flow.state.theme = scenario.theme
        flow.state.business_context = scenario.business_context
        flow.state.frameworks = list(scenario.frameworks)
        events: list[dict[str, Any]] = []
        try:
            record["pipeline"] = _drive(flow, on_qa_reject, events)
        except Exception as exc:  # recorded; the run is scored as far as it got
            logger.exception("Pipeline failed for %s run %d", scenario.id, run_index)
            record["pipeline"] = {
                "final_status": flow.state.status,
                "completed": False,
                "stopped_at": flow.state.status,
                "events": events,
                "harness_error": f"{type(exc).__name__}: {exc}",
            }
        state = flow.state
        record["racm"] = _dump(state.racm_plan)
        record["working_papers"] = _dump(state.working_papers)
        record["final_report"] = _dump(state.final_report)
        record["approval_trail"] = list(state.approval_trail)
        record["approvals_in_force"] = sorted(flow.approvals_in_force())
        record["review_decisions"] = _dumps(state.review_decisions)
        # What the app's report export passes to report_markdown.
        record["unverified_controls"] = flow.unverified_evidence()
        record["accepted_controls"] = sorted(
            flow._accepted_by_override("unverified_controls")
        )
        record["unsupported_passes"] = flow.unsupported_passes()
        record["accepted_passes"] = sorted(
            flow._accepted_by_override("unsupported_passes")
        )
        record["incomplete_collections"] = flow.incomplete_collections()
        record["pass_notes"] = flow.pass_notes()
        record["generation_runs"] = _dumps(state.generation_runs)
        record["kickoffs"] = list(getattr(crews, "kickoffs", []))
        record["citations"] = [
            citation(f) for f in (record["working_papers"] or {}).get("findings", [])
        ]
    record["vault"] = read_vault(vault_dir)
    for c in record["citations"]:
        c["source"] = (record["vault"].get(c["vault_id"]) or {}).get("source")
    return record


def citation(finding: dict[str, Any]) -> dict[str, Any]:
    """Check a finding's quote against the vault (call inside the run env)."""
    quote = str(finding.get("exact_quote_from_evidence") or "")
    vault_id = str(finding.get("vault_id_reference") or "")
    present = bool(quote.strip())
    return {
        "control_id": finding.get("control_id"),
        "vault_id": vault_id,
        "quote_present": present,
        "verified": bool(present)
        and EvidenceAssuranceProtocol.verify_exact_quote(vault_id, quote),
    }


def score_record(
    record: dict[str, Any], key: AnswerKey, scenario: Scenario
) -> dict[str, Any]:
    """Map and score a run record (pure: uses only the record's contents)."""
    findings = (record.get("working_papers") or {}).get("findings") or []
    controls = mapping_mod.racm_controls(record.get("racm"))
    vault = record.get("vault") or {}
    by_id = {c["control_id"]: c for c in record.get("citations") or []}
    mappings, scores = [], []
    for f in findings:
        m = mapping_mod.map_finding(f, controls, vault, key, scenario)
        mappings.append(m)
        cit = by_id.get(
            f.get("control_id"), {"quote_present": False, "verified": False}
        )
        scores.append(metrics.score_finding(f, m, cit, key, scenario))
    deficiencies = metrics.score_deficiencies(
        record.get("final_report"), scores, key, scenario
    )
    counts = metrics.run_counts(scores, deficiencies, key, scenario)
    rejections = _rejections(record)
    for r in rejections:
        counts["rejections"] += 1
        counts["rejections_overridden"] += int(r["overridden"])
        counts["qa_model_overridden"] += int(r["overridden"] and "QA model" in r["by"])
    return {
        "mapping": mappings,
        "finding_scores": scores,
        "deficiencies": deficiencies,
        "counts": dict(counts),
        "metrics": metrics.rates(counts),
        "area_outcomes": {a: metrics.area_outcome(scores, a) for a in scenario.areas},
        "qa_in_pipeline": _qa_in_pipeline(record.get("kickoffs") or []),
        "rejections": rejections,
        "token_usage": sum_usage(record.get("kickoffs") or [])["total"],
    }


def sum_usage(kickoffs: list[dict[str, Any]]) -> dict[str, Any]:
    """Tokens of every call that got a usable reply, in all and per model.

    Covers the calls a crashed phase made before it crashed. The call that
    crashed left no receipt, so ``crashed`` counts those separately.
    """
    by_model: dict[str, dict[str, Any]] = {}
    for call in (c for k in kickoffs for c in k.get("calls") or []):
        m = by_model.setdefault(
            call["model_id"],
            {
                "served_as": [],
                "calls": 0,
                "estimated_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
            },
        )
        if call["served_model"] and call["served_model"] not in m["served_as"]:
            m["served_as"].append(call["served_model"])
        m["calls"] += 1
        m["estimated_calls"] += int(call["tokens_estimated"])
        m["prompt_tokens"] += call["input_tokens"]
        m["completion_tokens"] += call["output_tokens"]
    names = ("calls", "estimated_calls", "prompt_tokens", "completion_tokens")
    return {
        "total": {n: sum(m[n] for m in by_model.values()) for n in names},
        "by_model": by_model,
        "crashed": sum(1 for k in kickoffs if k.get("error")),
    }


def _rejections(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Every rejected crew attempt: by whom, why, and whether it was overridden.

    A crashed attempt is an error, not a rejection.
    """
    events = (record.get("pipeline") or {}).get("events") or []
    overridden = {e["phase"] for e in events if e["event"] == "qa_overridden"}
    attempts: dict[int, int] = {}
    last: dict[int, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    for k in record.get("kickoffs") or []:
        phase = k["phase"]
        attempts[phase] = attempts.get(phase, 0) + 1
        if k.get("error"):
            continue
        by: list[str] = []
        reasons: list[str] = []
        if k.get("qa_approved") is not True:
            by.append("QA model")
            reasons.append(k.get("qa_reason") or "(no reason given)")
        code = [r for r in (k.get("code_checks") or {}).values() if r]
        if code:
            by.append("code check")
            reasons += code
        if by:
            last[phase] = {
                "phase": phase,
                "attempt": attempts[phase],
                "by": by,
                "reason": " ".join(reasons),
                "overridden": False,
            }
            out.append(last[phase])
    for phase in overridden & set(last):
        last[phase]["overridden"] = True
    return out


def _qa_in_pipeline(kickoffs: list[dict[str, Any]]) -> dict[str, Any]:
    """Per phase: crew attempts and how many the QA agent rejected."""
    out: dict[str, Any] = {}
    for k in kickoffs:
        p = out.setdefault(str(k["phase"]), {"attempts": 0, "qa_rejections": 0})
        p["attempts"] += 1
        p["qa_rejections"] += int(
            not k.get("error") and k.get("qa_approved") is not True
        )
    return out
