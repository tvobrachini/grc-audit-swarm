"""
Prompt wiring regression tests.

- Every ``{placeholder}`` in each crew's YAML (tasks *and* agents) must be
  satisfied by the inputs AuditFlow passes to ``crew.kickoff`` — this is the
  generic check that would have caught Reporting silently ignoring the
  working papers.
- Reporting receives the Phase 1 RACM and the Phase 2 working papers; the
  OSCAL task gets the control_id → vault_id index.
- The RACM drafter receives the Risk Specialist's weighting output as context.
"""

import os
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    PHASES,
    crew_result,
    make_flow,
    make_papers,
    make_racm,
    make_report,
)

from swarm.crews._compat import interpolate_only
from swarm.schema import AuditFindingSchema, QA_PushbackSchema
from swarm.tools.aws_checks import collect_access_key_age
from swarm.tools.scope import AVAILABLE_FIELDWORK_TOOLS

CONFIG_DIR = Path(__file__).parent.parent / "src" / "swarm" / "config"
# Same pattern the crew runtime uses for template variables.
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_\-]*)}")

CREW_CONFIGS = {
    1: ("planning_tasks.yaml", "planning_agents.yaml"),
    2: ("fieldwork_tasks.yaml", "fieldwork_agents.yaml"),
    3: ("reporting_tasks.yaml", "reporting_agents.yaml"),
}


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def _yaml_templates(phase: int) -> list[str]:
    out: list[str] = []
    for fname in CREW_CONFIGS[phase]:
        with open(CONFIG_DIR / fname, encoding="utf-8") as f:
            out.extend(_strings(yaml.safe_load(f)))
    return out


def _placeholders(phase: int) -> set[str]:
    found: set[str] = set()
    for s in _yaml_templates(phase):
        found.update(_PLACEHOLDER.findall(s))
    return found


def _captured_inputs(phase: int) -> list[dict]:
    """Run the phase with a mocked crew (QA rejects once) and return every
    inputs dict passed to kickoff — covers the first attempt and the retry."""
    flow = make_flow(phase)
    artifact = PHASES[phase]["make"]()
    rejected = QA_PushbackSchema(approved=False, rejection_reason="fix {braces}")
    approved = QA_PushbackSchema(approved=True)
    mock_crew = MagicMock()
    captured: list[dict] = []

    def kickoff(inputs):
        captured.append(dict(inputs))
        qa = rejected if len(captured) == 1 else approved
        return crew_result(phase, qa, artifact)

    mock_crew.kickoff.side_effect = kickoff
    with patch(f"swarm.audit_flow.{PHASES[phase]['crew']}") as MockCrew:
        MockCrew.return_value.crew.return_value = mock_crew
        getattr(flow, PHASES[phase]["run"])()
    assert flow.state.status == f"WAITING_HUMAN_GATE_{phase}"
    assert len(captured) == 2
    return captured


@pytest.mark.parametrize("phase", [1, 2, 3])
def test_every_yaml_placeholder_is_supplied(phase):
    required = _placeholders(phase)
    assert required, "expected at least one placeholder per crew"
    for inputs in _captured_inputs(phase):
        missing = required - set(inputs)
        assert not missing, f"phase {phase} kickoff inputs lack {sorted(missing)}"
        # And the crew runtime can interpolate every template with these inputs.
        for template in _yaml_templates(phase):
            interpolate_only(template, inputs)


@pytest.mark.parametrize("phase", [1, 2, 3])
def test_no_unused_inputs(phase):
    """An input no template references is dead data (the original bug:
    working_papers_string was passed but never interpolated)."""
    required = _placeholders(phase)
    for inputs in _captured_inputs(phase):
        unused = set(inputs) - required
        assert not unused, f"phase {phase} passes unused inputs {sorted(unused)}"


class TestReportingSeesFieldwork:
    def _inputs(self) -> dict:
        return _captured_inputs(3)[0]

    def test_drafting_gets_working_papers(self):
        inputs = self._inputs()
        papers = make_papers()
        assert "vault-abc123" in inputs["working_papers_string"]
        assert "BlockPublicAcls: true" in inputs["working_papers_string"]
        assert papers.findings[0].test_conclusion in inputs["working_papers_string"]

    def test_drafting_gets_racm_and_scope(self):
        inputs = self._inputs()
        assert "RISK-01" in inputs["racm_summary"]
        assert "CTRL-01" in inputs["racm_summary"]
        # Summary is compact: no test procedures.
        assert "Inspect policy" not in inputs["racm_summary"]
        assert "AWS S3" in inputs["scope_string"]
        assert "Fintech storing customer data" in inputs["scope_string"]
        assert "CIS AWS" in inputs["scope_string"]

    def test_oscal_gets_findings_index(self):
        inputs = self._inputs()
        assert inputs["findings_index"] == (
            "CTRL-01 | No exception (ToD Effective; ToE Effective) | vault-abc123"
        )
        assert inputs["theme"] == "AWS S3"

    def test_rendered_drafting_prompt_contains_fieldwork(self):
        inputs = self._inputs()
        with open(CONFIG_DIR / "reporting_tasks.yaml", encoding="utf-8") as f:
            tasks = yaml.safe_load(f)
        drafting = interpolate_only(tasks["drafting_task"]["description"], inputs)
        assert "vault-abc123" in drafting
        assert "CTRL-01" in drafting
        oscal = interpolate_only(
            tasks["generate_oscal_sar_task"]["description"], inputs
        )
        assert "CTRL-01 | No exception (ToD Effective; ToE Effective)" in oscal

    def test_working_papers_serialised_once_and_compact(self):
        inputs = self._inputs()
        blob = "".join(str(v) for v in inputs.values())
        assert blob.count("BlockPublicAcls: true") == 1
        assert "null" not in inputs["working_papers_string"]


class TestFieldworkTestPlan:
    def test_test_plan_carries_steps_attributes_and_design(self):
        plan = make_flow(2)._fieldwork_inputs()["test_plan"]
        for text in (
            "Control CTRL-01 (risk RISK-01): Block public access",
            "ToD: 1. Inspect policy -> expect: OK",
            "ToE: 1. Inspect policy -> expect: OK",
            "Substantive: 1. Inspect policy",
            "key; Automated; Preventive; Continuous; owner Cloud Platform Lead",
            "objectives: Confidentiality",
            "population: All S3 buckets (completeness: Agree to console count)",
            "sample: 1, Test of one",
            "period: FY2026",
        ):
            assert text in plan
        # Compact text, not JSON: no nulls, keys or Python reprs.
        for noise in ("null", "None", '"step_description"', "SamplingMethod."):
            assert noise not in plan

    def test_optional_parts_are_omitted(self):
        racm = make_racm()
        control = racm.risks[0].controls[0]
        control.key_control = None
        control.nature = control.control_type = control.frequency = None
        control.control_owner = None
        control.assertions = []
        tp = control.testing_procedures
        tp.substantive_testing = None
        tp.population = tp.sample_size = tp.sampling_method = None
        tp.period_of_reliance = None
        flow = make_flow(2)
        flow.state.racm_plan = racm
        plan = flow._fieldwork_inputs()["test_plan"]
        assert "Attributes" not in plan
        assert "Substantive" not in plan
        assert "population" not in plan
        assert plan.splitlines()[2] == "  ToE: 1. Inspect policy -> expect: OK"

    def test_demo_crew_reads_control_ids_from_test_plan(self):
        from swarm.demo import _controls_from_test_plan, demo_racm

        flow = make_flow(2)
        flow.state.racm_plan = demo_racm()
        plan = flow._fieldwork_inputs()["test_plan"]
        assert _controls_from_test_plan(plan) == ["CTRL-01", "CTRL-03", "CTRL-02"]

    def test_rendered_prompts_contain_test_plan(self):
        inputs = _captured_inputs(2)[0]
        with open(CONFIG_DIR / "fieldwork_tasks.yaml", encoding="utf-8") as f:
            tasks = yaml.safe_load(f)
        for name in (
            "evidence_collection_task",
            "execution_evaluation_task",
            "eval_qa_gate_task",
        ):
            rendered = interpolate_only(tasks[name]["description"], inputs)
            assert "ToD: 1. Inspect policy" in rendered, name

    def test_quote_instructions_match_what_the_quote_check_accepts(self):
        with open(CONFIG_DIR / "fieldwork_tasks.yaml", encoding="utf-8") as f:
            task = yaml.safe_load(f)["execution_evaluation_task"]["description"]
        rule = next(ln for ln in task.split("\n") if "exact_quote_from_evidence" in ln)
        field = AuditFindingSchema.model_fields["exact_quote_from_evidence"]
        for text in (rule, field.description or ""):
            assert "whole lines" in text
            assert "failed read" in text


class TestDeficiencyScale:
    @pytest.mark.parametrize(
        "theme, context, frameworks",
        [
            ("SOX ITGC audit", "", []),
            ("Access review", "Controls relevant to financial reporting", []),
            ("ERP", "", ["COSO 2013", "ICFR"]),
            ("Change management", "Sarbanes-Oxley scope", []),
        ],
    )
    def test_icfr_scopes(self, theme, context, frameworks):
        from swarm.audit_flow import deficiency_scale_for_scope
        from swarm.schema import DeficiencyScale

        assert (
            deficiency_scale_for_scope(theme, context, frameworks)
            == DeficiencyScale.ICFR
        )

    @pytest.mark.parametrize(
        "theme, context, frameworks",
        [
            ("AWS S3", "Fintech storing customer data", ["CIS AWS"]),
            ("HIPAA", "Hospital EHR", ["NIST SP 800-66"]),
            ("SOC 2 readiness", "SaaS", ["ISO 27001"]),
            # The API's default framework list must not force the ICFR scale.
            ("AWS S3", "Fintech", ["COSO", "PCAOB", "IIA"]),
        ],
    )
    def test_other_scopes_use_risk_rating(self, theme, context, frameworks):
        from swarm.audit_flow import deficiency_scale_for_scope
        from swarm.schema import DeficiencyScale

        assert (
            deficiency_scale_for_scope(theme, context, frameworks)
            == DeficiencyScale.RISK_RATING
        )

    def test_reporting_inputs_carry_scale_guidance(self):
        inputs = _captured_inputs(3)[0]
        guidance = inputs["deficiency_scale_guidance"]
        assert "Risk rating" in guidance
        assert "Do NOT use SOX terms" in guidance
        assert "deciding fact" not in guidance

    def test_icfr_guidance(self):
        flow = make_flow(3)
        flow.state.frameworks = ["SOX 404"]
        guidance = flow._reporting_inputs()["deficiency_scale_guidance"]
        assert "Material Weakness" in guidance
        assert "ICFR deficiency scale" in guidance
        assert (
            "which financial data or dependent controls the gap can affect, whether "
            "that access was evidenced, and which tested control, if any, mitigates it"
        ) in guidance
        assert "say which classification each answer would give" in guidance
        assert guidance.endswith("Still propose one classification.")


def test_reporting_without_working_papers_is_an_error():
    flow = make_flow(3)
    flow.state.working_papers = None
    with patch("swarm.audit_flow.ReportingCrew") as MockCrew:
        flow.generate_reporting()
    assert flow.state.status == "ERROR_PHASE_3"
    MockCrew.assert_not_called()


def test_fieldwork_without_racm_is_an_error():
    flow = make_flow(2)
    flow.state.racm_plan = None
    with patch("swarm.audit_flow.FieldworkCrew") as MockCrew:
        flow.generate_fieldwork()
    assert flow.state.status == "ERROR_PHASE_2"
    MockCrew.assert_not_called()


class TestPlanningContextWiring:
    def _build(self):
        import swarm.crews.planning_crew as planning_crew

        tasks: dict[str, MagicMock] = {}

        def fake_task(**kwargs):
            t = MagicMock(name=kwargs["name"])
            t.kwargs = kwargs
            tasks[kwargs["name"]] = t
            return t

        with (
            patch.object(planning_crew, "get_crew_llm"),
            patch.object(planning_crew, "get_qa_llm"),
            patch.object(planning_crew, "Agent"),
            patch.object(planning_crew, "Crew"),
            patch.object(planning_crew, "Task", side_effect=fake_task),
        ):
            planning_crew.PlanningCrew("test-session").crew()
        return tasks

    def test_racm_task_receives_weighting_output(self):
        tasks = self._build()
        assert tasks["racm_drafting_task"].kwargs["context"] == [
            tasks["weighting_task"]
        ]

    def test_qa_task_reviews_only_racm(self):
        tasks = self._build()
        assert tasks["qa_gate_task"].kwargs["context"] == [tasks["racm_drafting_task"]]


class TestPlanningKnowsTheEvidenceTools:
    @staticmethod
    def _prompts(selected_tools=(), aws_regions=()) -> dict[str, str]:
        """The drafting and QA prompts of an audit created with these limits."""
        flow = make_flow(1)
        # The audit_created entry in the trail is authoritative for both limits.
        flow.state.approval_trail = [
            {
                "action": "audit_created",
                "selected_tools": ",".join(selected_tools),
                "aws_regions": ",".join(aws_regions),
            }
        ]
        inputs = flow._planning_inputs()
        with open(CONFIG_DIR / "planning_tasks.yaml", encoding="utf-8") as f:
            tasks = yaml.safe_load(f)
        return {
            name: interpolate_only(tasks[name]["description"], inputs)
            for name in ("racm_drafting_task", "qa_gate_task")
        }

    @staticmethod
    def _listed(prompt: str) -> dict[str, str]:
        """Tool label -> fact, from the prompt's lines about catalog tools."""
        labels = {t["label"] for t in AVAILABLE_FIELDWORK_TOOLS}
        lines = [ln[2:].partition(": ") for ln in prompt.splitlines() if ln[:2] == "- "]
        return {label: fact for label, _, fact in lines if label in labels}

    def test_every_tool_in_the_catalog_has_a_fact(self):
        for name, prompt in self._prompts().items():
            listed = self._listed(prompt)
            assert set(listed) == {t["label"] for t in AVAILABLE_FIELDWORK_TOOLS}, name
            assert all(len(fact.split()) > 5 for fact in listed.values()), name

    def test_facts_follow_the_tools_selected_for_the_audit(self):
        prompts = self._prompts(["get_kms_key_rotation", "get_root_account_summary"])
        for name, prompt in prompts.items():
            assert set(self._listed(prompt)) == {
                "Get KMS Key Rotation",
                "Get AWS Root Account Summary",
            }, name

    def test_regional_tools_name_the_regions_of_the_audit(self):
        scoped = self._listed(self._prompts(aws_regions=["eu-west-1"])["qa_gate_task"])
        default = self._listed(self._prompts()["qa_gate_task"])
        for t in AVAILABLE_FIELDWORK_TOOLS:
            label = t["label"]
            assert ("Read in: eu-west-1." in scoped[label]) is t["regional"], label
            assert ("Read in: the default region" in default[label]) is t["regional"]

    def test_key_age_fact_states_the_limit_that_the_tool_applies(self):
        applied = collect_access_key_age(MagicMock())["MaxAgeThresholdDays"]
        fact = self._listed(self._prompts()["qa_gate_task"])["Get IAM Access Key Age"]
        assert f"verdict fails if an active key is above {applied} days" in fact

    def test_every_prompt_uses_the_same_label_for_a_suggestion(self):
        label = "'Suggestion, not in the scope:'"
        prompts = self._prompts()
        with open(CONFIG_DIR / "fieldwork_tasks.yaml", encoding="utf-8") as f:
            fieldwork = yaml.safe_load(f)
        for task in ("execution_evaluation_task", "eval_qa_gate_task"):
            prompts[task] = fieldwork[task]["description"]
        for name, prompt in prompts.items():
            assert f"starts with {label}" in prompt, name

    def test_drafter_and_qa_get_the_same_rule_for_a_control_beyond_the_scope(self):
        rules = {
            name: re.findall(r"Anything the scope does not state gets .*?\)\.", prompt)
            for name, prompt in self._prompts().items()
        }
        assert len(rules["racm_drafting_task"]) == 1
        assert rules["racm_drafting_task"] == rules["qa_gate_task"]
        assert "framework chosen for this audit" in rules["qa_gate_task"][0]

    def test_an_area_that_the_theme_names_gets_a_control(self):
        for name, prompt in self._prompts().items():
            assert "An area that the theme names, such as" in prompt, name

    def test_drafter_and_qa_get_the_same_rule_for_the_parts_of_a_named_area(self):
        rules = {
            name: re.findall(r"An area that the theme names, .*?role\..*?\.", prompt)
            for name, prompt in self._prompts().items()
        }
        assert len(rules["racm_drafting_task"]) == 1
        assert rules["racm_drafting_task"] == rules["qa_gate_task"]
        rule = rules["qa_gate_task"][0]
        assert "removing access when a person leaves or changes role" in rule
        assert "stated requirements but set no criterion themselves" in rule
        assert rule.endswith("goes into a control that has none either.")

    def test_qa_gives_one_fix_that_passes_its_own_checks(self):
        prompt = self._prompts()["qa_gate_task"]
        assert "one fix per objection, not a choice" in prompt
        checks = re.findall(r"^(\d+)\. ", prompt, flags=re.MULTILINE)
        assert f"passes checks {checks[0]}-{checks[-1]} against" in prompt
        assert prompt.rstrip().endswith("If no check fails, approve it.")

    def test_qa_sees_the_scope_it_compares_the_criteria_with(self):
        prompt = self._prompts()["qa_gate_task"]
        for text in ("AWS S3", "Fintech storing customer data", "CIS AWS"):
            assert text in prompt


def test_report_fixture_is_valid():
    # Guard: shared builders used above stay schema-valid.
    assert make_report().compliance_tone_approved is True


def _build_crew(module_name: str, crew_cls: str) -> dict[str, MagicMock]:
    import importlib

    module = importlib.import_module(f"swarm.crews.{module_name}")
    tasks: dict[str, MagicMock] = {}

    def fake_task(**kwargs):
        t = MagicMock(name=kwargs["name"])
        t.kwargs = kwargs
        tasks[kwargs["name"]] = t
        return t

    with (
        patch.object(module, "get_crew_llm"),
        patch.object(module, "get_qa_llm"),
        patch.object(module, "Agent"),
        patch.object(module, "Crew"),
        patch.object(module, "Task", side_effect=fake_task),
    ):
        getattr(module, crew_cls)("test-session").crew()
    return tasks


class TestFieldworkContextWiring:
    def test_evaluation_sees_collected_evidence(self):
        tasks = _build_crew("fieldwork_crew", "FieldworkCrew")
        assert tasks["execution_evaluation_task"].kwargs["context"] == [
            tasks["evidence_collection_task"]
        ]

    def test_qa_sees_evidence_and_working_papers(self):
        tasks = _build_crew("fieldwork_crew", "FieldworkCrew")
        assert tasks["eval_qa_gate_task"].kwargs["context"] == [
            tasks["evidence_collection_task"],
            tasks["execution_evaluation_task"],
        ]

    def test_evaluation_and_qa_get_the_test_plan(self):
        tasks = _build_crew("fieldwork_crew", "FieldworkCrew")
        for name in ("execution_evaluation_task", "eval_qa_gate_task"):
            assert "{test_plan}" in tasks[name].kwargs["description"]


class TestReportingContextWiring:
    def test_deficiency_evaluation_runs_first_with_its_schema(self):
        from swarm.schema import DeficiencyEvaluationSetSchema

        tasks = _build_crew("reporting_crew", "ReportingCrew")
        evaluation = tasks["deficiency_evaluation_task"]
        assert evaluation.kwargs["output_pydantic"] is DeficiencyEvaluationSetSchema
        assert list(tasks)[0] == "deficiency_evaluation_task"
        # An uncovered Exception is this task's to fix, so it gets the reason.
        assert "{tone_qa_feedback}" in evaluation.kwargs["description"]

    def test_downstream_tasks_see_the_evaluation(self):
        tasks = _build_crew("reporting_crew", "ReportingCrew")
        evaluation = tasks["deficiency_evaluation_task"]
        assert tasks["drafting_task"].kwargs["context"] == [evaluation]
        assert evaluation in tasks["tone_qa_task"].kwargs["context"]
        # No task writes the final report; QA comes last and sees all its parts.
        assert list(tasks)[-1] == "tone_qa_task"
        assert set(tasks) == {
            "deficiency_evaluation_task",
            "drafting_task",
            "executive_summary_task",
            "generate_oscal_sar_task",
            "tone_qa_task",
        }
        assert (
            tasks["generate_oscal_sar_task"] in tasks["tone_qa_task"].kwargs["context"]
        )
