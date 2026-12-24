from pathlib import Path

import yaml

from swarm.crews._compat import Agent, Crew, Process, Task
from swarm.crews.result_adapter import CrewResultAdapter
from swarm.llm_factory import get_crew_llm, get_qa_llm
from swarm.schema import (
    DeficiencyEvaluationSetSchema,
    FinalReportSchema,
    OSCAL_SAR_Schema,
    QA_PushbackSchema,
)


def assemble_final_report(outputs: CrewResultAdapter) -> FinalReportSchema | None:
    """The final report, copied from the task outputs the tone QA reviewed.

    No model takes part, so what a person approves at Gate 3 is what QA saw.
    None if the draft, the summary or the deficiency evaluation is missing.
    """
    draft = outputs.get("drafting_task").raw
    summary = outputs.get("executive_summary_task").raw
    evaluation = outputs.get("deficiency_evaluation_task").pydantic
    if not (
        draft.strip()
        and summary.strip()
        and isinstance(evaluation, DeficiencyEvaluationSetSchema)
    ):
        return None
    oscal = outputs.get("generate_oscal_sar_task").pydantic
    qa = outputs.get("tone_qa_task").pydantic
    return FinalReportSchema(
        executive_summary=summary,
        detailed_report=draft,
        compliance_tone_approved=getattr(qa, "approved", None) is True,
        deficiency_evaluations=evaluation.evaluations,
        deficiency_scale=evaluation.deficiency_scale,
        oscal_sar=oscal if isinstance(oscal, OSCAL_SAR_Schema) else None,
    )


class ReportingCrew:
    def __init__(self, session_id: str, event_callback=None, skill_context=None):
        self.session_id = session_id
        self._event_callback = event_callback
        self._skill_context = skill_context or []
        base_dir = Path(__file__).parent.parent
        with open(base_dir / "config" / "reporting_agents.yaml", "r") as f:
            self.agents_config = yaml.safe_load(f)
        with open(base_dir / "config" / "reporting_tasks.yaml", "r") as f:
            self.tasks_config = yaml.safe_load(f)

    def crew(self) -> Crew:
        base_llm = get_crew_llm(temperature=0.1)

        # Augment lead writer backstory with domain skill prompts if detected
        writer_config = dict(self.agents_config["lead_writer"])
        if self._skill_context:
            from swarm.skill_loader import get_specialist_prompt

            extra = get_specialist_prompt(self._skill_context)
            writer_config["backstory"] = (
                writer_config.get("backstory", "") + "\n\n" + extra
            ).strip()
        writer = Agent(**writer_config, verbose=True, llm=base_llm, max_iter=5)

        concluder = Agent(
            **self.agents_config["concluder"], verbose=True, llm=base_llm, max_iter=5
        )
        # Tone adherence must be perfectly objective (temperature 0)
        qa_llm = get_qa_llm(temperature=0.0)
        qa_reviewer = Agent(
            **self.agents_config["qa_tone_reviewer"],
            verbose=True,
            llm=qa_llm,
            max_iter=3,
        )
        oscal_engineer = Agent(
            **self.agents_config["oscal_engineer"],
            verbose=True,
            llm=base_llm,
            max_iter=5,
        )

        evaluator = Agent(
            **self.agents_config["deficiency_evaluator"],
            verbose=True,
            llm=base_llm,
            max_iter=5,
        )

        # Engagement-level deficiency evaluation (aggregation, compensating
        # controls, likelihood x magnitude, classification) runs first, so the
        # narrative is written from its proposed classifications instead of
        # the writer classifying findings on its own. Its inputs (scope, RACM
        # summary, working papers, scale guidance) arrive via kickoff inputs.
        evaluation = Task(
            **self.tasks_config["deficiency_evaluation_task"],
            name="deficiency_evaluation_task",
            agent=evaluator,
            output_pydantic=DeficiencyEvaluationSetSchema,
            context=[],
        )
        drafting = Task(
            **self.tasks_config["drafting_task"],
            name="drafting_task",
            agent=writer,
            context=[evaluation],
        )
        summary = Task(
            **self.tasks_config["executive_summary_task"],
            name="executive_summary_task",
            agent=concluder,
            context=[drafting],  # only the full report, not working papers too
        )
        oscal = Task(
            **self.tasks_config["generate_oscal_sar_task"],
            name="generate_oscal_sar_task",
            agent=oscal_engineer,
            output_pydantic=OSCAL_SAR_Schema,
            # The technical details to map, and what QA judges the wording against
            context=[drafting, evaluation],
        )
        # Last, so it reviews every part of the report
        # (see assemble_final_report) against the proposed classifications.
        qa = Task(
            **self.tasks_config["tone_qa_task"],
            name="tone_qa_task",
            agent=qa_reviewer,
            output_pydantic=QA_PushbackSchema,
            context=[drafting, summary, evaluation, oscal],
        )

        return Crew(
            agents=[evaluator, writer, concluder, oscal_engineer, qa_reviewer],
            tasks=[evaluation, drafting, summary, oscal, qa],
            process=Process.sequential,
            verbose=True,
            max_rpm=20,
            step_callback=self._event_callback,
        )
