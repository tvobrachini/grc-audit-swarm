from collections.abc import Sequence
from pathlib import Path

import yaml

from swarm.crews._compat import Agent, Crew, Process, Task
from swarm.llm_factory import get_crew_llm, get_qa_llm
from swarm.schema import QA_PushbackSchema, WorkingPaperSchema
from swarm.tools.aws_tools import make_aws_tools
from swarm.tools.findings_tools import make_findings_tools
from swarm.tools.scope import filter_tools, normalize_selected_tools


class FieldworkCrew:
    def __init__(
        self,
        session_id: str,
        event_callback=None,
        skill_context=None,
        selected_tools: Sequence[str] = (),
    ):
        self.session_id = session_id
        self._event_callback = event_callback
        self._skill_context = skill_context or []
        self._selected_tools = normalize_selected_tools(selected_tools)
        base_dir = Path(__file__).parent.parent
        with open(base_dir / "config" / "fieldwork_agents.yaml", "r") as f:
            self.agents_config = yaml.safe_load(f)
        with open(base_dir / "config" / "fieldwork_tasks.yaml", "r") as f:
            self.tasks_config = yaml.safe_load(f)

    def crew(self) -> Crew:
        base_llm = get_crew_llm(temperature=0.1)
        all_tools = make_aws_tools(self.session_id) + make_findings_tools(
            self.session_id
        )
        collector = Agent(
            **self.agents_config["evidence_collector"],
            verbose=True,
            llm=base_llm,
            max_iter=5,
            tools=filter_tools(all_tools, self._selected_tools),
        )

        # Augment field auditor backstory with domain skill prompts if detected
        auditor_config = dict(self.agents_config["field_auditor"])
        if self._skill_context:
            from swarm.skill_loader import get_specialist_prompt

            extra = get_specialist_prompt(self._skill_context)
            auditor_config["backstory"] = (
                auditor_config.get("backstory", "") + "\n\n" + extra
            ).strip()
        auditor = Agent(**auditor_config, verbose=True, llm=base_llm, max_iter=5)

        # Anti-Hallucination: QA runs at temp 0.0
        qa_llm = get_qa_llm(temperature=0.0)
        qa_reviewer = Agent(
            **self.agents_config["qa_field_reviewer"],
            verbose=True,
            llm=qa_llm,
            max_iter=3,
        )

        collection_task = Task(
            **self.tasks_config["evidence_collection_task"],
            name="evidence_collection_task",
            agent=collector,
        )
        evaluation_task = Task(
            **self.tasks_config["execution_evaluation_task"],
            name="execution_evaluation_task",
            agent=auditor,
            output_pydantic=WorkingPaperSchema,
            # The collector's output carries the raw tool responses and their
            # vault IDs; the RACM test steps arrive via the {test_plan} input.
            context=[collection_task],
        )
        qa_task = Task(
            **self.tasks_config["eval_qa_gate_task"],
            name="eval_qa_gate_task",
            agent=qa_reviewer,
            output_pydantic=QA_PushbackSchema,
            # QA checks the working papers against the evidence actually
            # collected (verbatim quotes, 'Not tested' where no tool applied)
            # and, via {test_plan}, against the RACM test steps.
            context=[collection_task, evaluation_task],
        )

        return Crew(
            agents=[collector, auditor, qa_reviewer],
            tasks=[collection_task, evaluation_task, qa_task],
            process=Process.sequential,
            verbose=True,
            max_rpm=20,
            step_callback=self._event_callback,
        )
