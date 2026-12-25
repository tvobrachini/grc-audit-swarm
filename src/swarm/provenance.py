"""Generation provenance for audit phase runs (see DECISIONS.md, ADR-010).

Records deterministic prompt fingerprints, runtime/app versions, model
provider/family metadata (never secrets), and approval-trail linkage fields.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from swarm.client_evidence import client_evidence_allowed
from swarm.demo import demo_mode_requested
from swarm.evidence import app_version as evidence_app_version
from swarm.model_routing import accepts_temperature
from swarm.state.schema import GenerationRun

__all__ = [
    "enforce_cross_family",
    "latest_run_for_phase",
    "prompt_fingerprint",
    "run_provenance_extra",
    "runtime_version",
    "start_generation_run",
]

_CONFIG_DIR = Path(__file__).parent / "config"
# Per phase: the agent/task YAML files whose content is fingerprinted.
_PHASE_CONFIG_FILES: dict[int, tuple[str, str]] = {
    1: ("planning_agents.yaml", "planning_tasks.yaml"),
    2: ("fieldwork_agents.yaml", "fieldwork_tasks.yaml"),
    3: ("reporting_agents.yaml", "reporting_tasks.yaml"),
}

# Crew / QA temperatures, matching the crews' Agent construction
# (swarm.crews.*_crew): base agents at 0.1, QA reviewers at 0.0. Recorded
# here so a generation run states the temperature it used without having to
# re-derive it from the crew classes.
_CREW_TEMPERATURE = 0.1
_QA_TEMPERATURE = 0.0


def _sent_temperature(info: dict[str, str], configured: float) -> float | None:
    """``configured``, or None when no request with a temperature is made."""
    if info["provider"] in ("demo", "unknown") or not accepts_temperature(
        info["model"]
    ):
        return None
    return configured


def _now() -> str:
    return datetime.now(UTC).isoformat()


def prompt_fingerprint(phase: int, skill_context: list[Any]) -> str:
    """Deterministic SHA-256 fingerprint of the prompts a phase run used.

    Covers the phase's agent and task YAML config files (raw bytes, as
    loaded by the crew) and the specialist prompt text injected into an
    agent's backstory for any active domain skill (``skill_loader
    .get_specialist_prompt``), in that order. The same config files plus the
    same active skills always hash to the same value; a change to either
    changes it. Each part is length-prefixed before hashing so that
    concatenating differently split content can never collide.

    Only the *prompt* fingerprint changes on a skill toggle or a config edit;
    a difference does not by itself mean the model call itself was
    different — see ADR-010 for what this can and cannot prove.
    """
    parts: list[bytes] = [
        (_CONFIG_DIR / name).read_bytes() for name in _PHASE_CONFIG_FILES[phase]
    ]
    if skill_context:
        from swarm.skill_loader import get_specialist_prompt

        parts.append(get_specialist_prompt(skill_context).encode("utf-8"))
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def runtime_version() -> str:
    """Version label of the agent runtime recorded with each generation run.

    The runtime is the in-repo zero-framework layer (ADR-013), so it is
    labelled with the app version. The run field is still named
    ``crewai_version`` so stored runs and API clients keep working.
    """
    return f"zero-framework-{evidence_app_version()}"


# Fixed at import time: it cannot change while the process is running.
_RUNTIME_VERSION = runtime_version()
_APP_VERSION = evidence_app_version()


def start_generation_run(phase: int, skill_context: list[Any]) -> GenerationRun:
    """Build a fresh ``GenerationRun`` record for one phase run.

    Uses ``demo_mode_requested`` (never raises) rather than
    ``demo_mode_enabled`` (raises when DEMO_MODE is set in a blocked
    environment): that guard's raise must surface from inside the crew
    build/kickoff try/except in ``AuditFlow._run_crew_with_qa``, not here,
    before a run record even exists.
    """
    demo = demo_mode_requested()
    if demo:
        crew_info = {"provider": "demo", "model": "fixed-content"}
        qa_info = {"provider": "demo", "model": "fixed-content"}
        drafter_family = "demo"
        qa_family = "demo"
        cross_family = False
        cascade_tier = "tier_0_deterministic"
    else:
        from swarm.llm_factory import describe_crew_llm, describe_qa_llm
        from swarm.model_routing import ModelFamily, detect_model_family, same_model

        try:
            crew_info = describe_crew_llm()
        except Exception:
            # No provider configured: the crew build that follows raises
            # the same error and is handled there (fail_phase). This
            # run record still gets stamped so the failed attempt has one.
            crew_info = {"provider": "unknown", "model": "unknown"}
        try:
            qa_info = describe_qa_llm()
        except Exception:
            qa_info = {"provider": "unknown", "model": "unknown"}

        drafter, critic = _model_id(crew_info), _model_id(qa_info)
        dfam = detect_model_family(drafter)
        qfam = detect_model_family(critic)
        drafter_family = dfam.value
        qa_family = qfam.value
        cross_family = (
            dfam != ModelFamily.OTHER
            and qfam != ModelFamily.OTHER
            and dfam != qfam
            and not same_model(drafter, critic)
        )
        cascade_tier = "tier_2_cross_family" if cross_family else "tier_1_system1"
    return GenerationRun(
        run_id=str(uuid.uuid4()),
        phase=phase,
        provider=crew_info["provider"],
        model=crew_info["model"],
        qa_provider=qa_info["provider"],
        qa_model=qa_info["model"],
        temperature=_sent_temperature(crew_info, _CREW_TEMPERATURE),
        qa_temperature=_sent_temperature(qa_info, _QA_TEMPERATURE),
        crewai_version=_RUNTIME_VERSION,
        app_version=_APP_VERSION,
        prompt_fingerprint=prompt_fingerprint(phase, skill_context),
        started_at=_now(),
        demo_mode=demo,
        client_evidence_allowed=client_evidence_allowed(),
        drafter_family=drafter_family,
        qa_family=qa_family,
        cross_family_verified=cross_family,
        cascade_tier=cascade_tier,
    )


def _model_id(info: dict[str, str]) -> str:
    """``provider/model``; a ``QA_LLM_MODEL`` string already has its provider."""
    provider, model = info["provider"], info["model"]
    if provider in ("unknown", "custom") or model.startswith(f"{provider}/"):
        return model
    return f"{provider}/{model}"


def enforce_cross_family() -> None:
    """Refuse a QA model of the drafter's family if AUDIT_ENFORCE_CROSS_FAMILY=1.

    Called where a crew build error is handled, so a refusal ends the phase in
    ERROR_PHASE_n. A missing provider is left to the crew build to report.

    Raises:
        SameFamilyBiasError: if both models are of one family.
    """
    if (
        os.environ.get("AUDIT_ENFORCE_CROSS_FAMILY", "").strip() != "1"
        or demo_mode_requested()
    ):
        return
    from swarm.llm_factory import (
        LLMConfigurationError,
        describe_crew_llm,
        describe_qa_llm,
    )
    from swarm.model_routing import assert_disjoint_family

    try:
        drafter = describe_crew_llm()
    except LLMConfigurationError:
        return
    assert_disjoint_family(_model_id(drafter), _model_id(describe_qa_llm()))


def latest_run_for_phase(
    generation_runs: Sequence[GenerationRun], phase: int
) -> GenerationRun | None:
    for run in reversed(generation_runs):
        if run.phase == phase:
            return run
    return None


def run_provenance_extra(
    generation_runs: Sequence[GenerationRun], phase: int
) -> dict[str, str]:
    """Trail-entry fields tying an action to the generation run it acted
    on: the run id, its prompt fingerprint, its provider/model, and (ADR-014)
    the QA model, the evidence source and whether client evidence was allowed —
    enough to say exactly what was reviewed (see ADR-010). Empty when no
    run has been recorded yet for this phase (e.g. a snapshot from
    before this field existed)."""
    run = latest_run_for_phase(generation_runs, phase)
    if run is None:
        return {}
    extra = {
        "generation_run_id": run.run_id,
        "generation_prompt_fingerprint": run.prompt_fingerprint,
        "generation_model": f"{run.provider}/{run.model}",
    }
    if run.evidence_source:
        extra["generation_qa_model"] = _model_id(
            {"provider": run.qa_provider, "model": run.qa_model}
        )
        extra["generation_evidence_source"] = run.evidence_source
        extra["generation_client_evidence_allowed"] = (
            "true" if run.client_evidence_allowed else "false"
        )
    return extra
