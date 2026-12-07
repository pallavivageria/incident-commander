"""Root Coordinator and Sequential multi-agent incident response workflow."""

from __future__ import annotations

from google.adk.agents import LlmAgent, SequentialAgent
from google.genai import types

from incident_commander.agents.analysis_agent import create_root_cause_analyst_agent
from incident_commander.agents.critic_agent import create_safety_critic_agent
from incident_commander.agents.remediation_agent import create_remediation_executor_agent
from incident_commander.agents.triage_agent import create_triage_parallel_agent
from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.prompts.constitutions import COORDINATOR_CONSTITUTION
from incident_commander.tools.knowledge_tools import (
    record_incident_timeline_entry,
    search_incident_runbooks_and_postmortems,
)


def create_incident_response_pipeline(router: ModelRouter) -> SequentialAgent:
    """Build the 4-stage SequentialAgent workflow: Parallel Triage -> RCA -> Critic -> HITL Exec."""
    return SequentialAgent(
        name="incident_response_pipeline",
        description=(
            "End-to-end SRE incident pipeline: parallel evidence collection, "
            "Pro-tier root-cause analysis, independent safety self-evaluation critique, "
            "and HITL-gated remediation execution."
        ),
        sub_agents=[
            create_triage_parallel_agent(router),
            create_root_cause_analyst_agent(router),
            create_safety_critic_agent(router),
            create_remediation_executor_agent(router),
        ],
    )


def create_incident_commander_agent(router: ModelRouter) -> LlmAgent:
    """Create the root Coordinator LlmAgent orchestrating incident response."""
    route = router.route(TaskComplexity.EXECUTIVE_COORDINATION)
    pipeline = create_incident_response_pipeline(router)

    return LlmAgent(
        name="incident_commander_coordinator",
        model=route.model_name,
        description=(
            "Primary SRE Incident Commander coordinating multi-agent triage, "
            "root-cause analysis, safety evaluation, and human-approved remediation."
        ),
        instruction=COORDINATOR_CONSTITUTION,
        tools=[
            search_incident_runbooks_and_postmortems,
            record_incident_timeline_entry,
        ],
        sub_agents=[pipeline],
        generate_content_config=types.GenerateContentConfig(
            temperature=route.temperature,
        ),
    )
