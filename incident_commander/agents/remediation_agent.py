"""HITL-gated remediation execution specialist (Flash tier)."""

from __future__ import annotations

from google.adk.agents import LlmAgent
from google.genai import types

from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.prompts.constitutions import REMEDIATION_EXECUTOR_CONSTITUTION
from incident_commander.tools.knowledge_tools import record_incident_timeline_entry
from incident_commander.tools.remediation_tools import (
    execute_approved_service_rollback,
    execute_approved_traffic_drain,
)


def create_remediation_executor_agent(router: ModelRouter) -> LlmAgent:
    """Create the execution agent that invokes HITL-gated rollback and drain tools."""
    route = router.route(TaskComplexity.ACTION_EXECUTION)

    return LlmAgent(
        name="remediation_executor_agent",
        model=route.model_name,
        description=(
            "Executes critic-approved remediation actions through mandatory "
            "Human-in-the-Loop ToolConfirmation gates using Gemini Flash."
        ),
        instruction=REMEDIATION_EXECUTOR_CONSTITUTION,
        tools=[
            execute_approved_service_rollback,
            execute_approved_traffic_drain,
            record_incident_timeline_entry,
        ],
        generate_content_config=types.GenerateContentConfig(
            temperature=route.temperature,
        ),
        output_key="remediation_report",
    )
