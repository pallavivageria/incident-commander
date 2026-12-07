"""Root-Cause Analysis & Remediation Planning agent (Pro reasoning tier)."""

from __future__ import annotations

from google.adk.agents import LlmAgent
from google.genai import types

from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.prompts.constitutions import ROOT_CAUSE_ANALYST_CONSTITUTION
from incident_commander.tools.knowledge_tools import record_incident_timeline_entry
from incident_commander.tools.remediation_tools import validate_remediation_blast_radius


def create_root_cause_analyst_agent(router: ModelRouter) -> LlmAgent:
    """Create the Pro-tier specialist that synthesizes evidence and validates blast radius."""
    route = router.route(TaskComplexity.ROOT_CAUSE_REASONING)

    return LlmAgent(
        name="root_cause_analyst_agent",
        model=route.model_name,
        description=(
            "Correlates telemetry anomalies, recent deployments, and historical runbooks "
            "to determine root cause and validate blast radius using Gemini Pro."
        ),
        instruction=ROOT_CAUSE_ANALYST_CONSTITUTION,
        tools=[
            validate_remediation_blast_radius,
            record_incident_timeline_entry,
        ],
        generate_content_config=types.GenerateContentConfig(
            temperature=route.temperature,
        ),
        output_key="rca_plan",
    )
