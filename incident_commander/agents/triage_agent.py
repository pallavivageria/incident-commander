"""Parallel triage agents (Flash tier) for concurrent telemetry & runbook collection."""

from __future__ import annotations

from google.adk.agents import LlmAgent, ParallelAgent
from google.genai import types

from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.prompts.constitutions import (
    RUNBOOK_RESEARCHER_CONSTITUTION,
    TELEMETRY_COLLECTOR_CONSTITUTION,
)
from incident_commander.tools.knowledge_tools import search_incident_runbooks_and_postmortems
from incident_commander.tools.telemetry_tools import (
    fetch_service_telemetry_and_error_logs,
    inspect_recent_service_deployments,
)


def create_triage_parallel_agent(router: ModelRouter) -> ParallelAgent:
    """Create a ``ParallelAgent`` that concurrently gathers observability and runbook evidence."""
    triage_route = router.route(TaskComplexity.FAST_TRIAGE)
    retrieval_route = router.route(TaskComplexity.KNOWLEDGE_RETRIEVAL)

    telemetry_collector = LlmAgent(
        name="telemetry_collector_agent",
        model=triage_route.model_name,
        description=(
            "Fetches golden-signal metrics, PII-redacted error logs, and recent service "
            "deployments using a low-latency Gemini Flash model."
        ),
        instruction=TELEMETRY_COLLECTOR_CONSTITUTION,
        tools=[
            fetch_service_telemetry_and_error_logs,
            inspect_recent_service_deployments,
        ],
        generate_content_config=types.GenerateContentConfig(
            temperature=triage_route.temperature,
        ),
        output_key="telemetry_brief",
    )

    runbook_researcher = LlmAgent(
        name="runbook_researcher_agent",
        model=retrieval_route.model_name,
        description=(
            "Searches persistent institutional memory for authoritative SRE runbooks "
            "and prior incident postmortems using Gemini Flash."
        ),
        instruction=RUNBOOK_RESEARCHER_CONSTITUTION,
        tools=[search_incident_runbooks_and_postmortems],
        generate_content_config=types.GenerateContentConfig(
            temperature=retrieval_route.temperature,
        ),
        output_key="knowledge_brief",
    )

    return ParallelAgent(
        name="parallel_evidence_gatherer",
        description=(
            "Fans out telemetry/deployment collection and runbook/postmortem search "
            "concurrently to minimize triage latency."
        ),
        sub_agents=[telemetry_collector, runbook_researcher],
    )
