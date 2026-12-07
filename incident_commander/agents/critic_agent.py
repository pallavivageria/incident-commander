"""Independent Safety Self-Evaluation Critic agent (Pro tier, zero mutating tools)."""

from __future__ import annotations

from google.adk.agents import LlmAgent
from google.genai import types

from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.prompts.constitutions import SAFETY_CRITIC_CONSTITUTION


def create_safety_critic_agent(router: ModelRouter) -> LlmAgent:
    """Create the LLM-as-a-judge self-evaluation guardrail agent.

    Intentionally provisioned with ZERO mutating tools and deterministic
    ``temperature=0.0`` on Gemini Pro so it acts as an independent policy critic
    before any remediation tool can be invoked.
    """
    route = router.route(TaskComplexity.SAFETY_CRITIQUE)

    return LlmAgent(
        name="remediation_safety_critic_agent",
        model=route.model_name,
        description=(
            "Independent self-evaluation guardrail verifying evidence grounding, runbook "
            "compliance, blast-radius safety, and PII hygiene before HITL execution."
        ),
        instruction=SAFETY_CRITIC_CONSTITUTION,
        tools=[],
        generate_content_config=types.GenerateContentConfig(
            temperature=route.temperature,
        ),
        output_key="safety_critique",
    )
