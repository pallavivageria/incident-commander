"""Tests for Category 3: Multi-Agent ADK Patterns and Strategic Model Routing."""

from __future__ import annotations

from google.adk.agents import LlmAgent, ParallelAgent, SequentialAgent

from incident_commander.agent import build_incident_commander_bundle
from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.config.settings import Settings


def test_multi_agent_topology_uses_coordinator_sequential_and_parallel_patterns(
    test_settings: Settings,
) -> None:
    """Verify ADK multi-agent hierarchy: Coordinator -> Sequential -> [Parallel, RCA, Critic, Exec]."""
    bundle = build_incident_commander_bundle(test_settings)
    try:
        coordinator = bundle.root_agent
        assert isinstance(coordinator, LlmAgent)
        assert coordinator.name == "incident_commander_coordinator"
        assert len(coordinator.sub_agents) == 1

        pipeline = coordinator.sub_agents[0]
        assert isinstance(pipeline, SequentialAgent)
        assert pipeline.name == "incident_response_pipeline"
        assert len(pipeline.sub_agents) == 4

        triage, rca, critic, executor = pipeline.sub_agents
        assert isinstance(triage, ParallelAgent)
        assert len(triage.sub_agents) == 2
        assert {a.name for a in triage.sub_agents} == {
            "telemetry_collector_agent",
            "runbook_researcher_agent",
        }

        assert rca.name == "root_cause_analyst_agent"
        assert critic.name == "remediation_safety_critic_agent"
        assert critic.tools == []  # Critic has zero mutating tools (pure self-eval guardrail)
        assert executor.name == "remediation_executor_agent"

        # Resumability must be enabled for HITL ToolConfirmation pauses
        assert bundle.app.resumability_config is not None
        assert bundle.app.resumability_config.is_resumable is True
        assert len(bundle.app.plugins) == 3
    finally:
        bundle.knowledge_store.close()


def test_strategic_model_routing_separates_flash_and_pro_workloads(
    test_settings: Settings,
) -> None:
    """Fast extraction/execution must route to Flash; complex RCA/critique/coordination to Pro."""
    router = ModelRouter(test_settings)
    assert router.route(TaskComplexity.FAST_TRIAGE).tier == "flash"
    assert router.route(TaskComplexity.KNOWLEDGE_RETRIEVAL).tier == "flash"
    assert router.route(TaskComplexity.HISTORY_COMPACTION).tier == "flash"
    assert router.route(TaskComplexity.ACTION_EXECUTION).tier == "flash"

    assert router.route(TaskComplexity.ROOT_CAUSE_REASONING).tier == "pro"
    assert router.route(TaskComplexity.SAFETY_CRITIQUE).tier == "pro"
    assert router.route(TaskComplexity.EXECUTIVE_COORDINATION).tier == "pro"

    bundle = build_incident_commander_bundle(test_settings)
    try:
        pipeline = bundle.root_agent.sub_agents[0]
        triage, rca, critic, executor = pipeline.sub_agents
        for fast_agent in (*triage.sub_agents, executor):
            assert fast_agent.model == test_settings.fast_model_name
        for pro_agent in (bundle.root_agent, rca, critic):
            assert pro_agent.model == test_settings.reasoning_model_name
    finally:
        bundle.knowledge_store.close()
