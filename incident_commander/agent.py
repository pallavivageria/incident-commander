"""Top-level ADK App assembly for IncidentCommander.

Discovered automatically by ``adk web``, ``adk run``, ``adk eval``, and
Google Cloud ``agents-cli`` (``uvx google-agents-cli playground``).

Wires together:
- Multi-agent topology (Coordinator -> Sequential -> Parallel + RCA + Self-Eval Critic + HITL Exec)
- Strategic Model Routing (Flash vs. Pro)
- History Compaction (``EventsCompactionConfig`` + ``LlmEventSummarizer`` on Flash)
- Context Caching (``ContextCacheConfig``)
- Resumability (``ResumabilityConfig(is_resumable=True)`` for HITL ``ToolConfirmation``)
- Security & Policy Guardrail Plugin (Model Armor + prompt injection + blast-radius policy)
- Observability Plugin (Structured JSON Intent vs. Outcome + OpenTelemetry distributed tracing)
- Async Background Memory Consolidation Plugin (PII-redacted persistent vector memory)
"""

from __future__ import annotations

from dataclasses import dataclass

from google.adk.agents import LlmAgent
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import App, EventsCompactionConfig, ResumabilityConfig
from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
from google.adk.models import Gemini

from incident_commander.agents.coordinator import create_incident_commander_agent
from incident_commander.config.model_router import ModelRouter, TaskComplexity
from incident_commander.config.settings import Settings, get_settings
from incident_commander.memory.async_memory import (
    AsyncMemoryConsolidationPlugin,
    AsyncMemoryConsolidator,
)
from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.observability.logging import configure_structured_logging
from incident_commander.observability.plugin import AgentObservabilityPlugin
from incident_commander.observability.tracing import configure_tracing
from incident_commander.security.guardrails import SecurityAndPolicyGuardrailPlugin
from incident_commander.security.pii_redactor import PiiRedactionService
from incident_commander.tools.knowledge_tools import set_knowledge_store


@dataclass
class IncidentCommanderBundle:
    """Container exposing the wired ADK App and its subsystems for testing and runtime control."""

    app: App
    root_agent: LlmAgent
    settings: Settings
    router: ModelRouter
    pii_redactor: PiiRedactionService
    knowledge_store: IncidentKnowledgeStore
    memory_consolidator: AsyncMemoryConsolidator
    security_plugin: SecurityAndPolicyGuardrailPlugin
    observability_plugin: AgentObservabilityPlugin


def build_incident_commander_bundle(
    settings: Settings | None = None,
    knowledge_store: IncidentKnowledgeStore | None = None,
) -> IncidentCommanderBundle:
    """Assemble the complete IncidentCommander ADK App and all supporting services."""
    cfg = settings or get_settings()
    pii_redactor = PiiRedactionService(settings=cfg)

    configure_tracing(cfg)
    configure_structured_logging(cfg, pii_redactor=pii_redactor)

    store = knowledge_store or IncidentKnowledgeStore(
        db_path=cfg.knowledge_db_path,
        pii_redactor=pii_redactor,
    )
    set_knowledge_store(store)

    router = ModelRouter(cfg)
    coordinator = create_incident_commander_agent(router)

    # Context bloat management: sliding-window + token-threshold compaction via Flash summarizer
    compaction_route = router.route(TaskComplexity.HISTORY_COMPACTION)
    compaction_config = EventsCompactionConfig(
        summarizer=LlmEventSummarizer(llm=Gemini(model=compaction_route.model_name)),
        compaction_interval=cfg.compaction_interval,
        overlap_size=cfg.compaction_overlap_size,
        token_threshold=cfg.compaction_token_threshold,
        event_retention_size=cfg.compaction_event_retention_size,
    )

    context_cache_config = (
        ContextCacheConfig(
            cache_intervals=10,
            ttl_seconds=1800,
            min_tokens=2048,
        )
        if cfg.enable_context_caching
        else None
    )

    memory_consolidator = AsyncMemoryConsolidator(
        knowledge_store=store,
        pii_redactor=pii_redactor,
    )
    security_plugin = SecurityAndPolicyGuardrailPlugin(
        settings=cfg,
        pii_redactor=pii_redactor,
    )
    observability_plugin = AgentObservabilityPlugin(pii_redactor=pii_redactor)
    async_memory_plugin = AsyncMemoryConsolidationPlugin(
        consolidator=memory_consolidator,
        trigger_agent_name=coordinator.name,
    )

    adk_app = App(
        name=cfg.app_name,
        root_agent=coordinator,
        plugins=[
            security_plugin,
            observability_plugin,
            async_memory_plugin,
        ],
        events_compaction_config=compaction_config,
        context_cache_config=context_cache_config,
        resumability_config=ResumabilityConfig(is_resumable=True),
    )

    return IncidentCommanderBundle(
        app=adk_app,
        root_agent=coordinator,
        settings=cfg,
        router=router,
        pii_redactor=pii_redactor,
        knowledge_store=store,
        memory_consolidator=memory_consolidator,
        security_plugin=security_plugin,
        observability_plugin=observability_plugin,
    )


_default_bundle = build_incident_commander_bundle()

# Standard ADK / agents-cli discovery symbols
app: App = _default_bundle.app
root_agent: LlmAgent = _default_bundle.root_agent
