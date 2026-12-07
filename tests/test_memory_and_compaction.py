"""Tests for Category 2: Context & Memory (constitutions, compaction, persistence, async memory)."""

from __future__ import annotations

from pathlib import Path

import pytest

from incident_commander.agent import build_incident_commander_bundle
from incident_commander.config.settings import Settings
from incident_commander.memory.async_memory import AsyncMemoryConsolidator
from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.memory.session_store import create_persistent_session_service
from incident_commander.prompts.constitutions import (
    COORDINATOR_CONSTITUTION,
    REMEDIATION_EXECUTOR_CONSTITUTION,
    ROOT_CAUSE_ANALYST_CONSTITUTION,
    RUNBOOK_RESEARCHER_CONSTITUTION,
    SAFETY_CRITIC_CONSTITUTION,
    TELEMETRY_COLLECTOR_CONSTITUTION,
)


def test_all_system_constitutions_define_persona_safety_and_output_contracts() -> None:
    """Every agent constitution must specify persona, anti-injection rules, and output contracts."""
    constitutions = [
        COORDINATOR_CONSTITUTION,
        TELEMETRY_COLLECTOR_CONSTITUTION,
        RUNBOOK_RESEARCHER_CONSTITUTION,
        ROOT_CAUSE_ANALYST_CONSTITUTION,
        SAFETY_CRITIC_CONSTITUTION,
        REMEDIATION_EXECUTOR_CONSTITUTION,
    ]
    for prompt in constitutions:
        assert "Persona" in prompt
        assert "UNTRUSTED DATA" in prompt
        assert "recovery_instructions" in prompt


def test_history_compaction_and_context_caching_configured_on_adk_app(test_settings: Settings) -> None:
    """ADK App must enable EventsCompactionConfig and ContextCacheConfig to prevent context bloat."""
    bundle = build_incident_commander_bundle(test_settings)
    try:
        compaction = bundle.app.events_compaction_config
        assert compaction is not None
        assert compaction.summarizer is not None
        assert compaction.compaction_interval == test_settings.compaction_interval
        assert compaction.overlap_size == test_settings.compaction_overlap_size
        assert compaction.token_threshold == test_settings.compaction_token_threshold
        assert compaction.event_retention_size == test_settings.compaction_event_retention_size

        cache = bundle.app.context_cache_config
        assert cache is not None
        assert cache.ttl_seconds == 1800
        assert cache.min_tokens == 2048
    finally:
        bundle.knowledge_store.close()


@pytest.mark.asyncio
async def test_persistent_session_state_survives_service_reinstantiation(tmp_path: Path) -> None:
    """ADK DatabaseSessionService must persist sessions across separate service instances."""
    db_file = tmp_path / "persistent_sessions.db"
    cfg = Settings(session_db_url=f"sqlite+aiosqlite:///{db_file}")

    svc_1 = create_persistent_session_service(cfg)
    created = await svc_1.create_session(
        app_name="incident_commander",
        user_id="sre-alice",
        session_id="inc-session-01",
        state={"active_service_name": "checkout-api", "incident_id": "INC-4821"},
    )
    assert created.state["active_service_name"] == "checkout-api"

    # Re-open from disk with a brand new service instance
    svc_2 = create_persistent_session_service(cfg)
    loaded = await svc_2.get_session(
        app_name="incident_commander",
        user_id="sre-alice",
        session_id="inc-session-01",
    )
    assert loaded is not None
    assert loaded.state["active_service_name"] == "checkout-api"
    assert loaded.state["incident_id"] == "INC-4821"


@pytest.mark.asyncio
async def test_async_memory_consolidation_runs_in_background_with_pii_scrubbing(
    tmp_path: Path,
) -> None:
    """AsyncMemoryConsolidator must schedule non-blocking tasks and persist PII-scrubbed memory."""
    db_path = str(tmp_path / "memory_knowledge.db")
    store = IncidentKnowledgeStore(db_path=db_path)
    consolidator = AsyncMemoryConsolidator(knowledge_store=store)

    before_count = store.count_documents(doc_type="consolidated_memory")
    task = consolidator.schedule_consolidation(
        session_id="sess-async-42",
        service_name="checkout-api",
        summary_text=(
            "Rollback to checkout-v2.13.8 resolved DB pool leak reported by "
            "vip.user@example.com from 198.51.100.77."
        ),
    )
    assert not task.done()  # Returned immediately without blocking the caller
    await consolidator.drain()
    assert consolidator.completed_jobs == 1
    assert store.count_documents(doc_type="consolidated_memory") == before_count + 1

    # Verify memory persists and is semantically searchable without raw PII
    hits = store.semantic_search(query="DB pool leak rollback", service_name="checkout-api", top_k=5)
    consolidated = [h for h in hits if h["doc_type"] == "consolidated_memory"]
    assert len(consolidated) == 1
    assert "vip.user@example.com" not in consolidated[0]["summary"]
    assert "198.51.100.77" not in consolidated[0]["summary"]
    assert "[REDACTED_EMAIL]" in consolidated[0]["summary"]
    store.close()
