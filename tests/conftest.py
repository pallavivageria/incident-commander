"""Shared pytest fixtures for IncidentCommander AgentOps verification."""

from __future__ import annotations

from pathlib import Path

import pytest

from incident_commander.config.settings import Settings
from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.security.pii_redactor import PiiRedactionService
from incident_commander.tools.knowledge_tools import set_knowledge_store


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Isolated local Settings backed by temporary SQLite databases."""
    return Settings(
        incident_commander_env="local",
        session_db_url=f"sqlite+aiosqlite:///{tmp_path / 'sessions.db'}",
        knowledge_db_path=str(tmp_path / "knowledge.db"),
        use_secret_manager=False,
        enable_cloud_dlp=False,
        enable_cloud_trace=False,
        enable_model_armor=False,
    )


@pytest.fixture()
def knowledge_store(tmp_path: Path) -> IncidentKnowledgeStore:
    """Fresh SQLite-backed semantic knowledge store seeded with runbooks and postmortems."""
    store = IncidentKnowledgeStore(
        db_path=str(tmp_path / "knowledge.db"),
        pii_redactor=PiiRedactionService(),
        seed_defaults=True,
    )
    set_knowledge_store(store)
    yield store
    store.close()
