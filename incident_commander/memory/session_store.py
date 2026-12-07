"""Persistent ADK session service factory (Cloud SQL PostgreSQL / SQLite / Vertex AI).

Guarantees conversational history and session state persist durably across turns
and process restarts using ADK's ``DatabaseSessionService`` (backed by Cloud SQL
in production or local SQLite in hybrid dev/test mode) or ``VertexAiSessionService``.
"""

from __future__ import annotations

from pathlib import Path

from google.adk.sessions.base_session_service import BaseSessionService
from google.adk.sessions.database_session_service import DatabaseSessionService

from incident_commander.config.secrets import SecretManagerProvider
from incident_commander.config.settings import Settings
from incident_commander.observability.logging import get_logger

_logger = get_logger("session_store")


def _ensure_sqlite_parent_dir(db_url: str) -> None:
    """Create parent directory if ``db_url`` points to a local SQLite file."""
    for prefix in ("sqlite+aiosqlite:///", "sqlite:///"):
        if db_url.startswith(prefix):
            raw_path = db_url[len(prefix) :]
            if raw_path and raw_path != ":memory:":
                Path(raw_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            return


def create_persistent_session_service(
    settings: Settings,
    secret_provider: SecretManagerProvider | None = None,
) -> BaseSessionService:
    """Construct a persistent ADK session service appropriate for the environment.

    Priority order:
    1. Managed ``VertexAiSessionService`` when running in ``gcp`` mode with
       ``VERTEX_AGENT_ENGINE_ID`` and ``GCP_PROJECT_ID`` configured.
    2. ``DatabaseSessionService`` backed by Cloud SQL PostgreSQL (URL fetched from
       Google Cloud Secret Manager when ``USE_SECRET_MANAGER=true``) or local
       SQLite (``sqlite+aiosqlite:///...``) for durable local persistence.
    """
    if (
        settings.incident_commander_env == "gcp"
        and settings.gcp_project_id
        and settings.vertex_agent_engine_id
    ):
        from google.adk.sessions.vertex_ai_session_service import VertexAiSessionService

        _logger.info(
            "session_service_initialized",
            backend="vertex_ai_session_service",
            location=settings.gcp_location,
        )
        return VertexAiSessionService(
            project=settings.gcp_project_id,
            location=settings.gcp_location,
            agent_engine_id=settings.vertex_agent_engine_id,
        )

    provider = secret_provider or SecretManagerProvider(settings)
    db_url = (
        provider.get_secret(
            secret_id=settings.database_url_secret_id,
            env_var_fallback="SESSION_DB_URL",
            required=False,
        )
        or settings.session_db_url
    )
    _ensure_sqlite_parent_dir(db_url)
    backend = "cloud_sql_postgres" if db_url.startswith("postgresql") else "sqlite_persistent"
    _logger.info("session_service_initialized", backend=backend)
    return DatabaseSessionService(db_url=db_url)
