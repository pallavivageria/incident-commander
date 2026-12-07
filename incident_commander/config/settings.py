"""Application settings with strict Pydantic validation and hybrid GCP/local defaults."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for IncidentCommander.

    All sensitive credentials (API keys, database passwords, webhook secrets) are
    never hardcoded here; in production they are fetched dynamically through
    ``SecretManagerProvider`` backed by Google Cloud Secret Manager.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(
        default="incident_commander",
        description="ADK application name used for session and memory scoping.",
    )
    incident_commander_env: Literal["local", "gcp"] = Field(
        default="local",
        description="Execution mode: 'local' uses SQLite/in-process fallbacks; 'gcp' uses managed GCP services.",
    )

    # Google Cloud settings
    gcp_project_id: str | None = Field(
        default=None,
        description="Google Cloud project ID for Secret Manager, Cloud DLP, Cloud Trace, and Vertex AI.",
    )
    gcp_location: str = Field(
        default="us-central1",
        description="Google Cloud region for Vertex AI models and Agent Engine.",
    )
    vertex_agent_engine_id: str | None = Field(
        default=None,
        description="Vertex AI Agent Engine resource ID backing VertexAiMemoryBankService.",
    )

    # Secret Manager configuration
    use_secret_manager: bool = Field(
        default=False,
        description="When True, resolve runtime credentials from Google Cloud Secret Manager.",
    )
    gemini_api_key_secret_id: str = Field(
        default="incident-commander-gemini-api-key",
        description="Secret Manager ID storing the Gemini API key.",
    )
    database_url_secret_id: str = Field(
        default="incident-commander-database-url",
        description="Secret Manager ID storing the Cloud SQL PostgreSQL connection URI.",
    )

    # Strategic model routing defaults
    fast_model_name: str = Field(
        default="gemini-2.5-flash",
        description="Low-latency, cost-efficient model for triage, tool calls, extraction, and compaction.",
    )
    reasoning_model_name: str = Field(
        default="gemini-2.5-pro",
        description="High-reasoning model for root-cause synthesis, orchestration, and safety critique.",
    )

    # Persistent session & knowledge storage
    session_db_url: str = Field(
        default="sqlite+aiosqlite:///./data/runtime/sessions.db",
        description="SQLAlchemy async connection URI for ADK DatabaseSessionService.",
    )
    knowledge_db_path: str = Field(
        default="./data/runtime/knowledge.db",
        description="Local persistent SQLite path for vector-indexed runbooks and postmortem memory.",
    )

    # Context management & history compaction
    compaction_interval: int = Field(
        default=4,
        ge=1,
        description="Number of user-initiated turns between sliding-window compaction summaries.",
    )
    compaction_overlap_size: int = Field(
        default=1,
        ge=0,
        description="Number of overlapping turns retained across consecutive compaction windows.",
    )
    compaction_token_threshold: int = Field(
        default=12000,
        ge=1024,
        description="Prompt token threshold that triggers post-invocation event compaction.",
    )
    compaction_event_retention_size: int = Field(
        default=4,
        ge=1,
        description="Number of most-recent raw events preserved uncompacted after token compaction.",
    )
    enable_context_caching: bool = Field(
        default=True,
        description="Enable ADK ContextCacheConfig to cache static system prompts and runbook context.",
    )

    # Security & Guardrails
    enable_cloud_dlp: bool = Field(
        default=False,
        description="Use Google Cloud DLP (Sensitive Data Protection) API for PII scrubbing.",
    )
    enable_model_armor: bool = Field(
        default=False,
        description="Call Google Cloud Model Armor API inside before_model_callback.",
    )
    model_armor_template_id: str | None = Field(
        default=None,
        description="Model Armor template resource name when ENABLE_MODEL_ARMOR=true.",
    )

    # Observability & Tracing
    log_level: str = Field(
        default="INFO",
        description="Structured JSON log level (DEBUG, INFO, WARNING, ERROR).",
    )
    enable_cloud_trace: bool = Field(
        default=False,
        description="Export OpenTelemetry spans to Google Cloud Trace.",
    )
    otel_console_export: bool = Field(
        default=False,
        description="Also emit OpenTelemetry spans to stdout for local debugging.",
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached singleton ``Settings`` instance."""
    return Settings()
