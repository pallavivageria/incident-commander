"""Persistent semantic knowledge store, incident timeline DB, and ADK memory service factory.

Supports:
- Local hybrid persistence via SQLite + deterministic cosine-similarity vector indexing
  for runbooks, historical postmortems, consolidated incident memories, and audit timelines.
- Managed Vertex AI Memory Bank (``VertexAiMemoryBankService``) when running in GCP mode
  with ``VERTEX_AGENT_ENGINE_ID`` configured.
- Mandatory PII redaction before writing any memory or timeline record.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from google.adk.memory.base_memory_service import BaseMemoryService
from google.adk.memory.in_memory_memory_service import InMemoryMemoryService

from incident_commander.config.settings import Settings
from incident_commander.data.seed_data import SEED_KNOWLEDGE_DOCUMENTS
from incident_commander.observability.logging import get_logger
from incident_commander.security.pii_redactor import PiiRedactionService

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,}")
_logger = get_logger("knowledge_store")


def _embed_text(text: str) -> dict[str, float]:
    """Build a normalized sparse TF vector for deterministic offline semantic retrieval."""
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return {}
    counts = Counter(tokens)
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {tok: cnt / norm for tok, cnt in counts.items()}


def _cosine_similarity(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a).intersection(vec_b)
    return sum(vec_a[k] * vec_b[k] for k in common)


class IncidentKnowledgeStore:
    """SQLite-backed persistent semantic store for runbooks, postmortems, and memories."""

    def __init__(
        self,
        db_path: str = "./data/runtime/knowledge.db",
        pii_redactor: PiiRedactionService | None = None,
        seed_defaults: bool = True,
    ) -> None:
        self._db_path = db_path
        self._redactor = pii_redactor or PiiRedactionService()
        if db_path != ":memory:":
            Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        if seed_defaults:
            self._seed_initial_documents()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS knowledge_documents (
                    doc_id TEXT PRIMARY KEY,
                    doc_type TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    safety_constraints_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_timeline (
                    entry_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )

    def _seed_initial_documents(self) -> None:
        for doc in SEED_KNOWLEDGE_DOCUMENTS:
            self.upsert_document(
                doc_id=doc["doc_id"],
                doc_type=doc["doc_type"],
                service_name=doc["service_name"],
                title=doc["title"],
                summary=doc["summary"],
                safety_constraints=doc.get("safety_constraints", []),
            )

    def upsert_document(
        self,
        *,
        doc_id: str,
        doc_type: str,
        service_name: str,
        title: str,
        summary: str,
        safety_constraints: list[str] | None = None,
    ) -> str:
        """Persist a PII-scrubbed document and its semantic vector into SQLite."""
        clean_title = self._redactor.redact_text(title).redacted_text
        clean_summary = self._redactor.redact_text(summary).redacted_text
        clean_constraints = [
            self._redactor.redact_text(c).redacted_text for c in (safety_constraints or [])
        ]
        embedding = _embed_text(f"{service_name} {clean_title} {clean_summary}")
        now = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO knowledge_documents (
                    doc_id, doc_type, service_name, title, summary,
                    safety_constraints_json, embedding_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    title = excluded.title,
                    summary = excluded.summary,
                    safety_constraints_json = excluded.safety_constraints_json,
                    embedding_json = excluded.embedding_json
                """,
                (
                    doc_id,
                    doc_type,
                    service_name,
                    clean_title,
                    clean_summary,
                    json.dumps(clean_constraints),
                    json.dumps(embedding),
                    now,
                ),
            )
        return doc_id

    def semantic_search(
        self,
        *,
        query: str,
        service_name: str | None = None,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        """Retrieve ranked runbooks, postmortems, and consolidated memories."""
        query_vec = _embed_text(f"{service_name or ''} {query}")
        rows = self._conn.execute("SELECT * FROM knowledge_documents").fetchall()

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            doc_vec = json.loads(row["embedding_json"])
            sim = _cosine_similarity(query_vec, doc_vec)
            # Boost exact service match while still allowing cross-service learnings
            if service_name and row["service_name"] == service_name:
                sim = min(1.0, sim + 0.25)
            scored.append(
                (
                    round(sim, 4),
                    {
                        "doc_id": row["doc_id"],
                        "doc_type": row["doc_type"],
                        "service_name": row["service_name"],
                        "title": row["title"],
                        "relevance_score": round(sim, 4),
                        "summary": row["summary"],
                        "safety_constraints": json.loads(row["safety_constraints_json"]),
                    },
                )
            )

        scored.sort(key=lambda item: item[0], reverse=True)
        return [doc for score, doc in scored[:top_k] if score > 0.0]

    def record_timeline_entry(
        self,
        *,
        incident_id: str,
        service_name: str,
        event_type: str,
        severity: str,
        summary: str,
    ) -> dict[str, str]:
        """Persist a PII-redacted incident timeline milestone durably in SQLite."""
        entry_id = f"tl-{uuid.uuid4().hex[:10]}"
        clean_summary = self._redactor.redact_text(summary).redacted_text
        recorded_at = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO incident_timeline (
                    entry_id, incident_id, service_name, event_type,
                    severity, summary, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    incident_id,
                    service_name,
                    event_type,
                    severity,
                    clean_summary,
                    recorded_at,
                ),
            )
        return {
            "entry_id": entry_id,
            "incident_id": incident_id,
            "recorded_at": recorded_at,
            "redacted_summary": clean_summary,
        }

    def list_timeline_entries(self, incident_id: str) -> list[dict[str, Any]]:
        """Return all timeline milestones recorded for an incident."""
        rows = self._conn.execute(
            "SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY recorded_at ASC",
            (incident_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def count_documents(self, doc_type: str | None = None) -> int:
        if doc_type:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_documents WHERE doc_type = ?",
                (doc_type,),
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_documents"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def close(self) -> None:
        self._conn.close()


def create_adk_memory_service(settings: Settings) -> BaseMemoryService:
    """Create the ADK cross-session memory service (Vertex AI Memory Bank or local)."""
    if (
        settings.incident_commander_env == "gcp"
        and settings.gcp_project_id
        and settings.vertex_agent_engine_id
    ):
        from google.adk.memory.vertex_ai_memory_bank_service import (
            VertexAiMemoryBankService,
        )

        _logger.info(
            "memory_service_initialized",
            backend="vertex_ai_memory_bank",
            location=settings.gcp_location,
        )
        return VertexAiMemoryBankService(
            project=settings.gcp_project_id,
            location=settings.gcp_location,
            agent_engine_id=settings.vertex_agent_engine_id,
        )

    _logger.info("memory_service_initialized", backend="in_memory_plus_sqlite_vector")
    return InMemoryMemoryService()
