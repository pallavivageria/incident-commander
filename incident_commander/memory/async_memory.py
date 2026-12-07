"""Non-blocking asynchronous memory extraction and consolidation pipeline.

Expensive cross-session memory consolidation (extracting incident lessons,
scrubbing PII via Cloud DLP/regex, embedding into persistent vector storage,
and pushing to ADK's ``VertexAiMemoryBankService``) runs exclusively in
background ``asyncio.Task`` workers so user-facing incident triage responses
are never blocked.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from google.adk.agents.base_agent import BaseAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.plugins.base_plugin import BasePlugin
from google.genai import types

from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.observability.logging import get_logger
from incident_commander.observability.tracing import get_tracer
from incident_commander.security.pii_redactor import PiiRedactionService


class AsyncMemoryConsolidator:
    """Schedules background memory consolidation tasks with bounded concurrency."""

    def __init__(
        self,
        knowledge_store: IncidentKnowledgeStore,
        pii_redactor: PiiRedactionService | None = None,
        max_concurrent_jobs: int = 4,
    ) -> None:
        self._store = knowledge_store
        self._redactor = pii_redactor or PiiRedactionService()
        self._semaphore = asyncio.Semaphore(max_concurrent_jobs)
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._logger = get_logger("async_memory")
        self._tracer = get_tracer("incident_commander.async_memory")
        self.completed_jobs: int = 0

    @property
    def pending_task_count(self) -> int:
        """Number of background memory tasks currently scheduled or running."""
        return len(self._background_tasks)

    def schedule_consolidation(
        self,
        *,
        session_id: str,
        service_name: str,
        summary_text: str,
        adk_session_sync_coro: Any | None = None,
    ) -> asyncio.Task[str]:
        """Enqueue a non-blocking background consolidation job and return immediately.

        Args:
            session_id: Originating ADK session ID.
            service_name: Service referenced by this incident turn.
            summary_text: Raw session findings to scrub and persist as institutional memory.
            adk_session_sync_coro: Optional coroutine calling ``callback_context.add_session_to_memory()``.

        Returns:
            The scheduled ``asyncio.Task`` handle (also retained internally to prevent GC).
        """
        task = asyncio.create_task(
            self._consolidate_worker(
                session_id=session_id,
                service_name=service_name,
                summary_text=summary_text,
                adk_session_sync_coro=adk_session_sync_coro,
            ),
            name=f"consolidate-memory-{session_id}",
        )
        # Keep strong reference until done so Python GC never collects in-flight tasks
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        self._logger.info(
            "async_memory_scheduled",
            session_id=session_id,
            service_name=service_name,
            pending_tasks=len(self._background_tasks),
        )
        return task

    async def _consolidate_worker(
        self,
        *,
        session_id: str,
        service_name: str,
        summary_text: str,
        adk_session_sync_coro: Any | None = None,
    ) -> str:
        async with self._semaphore:
            with self._tracer.start_as_current_span(
                "memory.async_consolidate",
                attributes={
                    "adk.session.id": session_id,
                    "sre.service_name": service_name,
                },
            ) as span:
                redacted = self._redactor.redact_text(summary_text)
                doc_id = f"MEM-{uuid.uuid4().hex[:8].upper()}"

                # Offload blocking SQLite/embedding work to a thread so event loop stays responsive
                await asyncio.to_thread(
                    self._store.upsert_document,
                    doc_id=doc_id,
                    doc_type="consolidated_memory",
                    service_name=service_name,
                    title=f"Consolidated Incident Learning ({service_name}, session {session_id[:8]})",
                    summary=redacted.redacted_text,
                    safety_constraints=[
                        "Derived asynchronously from prior incident session; verify live telemetry before acting."
                    ],
                )

                if adk_session_sync_coro is not None:
                    try:
                        await adk_session_sync_coro
                    except Exception as exc:
                        self._logger.warning(
                            "adk_memory_bank_sync_skipped",
                            session_id=session_id,
                            reason=str(exc),
                        )

                self.completed_jobs += 1
                span.set_attribute("memory.doc_id", doc_id)
                span.set_attribute("memory.pii_redactions", redacted.redaction_count)
                self._logger.info(
                    "async_memory_consolidated",
                    doc_id=doc_id,
                    session_id=session_id,
                    service_name=service_name,
                    pii_redactions=redacted.redaction_count,
                )
                return doc_id

    async def drain(self, timeout_seconds: float = 10.0) -> None:
        """Wait gracefully for all in-flight background memory jobs during shutdown."""
        if not self._background_tasks:
            return
        tasks = list(self._background_tasks)
        await asyncio.wait(tasks, timeout=timeout_seconds)


class AsyncMemoryConsolidationPlugin(BasePlugin):
    """ADK plugin that triggers background memory consolidation after root-agent turns."""

    def __init__(
        self,
        consolidator: AsyncMemoryConsolidator,
        trigger_agent_name: str = "incident_commander_coordinator",
        name: str = "incident_commander_async_memory",
    ) -> None:
        super().__init__(name=name)
        self._consolidator = consolidator
        self._trigger_agent_name = trigger_agent_name

    async def after_agent_callback(
        self, *, agent: BaseAgent, callback_context: CallbackContext
    ) -> types.Content | None:
        """Fire-and-forget async memory consolidation after the coordinator finishes a turn."""
        if agent.name != self._trigger_agent_name:
            return None

        state = getattr(callback_context, "state", {}) or {}
        rca_plan = str(state.get("rca_plan", "")).strip()
        telemetry_brief = str(state.get("telemetry_brief", "")).strip()
        if not (rca_plan or telemetry_brief):
            return None

        session = getattr(callback_context, "session", None)
        session_id = getattr(session, "id", "unknown")
        service_name = str(state.get("active_service_name", "unknown-service"))
        combined_summary = f"RCA Plan: {rca_plan}\nTelemetry Snapshot: {telemetry_brief}".strip()

        sync_coro = None
        if hasattr(callback_context, "add_session_to_memory"):
            inv_ctx = getattr(callback_context, "_invocation_context", None)
            if inv_ctx is not None and getattr(inv_ctx, "memory_service", None) is not None:
                sync_coro = callback_context.add_session_to_memory()

        self._consolidator.schedule_consolidation(
            session_id=session_id,
            service_name=service_name,
            summary_text=combined_summary,
            adk_session_sync_coro=sync_coro,
        )
        return None
