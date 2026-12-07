"""Async production runner and offline/live interactive demo CLI for IncidentCommander."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from typing import Any

from google.adk.runners import Runner
from google.adk.tools.tool_confirmation import ToolConfirmation
from google.genai import types

from incident_commander.agent import IncidentCommanderBundle, build_incident_commander_bundle
from incident_commander.config.secrets import SecretManagerProvider
from incident_commander.config.settings import Settings, get_settings
from incident_commander.memory.knowledge_store import create_adk_memory_service
from incident_commander.memory.session_store import create_persistent_session_service
from incident_commander.observability.logging import get_logger
from incident_commander.observability.tracing import get_tracer
from incident_commander.tools.knowledge_tools import (
    record_incident_timeline_entry,
    search_incident_runbooks_and_postmortems,
)
from incident_commander.tools.remediation_tools import (
    execute_approved_service_rollback,
    validate_remediation_blast_radius,
)
from incident_commander.tools.telemetry_tools import (
    fetch_service_telemetry_and_error_logs,
    inspect_recent_service_deployments,
)

_logger = get_logger("runner")
_tracer = get_tracer("incident_commander.runner")


class IncidentCommanderRuntime:
    """Manages ADK Runner lifecycle, persistent sessions, HITL confirmation, and graceful drain."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.secret_provider = SecretManagerProvider(self.settings)
        self.credential_status = self.secret_provider.bootstrap_runtime_credentials()
        self.bundle: IncidentCommanderBundle = build_incident_commander_bundle(self.settings)
        self.session_service = create_persistent_session_service(
            self.settings, secret_provider=self.secret_provider
        )
        self.memory_service = create_adk_memory_service(self.settings)
        self.runner = Runner(
            app=self.bundle.app,
            session_service=self.session_service,
            memory_service=self.memory_service,
        )

    async def run_turn(
        self,
        *,
        user_id: str,
        session_id: str,
        prompt_text: str,
    ) -> list[dict[str, Any]]:
        """Execute one live user turn under a root OpenTelemetry span."""
        with _tracer.start_as_current_span(
            "incident_commander.request",
            attributes={
                "adk.user.id": user_id,
                "adk.session.id": session_id,
            },
        ):
            existing = await self.session_service.get_session(
                app_name=self.settings.app_name,
                user_id=user_id,
                session_id=session_id,
            )
            if existing is None:
                await self.session_service.create_session(
                    app_name=self.settings.app_name,
                    user_id=user_id,
                    session_id=session_id,
                )

            message = types.Content(role="user", parts=[types.Part(text=prompt_text)])
            collected: list[dict[str, Any]] = []
            async for event in self.runner.run_async(
                user_id=user_id,
                session_id=session_id,
                new_message=message,
            ):
                text_parts = [
                    p.text
                    for p in (event.content.parts if event.content and event.content.parts else [])
                    if getattr(p, "text", None)
                ]
                confirmations = (
                    event.actions.requested_tool_confirmations
                    if event.actions and event.actions.requested_tool_confirmations
                    else {}
                )
                collected.append(
                    {
                        "author": event.author,
                        "text": "\n".join(text_parts),
                        "pending_confirmations": {
                            k: v.model_dump() for k, v in confirmations.items()
                        },
                    }
                )
            return collected

    async def shutdown(self) -> None:
        """Drain background async memory tasks and close persistent connections cleanly."""
        await self.bundle.memory_consolidator.drain()
        self.bundle.knowledge_store.close()


class _DemoToolContext:
    """Lightweight stand-in mimicking ADK ToolContext for offline zero-key demos."""

    def __init__(self, confirmation: ToolConfirmation | None = None) -> None:
        self.function_call_id = f"fc-{uuid.uuid4().hex[:8]}"
        self.tool_confirmation = confirmation
        self.state: dict[str, Any] = {}
        self.requested_confirmations: list[dict[str, Any]] = []

    def request_confirmation(self, *, hint: str | None = None, payload: Any | None = None) -> None:
        self.requested_confirmations.append({"hint": hint, "payload": payload})


async def run_offline_demo() -> dict[str, Any]:
    """Run an end-to-end zero-API-key demonstration exercising all 5 AgentOps pillars."""
    settings = get_settings()
    bundle = build_incident_commander_bundle(settings)

    with _tracer.start_as_current_span("incident_commander.offline_demo"):
        _logger.info(
            "demo_started",
            incident_id="INC-4821",
            model_routing=bundle.router.routing_table(),
        )

        # 1. Parallel triage tools (Flash tier) + PII scrubbing
        telemetry = fetch_service_telemetry_and_error_logs("checkout-api", lookback_minutes=30)
        deployments = inspect_recent_service_deployments("checkout-api", lookback_hours=24)
        knowledge = search_incident_runbooks_and_postmortems(
            query="HTTP 503 DB_POOL_EXHAUSTED connection pool overflow",
            service_name="checkout-api",
        )

        # 2. Guided error recovery demo on invalid service name
        guided_error = fetch_service_telemetry_and_error_logs("checkout-unknown-svc")

        # 3. Blast-radius validation + timeline persistence (Pro tier)
        blast_radius = validate_remediation_blast_radius(
            service_name="checkout-api",
            proposed_action="rollback",
            target_revision_id=deployments["last_known_good_revision_id"],
        )
        timeline = record_incident_timeline_entry(
            incident_id="INC-4821",
            service_name="checkout-api",
            event_type="root_cause_identified",
            severity="SEV-1",
            summary=(
                "Correlated 18.4% 503 DB pool exhaustion to checkout-v2.14.0-rc3; "
                "notified on-call sre-lead@example.com."
            ),
        )

        # 4. HITL ToolConfirmation pause -> human approval -> execution
        pause_ctx = _DemoToolContext(confirmation=None)
        paused_result = execute_approved_service_rollback(
            incident_id="INC-4821",
            service_name="checkout-api",
            target_revision_id=deployments["last_known_good_revision_id"],
            justification="Restore healthy revision checkout-v2.13.8 per RB-CHECKOUT-001.",
            runbook_id="RB-CHECKOUT-001",
            tool_context=pause_ctx,  # type: ignore[arg-type]
        )

        approved_ctx = _DemoToolContext(confirmation=ToolConfirmation(confirmed=True))
        executed_result = execute_approved_service_rollback(
            incident_id="INC-4821",
            service_name="checkout-api",
            target_revision_id=deployments["last_known_good_revision_id"],
            justification="Restore healthy revision checkout-v2.13.8 per RB-CHECKOUT-001.",
            runbook_id="RB-CHECKOUT-001",
            tool_context=approved_ctx,  # type: ignore[arg-type]
        )

        # 5. Non-blocking async memory consolidation
        bundle.memory_consolidator.schedule_consolidation(
            session_id="demo-session-inc-4821",
            service_name="checkout-api",
            summary_text=(
                "INC-4821 resolved via rollback to checkout-v2.13.8; "
                "contact alex.rivera@example.com scrubbed before memory storage."
            ),
        )
        await bundle.memory_consolidator.drain()

        summary = {
            "telemetry_error_rate_percent": telemetry["error_rate_percent"],
            "pii_redactions_in_logs": telemetry["pii_redaction_count"],
            "active_revision": deployments["active_revision_id"],
            "rollback_target": deployments["last_known_good_revision_id"],
            "matched_runbook_id": knowledge["results"][0]["doc_id"],
            "guided_error_code": guided_error["error_code"],
            "blast_radius_policy_compliant": blast_radius["policy_compliant"],
            "timeline_redacted_summary": timeline["redacted_summary"],
            "hitl_phase_1_status": paused_result["status"],
            "hitl_phase_2_status": executed_result["status"],
            "async_memory_jobs_completed": bundle.memory_consolidator.completed_jobs,
        }
        _logger.info("demo_completed", **summary)
        bundle.knowledge_store.close()
        return summary


def main() -> None:
    """CLI entrypoint supporting ``--demo`` (offline) and ``--prompt`` (live ADK)."""
    parser = argparse.ArgumentParser(description="IncidentCommander SRE Multi-Agent CLI")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a deterministic offline demonstration of all AgentOps capabilities.",
    )
    parser.add_argument(
        "--prompt",
        type=str,
        default=None,
        help="Send a single live incident prompt through the ADK Runner (requires Gemini/Vertex creds).",
    )
    parser.add_argument("--user-id", type=str, default="oncall-sre")
    parser.add_argument("--session-id", type=str, default="session-inc-4821")
    args = parser.parse_args()

    if args.demo or not args.prompt:
        result = asyncio.run(run_offline_demo())
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
        return

    async def _run_live() -> None:
        runtime = IncidentCommanderRuntime()
        try:
            events = await runtime.run_turn(
                user_id=args.user_id,
                session_id=args.session_id,
                prompt_text=args.prompt,
            )
            sys.stdout.write(json.dumps(events, indent=2) + "\n")
        finally:
            await runtime.shutdown()

    asyncio.run(_run_live())


if __name__ == "__main__":
    main()
