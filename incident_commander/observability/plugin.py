"""ADK Observability Plugin capturing Intent vs. Outcome and OpenTelemetry spans."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from google.adk.agents.base_agent import BaseAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from incident_commander.observability.logging import get_logger
from incident_commander.observability.tracing import get_tracer
from incident_commander.schemas.models import ToolErrorResponse
from incident_commander.security.pii_redactor import PiiRedactionService


@dataclass
class _ActiveExecution:
    """Tracks an in-flight agent or tool execution to correlate Intent with Outcome."""

    action_id: str
    started_monotonic: float
    span: trace.Span
    span_token: Any
    intent_summary: dict[str, Any]


@dataclass
class AuditRecord:
    """Structured Intent or Outcome audit entry retained for inspection and testing."""

    record_type: str  # "agent_intent" | "agent_outcome" | "tool_intent" | "tool_outcome"
    action_id: str
    target_name: str
    status: str
    payload: dict[str, Any] = field(default_factory=dict)


class AgentObservabilityPlugin(BasePlugin):
    """Global ADK plugin capturing structured Intent vs. Outcome telemetry & OTel spans.

    For every agent turn and every tool invocation, this plugin:
    1. Opens a nested OpenTelemetry span linked to the active trace context.
    2. Emits a PII-scrubbed ``*_intent`` structured JSON log BEFORE execution.
    3. Emits a correlated ``*_outcome`` structured JSON log AFTER execution (or error),
       recording latency, actual status, token usage, and outcome summary under the
       same ``action_id`` and ``trace_id``.
    """

    def __init__(
        self,
        pii_redactor: PiiRedactionService | None = None,
        name: str = "incident_commander_observability",
    ) -> None:
        super().__init__(name=name)
        self._redactor = pii_redactor or PiiRedactionService()
        self._logger = get_logger("observability_plugin")
        self._tracer = get_tracer("incident_commander.plugin")
        self._active_agents: dict[str, _ActiveExecution] = {}
        self._active_tools: dict[str, _ActiveExecution] = {}
        self.audit_records: list[AuditRecord] = []

    def _agent_key(self, agent: BaseAgent, callback_context: CallbackContext) -> str:
        session = getattr(callback_context, "session", None)
        session_id = getattr(session, "id", "unknown")
        return f"{session_id}:{agent.name}"

    def _tool_key(self, tool: BaseTool, tool_context: ToolContext) -> str:
        call_id = getattr(tool_context, "function_call_id", None) or "no_call_id"
        return f"{tool.name}:{call_id}"

    async def before_agent_callback(
        self, *, agent: BaseAgent, callback_context: CallbackContext
    ) -> types.Content | None:
        """Record agent execution intent and start an OpenTelemetry agent span."""
        action_id = f"agt-{uuid.uuid4().hex[:12]}"
        session = getattr(callback_context, "session", None)
        session_id = getattr(session, "id", "unknown")
        invocation_id = getattr(callback_context, "invocation_id", "unknown")

        span = self._tracer.start_span(
            f"agent.{agent.name}",
            attributes={
                "adk.agent.name": agent.name,
                "adk.session.id": session_id,
                "adk.invocation.id": invocation_id,
                "agentops.action_id": action_id,
                "agentops.phase": "intent",
            },
        )
        token = trace.context_api.attach(trace.set_span_in_context(span))
        intent_payload = {
            "action_id": action_id,
            "agent_name": agent.name,
            "session_id": session_id,
            "invocation_id": invocation_id,
            "intended_objective": getattr(agent, "description", "") or f"Run {agent.name}",
        }
        self._active_agents[self._agent_key(agent, callback_context)] = _ActiveExecution(
            action_id=action_id,
            started_monotonic=time.monotonic(),
            span=span,
            span_token=token,
            intent_summary=intent_payload,
        )
        self.audit_records.append(
            AuditRecord(
                record_type="agent_intent",
                action_id=action_id,
                target_name=agent.name,
                status="planned",
                payload=intent_payload,
            )
        )
        self._logger.info("agent_intent", **intent_payload)
        return None

    async def after_agent_callback(
        self, *, agent: BaseAgent, callback_context: CallbackContext
    ) -> types.Content | None:
        """Record actual agent outcome correlated by ``action_id`` and close OTel span."""
        active = self._active_agents.pop(self._agent_key(agent, callback_context), None)
        action_id = active.action_id if active else f"agt-{uuid.uuid4().hex[:12]}"
        latency_ms = round((time.monotonic() - active.started_monotonic) * 1000, 2) if active else 0.0
        state_keys = list(getattr(callback_context, "state", {}).keys())

        outcome_payload = {
            "action_id": action_id,
            "agent_name": agent.name,
            "status": "completed",
            "latency_ms": latency_ms,
            "session_state_keys": state_keys,
        }
        self.audit_records.append(
            AuditRecord(
                record_type="agent_outcome",
                action_id=action_id,
                target_name=agent.name,
                status="completed",
                payload=outcome_payload,
            )
        )
        self._logger.info("agent_outcome", **outcome_payload)
        if active:
            active.span.set_attribute("agentops.latency_ms", latency_ms)
            active.span.set_status(Status(StatusCode.OK))
            active.span.end()
            trace.context_api.detach(active.span_token)
        return None

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> LlmResponse | None:
        """Log model routing intent before calling Gemini."""
        model_name = getattr(llm_request, "model", "unknown")
        self._logger.info(
            "model_invocation_intent",
            agent_name=getattr(callback_context, "agent_name", "unknown"),
            model=model_name,
            contents_count=len(getattr(llm_request, "contents", []) or []),
        )
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> LlmResponse | None:
        """Log token usage and model response outcome after Gemini responds."""
        usage = getattr(llm_response, "usage_metadata", None)
        prompt_tokens = getattr(usage, "prompt_token_count", None) if usage else None
        output_tokens = getattr(usage, "candidates_token_count", None) if usage else None
        self._logger.info(
            "model_invocation_outcome",
            agent_name=getattr(callback_context, "agent_name", "unknown"),
            prompt_tokens=prompt_tokens,
            output_tokens=output_tokens,
            has_error=bool(getattr(llm_response, "error_code", None)),
        )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Capture explicit tool Intent (with redacted arguments) and open OTel span."""
        action_id = f"tol-{uuid.uuid4().hex[:12]}"
        scrubbed_args, redactions = self._redactor.redact_payload(tool_args)
        session = getattr(tool_context, "session", None)
        session_id = getattr(session, "id", "unknown")

        span = self._tracer.start_span(
            f"tool.{tool.name}",
            attributes={
                "adk.tool.name": tool.name,
                "adk.session.id": session_id,
                "agentops.action_id": action_id,
                "agentops.pii_redactions": redactions,
            },
        )
        token = trace.context_api.attach(trace.set_span_in_context(span))
        intent_payload = {
            "action_id": action_id,
            "tool_name": tool.name,
            "session_id": session_id,
            "intended_args": scrubbed_args,
            "pii_redaction_count": redactions,
        }
        self._active_tools[self._tool_key(tool, tool_context)] = _ActiveExecution(
            action_id=action_id,
            started_monotonic=time.monotonic(),
            span=span,
            span_token=token,
            intent_summary=intent_payload,
        )
        self.audit_records.append(
            AuditRecord(
                record_type="tool_intent",
                action_id=action_id,
                target_name=tool.name,
                status="planned",
                payload=intent_payload,
            )
        )
        self._logger.info("tool_intent", **intent_payload)
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Capture actual tool Outcome paired with Intent via ``action_id``."""
        active = self._active_tools.pop(self._tool_key(tool, tool_context), None)
        action_id = active.action_id if active else f"tol-{uuid.uuid4().hex[:12]}"
        latency_ms = round((time.monotonic() - active.started_monotonic) * 1000, 2) if active else 0.0

        scrubbed_result, redactions = self._redactor.redact_payload(result)
        actual_status = (
            str(scrubbed_result.get("status", "ok"))
            if isinstance(scrubbed_result, dict)
            else "ok"
        )
        error_code = (
            scrubbed_result.get("error_code") if isinstance(scrubbed_result, dict) else None
        )

        outcome_payload = {
            "action_id": action_id,
            "tool_name": tool.name,
            "status": actual_status,
            "error_code": error_code,
            "latency_ms": latency_ms,
            "pii_redaction_count": redactions,
        }
        self.audit_records.append(
            AuditRecord(
                record_type="tool_outcome",
                action_id=action_id,
                target_name=tool.name,
                status=actual_status,
                payload=outcome_payload,
            )
        )
        self._logger.info("tool_outcome", **outcome_payload)

        if active:
            active.span.set_attribute("agentops.outcome.status", actual_status)
            active.span.set_attribute("agentops.latency_ms", latency_ms)
            if actual_status == "error":
                active.span.set_status(Status(StatusCode.ERROR, str(error_code or "tool_error")))
            else:
                active.span.set_status(Status(StatusCode.OK))
            active.span.end()
            trace.context_api.detach(active.span_token)
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        error: Exception,
    ) -> dict[str, Any] | None:
        """Convert unexpected tool exceptions into guided recovery errors & record OTel failure."""
        active = self._active_tools.pop(self._tool_key(tool, tool_context), None)
        action_id = active.action_id if active else f"tol-{uuid.uuid4().hex[:12]}"
        latency_ms = round((time.monotonic() - active.started_monotonic) * 1000, 2) if active else 0.0

        outcome_payload = {
            "action_id": action_id,
            "tool_name": tool.name,
            "status": "unhandled_exception",
            "error_type": type(error).__name__,
            "error_message": str(error),
            "latency_ms": latency_ms,
        }
        self.audit_records.append(
            AuditRecord(
                record_type="tool_outcome",
                action_id=action_id,
                target_name=tool.name,
                status="unhandled_exception",
                payload=outcome_payload,
            )
        )
        self._logger.error("tool_outcome", **outcome_payload)

        if active:
            active.span.record_exception(error)
            active.span.set_status(Status(StatusCode.ERROR, str(error)))
            active.span.end()
            trace.context_api.detach(active.span_token)

        return ToolErrorResponse(
            error_code="UNEXPECTED_TOOL_EXCEPTION",
            message=f"Tool '{tool.name}' encountered an unexpected runtime error: {type(error).__name__}.",
            retryable=True,
            recovery_instructions=(
                "Verify all parameter formats against the tool schema, or inform the on-call "
                "engineer that the diagnostic backend is temporarily degraded and ask how to proceed."
            ),
        ).model_dump()
