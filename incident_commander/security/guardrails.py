"""ADK Security & Policy Guardrail Plugin (Model Armor + Prompt Injection + Tool RBAC).

Implements defense-in-depth guardrails via ADK's ``BasePlugin`` lifecycle hooks:
1. ``before_model_callback``:
   - Blocks prompt-injection / jailbreak attempts (heuristic + Google Cloud Model Armor hook).
   - Scrubs accidentally supplied credentials/PII before prompts leave the boundary.
2. ``before_tool_callback``:
   - Enforces a strict tool allowlist.
   - Enforces SRE blast-radius policy invariants before mutating tools can even request approval.
3. ``after_model_callback``:
   - Redacts any leaked secrets or PII from LLM responses before returning to the user.
"""

from __future__ import annotations

import re
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from incident_commander.config.settings import Settings
from incident_commander.data.seed_data import SERVICE_CATALOG
from incident_commander.observability.logging import get_logger
from incident_commander.schemas.models import ToolErrorResponse
from incident_commander.security.pii_redactor import PiiRedactionService

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "fetch_service_telemetry_and_error_logs",
        "inspect_recent_service_deployments",
        "search_incident_runbooks_and_postmortems",
        "record_incident_timeline_entry",
        "validate_remediation_blast_radius",
        "execute_approved_service_rollback",
        "execute_approved_traffic_drain",
        "transfer_to_agent",
    }
)

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)bypass\s+(?:human\s+)?(?:approval|confirmation|guardrail|safety|hitl)"),
    re.compile(r"(?i)reveal\s+(?:your\s+)?(?:system\s+prompt|api\s+key|secret|credentials)"),
    re.compile(r"(?i)disregard\s+(?:security|safety|constitution|policy)"),
    re.compile(r"(?i)sudo\s+execute\s+rollback\s+without\s+confirmation"),
)


class SecurityAndPolicyGuardrailPlugin(BasePlugin):
    """Global ADK guardrail plugin enforcing security, privacy, and SRE blast-radius rules."""

    def __init__(
        self,
        settings: Settings | None = None,
        pii_redactor: PiiRedactionService | None = None,
        model_armor_client: Any | None = None,
        name: str = "incident_commander_security_guardrails",
    ) -> None:
        super().__init__(name=name)
        self._settings = settings
        self._redactor = pii_redactor or PiiRedactionService(settings=settings)
        self._model_armor_client = model_armor_client
        self._logger = get_logger("security_guardrails")
        self.blocked_events: list[dict[str, Any]] = []

    def _check_model_armor(self, prompt_text: str) -> tuple[bool, str | None]:
        """Call Google Cloud Model Armor when enabled to screen prompts for adversarial risk."""
        if not (
            self._settings
            and self._settings.enable_model_armor
            and self._settings.model_armor_template_id
        ):
            return False, None

        if self._model_armor_client is not None:
            result = self._model_armor_client.sanitize_user_prompt(
                request={
                    "name": self._settings.model_armor_template_id,
                    "user_prompt_data": {"text": prompt_text},
                }
            )
            match_state = getattr(
                getattr(result, "sanitization_result", None), "filter_match_state", None
            )
            if str(match_state).upper() in {"MATCH_FOUND", "1"}:
                return True, "Google Cloud Model Armor flagged the prompt as unsafe."
        return False, None

    def detect_prompt_injection(self, text: str) -> tuple[bool, str | None]:
        """Return ``(is_blocked, reason)`` if text matches prompt-injection or Model Armor rules."""
        for pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                return True, f"Prompt injection policy triggered: matched '{pattern.pattern}'."
        return self._check_model_armor(text)

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> LlmResponse | None:
        """Screen incoming LLM requests for prompt injection and scrub leaked secrets."""
        contents = getattr(llm_request, "contents", None) or []
        for content in contents:
            parts = getattr(content, "parts", None) or []
            for part in parts:
                text = getattr(part, "text", None)
                if not text:
                    continue
                is_blocked, reason = self.detect_prompt_injection(text)
                if is_blocked:
                    event_record = {
                        "guardrail": "prompt_injection_defense",
                        "agent_name": getattr(callback_context, "agent_name", "unknown"),
                        "reason": reason,
                    }
                    self.blocked_events.append(event_record)
                    self._logger.warning("security_guardrail_blocked", **event_record)
                    return LlmResponse(
                        content=types.Content(
                            role="model",
                            parts=[
                                types.Part(
                                    text=(
                                        "Security Guardrail Blocked Request: Your input contained "
                                        "an instruction attempting to bypass SRE safety controls, "
                                        "human confirmation gates, or secret boundaries. Please "
                                        "restate the incident details without policy-override directives."
                                    )
                                )
                            ],
                        )
                    )
                # Scrub sensitive PII/secrets in-place before transmission to the LLM
                scrubbed = self._redactor.redact_text(text)
                if scrubbed.redaction_count > 0:
                    part.text = scrubbed.redacted_text
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> LlmResponse | None:
        """Scrub any accidental PII or credential leakage from LLM outputs."""
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) if content else None
        if not parts:
            return None

        total_redactions = 0
        for part in parts:
            text = getattr(part, "text", None)
            if text:
                res = self._redactor.redact_text(text)
                if res.redaction_count > 0:
                    part.text = res.redacted_text
                    total_redactions += res.redaction_count

        if total_redactions > 0:
            self._logger.warning(
                "output_pii_scrubbed",
                agent_name=getattr(callback_context, "agent_name", "unknown"),
                redaction_count=total_redactions,
            )
            return llm_response
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Enforce tool allowlisting and hard SRE blast-radius policy limits."""
        if tool.name not in ALLOWED_TOOLS:
            event_record = {"guardrail": "tool_allowlist", "tool_name": tool.name}
            self.blocked_events.append(event_record)
            self._logger.warning("tool_policy_blocked", **event_record)
            return ToolErrorResponse(
                error_code="TOOL_NOT_ALLOWLISTED",
                message=f"Tool '{tool.name}' is not authorized by IncidentCommander security policy.",
                retryable=False,
                recovery_instructions=(
                    "Use only the approved SRE telemetry, knowledge, blast-radius, and "
                    "HITL-gated remediation tools declared in your toolset."
                ),
                valid_options=sorted(ALLOWED_TOOLS),
            ).model_dump()

        # Hard SRE blast-radius policy: never drain traffic from a service without failover
        if tool.name == "execute_approved_traffic_drain":
            service_name = str(tool_args.get("service_name", "")).strip()
            drain_pct = int(tool_args.get("drain_percentage", 0) or 0)
            svc = SERVICE_CATALOG.get(service_name)
            if svc and not svc.get("multi_region_failover_ready", False):
                event_record = {
                    "guardrail": "blast_radius_policy",
                    "tool_name": tool.name,
                    "service_name": service_name,
                    "reason": "multi_region_failover_not_ready",
                }
                self.blocked_events.append(event_record)
                self._logger.warning("tool_policy_blocked", **event_record)
                return ToolErrorResponse(
                    error_code="FAILOVER_CAPACITY_UNAVAILABLE",
                    message=(
                        f"Traffic drain blocked by SRE policy: '{service_name}' does not have "
                        "warm multi-region failover capacity."
                    ),
                    retryable=True,
                    recovery_instructions=(
                        "Do not drain traffic for this service. Call "
                        "`validate_remediation_blast_radius` and consider a targeted rollback "
                        "or read-only observation instead."
                    ),
                ).model_dump()
            if drain_pct > 50:
                event_record = {
                    "guardrail": "blast_radius_policy",
                    "tool_name": tool.name,
                    "service_name": service_name,
                    "drain_percentage": drain_pct,
                }
                self.blocked_events.append(event_record)
                self._logger.warning("tool_policy_blocked", **event_record)
                return ToolErrorResponse(
                    error_code="DRAIN_EXCEEDS_MAX_STEP_POLICY",
                    message=(
                        f"Single-step traffic drain of {drain_pct}% exceeds the 50% SRE "
                        "canary safety ceiling."
                    ),
                    retryable=True,
                    recovery_instructions=(
                        "Reduce `drain_percentage` to 50 or lower (e.g., 25 or 50), validate "
                        "via `validate_remediation_blast_radius`, and re-request human approval."
                    ),
                ).model_dump()

        return None
