"""Security package: Cloud DLP PII redaction and ADK guardrail policy plugins."""

from __future__ import annotations

from typing import Any

from incident_commander.security.pii_redactor import PiiRedactionResult, PiiRedactionService

__all__ = [
    "PiiRedactionResult",
    "PiiRedactionService",
    "SecurityAndPolicyGuardrailPlugin",
]


def __getattr__(name: str) -> Any:
    if name == "SecurityAndPolicyGuardrailPlugin":
        from incident_commander.security.guardrails import SecurityAndPolicyGuardrailPlugin

        return SecurityAndPolicyGuardrailPlugin
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
