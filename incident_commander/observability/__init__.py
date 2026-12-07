"""Observability package: structured JSON logging, OTel tracing, and Intent/Outcome plugin."""

from incident_commander.observability.logging import configure_structured_logging, get_logger
from incident_commander.observability.plugin import AgentObservabilityPlugin, AuditRecord
from incident_commander.observability.tracing import (
    configure_tracing,
    current_trace_fields,
    get_tracer,
)

__all__ = [
    "AgentObservabilityPlugin",
    "AuditRecord",
    "configure_structured_logging",
    "configure_tracing",
    "current_trace_fields",
    "get_logger",
    "get_tracer",
]
