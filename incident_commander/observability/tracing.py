"""OpenTelemetry distributed tracing setup for IncidentCommander.

Links every stage of an incident investigation—from user request through the
coordinator, parallel triage specialists, model invocations, tool calls, and
async background memory consolidation—under a single W3C trace context.
"""

from __future__ import annotations

from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
)

from incident_commander.config.settings import Settings

_TRACING_CONFIGURED = False


def configure_tracing(
    settings: Settings,
    extra_exporter: SpanExporter | None = None,
) -> TracerProvider:
    """Configure OpenTelemetry tracing with Cloud Trace and optional local exporters.

    Args:
        settings: Application runtime configuration.
        extra_exporter: Optional exporter (e.g., ``InMemorySpanExporter`` in tests).

    Returns:
        The configured ``TracerProvider``.
    """
    global _TRACING_CONFIGURED

    current = trace.get_tracer_provider()
    if isinstance(current, TracerProvider) and _TRACING_CONFIGURED:
        if extra_exporter is not None:
            current.add_span_processor(SimpleSpanProcessor(extra_exporter))
        return current

    resource = Resource.create(
        {
            "service.name": settings.app_name,
            "service.version": "0.1.0",
            "deployment.environment": settings.incident_commander_env,
        }
    )
    provider = TracerProvider(resource=resource)

    if settings.enable_cloud_trace and settings.gcp_project_id:
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

            provider.add_span_processor(
                BatchSpanProcessor(CloudTraceSpanExporter(project_id=settings.gcp_project_id))
            )
        except ImportError:
            pass

    if settings.otel_console_export:
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))

    if extra_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(extra_exporter))

    trace.set_tracer_provider(provider)
    _TRACING_CONFIGURED = True
    return provider


def get_tracer(name: str = "incident_commander") -> trace.Tracer:
    """Return an OpenTelemetry tracer scoped to IncidentCommander."""
    return trace.get_tracer(name, "0.1.0")


def current_trace_fields(gcp_project_id: str | None = None) -> dict[str, Any]:
    """Extract Cloud Logging-compatible trace and span correlation fields."""
    span = trace.get_current_span()
    ctx = span.get_span_context() if span is not None else None
    if not ctx or not ctx.is_valid:
        return {}

    trace_id_hex = format(ctx.trace_id, "032x")
    span_id_hex = format(ctx.span_id, "016x")
    trace_field = (
        f"projects/{gcp_project_id}/traces/{trace_id_hex}"
        if gcp_project_id
        else trace_id_hex
    )
    return {
        "trace_id": trace_id_hex,
        "span_id": span_id_hex,
        "logging.googleapis.com/trace": trace_field,
        "logging.googleapis.com/spanId": span_id_hex,
        "logging.googleapis.com/trace_sampled": bool(ctx.trace_flags.sampled),
    }
