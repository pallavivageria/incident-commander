"""Structured JSON logging formatted for Google Cloud Logging with mandatory PII scrubbing."""

from __future__ import annotations

import logging
import sys
from typing import Any, TextIO

import structlog

from incident_commander.config.settings import Settings
from incident_commander.observability.tracing import current_trace_fields
from incident_commander.security.pii_redactor import PiiRedactionService

_SEVERITY_MAP = {
    "debug": "DEBUG",
    "info": "INFO",
    "warning": "WARNING",
    "warn": "WARNING",
    "error": "ERROR",
    "critical": "CRITICAL",
    "exception": "ERROR",
}


def configure_structured_logging(
    settings: Settings,
    pii_redactor: PiiRedactionService | None = None,
    stream: TextIO | None = None,
) -> structlog.stdlib.BoundLogger:
    """Configure structlog to emit PII-redacted, trace-correlated JSON logs.

    Every log line conforms to Google Cloud Logging's structured JSON schema
    (``severity``, ``timestamp``, ``event``, ``logging.googleapis.com/trace``,
    ``logging.googleapis.com/spanId``) and passes through ``PiiRedactionService``
    before serialization.
    """
    redactor = pii_redactor or PiiRedactionService(settings=settings)

    def _add_cloud_logging_severity(
        _logger: Any, method_name: str, event_dict: dict[str, Any]
    ) -> dict[str, Any]:
        event_dict["severity"] = _SEVERITY_MAP.get(method_name.lower(), "INFO")
        event_dict["service"] = settings.app_name
        return event_dict

    def _inject_otel_trace_context(
        _logger: Any, _method_name: str, event_dict: dict[str, Any]
    ) -> dict[str, Any]:
        trace_fields = current_trace_fields(settings.gcp_project_id)
        for key, val in trace_fields.items():
            event_dict.setdefault(key, val)
        return event_dict

    def _scrub_pii_processor(
        _logger: Any, _method_name: str, event_dict: dict[str, Any]
    ) -> dict[str, Any]:
        scrubbed, redaction_count = redactor.redact_payload(event_dict)
        if redaction_count > 0:
            scrubbed["pii_redacted"] = True
            scrubbed["pii_redaction_count"] = redaction_count
        return scrubbed

    log_level = getattr(logging, settings.log_level.upper(), logging.INFO)
    output_stream = stream or sys.stderr

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
            _add_cloud_logging_severity,
            _inject_otel_trace_context,
            _scrub_pii_processor,
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(sort_keys=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        logger_factory=structlog.PrintLoggerFactory(file=output_stream),
        cache_logger_on_first_use=False,
    )
    return structlog.get_logger(settings.app_name)


def get_logger(component: str) -> Any:
    """Return a structured JSON logger bound with its component name."""
    return structlog.get_logger("incident_commander").bind(component=component)
