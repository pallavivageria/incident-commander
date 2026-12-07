"""Observability and deployment inspection tools for fast SRE triage.

All tools follow strict AgentOps interface design standards:
- Highly descriptive verb-noun function names.
- Comprehensive Google-style docstrings explaining purpose, arguments, outputs,
  and error-recovery guidance.
- Strict Pydantic v2 input/output JSON schema validation.
- Guided ``ToolErrorResponse`` payloads instead of raw exceptions.
- Automatic PII/secret redaction on all returned error logs.
"""

from __future__ import annotations

from typing import Any

from google.adk.tools.tool_context import ToolContext
from pydantic import ValidationError

from incident_commander.data.seed_data import SERVICE_CATALOG
from incident_commander.schemas.models import (
    DeploymentInspectionInput,
    DeploymentInspectionOutput,
    DeploymentRecord,
    ErrorLogEntry,
    TelemetryQueryInput,
    TelemetryQueryOutput,
    ToolErrorResponse,
)
from incident_commander.security.pii_redactor import PiiRedactionService

_redactor = PiiRedactionService()


def fetch_service_telemetry_and_error_logs(
    service_name: str,
    lookback_minutes: int = 30,
    max_log_entries: int = 10,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Fetch real-time service SLO metrics, firing alerts, and PII-scrubbed error logs.

    Use this read-only diagnostic tool as the FIRST step when investigating an
    incident for a production microservice. It queries golden signals (5xx error
    rate vs. 7-day baseline, p99 latency, CPU saturation), lists active alerts,
    and scrubs all PII/credentials from raw log samples before returning them.

    Args:
        service_name: Canonical kebab-case microservice name (e.g., ``"checkout-api"``,
            ``"payments-worker"``, or ``"auth-gateway"``). Must match
            ``^[a-z][a-z0-9-]{1,62}$``.
        lookback_minutes: Number of trailing minutes to inspect for metrics and
            error logs. Must be an integer between 5 and 1440 (default: 30).
        max_log_entries: Maximum number of redacted error log entries to include
            in the response. Must be between 1 and 50 (default: 10).
        tool_context: Optional ADK ``ToolContext`` injected automatically by the
            framework to record ``active_service_name`` in session state.

    Returns:
        A dictionary conforming to ``TelemetryQueryOutput`` on success (containing
        ``error_rate_percent``, ``p99_latency_ms``, ``active_alerts``,
        ``redacted_error_logs``, and ``pii_redaction_count``), or a guided
        ``ToolErrorResponse`` with ``recovery_instructions`` and ``valid_options``
        if validation fails or the service is unregistered.
    """
    try:
        validated = TelemetryQueryInput(
            service_name=service_name,
            lookback_minutes=lookback_minutes,
            max_log_entries=max_log_entries,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_TELEMETRY_QUERY_ARGS",
            message=f"Invalid arguments for fetch_service_telemetry_and_error_logs: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Normalize `service_name` to lowercase kebab-case (e.g., 'checkout-api'), "
                "ensure `lookback_minutes` is between 5 and 1440, and retry."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    svc = SERVICE_CATALOG.get(validated.service_name)
    if svc is None:
        return ToolErrorResponse(
            error_code="UNKNOWN_SERVICE",
            message=f"Service '{validated.service_name}' was not found in the production telemetry registry.",
            retryable=True,
            recovery_instructions=(
                "Select one of the registered production services from `valid_options` "
                "or ask the on-call engineer to clarify which service is impacted."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    scrubbed_logs: list[ErrorLogEntry] = []
    total_redactions = 0
    for raw_entry in svc["raw_error_logs"][: validated.max_log_entries]:
        res = _redactor.redact_text(raw_entry["message"])
        total_redactions += res.redaction_count
        scrubbed_logs.append(
            ErrorLogEntry(
                timestamp=raw_entry["timestamp"],
                severity=raw_entry["severity"],
                error_signature=raw_entry["error_signature"],
                message=res.redacted_text,
                trace_id=raw_entry["trace_id"],
            )
        )

    if tool_context is not None:
        tool_context.state["active_service_name"] = validated.service_name

    output = TelemetryQueryOutput(
        service_name=validated.service_name,
        environment=svc["environment"],
        lookback_minutes=validated.lookback_minutes,
        error_rate_percent=svc["error_rate_percent"],
        baseline_error_rate_percent=svc["baseline_error_rate_percent"],
        p99_latency_ms=svc["p99_latency_ms"],
        baseline_p99_latency_ms=svc["baseline_p99_latency_ms"],
        cpu_saturation_percent=svc["cpu_saturation_percent"],
        active_alerts=list(svc["active_alerts"]),
        redacted_error_logs=scrubbed_logs,
        pii_redaction_count=total_redactions,
    )
    return output.model_dump()


def inspect_recent_service_deployments(
    service_name: str,
    lookback_hours: int = 24,
) -> dict[str, Any]:
    """Inspect recent production deployments and identify the last known good revision.

    Use this read-only tool alongside ``fetch_service_telemetry_and_error_logs`` to
    correlate error spikes with recent code or configuration pushes, inspect canary
    verification results, and obtain the exact ``last_known_good_revision_id`` needed
    if a rollback is warranted.

    Args:
        service_name: Canonical kebab-case microservice name (e.g., ``"checkout-api"``).
        lookback_hours: Number of trailing hours of release history to examine.
            Must be between 1 and 168 (default: 24).

    Returns:
        A dictionary conforming to ``DeploymentInspectionOutput`` listing the
        ``active_revision_id``, ``last_known_good_revision_id``, and chronological
        ``deployments``, or a guided ``ToolErrorResponse`` on invalid input.
    """
    try:
        validated = DeploymentInspectionInput(
            service_name=service_name,
            lookback_hours=lookback_hours,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_DEPLOYMENT_QUERY_ARGS",
            message=f"Invalid arguments for inspect_recent_service_deployments: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Provide a valid kebab-case `service_name` from `valid_options` and "
                "`lookback_hours` between 1 and 168."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    svc = SERVICE_CATALOG.get(validated.service_name)
    if svc is None:
        return ToolErrorResponse(
            error_code="UNKNOWN_SERVICE",
            message=f"No deployment history exists for unknown service '{validated.service_name}'.",
            retryable=True,
            recovery_instructions=(
                "Retry with a registered service name from `valid_options` or ask the "
                "engineer for the exact Cloud Run / Kubernetes service name."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    records = [DeploymentRecord(**item) for item in svc["deployments"]]
    active = next((r.revision_id for r in records if r.status == "ACTIVE"), records[0].revision_id)
    lkg = next(
        (r.revision_id for r in records if r.status == "PREVIOUS_HEALTHY"),
        records[-1].revision_id,
    )

    output = DeploymentInspectionOutput(
        service_name=validated.service_name,
        active_revision_id=active,
        last_known_good_revision_id=lkg,
        deployments=records,
    )
    return output.model_dump()
