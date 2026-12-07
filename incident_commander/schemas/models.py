"""Strict Pydantic v2 input/output JSON schemas and guided error responses.

Every tool validates both incoming LLM arguments and outgoing payloads against
strictly constrained models (``extra="forbid"``, regex-validated IDs, bounded
numeric ranges, and explicit enums). Failures return a structured
``ToolErrorResponse`` containing actionable ``recovery_instructions`` back to
the LLM instead of raising unhandled exceptions.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

_SERVICE_NAME_PATTERN = r"^[a-z][a-z0-9-]{1,62}$"
_REVISION_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{2,63}$"
_INCIDENT_ID_PATTERN = r"^INC-[0-9]{4,8}$"


class StrictSchema(BaseModel):
    """Base model forbidding undeclared fields to tightly constrain LLM tool calls."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SeverityLevel(StrEnum):
    """Canonical SRE incident severity levels."""

    SEV1 = "SEV-1"
    SEV2 = "SEV-2"
    SEV3 = "SEV-3"
    SEV4 = "SEV-4"


class RemediationActionStatus(StrEnum):
    """Lifecycle status for HITL-gated production remediation tools."""

    PENDING_HUMAN_APPROVAL = "pending_human_approval"
    EXECUTED = "executed"
    REJECTED_BY_HUMAN = "rejected_by_human"
    BLOCKED_BY_POLICY = "blocked_by_policy"


class ToolErrorResponse(StrictSchema):
    """Structured guided-recovery error envelope returned to the LLM on tool failure."""

    status: Literal["error"] = "error"
    error_code: str = Field(
        ...,
        description="Machine-readable error identifier (e.g., UNKNOWN_SERVICE, VALIDATION_ERROR).",
    )
    message: str = Field(
        ...,
        description="Human-readable explanation of what went wrong.",
    )
    retryable: bool = Field(
        ...,
        description="Whether the LLM can resolve the failure by adjusting arguments or calling a prerequisite tool.",
    )
    recovery_instructions: str = Field(
        ...,
        description="Explicit step-by-step instructions telling the LLM how to recover.",
    )
    valid_options: list[str] = Field(
        default_factory=list,
        description="Optional list of valid parameter values the LLM can pick from.",
    )


# ---------------------------------------------------------------------------
# 1. Telemetry & Deployment Inspection Schemas
# ---------------------------------------------------------------------------


class TelemetryQueryInput(StrictSchema):
    """Validated input arguments for ``fetch_service_telemetry_and_error_logs``."""

    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Canonical kebab-case microservice name (e.g., 'checkout-api').",
    )
    lookback_minutes: int = Field(
        default=30,
        ge=5,
        le=1440,
        description="Time window in minutes to inspect metrics and error logs (5 to 1440).",
    )
    max_log_entries: int = Field(
        default=10,
        ge=1,
        le=50,
        description="Maximum number of redacted error log samples to return (1 to 50).",
    )


class ErrorLogEntry(StrictSchema):
    """A single PII-redacted error log entry."""

    timestamp: str = Field(..., description="ISO-8601 UTC timestamp of the log event.")
    severity: str = Field(..., description="Log severity (ERROR, CRITICAL, WARNING).")
    error_signature: str = Field(..., description="Normalized error class or HTTP status code.")
    message: str = Field(..., description="PII-redacted log message.")
    trace_id: str = Field(..., description="Distributed trace ID for correlation.")


class TelemetryQueryOutput(StrictSchema):
    """Structured observability snapshot returned to the telemetry specialist."""

    status: Literal["ok"] = "ok"
    service_name: str = Field(..., description="Queried microservice name.")
    environment: str = Field(..., description="Deployment environment (e.g., prod-us-central1).")
    lookback_minutes: int = Field(..., description="Lookback window evaluated.")
    error_rate_percent: float = Field(..., ge=0.0, le=100.0, description="5xx error rate percentage.")
    baseline_error_rate_percent: float = Field(
        ..., ge=0.0, le=100.0, description="Normal 7-day baseline 5xx error rate percentage."
    )
    p99_latency_ms: float = Field(..., ge=0.0, description="Observed 99th percentile latency in ms.")
    baseline_p99_latency_ms: float = Field(..., ge=0.0, description="Normal 7-day p99 latency in ms.")
    cpu_saturation_percent: float = Field(..., ge=0.0, le=100.0, description="Cluster CPU utilization %.")
    active_alerts: list[str] = Field(..., description="Firing alert names for this service.")
    redacted_error_logs: list[ErrorLogEntry] = Field(
        ..., description="Recent error logs scrubbed of PII and secrets."
    )
    pii_redaction_count: int = Field(
        default=0, ge=0, description="Number of PII entities scrubbed before returning logs."
    )


class DeploymentInspectionInput(StrictSchema):
    """Validated input arguments for ``inspect_recent_service_deployments``."""

    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Canonical kebab-case microservice name (e.g., 'checkout-api').",
    )
    lookback_hours: int = Field(
        default=24,
        ge=1,
        le=168,
        description="Hours of deployment history to inspect (1 to 168).",
    )


class DeploymentRecord(StrictSchema):
    """Metadata describing a single production service revision."""

    revision_id: str = Field(..., pattern=_REVISION_ID_PATTERN, description="Unique revision identifier.")
    deployed_at: str = Field(..., description="ISO-8601 UTC deployment timestamp.")
    deployed_by: str = Field(..., description="CI/CD pipeline or engineer identifier.")
    status: Literal["ACTIVE", "PREVIOUS_HEALTHY", "ROLLED_BACK", "FAILED"] = Field(
        ..., description="Current lifecycle status of this revision."
    )
    change_summary: str = Field(..., description="Concise summary of code/config changes.")
    canary_passed: bool = Field(..., description="Whether canary analysis succeeded.")


class DeploymentInspectionOutput(StrictSchema):
    """Structured deployment history for correlating releases with incidents."""

    status: Literal["ok"] = "ok"
    service_name: str = Field(..., description="Inspected microservice name.")
    active_revision_id: str = Field(..., description="Currently serving revision ID.")
    last_known_good_revision_id: str = Field(
        ..., description="Most recent verified healthy revision suitable for rollback."
    )
    deployments: list[DeploymentRecord] = Field(
        ..., description="Chronological list of recent deployments (newest first)."
    )


# ---------------------------------------------------------------------------
# 2. Knowledge Base & Incident Timeline Schemas
# ---------------------------------------------------------------------------


class KnowledgeSearchInput(StrictSchema):
    """Validated input arguments for ``search_incident_runbooks_and_postmortems``."""

    query: str = Field(
        ...,
        min_length=3,
        max_length=300,
        description="Natural-language symptom, error signature, or service query.",
    )
    service_name: str | None = Field(
        default=None,
        pattern=_SERVICE_NAME_PATTERN,
        description="Optional service filter to prioritize matching runbooks.",
    )
    top_k: int = Field(
        default=3,
        ge=1,
        le=10,
        description="Maximum number of ranked knowledge documents to return (1 to 10).",
    )


class KnowledgeSnippet(StrictSchema):
    """A ranked runbook or historical postmortem entry retrieved from persistent memory."""

    doc_id: str = Field(..., description="Unique runbook or postmortem ID (e.g., RB-CHECKOUT-001).")
    doc_type: Literal["runbook", "postmortem", "consolidated_memory"] = Field(
        ..., description="Category of institutional knowledge."
    )
    service_name: str = Field(..., description="Primary service covered by this document.")
    title: str = Field(..., description="Document title.")
    relevance_score: float = Field(..., ge=0.0, le=1.0, description="Semantic similarity score.")
    summary: str = Field(..., description="Actionable summary and remediation guidance.")
    safety_constraints: list[str] = Field(
        default_factory=list, description="Explicit safety guardrails required before executing."
    )


class KnowledgeSearchOutput(StrictSchema):
    """Ranked runbooks and past incident learnings."""

    status: Literal["ok"] = "ok"
    query: str = Field(..., description="Executed search query.")
    backend: str = Field(..., description="Knowledge store backend queried (sqlite_vector or vertex_ai).")
    results: list[KnowledgeSnippet] = Field(..., description="Top matching runbooks and postmortems.")


class TimelineEntryInput(StrictSchema):
    """Validated input arguments for ``record_incident_timeline_entry``."""

    incident_id: str = Field(
        ...,
        pattern=_INCIDENT_ID_PATTERN,
        description="Canonical incident identifier matching INC-XXXX (e.g., 'INC-4821').",
    )
    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Affected microservice name.",
    )
    event_type: Literal[
        "triage_started",
        "root_cause_identified",
        "safety_review_completed",
        "approval_requested",
        "remediation_executed",
        "remediation_rejected",
        "monitoring_note",
    ] = Field(..., description="Standardized incident lifecycle milestone type.")
    summary: str = Field(
        ...,
        min_length=5,
        max_length=1000,
        description="Concise milestone description (automatically PII-scrubbed before storage).",
    )
    severity: SeverityLevel = Field(
        default=SeverityLevel.SEV2,
        description="Current incident severity level.",
    )


class TimelineEntryOutput(StrictSchema):
    """Confirmation of a persisted, PII-scrubbed incident timeline entry."""

    status: Literal["ok"] = "ok"
    entry_id: str = Field(..., description="Unique database ID for the persisted timeline entry.")
    incident_id: str = Field(..., description="Associated incident identifier.")
    recorded_at: str = Field(..., description="ISO-8601 UTC persistence timestamp.")
    redacted_summary: str = Field(..., description="Stored summary after PII scrubbing.")


# ---------------------------------------------------------------------------
# 3. Blast Radius & HITL-Gated Remediation Schemas
# ---------------------------------------------------------------------------


class BlastRadiusAssessmentInput(StrictSchema):
    """Validated input arguments for ``validate_remediation_blast_radius``."""

    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Target microservice for the proposed remediation.",
    )
    proposed_action: Literal["rollback", "traffic_drain"] = Field(
        ..., description="Type of production mutation being evaluated."
    )
    target_revision_id: str | None = Field(
        default=None,
        pattern=_REVISION_ID_PATTERN,
        description="Required when proposed_action='rollback': revision ID to restore.",
    )
    drain_percentage: int | None = Field(
        default=None,
        ge=1,
        le=100,
        description="Required when proposed_action='traffic_drain': percentage of traffic to shift (1-100).",
    )


class BlastRadiusAssessmentOutput(StrictSchema):
    """Quantified production impact and safety compliance verdict before execution."""

    status: Literal["ok"] = "ok"
    service_name: str = Field(..., description="Evaluated microservice.")
    proposed_action: str = Field(..., description="Evaluated remediation action.")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(
        ..., description="Computed operational risk rating."
    )
    downstream_dependents: list[str] = Field(
        ..., description="Services downstream that will experience traffic/connection resets."
    )
    multi_region_failover_ready: bool = Field(
        ..., description="Whether healthy capacity exists in secondary regions."
    )
    policy_compliant: bool = Field(
        ..., description="Whether the action satisfies SRE safety policy thresholds."
    )
    policy_warnings: list[str] = Field(
        default_factory=list, description="Explicit warnings or blockers surfaced by safety checks."
    )
    requires_human_approval: bool = Field(
        default=True, description="All production mutations require explicit human confirmation."
    )


class ServiceRollbackInput(StrictSchema):
    """Validated input arguments for ``execute_approved_service_rollback``."""

    incident_id: str = Field(
        ...,
        pattern=_INCIDENT_ID_PATTERN,
        description="Canonical incident ID (e.g., 'INC-4821').",
    )
    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Production microservice to roll back.",
    )
    target_revision_id: str = Field(
        ...,
        pattern=_REVISION_ID_PATTERN,
        description="Verified last-known-good revision ID to restore.",
    )
    justification: str = Field(
        ...,
        min_length=10,
        max_length=500,
        description="Evidence-backed reason for the rollback displayed to the human approver.",
    )
    runbook_id: str = Field(
        ...,
        min_length=3,
        max_length=64,
        description="Authoritative runbook ID authorizing this rollback procedure.",
    )


class ServiceRollbackOutput(StrictSchema):
    """Structured outcome of a HITL-gated service rollback request."""

    status: RemediationActionStatus = Field(
        ..., description="Lifecycle status (pending_human_approval, executed, or rejected_by_human)."
    )
    incident_id: str = Field(..., description="Associated incident ID.")
    service_name: str = Field(..., description="Target microservice.")
    previous_revision_id: str = Field(..., description="Revision that was active before rollback.")
    target_revision_id: str = Field(..., description="Revision targeted for restoration.")
    approver_decision: str = Field(..., description="Human confirmation status or rejection note.")
    execution_id: str | None = Field(
        default=None, description="Deployment rollback job ID if executed."
    )
    next_steps: str = Field(..., description="Clear guidance for monitoring or follow-up.")


class TrafficDrainInput(StrictSchema):
    """Validated input arguments for ``execute_approved_traffic_drain``."""

    incident_id: str = Field(
        ...,
        pattern=_INCIDENT_ID_PATTERN,
        description="Canonical incident ID (e.g., 'INC-4821').",
    )
    service_name: str = Field(
        ...,
        pattern=_SERVICE_NAME_PATTERN,
        description="Production microservice whose regional traffic will be drained.",
    )
    source_region: str = Field(
        ...,
        min_length=3,
        max_length=40,
        description="Degraded GCP region to drain traffic away from (e.g., 'us-central1').",
    )
    drain_percentage: int = Field(
        ...,
        ge=5,
        le=100,
        description="Percentage of traffic to drain from source_region (5 to 100).",
    )
    justification: str = Field(
        ...,
        min_length=10,
        max_length=500,
        description="Evidence-backed justification shown to the on-call engineer for approval.",
    )


class TrafficDrainOutput(StrictSchema):
    """Structured outcome of a HITL-gated regional traffic drain request."""

    status: RemediationActionStatus = Field(
        ..., description="Lifecycle status (pending_human_approval, executed, or rejected_by_human)."
    )
    incident_id: str = Field(..., description="Associated incident ID.")
    service_name: str = Field(..., description="Target microservice.")
    source_region: str = Field(..., description="Drained region.")
    drain_percentage: int = Field(..., description="Percentage drained.")
    approver_decision: str = Field(..., description="Human confirmation status or rejection note.")
    execution_id: str | None = Field(
        default=None, description="Traffic controller operation ID if executed."
    )
    next_steps: str = Field(..., description="Verification or fallback instructions.")


def export_all_tool_json_schemas() -> dict[str, dict[str, Any]]:
    """Return strict JSON Schema (Draft 2020-12) definitions for every tool's input & output."""
    tool_pairs = {
        "fetch_service_telemetry_and_error_logs": (TelemetryQueryInput, TelemetryQueryOutput),
        "inspect_recent_service_deployments": (DeploymentInspectionInput, DeploymentInspectionOutput),
        "search_incident_runbooks_and_postmortems": (KnowledgeSearchInput, KnowledgeSearchOutput),
        "record_incident_timeline_entry": (TimelineEntryInput, TimelineEntryOutput),
        "validate_remediation_blast_radius": (
            BlastRadiusAssessmentInput,
            BlastRadiusAssessmentOutput,
        ),
        "execute_approved_service_rollback": (ServiceRollbackInput, ServiceRollbackOutput),
        "execute_approved_traffic_drain": (TrafficDrainInput, TrafficDrainOutput),
    }
    return {
        name: {
            "input_schema": in_cls.model_json_schema(),
            "output_schema": out_cls.model_json_schema(),
            "error_schema": ToolErrorResponse.model_json_schema(),
        }
        for name, (in_cls, out_cls) in tool_pairs.items()
    }
