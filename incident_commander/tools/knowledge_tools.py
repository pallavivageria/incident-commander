"""Persistent runbook retrieval and incident timeline persistence tools."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from incident_commander.config.settings import get_settings
from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.schemas.models import (
    KnowledgeSearchInput,
    KnowledgeSearchOutput,
    KnowledgeSnippet,
    SeverityLevel,
    TimelineEntryInput,
    TimelineEntryOutput,
    ToolErrorResponse,
)

_knowledge_store: IncidentKnowledgeStore | None = None


def set_knowledge_store(store: IncidentKnowledgeStore) -> None:
    """Inject a shared ``IncidentKnowledgeStore`` instance (used by runner and tests)."""
    global _knowledge_store
    _knowledge_store = store


def _get_store() -> IncidentKnowledgeStore:
    global _knowledge_store
    if _knowledge_store is None:
        settings = get_settings()
        _knowledge_store = IncidentKnowledgeStore(db_path=settings.knowledge_db_path)
    return _knowledge_store


def search_incident_runbooks_and_postmortems(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Search persistent institutional memory for SRE runbooks, postmortems, and past learnings.

    Performs semantic vector search over the persistent knowledge store (SQLite vector
    index locally or Vertex AI Search / Memory Bank in GCP mode) to retrieve verified
    remediation procedures, safety preconditions, and lessons learned from prior outages.

    Args:
        query: Natural-language description of the symptom, error signature, or
            service failure mode (3 to 300 characters, e.g.,
            ``"checkout-api HTTP 503 database connection pool exhausted"``).
        service_name: Optional canonical kebab-case microservice name used to boost
            service-specific runbooks (e.g., ``"checkout-api"``).
        top_k: Maximum number of top-ranked documents to return (1 to 10; default: 3).

    Returns:
        A dictionary conforming to ``KnowledgeSearchOutput`` containing ranked
        ``KnowledgeSnippet`` entries with exact ``doc_id`` and ``safety_constraints``,
        or a guided ``ToolErrorResponse`` if arguments fail schema validation or
        no relevant documents match.
    """
    try:
        validated = KnowledgeSearchInput(
            query=query,
            service_name=service_name,
            top_k=top_k,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_KNOWLEDGE_SEARCH_ARGS",
            message=f"Invalid search parameters: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Provide a descriptive `query` of at least 3 characters, an optional "
                "lowercase kebab-case `service_name`, and `top_k` between 1 and 10."
            ),
        ).model_dump()

    store = _get_store()
    matches = store.semantic_search(
        query=validated.query,
        service_name=validated.service_name,
        top_k=validated.top_k,
    )
    if not matches:
        return ToolErrorResponse(
            error_code="NO_MATCHING_RUNBOOKS",
            message=f"No runbooks or postmortems matched query '{validated.query}'.",
            retryable=True,
            recovery_instructions=(
                "Broaden the search `query` to include the service name or primary error "
                "class (for example, 'timeout', 'pool exhaustion', or 'rollback') and retry."
            ),
        ).model_dump()

    output = KnowledgeSearchOutput(
        query=validated.query,
        backend="sqlite_vector",
        results=[KnowledgeSnippet(**m) for m in matches],
    )
    return output.model_dump()


def record_incident_timeline_entry(
    incident_id: str,
    service_name: str,
    event_type: str,
    summary: str,
    severity: str = "SEV-2",
) -> dict[str, Any]:
    """Persist a PII-scrubbed milestone to the durable incident audit timeline.

    Call this tool after major incident milestones—root-cause confirmation, safety
    review completion, human approval/rejection, or completed remediation—so postmortem
    authors have an immutable, timestamped, privacy-compliant audit trail.

    Args:
        incident_id: Canonical incident ticket ID matching ``INC-XXXX`` (e.g., ``"INC-4821"``).
        service_name: Canonical kebab-case microservice name (e.g., ``"checkout-api"``).
        event_type: Standardized milestone type. Must be one of: ``"triage_started"``,
            ``"root_cause_identified"``, ``"safety_review_completed"``,
            ``"approval_requested"``, ``"remediation_executed"``,
            ``"remediation_rejected"``, or ``"monitoring_note"``.
        summary: Concise, factual summary of the milestone (5 to 1000 characters).
            Automatically passed through ``PiiRedactionService`` before persistence.
        severity: Incident severity level: ``"SEV-1"``, ``"SEV-2"``, ``"SEV-3"``,
            or ``"SEV-4"`` (default: ``"SEV-2"``).

    Returns:
        A dictionary conforming to ``TimelineEntryOutput`` containing ``entry_id``,
        ``recorded_at``, and ``redacted_summary``, or a guided ``ToolErrorResponse``
        if validation fails.
    """
    try:
        validated = TimelineEntryInput(
            incident_id=incident_id,
            service_name=service_name,
            event_type=event_type,  # type: ignore[arg-type]
            summary=summary,
            severity=SeverityLevel(severity),
        )
    except (ValidationError, ValueError) as exc:
        return ToolErrorResponse(
            error_code="INVALID_TIMELINE_ENTRY_ARGS",
            message=f"Could not record timeline entry: {exc}",
            retryable=True,
            recovery_instructions=(
                "Ensure `incident_id` matches 'INC-XXXX' (e.g., 'INC-4821'), `event_type` "
                "is a valid lifecycle milestone, `severity` is one of SEV-1..SEV-4, and "
                "`summary` is 5-1000 characters, then retry."
            ),
            valid_options=[
                "triage_started",
                "root_cause_identified",
                "safety_review_completed",
                "approval_requested",
                "remediation_executed",
                "remediation_rejected",
                "monitoring_note",
            ],
        ).model_dump()

    store = _get_store()
    record = store.record_timeline_entry(
        incident_id=validated.incident_id,
        service_name=validated.service_name,
        event_type=validated.event_type,
        severity=validated.severity.value,
        summary=validated.summary,
    )
    return TimelineEntryOutput(**record).model_dump()
