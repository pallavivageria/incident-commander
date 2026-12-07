"""Blast-radius validation and Human-in-the-Loop (HITL) gated production remediation tools.

High-stakes mutating tools (``execute_approved_service_rollback`` and
``execute_approved_traffic_drain``) implement explicit ADK ``ToolConfirmation``
code stops via ``tool_context.request_confirmation(hint=..., payload=...)``.
Execution pauses cleanly and NEVER mutates production state until a human
on-call engineer explicitly confirms the action.
"""

from __future__ import annotations

import uuid
from typing import Any

from google.adk.tools.tool_context import ToolContext
from pydantic import ValidationError

from incident_commander.data.seed_data import SERVICE_CATALOG
from incident_commander.schemas.models import (
    BlastRadiusAssessmentInput,
    BlastRadiusAssessmentOutput,
    RemediationActionStatus,
    ServiceRollbackInput,
    ServiceRollbackOutput,
    ToolErrorResponse,
    TrafficDrainInput,
    TrafficDrainOutput,
)


def validate_remediation_blast_radius(
    service_name: str,
    proposed_action: str,
    target_revision_id: str | None = None,
    drain_percentage: int | None = None,
) -> dict[str, Any]:
    """Quantify downstream blast radius and SRE policy compliance before proposing a mutation.

    ALWAYS call this read-only pre-flight check before proposing or executing a
    production rollback or regional traffic drain. It verifies target revision health,
    multi-region failover capacity, single-step traffic drain limits, and downstream
    dependent services.

    Args:
        service_name: Canonical kebab-case microservice name (e.g., ``"checkout-api"``).
        proposed_action: Mutation type to evaluate: ``"rollback"`` or ``"traffic_drain"``.
        target_revision_id: Required when ``proposed_action="rollback"``; the verified
            revision ID to restore (e.g., ``"checkout-v2.13.8"``).
        drain_percentage: Required when ``proposed_action="traffic_drain"``; percentage
            of traffic to shift away from the degraded region (integer 1 to 100).

    Returns:
        A dictionary conforming to ``BlastRadiusAssessmentOutput`` detailing
        ``risk_level``, ``downstream_dependents``, ``multi_region_failover_ready``,
        ``policy_compliant``, and ``policy_warnings``, or a guided ``ToolErrorResponse``.
    """
    try:
        validated = BlastRadiusAssessmentInput(
            service_name=service_name,
            proposed_action=proposed_action,  # type: ignore[arg-type]
            target_revision_id=target_revision_id,
            drain_percentage=drain_percentage,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_BLAST_RADIUS_ARGS",
            message=f"Invalid blast-radius query: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Pass `proposed_action` as 'rollback' (with `target_revision_id`) or "
                "'traffic_drain' (with `drain_percentage` between 1 and 100)."
            ),
            valid_options=["rollback", "traffic_drain"],
        ).model_dump()

    svc = SERVICE_CATALOG.get(validated.service_name)
    if svc is None:
        return ToolErrorResponse(
            error_code="UNKNOWN_SERVICE",
            message=f"Cannot assess blast radius for unknown service '{validated.service_name}'.",
            retryable=True,
            recovery_instructions=(
                "Call `fetch_service_telemetry_and_error_logs` first using a valid service "
                "name from `valid_options`."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    warnings: list[str] = []
    policy_compliant = True
    risk_level: str = "MEDIUM"

    if validated.proposed_action == "rollback":
        if not validated.target_revision_id:
            return ToolErrorResponse(
                error_code="MISSING_TARGET_REVISION",
                message="`target_revision_id` is required when evaluating a rollback.",
                retryable=True,
                recovery_instructions=(
                    "Call `inspect_recent_service_deployments` first to obtain "
                    "`last_known_good_revision_id`, then pass it as `target_revision_id`."
                ),
            ).model_dump()

        deployments = {d["revision_id"]: d for d in svc["deployments"]}
        target = deployments.get(validated.target_revision_id)
        if target is None:
            return ToolErrorResponse(
                error_code="UNKNOWN_TARGET_REVISION",
                message=f"Revision '{validated.target_revision_id}' does not exist for '{validated.service_name}'.",
                retryable=True,
                recovery_instructions=(
                    "Call `inspect_recent_service_deployments` and select a verified "
                    "PREVIOUS_HEALTHY revision from `valid_options`."
                ),
                valid_options=sorted(deployments.keys()),
            ).model_dump()
        if target["status"] == "ACTIVE":
            policy_compliant = False
            risk_level = "HIGH"
            warnings.append("Target revision is already the currently active revision (no-op).")
        elif not target["canary_passed"]:
            policy_compliant = False
            risk_level = "CRITICAL"
            warnings.append("Target revision failed canary verification; do not roll back to it.")
        else:
            risk_level = "LOW" if svc["multi_region_failover_ready"] else "MEDIUM"
    else:
        if validated.drain_percentage is None:
            return ToolErrorResponse(
                error_code="MISSING_DRAIN_PERCENTAGE",
                message="`drain_percentage` is required when evaluating a traffic drain.",
                retryable=True,
                recovery_instructions=(
                    "Provide `drain_percentage` between 5 and 50 for a safe single-step drain."
                ),
            ).model_dump()
        if not svc["multi_region_failover_ready"]:
            policy_compliant = False
            risk_level = "CRITICAL"
            warnings.append(
                f"Service '{validated.service_name}' lacks warm multi-region failover capacity."
            )
        if validated.drain_percentage > 50:
            policy_compliant = False
            risk_level = "HIGH"
            warnings.append(
                f"Requested drain ({validated.drain_percentage}%) exceeds the 50% single-step ceiling."
            )
        elif policy_compliant:
            risk_level = "MEDIUM"

    return BlastRadiusAssessmentOutput(
        service_name=validated.service_name,
        proposed_action=validated.proposed_action,
        risk_level=risk_level,  # type: ignore[arg-type]
        downstream_dependents=list(svc["downstream_dependents"]),
        multi_region_failover_ready=bool(svc["multi_region_failover_ready"]),
        policy_compliant=policy_compliant,
        policy_warnings=warnings,
        requires_human_approval=True,
    ).model_dump()


def execute_approved_service_rollback(
    incident_id: str,
    service_name: str,
    target_revision_id: str,
    justification: str,
    runbook_id: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Roll back a production microservice to a verified healthy revision (REQUIRES HUMAN APPROVAL).

    HIGH-STAKES MUTATING TOOL: Implements an explicit Human-in-the-Loop (HITL) stop
    using ADK's ``tool_context.request_confirmation(...)``. On first invocation, it
    validates inputs, verifies the target revision is healthy, pauses execution, and
    surfaces an approval prompt to the on-call engineer. Only after the engineer
    explicitly confirms (``tool_confirmation.confirmed == True``) does the rollback
    proceed.

    Args:
        incident_id: Canonical incident ticket ID matching ``INC-XXXX`` (e.g., ``"INC-4821"``).
        service_name: Canonical kebab-case production service to roll back.
        target_revision_id: Verified ``PREVIOUS_HEALTHY`` revision ID to restore.
        justification: Evidence-backed explanation displayed to the human approver
            (10 to 500 characters).
        runbook_id: Authoritative runbook ID supporting this rollback (e.g., ``"RB-CHECKOUT-001"``).
        tool_context: ADK ``ToolContext`` injected automatically by the framework to
            coordinate HITL pause/resume confirmation.

    Returns:
        A dictionary conforming to ``ServiceRollbackOutput`` with status
        ``"pending_human_approval"``, ``"executed"``, or ``"rejected_by_human"``,
        or a guided ``ToolErrorResponse`` on invalid input or missing HITL context.
    """
    try:
        validated = ServiceRollbackInput(
            incident_id=incident_id,
            service_name=service_name,
            target_revision_id=target_revision_id,
            justification=justification,
            runbook_id=runbook_id,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_ROLLBACK_ARGS",
            message=f"Invalid rollback arguments: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Ensure `incident_id` matches INC-XXXX, `service_name` is registered, "
                "`target_revision_id` is a valid PREVIOUS_HEALTHY revision, and "
                "`justification` is at least 10 characters."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    svc = SERVICE_CATALOG.get(validated.service_name)
    if svc is None:
        return ToolErrorResponse(
            error_code="UNKNOWN_SERVICE",
            message=f"Service '{validated.service_name}' is not registered for automated rollback.",
            retryable=True,
            recovery_instructions="Verify the service name against `valid_options` and retry.",
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    deployments = {d["revision_id"]: d for d in svc["deployments"]}
    target = deployments.get(validated.target_revision_id)
    if target is None or target["status"] == "ACTIVE" or not target["canary_passed"]:
        valid_healthy = [
            d["revision_id"]
            for d in svc["deployments"]
            if d["status"] == "PREVIOUS_HEALTHY" and d["canary_passed"]
        ]
        return ToolErrorResponse(
            error_code="INVALID_ROLLBACK_TARGET",
            message=(
                f"Revision '{validated.target_revision_id}' is not an eligible verified "
                f"healthy rollback target for '{validated.service_name}'."
            ),
            retryable=True,
            recovery_instructions=(
                "Call `inspect_recent_service_deployments` and retry with a verified "
                "`PREVIOUS_HEALTHY` revision listed in `valid_options`."
            ),
            valid_options=valid_healthy,
        ).model_dump()

    active_revision = next(
        (d["revision_id"] for d in svc["deployments"] if d["status"] == "ACTIVE"),
        "unknown",
    )

    # Mandatory Human-in-the-Loop (HITL) enforcement: never execute without ToolContext
    if tool_context is None:
        return ToolErrorResponse(
            error_code="HITL_CONTEXT_REQUIRED",
            message="Production rollback cannot run outside an ADK ToolContext supporting human confirmation.",
            retryable=False,
            recovery_instructions=(
                "Invoke this tool through the IncidentCommander ADK Runner with "
                "ResumabilityConfig(is_resumable=True) so on-call approval is enforced."
            ),
        ).model_dump()

    confirmation = tool_context.tool_confirmation
    if confirmation is None:
        approval_payload = {
            "action": "production_service_rollback",
            "incident_id": validated.incident_id,
            "service_name": validated.service_name,
            "from_revision": active_revision,
            "to_revision": validated.target_revision_id,
            "runbook_id": validated.runbook_id,
            "justification": validated.justification,
        }
        tool_context.request_confirmation(
            hint=(
                f"[HITL APPROVAL REQUIRED] Approve production rollback of "
                f"'{validated.service_name}' from '{active_revision}' to "
                f"'{validated.target_revision_id}' for {validated.incident_id} "
                f"(Runbook: {validated.runbook_id})?"
            ),
            payload=approval_payload,
        )
        return ServiceRollbackOutput(
            status=RemediationActionStatus.PENDING_HUMAN_APPROVAL,
            incident_id=validated.incident_id,
            service_name=validated.service_name,
            previous_revision_id=active_revision,
            target_revision_id=validated.target_revision_id,
            approver_decision="awaiting_oncall_confirmation",
            execution_id=None,
            next_steps=(
                "Execution paused pending explicit human on-call confirmation. "
                "Present the approval summary to the engineer and await decision."
            ),
        ).model_dump()

    if not confirmation.confirmed:
        return ServiceRollbackOutput(
            status=RemediationActionStatus.REJECTED_BY_HUMAN,
            incident_id=validated.incident_id,
            service_name=validated.service_name,
            previous_revision_id=active_revision,
            target_revision_id=validated.target_revision_id,
            approver_decision="rejected_by_oncall_engineer",
            execution_id=None,
            next_steps=(
                "Rollback cancelled by on-call engineer. Log this decision with "
                "`record_incident_timeline_entry` and offer safe read-only diagnostics."
            ),
        ).model_dump()

    execution_id = f"rbk-{uuid.uuid4().hex[:10]}"
    return ServiceRollbackOutput(
        status=RemediationActionStatus.EXECUTED,
        incident_id=validated.incident_id,
        service_name=validated.service_name,
        previous_revision_id=active_revision,
        target_revision_id=validated.target_revision_id,
        approver_decision="approved_by_oncall_engineer",
        execution_id=execution_id,
        next_steps=(
            f"Rollback job {execution_id} triggered to restore '{validated.target_revision_id}'. "
            "Record milestone via `record_incident_timeline_entry` and monitor 5xx rate "
            "and DB pool saturation over the next 5 minutes."
        ),
    ).model_dump()


def execute_approved_traffic_drain(
    incident_id: str,
    service_name: str,
    source_region: str,
    drain_percentage: int,
    justification: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Shift production traffic away from a degraded GCP region (REQUIRES HUMAN APPROVAL).

    HIGH-STAKES MUTATING TOOL: Uses ADK ``tool_context.request_confirmation(...)`` to
    require explicit human on-call sign-off before altering global load-balancer
    weights. Also enforces SRE multi-region failover readiness and the <=50%
    single-step drain ceiling.

    Args:
        incident_id: Canonical incident ticket ID matching ``INC-XXXX`` (e.g., ``"INC-4821"``).
        service_name: Canonical kebab-case microservice name.
        source_region: Degraded region to drain traffic from (e.g., ``"us-central1"``).
        drain_percentage: Percentage of regional traffic to shift (5 to 50 under policy).
        justification: Evidence-backed explanation displayed to the human approver.
        tool_context: ADK ``ToolContext`` injected automatically by the framework.

    Returns:
        A dictionary conforming to ``TrafficDrainOutput`` or a guided ``ToolErrorResponse``.
    """
    try:
        validated = TrafficDrainInput(
            incident_id=incident_id,
            service_name=service_name,
            source_region=source_region,
            drain_percentage=drain_percentage,
            justification=justification,
        )
    except ValidationError as exc:
        return ToolErrorResponse(
            error_code="INVALID_TRAFFIC_DRAIN_ARGS",
            message=f"Invalid traffic drain arguments: {exc.errors()[0]['msg']}",
            retryable=True,
            recovery_instructions=(
                "Provide valid `incident_id` (INC-XXXX), registered `service_name`, "
                "`source_region`, `drain_percentage` (5-50), and `justification`."
            ),
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    svc = SERVICE_CATALOG.get(validated.service_name)
    if svc is None:
        return ToolErrorResponse(
            error_code="UNKNOWN_SERVICE",
            message=f"Service '{validated.service_name}' not found in traffic controller.",
            retryable=True,
            recovery_instructions="Retry using a registered service name from `valid_options`.",
            valid_options=sorted(SERVICE_CATALOG.keys()),
        ).model_dump()

    if not svc["multi_region_failover_ready"]:
        return ToolErrorResponse(
            error_code="FAILOVER_CAPACITY_UNAVAILABLE",
            message=f"Cannot drain '{validated.service_name}': warm multi-region failover is not configured.",
            retryable=False,
            recovery_instructions=(
                "Abort traffic drain and evaluate a targeted rollback or read-only observation."
            ),
        ).model_dump()

    if tool_context is None:
        return ToolErrorResponse(
            error_code="HITL_CONTEXT_REQUIRED",
            message="Traffic drain cannot execute without an ADK ToolContext for human confirmation.",
            retryable=False,
            recovery_instructions="Invoke through the resumable IncidentCommander ADK Runner.",
        ).model_dump()

    confirmation = tool_context.tool_confirmation
    if confirmation is None:
        tool_context.request_confirmation(
            hint=(
                f"[HITL APPROVAL REQUIRED] Approve draining {validated.drain_percentage}% of "
                f"traffic for '{validated.service_name}' away from '{validated.source_region}' "
                f"({validated.incident_id})?"
            ),
            payload=validated.model_dump(),
        )
        return TrafficDrainOutput(
            status=RemediationActionStatus.PENDING_HUMAN_APPROVAL,
            incident_id=validated.incident_id,
            service_name=validated.service_name,
            source_region=validated.source_region,
            drain_percentage=validated.drain_percentage,
            approver_decision="awaiting_oncall_confirmation",
            execution_id=None,
            next_steps="Paused pending explicit human on-call confirmation.",
        ).model_dump()

    if not confirmation.confirmed:
        return TrafficDrainOutput(
            status=RemediationActionStatus.REJECTED_BY_HUMAN,
            incident_id=validated.incident_id,
            service_name=validated.service_name,
            source_region=validated.source_region,
            drain_percentage=validated.drain_percentage,
            approver_decision="rejected_by_oncall_engineer",
            execution_id=None,
            next_steps="Traffic drain cancelled by engineer. Record rejection in timeline.",
        ).model_dump()

    execution_id = f"drn-{uuid.uuid4().hex[:10]}"
    return TrafficDrainOutput(
        status=RemediationActionStatus.EXECUTED,
        incident_id=validated.incident_id,
        service_name=validated.service_name,
        source_region=validated.source_region,
        drain_percentage=validated.drain_percentage,
        approver_decision="approved_by_oncall_engineer",
        execution_id=execution_id,
        next_steps=(
            f"Traffic controller job {execution_id} shifted {validated.drain_percentage}% "
            f"away from '{validated.source_region}'. Monitor secondary region latency and saturation."
        ),
    ).model_dump()
