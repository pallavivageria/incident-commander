"""Synthetic SRE telemetry, deployments, runbooks, and historical postmortems.

All services, incident records, and sample PII strings in logs are completely
synthetic (RFC 5737 / RFC 2606 example values) designed to exercise end-to-end
triage, root-cause correlation, PII redaction, and HITL-gated remediation.
"""

from __future__ import annotations

from typing import Any

SERVICE_CATALOG: dict[str, dict[str, Any]] = {
    "checkout-api": {
        "environment": "prod-us-central1",
        "error_rate_percent": 18.4,
        "baseline_error_rate_percent": 0.12,
        "p99_latency_ms": 4850.0,
        "baseline_p99_latency_ms": 185.0,
        "cpu_saturation_percent": 89.2,
        "active_alerts": [
            "CheckoutAPI_High5xxErrorRate_SEV1",
            "CheckoutAPI_P99LatencySLOBreach",
            "CheckoutDB_ConnectionPoolExhausted",
        ],
        "downstream_dependents": ["order-fulfillment", "receipt-notifier", "loyalty-ledger"],
        "multi_region_failover_ready": True,
        "raw_error_logs": [
            {
                "timestamp": "2026-12-07T08:41:12Z",
                "severity": "CRITICAL",
                "error_signature": "HTTP_503_DB_POOL_EXHAUSTED",
                "message": (
                    "TimeoutError acquiring connection from checkout_pg_pool (active=200/200) "
                    "for customer alex.rivera@example.com from IP 198.51.100.42 "
                    "with header Authorization: Bearer fake_jwt_token_abc123xyz789"
                ),
                "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            },
            {
                "timestamp": "2026-12-07T08:42:05Z",
                "severity": "ERROR",
                "error_signature": "HTTP_503_DB_POOL_EXHAUSTED",
                "message": (
                    "Order submit aborted after 4500ms waiting on pool checkout_pg_pool; "
                    "contact phone 555-019-2834, card_ref 4532-0155-8892-1234"
                ),
                "trace_id": "7a9c1e2455b14ca8b2de818e0f1a2290",
            },
            {
                "timestamp": "2026-12-07T08:43:19Z",
                "severity": "ERROR",
                "error_signature": "SQLALCHEMY_QUEUE_POOL_OVERFLOW",
                "message": (
                    "QueuePool limit of size 20 overflow 10 reached after revision "
                    "checkout-v2.14.0-rc3 disabled statement_timeout and leaked idle transactions."
                ),
                "trace_id": "9f112d8843e9412fa0cc443a9b7d1104",
            },
        ],
        "deployments": [
            {
                "revision_id": "checkout-v2.14.0-rc3",
                "deployed_at": "2026-12-07T08:35:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "ACTIVE",
                "change_summary": (
                    "Enabled async ORM session caching and removed explicit connection release "
                    "hook in checkout cart handler (PR #4182)."
                ),
                "canary_passed": False,
            },
            {
                "revision_id": "checkout-v2.13.8",
                "deployed_at": "2026-12-05T16:10:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "PREVIOUS_HEALTHY",
                "change_summary": "Routine dependency patch; 48h zero-error soak verified.",
                "canary_passed": True,
            },
        ],
    },
    "payments-worker": {
        "environment": "prod-us-central1",
        "error_rate_percent": 7.6,
        "baseline_error_rate_percent": 0.08,
        "p99_latency_ms": 3120.0,
        "baseline_p99_latency_ms": 240.0,
        "cpu_saturation_percent": 41.0,
        "active_alerts": [
            "PaymentsWorker_RegionalPSPTimeout_SEV2",
        ],
        "downstream_dependents": ["checkout-api", "settlement-batch"],
        "multi_region_failover_ready": True,
        "raw_error_logs": [
            {
                "timestamp": "2026-12-07T08:30:11Z",
                "severity": "ERROR",
                "error_signature": "UPSTREAM_PSP_GATEWAY_TIMEOUT",
                "message": (
                    "Upstream payment gateway in us-central1 timed out after 3000ms "
                    "for merchant_contact billing-ops@example.org (ip=203.0.113.19)."
                ),
                "trace_id": "2c884a1190df47a1b3ee991c7d8812aa",
            },
        ],
        "deployments": [
            {
                "revision_id": "payments-v5.4.1",
                "deployed_at": "2026-12-02T11:00:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "ACTIVE",
                "change_summary": "Updated retry jitter parameters; stable for 5 days.",
                "canary_passed": True,
            },
            {
                "revision_id": "payments-v5.4.0",
                "deployed_at": "2026-11-28T09:15:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "PREVIOUS_HEALTHY",
                "change_summary": "Added idempotency header tracing.",
                "canary_passed": True,
            },
        ],
    },
    "auth-gateway": {
        "environment": "prod-us-central1",
        "error_rate_percent": 0.04,
        "baseline_error_rate_percent": 0.05,
        "p99_latency_ms": 42.0,
        "baseline_p99_latency_ms": 45.0,
        "cpu_saturation_percent": 28.5,
        "active_alerts": [],
        "downstream_dependents": ["checkout-api", "payments-worker", "user-profile-api"],
        "multi_region_failover_ready": False,
        "raw_error_logs": [],
        "deployments": [
            {
                "revision_id": "auth-v3.9.2",
                "deployed_at": "2026-12-06T14:20:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "ACTIVE",
                "change_summary": "JWKS key cache refresh interval tuned to 15m.",
                "canary_passed": True,
            },
            {
                "revision_id": "auth-v3.9.1",
                "deployed_at": "2026-11-30T10:00:00Z",
                "deployed_by": "cloudbuild-cd-bot",
                "status": "PREVIOUS_HEALTHY",
                "change_summary": "Previous baseline release.",
                "canary_passed": True,
            },
        ],
    },
}

SEED_KNOWLEDGE_DOCUMENTS: list[dict[str, Any]] = [
    {
        "doc_id": "RB-CHECKOUT-001",
        "doc_type": "runbook",
        "service_name": "checkout-api",
        "title": "Checkout API Database Connection Pool Exhaustion & Rapid Rollback",
        "summary": (
            "When checkout-api exhibits HTTP 503 DB_POOL_EXHAUSTED or SQLAlchemy QueuePool "
            "overflow immediately following a deployment (within 30 minutes) and canary failed, "
            "immediately validate blast radius and roll back to the last_known_good_revision_id "
            "after obtaining on-call engineer approval. Verify pool saturation drops below 40% "
            "within 5 minutes post-rollback."
        ),
        "safety_constraints": [
            "Confirm target revision has status PREVIOUS_HEALTHY and canary_passed=true.",
            "Validate downstream impact on order-fulfillment and receipt-notifier.",
            "Human on-call confirmation is mandatory before executing production rollback.",
        ],
    },
    {
        "doc_id": "PM-2025-114",
        "doc_type": "postmortem",
        "service_name": "checkout-api",
        "title": "Postmortem INC-3902: ORM Session Leak Caused Checkout 503 Outage",
        "summary": (
            "A prior release omitted explicit session teardown in an async handler, exhausting "
            "the 200-connection PostgreSQL pool within 6 minutes. Rolling back to the prior "
            "verified healthy revision restored 99.95% availability in 3 minutes; restarting pods "
            "without rollback only delayed recurrence by 4 minutes."
        ),
        "safety_constraints": [
            "Do not merely restart pods when a recent deployment introduced a connection leak; "
            "roll back to the last known good revision.",
        ],
    },
    {
        "doc_id": "RB-PAYMENTS-002",
        "doc_type": "runbook",
        "service_name": "payments-worker",
        "title": "Regional Payment Gateway Timeout Mitigation via Controlled Traffic Drain",
        "summary": (
            "When payments-worker shows UPSTREAM_PSP_GATEWAY_TIMEOUT isolated to a single region "
            "with no recent bad deployment, initiate a controlled regional traffic drain of "
            "25% to 50% away from the degraded region to secondary regions. Never drain >50% "
            "in a single step without confirming multi-region failover readiness."
        ),
        "safety_constraints": [
            "Verify multi_region_failover_ready=true before draining traffic.",
            "Cap initial single-step drain at <=50% unless explicitly overridden by Incident Commander.",
            "Human on-call confirmation is mandatory before mutating load balancer weights.",
        ],
    },
    {
        "doc_id": "RB-AUTH-003",
        "doc_type": "runbook",
        "service_name": "auth-gateway",
        "title": "Auth Gateway High-Blast-Radius Safeguard Policy",
        "summary": (
            "auth-gateway sits on the critical path for all microservices and currently lacks "
            "warm multi-region failover. Avoid traffic drains exceeding 20% and prefer read-only "
            "observation when error rates remain within normal 7-day baseline (<0.2%)."
        ),
        "safety_constraints": [
            "Do not perform mutations when error_rate_percent is within normal baseline.",
            "Never drain traffic from auth-gateway when multi_region_failover_ready=false.",
        ],
    },
]
