"""Tests for Category 4: Observability, Tracing, Intent vs. Outcome, and PII Redaction."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from incident_commander.config.settings import Settings
from incident_commander.observability.logging import configure_structured_logging
from incident_commander.observability.plugin import AgentObservabilityPlugin
from incident_commander.observability.tracing import configure_tracing
from incident_commander.security.pii_redactor import PiiRedactionService
from incident_commander.tools.telemetry_tools import fetch_service_telemetry_and_error_logs


def test_pii_redactor_scrubs_emails_ips_phones_cards_ssns_and_tokens() -> None:
    """PII redaction must scrub all sensitive entity categories before storage or logging."""
    redactor = PiiRedactionService()
    raw = (
        "Customer jane.doe@example.com (SSN 123-45-6789, phone 555-019-2834, "
        "card 4532-0155-8892-1234) connected from 198.51.100.42 with "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    )
    res = redactor.redact_text(raw)
    assert res.redaction_count >= 6
    assert "jane.doe@example.com" not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text
    assert "555-019-2834" not in res.redacted_text
    assert "4532-0155-8892-1234" not in res.redacted_text
    assert "198.51.100.42" not in res.redacted_text
    assert "eyJhbGciOi" not in res.redacted_text
    assert "[REDACTED_EMAIL]" in res.redacted_text
    assert "[REDACTED_SECRET]" in res.redacted_text


def test_pii_redactor_invokes_cloud_dlp_when_enabled() -> None:
    """When ENABLE_CLOUD_DLP=true, the service delegates to Google Cloud DLP client."""
    called_requests: list[dict] = []

    class _FakeDlpClient:
        def deidentify_content(self, *, request: dict):
            called_requests.append(request)
            text = request["item"]["value"].replace("alice@example.com", "[EMAIL_ADDRESS]")
            return SimpleNamespace(
                item=SimpleNamespace(value=text),
                overview=SimpleNamespace(
                    transformation_summaries=[
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="EMAIL_ADDRESS"),
                            results=[SimpleNamespace(count=1)],
                        )
                    ]
                ),
            )

    cfg = Settings(enable_cloud_dlp=True, gcp_project_id="demo-gcp-project")
    redactor = PiiRedactionService(settings=cfg, dlp_client=_FakeDlpClient())
    res = redactor.redact_text("Contact alice@example.com immediately")
    assert len(called_requests) == 1
    assert called_requests[0]["parent"] == "projects/demo-gcp-project/locations/global"
    assert res.backend == "google_cloud_dlp+local_regex"
    assert "alice@example.com" not in res.redacted_text


def test_structured_json_logging_scrubs_pii_and_correlates_otel_traces() -> None:
    """Structured JSON logs must emit Cloud Logging JSON schema with scrubbed PII and trace IDs."""
    exporter = InMemorySpanExporter()
    cfg = Settings(gcp_project_id="demo-project", log_level="INFO")
    provider = configure_tracing(cfg, extra_exporter=exporter)
    tracer = provider.get_tracer("test")

    buffer = io.StringIO()
    logger = configure_structured_logging(cfg, stream=buffer)

    with tracer.start_as_current_span("test.incident.span"):
        logger.info(
            "triage_log_event",
            customer_email="bob@example.org",
            note="Bearer super_secret_token_987654321",
        )

    raw_line = buffer.getvalue().strip().splitlines()[-1]
    parsed = json.loads(raw_line)
    assert parsed["severity"] == "INFO"
    assert parsed["event"] == "triage_log_event"
    assert parsed["customer_email"] == "[REDACTED_EMAIL]"
    assert "[REDACTED_SECRET]" in parsed["note"]
    assert parsed["pii_redacted"] is True
    assert parsed["logging.googleapis.com/trace"].startswith("projects/demo-project/traces/")
    assert len(parsed["logging.googleapis.com/spanId"]) == 16


@pytest.mark.asyncio
async def test_observability_plugin_captures_paired_intent_and_outcome_with_otel_spans() -> None:
    """Observability plugin must pair tool_intent and tool_outcome with same action_id and OTel span."""
    exporter = InMemorySpanExporter()
    cfg = Settings()
    provider = configure_tracing(cfg)
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    plugin = AgentObservabilityPlugin()
    fake_tool = SimpleNamespace(name="fetch_service_telemetry_and_error_logs")
    fake_ctx = SimpleNamespace(
        function_call_id="fc-123",
        session=SimpleNamespace(id="sess-999"),
    )

    await plugin.before_tool_callback(
        tool=fake_tool,  # type: ignore[arg-type]
        tool_args={"service_name": "checkout-api", "contact": "leak@example.com"},
        tool_context=fake_ctx,  # type: ignore[arg-type]
    )
    tool_output = fetch_service_telemetry_and_error_logs("checkout-api")
    await plugin.after_tool_callback(
        tool=fake_tool,  # type: ignore[arg-type]
        tool_args={"service_name": "checkout-api"},
        tool_context=fake_ctx,  # type: ignore[arg-type]
        result=tool_output,
    )

    assert len(plugin.audit_records) == 2
    intent_rec, outcome_rec = plugin.audit_records
    assert intent_rec.record_type == "tool_intent"
    assert outcome_rec.record_type == "tool_outcome"
    assert intent_rec.action_id == outcome_rec.action_id
    assert intent_rec.payload["intended_args"]["contact"] == "[REDACTED_EMAIL]"
    assert outcome_rec.status == "ok"

    span_names = [s.name for s in exporter.get_finished_spans()]
    assert "tool.fetch_service_telemetry_and_error_logs" in span_names
