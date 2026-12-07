"""Tests for Category 1: Tool & Interface Design (docstrings, naming, JSON schemas, guided errors)."""

from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from incident_commander.schemas.models import (
    TelemetryQueryInput,
    ToolErrorResponse,
    export_all_tool_json_schemas,
)
from incident_commander.tools import (
    execute_approved_service_rollback,
    execute_approved_traffic_drain,
    fetch_service_telemetry_and_error_logs,
    inspect_recent_service_deployments,
    record_incident_timeline_entry,
    search_incident_runbooks_and_postmortems,
    validate_remediation_blast_radius,
)

ALL_TOOLS = [
    fetch_service_telemetry_and_error_logs,
    inspect_recent_service_deployments,
    search_incident_runbooks_and_postmortems,
    record_incident_timeline_entry,
    validate_remediation_blast_radius,
    execute_approved_service_rollback,
    execute_approved_traffic_drain,
]


def test_all_tools_have_comprehensive_docstrings_covering_every_parameter() -> None:
    """Every tool must document its purpose, every parameter, and return structure."""
    for tool_fn in ALL_TOOLS:
        doc = inspect.getdoc(tool_fn)
        assert doc is not None and len(doc) >= 180, f"{tool_fn.__name__} docstring too short"
        assert "Args:" in doc and "Returns:" in doc, f"{tool_fn.__name__} missing Args/Returns"
        sig = inspect.signature(tool_fn)
        for param_name in sig.parameters:
            assert param_name in doc, f"Parameter '{param_name}' undocumented in {tool_fn.__name__}"


def test_all_tool_names_are_descriptive_verb_noun_identifiers() -> None:
    """Tool names must be multi-word descriptive action+domain names (no generic names)."""
    generic_names = {"update", "query", "run", "do_action", "get_data", "fix"}
    for tool_fn in ALL_TOOLS:
        name = tool_fn.__name__
        assert name not in generic_names
        assert len(name.split("_")) >= 3, f"Tool name '{name}' should be specific verb+domain"


def test_explicit_json_schemas_enforce_strict_constraints() -> None:
    """Pydantic schemas must export JSON Schema and forbid undeclared fields."""
    schemas = export_all_tool_json_schemas()
    assert len(schemas) == len(ALL_TOOLS)
    for tool_fn in ALL_TOOLS:
        entry = schemas[tool_fn.__name__]
        assert entry["input_schema"].get("additionalProperties") is False
        assert "properties" in entry["input_schema"]
        assert "properties" in entry["output_schema"]
        assert "recovery_instructions" in entry["error_schema"]["properties"]

    with pytest.raises(ValidationError):
        TelemetryQueryInput(service_name="checkout-api", unexpected_field="nope")  # type: ignore[call-arg]


def test_guided_error_handling_returns_recovery_instructions_instead_of_crashing(
    knowledge_store,
) -> None:
    """Invalid arguments and unknown services must return structured recovery guidance."""
    unknown_svc = fetch_service_telemetry_and_error_logs("nonexistent-service")
    parsed = ToolErrorResponse.model_validate(unknown_svc)
    assert parsed.error_code == "UNKNOWN_SERVICE"
    assert parsed.retryable is True
    assert "checkout-api" in parsed.valid_options
    assert "valid_options" in parsed.recovery_instructions

    bad_format = fetch_service_telemetry_and_error_logs("INVALID SERVICE!!", lookback_minutes=99999)
    parsed_bad = ToolErrorResponse.model_validate(bad_format)
    assert parsed_bad.error_code == "INVALID_TELEMETRY_QUERY_ARGS"
    assert "kebab-case" in parsed_bad.recovery_instructions

    missing_rev = validate_remediation_blast_radius("checkout-api", "rollback")
    parsed_missing = ToolErrorResponse.model_validate(missing_rev)
    assert parsed_missing.error_code == "MISSING_TARGET_REVISION"
    assert "inspect_recent_service_deployments" in parsed_missing.recovery_instructions

    bad_timeline = record_incident_timeline_entry(
        incident_id="BAD-ID",
        service_name="checkout-api",
        event_type="unknown_type",
        summary="hi",
    )
    parsed_tl = ToolErrorResponse.model_validate(bad_timeline)
    assert parsed_tl.error_code == "INVALID_TIMELINE_ENTRY_ARGS"
    assert "INC-XXXX" in parsed_tl.recovery_instructions
