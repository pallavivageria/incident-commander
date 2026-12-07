"""Tests for Category 5: Automated Evaluation Suite & Offline Demo Integrity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.run_eval import (
    TEST_CONFIG_PATH,
    load_and_validate_golden_evalset,
    run_offline_regression_eval,
)
from incident_commander.runner import run_offline_demo


def test_golden_evalset_conforms_to_adk_schema_and_passes_regression() -> None:
    """Golden dataset must parse cleanly as an ADK EvalSet and pass 100% of offline cases."""
    eval_set = load_and_validate_golden_evalset()
    assert eval_set.eval_set_id == "incident_commander_golden_v1"
    assert len(eval_set.eval_cases) == 4

    test_cfg = json.loads(TEST_CONFIG_PATH.read_text(encoding="utf-8"))
    assert test_cfg["criteria"]["tool_trajectory_avg_score"] >= 0.8

    outcomes = run_offline_regression_eval()
    assert len(outcomes) == 4
    assert all(o.passed for o in outcomes), f"Failed eval cases: {outcomes}"


@pytest.mark.asyncio
async def test_offline_demo_runs_cleanly_end_to_end() -> None:
    """The CLI --demo path must execute all 5 AgentOps pillars without errors."""
    summary = await run_offline_demo()
    assert summary["pii_redactions_in_logs"] >= 4
    assert summary["matched_runbook_id"] == "RB-CHECKOUT-001"
    assert summary["guided_error_code"] == "UNKNOWN_SERVICE"
    assert summary["blast_radius_policy_compliant"] is True
    assert "[REDACTED_EMAIL]" in summary["timeline_redacted_summary"]
    assert summary["hitl_phase_1_status"] == "pending_human_approval"
    assert summary["hitl_phase_2_status"] == "executed"
    assert summary["async_memory_jobs_completed"] == 1


def test_terraform_iac_and_agent_manifest_exist_without_hardcoded_secrets() -> None:
    """Repository must ship Terraform IaC, agent.yaml, and zero hardcoded credentials."""
    repo_root = Path(__file__).resolve().parent.parent
    assert (repo_root / "infra" / "terraform" / "main.tf").is_file()
    assert (repo_root / "infra" / "terraform" / "variables.tf").is_file()
    assert (repo_root / "infra" / "terraform" / "outputs.tf").is_file()
    assert (repo_root / "agent.yaml").is_file()
    assert (repo_root / ".github" / "workflows" / "ci.yml").is_file()
    assert not (repo_root / ".env").exists()
