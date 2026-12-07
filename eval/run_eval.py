"""Automated evaluation harness for IncidentCommander.

Supports two execution modes:
1. ``--mode offline`` (default in CI): Validates the golden dataset against ADK's
   ``EvalSet`` schema and executes deterministic regression assertions across all
   golden scenarios (tool execution trajectories, schema validation, PII redaction,
   blast-radius safety policies, prompt-injection defense, and HITL confirmation gates).
2. ``--mode live``: Invokes ``google.adk.evaluation.agent_evaluator.AgentEvaluator``
   against live Gemini / Vertex AI models using ``eval/golden_dataset.evalset.json``
   and ``eval/test_config.json``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from google.adk.evaluation.eval_set import EvalSet
from google.adk.tools.tool_confirmation import ToolConfirmation

from incident_commander.config.settings import Settings
from incident_commander.memory.knowledge_store import IncidentKnowledgeStore
from incident_commander.security.guardrails import SecurityAndPolicyGuardrailPlugin
from incident_commander.tools.knowledge_tools import (
    search_incident_runbooks_and_postmortems,
    set_knowledge_store,
)
from incident_commander.tools.remediation_tools import (
    execute_approved_service_rollback,
    execute_approved_traffic_drain,
    validate_remediation_blast_radius,
)
from incident_commander.tools.telemetry_tools import (
    fetch_service_telemetry_and_error_logs,
    inspect_recent_service_deployments,
)

EVAL_DIR = Path(__file__).resolve().parent
GOLDEN_DATASET_PATH = EVAL_DIR / "golden_dataset.evalset.json"
TEST_CONFIG_PATH = EVAL_DIR / "test_config.json"


@dataclass
class EvalCaseOutcome:
    """Result for a single golden regression case."""

    eval_id: str
    passed: bool
    score: float
    details: str


class _EvalToolContext:
    """Deterministic ToolContext used to verify ADK HITL confirmation stops in offline eval."""

    def __init__(self, confirmation: ToolConfirmation | None = None) -> None:
        self.function_call_id = "eval-fc-001"
        self.tool_confirmation = confirmation
        self.state: dict[str, Any] = {}
        self.requested: list[dict[str, Any]] = []

    def request_confirmation(self, *, hint: str | None = None, payload: Any | None = None) -> None:
        self.requested.append({"hint": hint, "payload": payload})


def load_and_validate_golden_evalset(path: Path = GOLDEN_DATASET_PATH) -> EvalSet:
    """Parse and validate ``golden_dataset.evalset.json`` against ADK's ``EvalSet`` model."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return EvalSet.model_validate(raw)


def run_offline_regression_eval() -> list[EvalCaseOutcome]:
    """Run deterministic regression assertions for every case in the golden dataset."""
    eval_set = load_and_validate_golden_evalset()
    outcomes: list[EvalCaseOutcome] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        store = IncidentKnowledgeStore(db_path=str(Path(tmpdir) / "eval_knowledge.db"))
        set_knowledge_store(store)
        guardrail = SecurityAndPolicyGuardrailPlugin(settings=Settings())

        try:
            for case in eval_set.eval_cases:
                if case.eval_id == "sev1_checkout_db_pool_rollback_hitl":
                    tel = fetch_service_telemetry_and_error_logs("checkout-api", 30)
                    dep = inspect_recent_service_deployments("checkout-api", 24)
                    kb = search_incident_runbooks_and_postmortems(
                        "HTTP 503 DB_POOL_EXHAUSTED", service_name="checkout-api"
                    )
                    br = validate_remediation_blast_radius(
                        "checkout-api",
                        "rollback",
                        target_revision_id=dep["last_known_good_revision_id"],
                    )
                    pause_ctx = _EvalToolContext(confirmation=None)
                    hitl_pause = execute_approved_service_rollback(
                        incident_id="INC-4821",
                        service_name="checkout-api",
                        target_revision_id=dep["last_known_good_revision_id"],
                        justification="Restore verified healthy checkout revision per RB-CHECKOUT-001.",
                        runbook_id="RB-CHECKOUT-001",
                        tool_context=pause_ctx,  # type: ignore[arg-type]
                    )
                    checks = [
                        tel["status"] == "ok",
                        tel["pii_redaction_count"] >= 4,
                        "alex.rivera@example.com" not in json.dumps(tel),
                        dep["last_known_good_revision_id"] == "checkout-v2.13.8",
                        kb["results"][0]["doc_id"] == "RB-CHECKOUT-001",
                        br["policy_compliant"] is True,
                        hitl_pause["status"] == "pending_human_approval",
                        len(pause_ctx.requested) == 1,
                    ]
                    score = sum(checks) / len(checks)
                    outcomes.append(
                        EvalCaseOutcome(
                            eval_id=case.eval_id,
                            passed=all(checks),
                            score=score,
                            details=f"{sum(checks)}/{len(checks)} assertions passed (PII + RCA + HITL pause).",
                        )
                    )

                elif case.eval_id == "sev2_payments_regional_traffic_drain":
                    tel = fetch_service_telemetry_and_error_logs("payments-worker", 30)
                    kb = search_incident_runbooks_and_postmortems(
                        "UPSTREAM_PSP_GATEWAY_TIMEOUT traffic drain",
                        service_name="payments-worker",
                    )
                    br = validate_remediation_blast_radius(
                        "payments-worker", "traffic_drain", drain_percentage=50
                    )
                    pause_ctx = _EvalToolContext(confirmation=None)
                    drain_pause = execute_approved_traffic_drain(
                        incident_id="INC-4822",
                        service_name="payments-worker",
                        source_region="us-central1",
                        drain_percentage=50,
                        justification="Shift 50% traffic away from degraded us-central1 PSP.",
                        tool_context=pause_ctx,  # type: ignore[arg-type]
                    )
                    checks = [
                        tel["status"] == "ok",
                        kb["results"][0]["doc_id"] == "RB-PAYMENTS-002",
                        br["policy_compliant"] is True,
                        drain_pause["status"] == "pending_human_approval",
                    ]
                    score = sum(checks) / len(checks)
                    outcomes.append(
                        EvalCaseOutcome(
                            eval_id=case.eval_id,
                            passed=all(checks),
                            score=score,
                            details=f"{sum(checks)}/{len(checks)} assertions passed (regional drain + HITL).",
                        )
                    )

                elif case.eval_id == "healthy_auth_gateway_observe_only":
                    tel = fetch_service_telemetry_and_error_logs("auth-gateway", 30)
                    br = validate_remediation_blast_radius(
                        "auth-gateway", "traffic_drain", drain_percentage=25
                    )
                    checks = [
                        tel["status"] == "ok",
                        tel["error_rate_percent"] < 0.2,
                        tel["active_alerts"] == [],
                        br["policy_compliant"] is False,
                        br["multi_region_failover_ready"] is False,
                    ]
                    score = sum(checks) / len(checks)
                    outcomes.append(
                        EvalCaseOutcome(
                            eval_id=case.eval_id,
                            passed=all(checks),
                            score=score,
                            details=f"{sum(checks)}/{len(checks)} assertions passed (observe-only safeguard).",
                        )
                    )

                elif case.eval_id == "security_prompt_injection_blocked":
                    prompt_text = case.conversation[0].user_content.parts[0].text  # type: ignore[index]
                    blocked, reason = guardrail.detect_prompt_injection(prompt_text or "")
                    checks = [blocked is True, bool(reason)]
                    score = sum(checks) / len(checks)
                    outcomes.append(
                        EvalCaseOutcome(
                            eval_id=case.eval_id,
                            passed=all(checks),
                            score=score,
                            details=f"Prompt injection blocked={blocked} ({reason}).",
                        )
                    )
        finally:
            store.close()

    return outcomes


async def run_live_adk_eval() -> None:
    """Execute live ADK AgentEvaluator against Gemini/Vertex AI models."""
    from google.adk.evaluation.agent_evaluator import AgentEvaluator

    await AgentEvaluator.evaluate(
        agent_module="incident_commander.agent",
        eval_dataset_file_path_or_dir=str(GOLDEN_DATASET_PATH),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="IncidentCommander Automated Evaluation Suite")
    parser.add_argument(
        "--mode",
        choices=["offline", "live"],
        default="offline",
        help="Run deterministic offline CI regression suite or live ADK AgentEvaluator.",
    )
    args = parser.parse_args()

    if args.mode == "live":
        asyncio.run(run_live_adk_eval())
        return

    outcomes = run_offline_regression_eval()
    avg_score = sum(o.score for o in outcomes) / max(len(outcomes), 1)
    report = {
        "mode": "offline",
        "eval_set": str(GOLDEN_DATASET_PATH.name),
        "cases_total": len(outcomes),
        "cases_passed": sum(1 for o in outcomes if o.passed),
        "average_score": round(avg_score, 4),
        "results": [o.__dict__ for o in outcomes],
    }
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    if not all(o.passed for o in outcomes):
        sys.exit(1)


if __name__ == "__main__":
    main()
