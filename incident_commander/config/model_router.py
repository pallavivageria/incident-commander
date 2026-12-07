"""Strategic Model Routing separating fast operational tasks from deep reasoning.

Routes latency-sensitive, high-throughput tasks (log extraction, runbook search,
history compaction, deterministic remediation dispatch) to Gemini Flash while
reserving Gemini Pro for multi-signal root-cause analysis, safety self-evaluation,
and executive incident coordination.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from incident_commander.config.settings import Settings


class TaskComplexity(StrEnum):
    """Explicit workload tiers used to select the optimal Gemini model."""

    FAST_TRIAGE = "fast_triage"
    KNOWLEDGE_RETRIEVAL = "knowledge_retrieval"
    HISTORY_COMPACTION = "history_compaction"
    ACTION_EXECUTION = "action_execution"
    ROOT_CAUSE_REASONING = "root_cause_reasoning"
    SAFETY_CRITIQUE = "safety_critique"
    EXECUTIVE_COORDINATION = "executive_coordination"


@dataclass(frozen=True)
class ModelRoute:
    """Auditable routing decision returned by ``ModelRouter``."""

    task: TaskComplexity
    model_name: str
    tier: str
    temperature: float
    rationale: str


_FAST_TASKS = frozenset(
    {
        TaskComplexity.FAST_TRIAGE,
        TaskComplexity.KNOWLEDGE_RETRIEVAL,
        TaskComplexity.HISTORY_COMPACTION,
        TaskComplexity.ACTION_EXECUTION,
    }
)


class ModelRouter:
    """Routes agent workloads to Flash vs. Pro models with deterministic policy."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def route(self, task: TaskComplexity) -> ModelRoute:
        """Select the optimal model and decoding profile for a task tier.

        Args:
            task: The semantic complexity tier of the agent or subsystem.

        Returns:
            A ``ModelRoute`` capturing the selected model, tier, temperature, and
            human-readable justification for telemetry and auditing.
        """
        if task in _FAST_TASKS:
            return ModelRoute(
                task=task,
                model_name=self._settings.fast_model_name,
                tier="flash",
                temperature=0.1,
                rationale=(
                    f"Routed {task.value} to {self._settings.fast_model_name} for low-latency "
                    "structured tool invocation and cost efficiency."
                ),
            )

        temperature = 0.0 if task == TaskComplexity.SAFETY_CRITIQUE else 0.2
        return ModelRoute(
            task=task,
            model_name=self._settings.reasoning_model_name,
            tier="pro",
            temperature=temperature,
            rationale=(
                f"Routed {task.value} to {self._settings.reasoning_model_name} for multi-step "
                "causal synthesis, blast-radius evaluation, and policy verification."
            ),
        )

    def routing_table(self) -> dict[str, dict[str, str | float]]:
        """Export the full routing policy table for observability and documentation."""
        return {
            task.value: {
                "model": route.model_name,
                "tier": route.tier,
                "temperature": route.temperature,
                "rationale": route.rationale,
            }
            for task in TaskComplexity
            for route in [self.route(task)]
        }
