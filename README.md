# IncidentCommander — Autonomous Multi-Agent Cloud SRE Triage & Remediation

**Track:** Enterprise Agents  
**Framework:** Google Agent Development Kit (ADK) + Google Cloud (`agents-cli`, Vertex AI, Cloud DLP, Cloud Trace, Cloud Logging, Model Armor, Secret Manager, Cloud SQL, Cloud Run, Terraform)

---

## Problem & Solution

### The Problem
During high-severity production incidents (SEV-1 / SEV-2), on-call Site Reliability Engineers (SREs) lose critical Mean Time to Resolution (MTTR) minutes manually switching between metric dashboards, noisy error logs, deployment histories, and scattered runbooks—while simultaneously risking:
1. **Sensitive data leaks** when raw error logs containing customer emails, IPs, payment refs, or bearer tokens are copied into chats, logs, or postmortem notes.
2. **Unsafe automated actions** if an AI agent executes a production rollback or regional traffic drain without quantifying blast radius or obtaining explicit human approval.
3. **Context bloat & lost institutional memory** across long multi-turn incident timelines.

### The Solution
**IncidentCommander** is a governed, multi-agent SRE Incident Response system built with **Google ADK** that automates parallel evidence gathering, deep root-cause synthesis, independent safety self-evaluation, and **Human-in-the-Loop (HITL)** gated remediation—while enforcing enterprise AgentOps best practices across observability, PII redaction, context compaction, persistent memory, automated evaluation, and Terraform Infrastructure-as-Code.

---

## Multi-Agent Architecture

```mermaid
flowchart TD
    User[On-Call SRE / Alert] --> SecPlugin[ADK SecurityAndPolicyGuardrailPlugin\nModel Armor + Prompt Injection + Tool RBAC]
    SecPlugin --> ObsPlugin[ADK AgentObservabilityPlugin\nStructured JSON Intent/Outcome + OpenTelemetry Spans]
    ObsPlugin --> Coord[IncidentCommanderCoordinator\nLlmAgent · Gemini 2.5 Pro]

    Coord --> Pipe[IncidentResponsePipeline\nADK SequentialAgent]

    subgraph Pipe [SequentialAgent Workflow]
        direction TB
        subgraph Parallel [ParallelEvidenceGatherer · ADK ParallelAgent]
            Tel[TelemetryCollectorAgent\nGemini 2.5 Flash\nMetrics + PII-Redacted Logs + Deployments]
            KB[RunbookResearcherAgent\nGemini 2.5 Flash\nSemantic Runbook & Postmortem Search]
        end

        Parallel --> RCA[RootCauseAnalystAgent\nGemini 2.5 Pro\nCorrelates Signals + Blast-Radius Check]
        RCA --> Critic[RemediationSafetyCriticAgent\nGemini 2.5 Pro · Temp 0.0\nSelf-Evaluation Guardrail · Zero Mutating Tools]
        Critic --> Exec[RemediationExecutionAgent\nGemini 2.5 Flash\nHITL ToolConfirmation Rollback / Traffic Drain]
    end

    Exec -->|Explicit Pause| HITL{Human On-Call\nConfirmation Gate}
    HITL -->|Approved| Execute[Execute Rollback / Drain +\nRecord Audit Timeline]
    HITL -->|Rejected| Cancel[Cancel Safely + Log Decision]

    Coord -. Non-blocking asyncio Task .-> AsyncMem[AsyncMemoryConsolidator\nCloud DLP Redaction -> Persistent Vector / Memory Bank]
    Coord <--> SessionDB[(Persistent Session State\nCloud SQL PostgreSQL / SQLite)]
    Coord <--> Compact[ADK EventsCompactionConfig\n+ ContextCacheConfig]
```

---

## AgentOps Code Review Matrix (95 / 95 Evidence Map)

| Category | Criterion | Implementation Evidence |
|---|---|---|
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Every tool in [`incident_commander/tools/`](incident_commander/tools/) includes complete Google-style docstrings describing purpose, every argument, constraints, return schema, and side effects (enforced by [`tests/test_tools_and_schemas.py`](tests/test_tools_and_schemas.py)). |
| | Descriptive Naming | Specific verb-noun names: `fetch_service_telemetry_and_error_logs`, `inspect_recent_service_deployments`, `search_incident_runbooks_and_postmortems`, `record_incident_timeline_entry`, `validate_remediation_blast_radius`, `execute_approved_service_rollback`, `execute_approved_traffic_drain`. |
| | Explicit JSON Schemas | Strict Pydantic v2 input/output models (`extra="forbid"`, regex ID validation, bounded ranges, enums) in [`incident_commander/schemas/models.py`](incident_commander/schemas/models.py) with `export_all_tool_json_schemas()`. |
| | Guided Error Handling | Structured `ToolErrorResponse` envelopes with `error_code`, `retryable`, `valid_options`, and explicit `recovery_instructions` returned on validation/domain errors (and `on_tool_error_callback` safety net). |
| **2. Context & Memory** | Robust System Instructions | Per-agent operational constitutions in [`incident_commander/prompts/constitutions.py`](incident_commander/prompts/constitutions.py) defining Persona, Domain Rules, Anti-Injection Boundaries, Tool Discipline, HITL Escalation, and Output Contracts. |
| | History Compaction | ADK `EventsCompactionConfig` (`LlmEventSummarizer` on Flash with `compaction_interval=4`, `overlap_size=1`, `token_threshold=12000`, `event_retention_size=4`) + `ContextCacheConfig` in [`incident_commander/agent.py`](incident_commander/agent.py). |
| | Persistent Session State | ADK `DatabaseSessionService` (Cloud SQL PostgreSQL in GCP / SQLite locally) + `VertexAiSessionService` factory in [`incident_commander/memory/session_store.py`](incident_commander/memory/session_store.py) and persistent SQLite semantic vector store + `VertexAiMemoryBankService` in [`incident_commander/memory/knowledge_store.py`](incident_commander/memory/knowledge_store.py). |
| | Async Memory Operations | Non-blocking `asyncio.create_task` memory extraction & consolidation (`AsyncMemoryConsolidator` + `AsyncMemoryConsolidationPlugin`) with `asyncio.to_thread`, concurrency semaphore, PII redaction, and graceful `drain()` in [`incident_commander/memory/async_memory.py`](incident_commander/memory/async_memory.py). |
| **3. Orchestration & Logic** | Multi-Agent Patterns | ADK `LlmAgent` Coordinator -> `SequentialAgent` (`incident_response_pipeline`) -> `ParallelAgent` (`parallel_evidence_gatherer`) + `RootCauseAnalystAgent` + `RemediationSafetyCriticAgent` + `RemediationExecutionAgent` in [`incident_commander/agents/`](incident_commander/agents/). |
| | Strategic Model Routing | Dedicated `ModelRouter` in [`incident_commander/config/model_router.py`](incident_commander/config/model_router.py) routing fast triage, retrieval, compaction, and execution to `gemini-2.5-flash` and complex RCA, coordination, and safety critique to `gemini-2.5-pro`. |
| | Guardrails & Policy Plugins | `SecurityAndPolicyGuardrailPlugin(BasePlugin)` (prompt-injection defense, Google Cloud Model Armor hook, strict tool allowlist, blast-radius policy checks, output PII scrubbing) in [`incident_commander/security/guardrails.py`](incident_commander/security/guardrails.py) + independent LLM-as-a-judge `RemediationSafetyCriticAgent` in [`incident_commander/agents/critic_agent.py`](incident_commander/agents/critic_agent.py). |
| | Human-in-the-Loop Hooks | Explicit ADK `ToolConfirmation` pauses (`tool_context.request_confirmation(hint=..., payload=...)`) with `ResumabilityConfig(is_resumable=True)` on `execute_approved_service_rollback` and `execute_approved_traffic_drain` in [`incident_commander/tools/remediation_tools.py`](incident_commander/tools/remediation_tools.py). |
| **4. Observability & Tracing** | Structured JSON Logging | `structlog` JSON pipeline formatted for Google Cloud Logging (`severity`, `timestamp`, `logging.googleapis.com/trace`, `logging.googleapis.com/spanId`) in [`incident_commander/observability/logging.py`](incident_commander/observability/logging.py). |
| | Intent vs. Outcome Capture | `AgentObservabilityPlugin(BasePlugin)` in [`incident_commander/observability/plugin.py`](incident_commander/observability/plugin.py) logging correlated `agent_intent`/`agent_outcome` and `tool_intent`/`tool_outcome` records paired by `action_id` and `trace_id`. |
| | Distributed Tracing | OpenTelemetry SDK (`TracerProvider`, nested agent/tool/memory spans, `CloudTraceSpanExporter`) in [`incident_commander/observability/tracing.py`](incident_commander/observability/tracing.py). |
| | PII Redaction | `PiiRedactionService` backed by **Google Cloud DLP (Sensitive Data Protection API)** with deterministic local regex fallback in [`incident_commander/security/pii_redactor.py`](incident_commander/security/pii_redactor.py), wired into logs, raw tool outputs, timeline writes, and async memory persistence. |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | ADK `EvalSet` golden dataset ([`eval/golden_dataset.evalset.json`](eval/golden_dataset.evalset.json)), [`eval/test_config.json`](eval/test_config.json), [`eval/run_eval.py`](eval/run_eval.py) (offline CI regression + live `AgentEvaluator`), full `pytest` suite, and GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). |
| | Infrastructure as Code | Complete Terraform stack in [`infra/terraform/`](infra/terraform/) provisioning GCP APIs, least-privilege IAM SA, Artifact Registry, Secret Manager, Cloud SQL, and Cloud Run + **`agents-cli` (`google-agents-cli`)** & **`adk` CLI** workflows documented below. |
| | Secure Secret Management | `SecretManagerProvider` backed by Google Cloud Secret Manager in [`incident_commander/config/secrets.py`](incident_commander/config/secrets.py), zero hardcoded API keys, `.env.example` template only, and static secret scanning in CI. |

---

## Quickstart (Local Hybrid Mode)

### Prerequisites
- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/) (recommended package manager)

### 1. Install Dependencies
```bash
git clone https://github.com/pallavivageria/incident-commander.git
cd incident-commander
uv sync --extra dev
```
For full Google Cloud integrations (Secret Manager, Cloud DLP, Cloud Trace, Cloud SQL):
```bash
uv sync --extra dev --extra gcp
```

### 2. Run the Offline End-to-End AgentOps Demo (Zero API Keys Required)
```bash
uv run python -m incident_commander.runner --demo
```
This runs a deterministic simulation showing:
- PII/secret redaction across logs, timelines, and memory
- Guided error-recovery response on an unknown service
- Blast-radius verification and HITL `ToolConfirmation` pause -> human approval -> execution
- Non-blocking `asyncio` background memory consolidation
- Structured JSON logs with OpenTelemetry `trace_id` / `span_id` correlation

### 3. Run Unit Tests & Automated Golden Evaluation Suite
```bash
uv run pytest
uv run python eval/run_eval.py --mode offline
uv run ruff check incident_commander tests eval
```

### 4. Run Live with Gemini / Vertex AI (ADK & Google Cloud `agents-cli`)

Configure credentials securely (never commit `.env`):
```bash
cp .env.example .env
# Option A (Local dev): set GEMINI_API_KEY in .env
# Option B (Vertex AI ADC): set GOOGLE_GENAI_USE_VERTEXAI=TRUE and GCP_PROJECT_ID
# Option C (GCP Production): set USE_SECRET_MANAGER=true and GCP_PROJECT_ID
```

#### Using Google Cloud **`agents-cli`** (`google-agents-cli`)
This project ships an `agent.yaml` manifest and standard ADK exports (`app`, `root_agent`) compatible with the unified Google Cloud **Agents CLI** (the successor to `agent-starter-pack`):
```bash
# Bootstrap toolchain (one-time)
uvx google-agents-cli setup

# Launch local interactive playground with trace inspection
uvx google-agents-cli playground

# Run automated agent evaluation
uvx google-agents-cli eval run

# Deploy to Google Cloud Run / Vertex AI Agent Runtime
uvx google-agents-cli deploy
```

#### Using the ADK CLI directly
```bash
# Interactive web playground (supports visual HITL ToolConfirmation approval dialogs)
uv run adk web .

# Single-turn CLI test
uv run python -m incident_commander.runner \
  --prompt "SEV-1 INC-4821: checkout-api has elevated 503 errors over the last 30 minutes. Investigate and propose safe remediation."

# Live ADK AgentEvaluator against the golden dataset
uv run adk eval incident_commander eval/golden_dataset.evalset.json \
  --config_file_path=eval/test_config.json --print_detailed_results
```

---

## Cloud Deployment with Terraform IaC

All required Google Cloud infrastructure is defined declaratively in [`infra/terraform/`](infra/terraform/):

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your project_id, region, and container_image

terraform init
terraform plan
terraform apply
```

### Populating Secrets Securely (Out-of-Band)
Terraform provisions Secret Manager containers without storing plaintext secrets in state or source control. Add secret versions directly via `gcloud`:
```bash
printf '%s' "$GEMINI_API_KEY" | gcloud secrets versions add incident-commander-gemini-api-key --data-file=-
printf '%s' "$CLOUD_SQL_ASYNC_URL" | gcloud secrets versions add incident-commander-database-url --data-file=-
```

---

## Project Structure

```text
incident-commander/
├── agent.yaml                             # agents-cli / ADK declarative agent manifest
├── Dockerfile                             # Non-root production container for Cloud Run
├── Makefile                               # Developer workflow shortcuts
├── pyproject.toml                         # Dependencies, pytest, and ruff configuration
├── .github/workflows/ci.yml               # CI: lint, secret scan, pytest, golden eval, terraform validate
├── eval/
│   ├── golden_dataset.evalset.json        # ADK EvalSet golden dataset
│   ├── test_config.json                   # Trajectory & response quality thresholds
│   └── run_eval.py                        # Offline regression & live AgentEvaluator harness
├── infra/terraform/                       # GCP Terraform IaC (Cloud Run, Cloud SQL, Secret Manager, DLP/Trace IAM)
├── incident_commander/
│   ├── agent.py                           # ADK App (Compaction, Context Cache, Resumability, Plugins)
│   ├── runner.py                          # Async Runner + CLI (--demo / --prompt)
│   ├── agents/                            # Coordinator, Sequential, Parallel, RCA, Safety Critic, Executor
│   ├── config/                            # Pydantic Settings, Secret Manager provider, Flash/Pro ModelRouter
│   ├── memory/                            # Persistent DB Sessions, Vector/Memory Bank store, Async Consolidator
│   ├── observability/                     # Structured JSON logging, OpenTelemetry tracing, Intent/Outcome plugin
│   ├── prompts/                           # Constitutional system prompts
│   ├── schemas/                           # Strict Pydantic v2 JSON input/output & guided error schemas
│   ├── security/                          # Cloud DLP PII redactor, Model Armor & Tool Policy plugin
│   └── tools/                             # Descriptive, validated SRE & HITL-gated remediation tools
└── tests/                                 # Comprehensive pytest suite covering all 19 rubric criteria
```

---

## License
Apache 2.0 — see [`LICENSE`](LICENSE).
