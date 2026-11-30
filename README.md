# Enterprise Cloud Incident Triage & Remediation Agent (Synthetic)

A multi-agent Site Reliability Engineering (SRE) incident response system built with **Google Agent Development Kit (ADK-Python)** on 100% synthetic telemetry fixtures (`checkout-api`, `inventory-worker`, `payment-gateway`).

> **Note:** All logs, metrics, runbooks, and PII samples (`example.com`, `555` test numbers, test card numbers) are strictly synthetic for demonstration and automated AgentOps evaluation.

---

## Architecture

```mermaid
flowchart TD
    User([SRE Operator]) --> Guardrails[SecurityAndSelfEvalPlugin\nPrompt Injection & Output PII Check]
    Guardrails --> Coord[incident_coordinator\nLlmAgent · gemini-2.5-flash]
    Coord --> Pipe[incident_response_pipeline\nSequentialAgent]

    subgraph Pipe [Multi-Agent Pipeline + Strategic Model Routing]
        Triage[triage_specialist\ngemini-2.5-flash] --> RCA[rca_planner\ngemini-2.5-pro]
        RCA --> Exec[remediation_executor\ngemini-2.5-flash]
    end

    Triage --> T1[fetch_service_error_logs\ninspect_service_golden_signals]
    RCA --> T2[search_remediation_runbooks\ncreate_critical_incident_ticket]
    Exec --> HITL{HITL Gate\nrequire_confirmation=True}
    HITL -->|Approved| T3[rollback_production_deployment]

    Pipe -.-> Obs[ObservabilityAndAuditPlugin\nstructlog JSON · Intent vs Outcome · OTel · Cloud DLP PII Scrub]
    Pipe -.-> Mem[DatabaseSessionService + EventsCompactionConfig\n+ AsyncMemoryConsolidationPlugin]
```

---

## AgentOps Rubric Evidence Matrix

| Category | Criteria | Implementation Location |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Docstrings | `src/incident_agent/tools/incident_tools.py` |
| | Descriptive Naming | `fetch_service_error_logs`, `inspect_service_golden_signals`, `search_remediation_runbooks`, `create_critical_incident_ticket`, `rollback_production_deployment` |
| | Explicit JSON Schemas | `src/incident_agent/schemas.py` (Pydantic v2 `extra="forbid"` input/output models) |
| | Guided Error Handling | `ToolError` (`error_code`, `recovery_instructions`, `valid_alternatives`) in `src/incident_agent/schemas.py` & `incident_tools.py` |
| **2. Context & Memory** | Robust System Instructions | `src/incident_agent/prompts.py` (`COORDINATOR_CONSTITUTION` + specialist prompts) |
| | History Compaction | `build_compaction_config()` (`EventsCompactionConfig`) in `src/incident_agent/memory/session_and_memory.py` |
| | Persistent Session State | `build_session_service()` (`DatabaseSessionService` — SQLite local / Cloud SQL Postgres prod) |
| | Async Memory Operations | `AsyncIncidentMemoryStore` + `AsyncMemoryConsolidationPlugin` (`asyncio.create_task` + `asyncio.to_thread`) |
| **3. Orchestration & Logic** | Multi-Agent Patterns | `Coordinator` (`LlmAgent`) + `SequentialAgent` pipeline in `src/incident_agent/agent.py` |
| | Strategic Model Routing | `gemini-2.5-flash` (Triage, Coordinator, Executor) vs. `gemini-2.5-pro` (RCA Planner) in `config.py` & `agent.py` |
| | Guardrails & Policy Plugins | `SecurityAndSelfEvalPlugin` (`before_model_callback` injection guard + `after_model_callback` output self-eval) |
| | Human-in-the-Loop Hooks | `FunctionTool(..., require_confirmation=True)` + `tool_context.request_confirmation(...)` + `ResumabilityConfig(is_resumable=True)` |
| **4. Observability & Tracing** | Structured JSON Logging | `structlog` JSON renderer in `src/incident_agent/observability/logging_tracing.py` |
| | Intent vs. Outcome Capture | `ObservabilityAndAuditPlugin` (`tool_intent` in `before_tool_callback`, `tool_outcome` + latency in `after_tool_callback`) |
| | Distributed Tracing | OpenTelemetry `TracerProvider` + `CloudTraceSpanExporter` / `ConsoleSpanExporter` with linked tool spans |
| | PII Redaction | `PIIRedactor` (Google Cloud DLP API + regex fallback) wired into `structlog`, `after_tool_callback`, `on_event_callback`, and async memory writes |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | `evals/incident_triage.evalset.json` + `evals/test_golden_evals.py` (`pytest` + ADK `AgentEvaluator`) |
| | Infrastructure as Code | `terraform/` (Cloud Run, Cloud SQL Postgres, Secret Manager, least-privilege IAM) + `Dockerfile` + `.github/workflows/ci.yml` + `adk deploy` CLI |
| | Secure Secret Management | `SecretManagerClient` in `src/incident_agent/config.py` + Terraform `secret_key_ref` injection (zero hardcoded keys) |

---

## Quickstart

### 1. Local Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
# Add your Gemini API key to .env (or enable USE_SECRET_MANAGER=true with GCP credentials)
```

### 2. Run Unit Tests & Golden Regression Evals (No API Key Required)
```bash
pytest -v tests evals
```

### 3. Run Interactive ADK Dev UI or CLI
```bash
# Launch ADK Web UI (supports interactive HITL approval dialogs)
adk web src

# Or run a single turn via the persistent DatabaseSessionService runner
python -m incident_agent.runner "checkout-api is throwing 503 errors after deploy v2.5.0"

# Run ADK CLI evaluation against the golden dataset
adk eval src/incident_agent evals/incident_triage.evalset.json
```

### 4. Deploy to Google Cloud (Terraform or ADK CLI)
```bash
# Option A: Provision Cloud Run + Cloud SQL + Secret Manager via Terraform
cd terraform
cp terraform.tfvars.example terraform.tfvars
terraform init && terraform plan

# Option B: Deploy directly via ADK CLI
adk deploy cloud_run --project=YOUR_PROJECT_ID --region=us-central1 src/incident_agent
```
