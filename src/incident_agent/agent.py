"""Multi-agent ADK orchestration with strategic Flash/Pro routing, compaction, and plugins."""

from __future__ import annotations

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.apps import App, ResumabilityConfig

from incident_agent.config import Settings, get_settings
from incident_agent.memory import (
    AsyncMemoryConsolidationPlugin,
    build_compaction_config,
)
from incident_agent.plugins import (
    ObservabilityAndAuditPlugin,
    SecurityAndSelfEvalPlugin,
)
from incident_agent.prompts import (
    COORDINATOR_CONSTITUTION,
    RCA_PLANNER_PROMPT,
    REMEDIATION_EXECUTOR_PROMPT,
    TRIAGE_SPECIALIST_PROMPT,
)
from incident_agent.tools import (
    create_critical_incident_ticket_tool,
    fetch_service_error_logs_tool,
    inspect_service_golden_signals_tool,
    rollback_production_deployment_tool,
    search_remediation_runbooks_tool,
)


def create_agent_hierarchy(settings: Settings | None = None) -> LlmAgent:
    """Build the Coordinator + Sequential multi-agent hierarchy with Flash/Pro model routing."""
    cfg = settings or get_settings()

    # 1. Fast Triage Specialist (Flash): low-latency telemetry gathering
    triage_specialist = LlmAgent(
        name="triage_specialist",
        model=cfg.fast_model,
        description="Gathers synthetic service logs and Golden Signals metrics rapidly.",
        instruction=TRIAGE_SPECIALIST_PROMPT,
        tools=[fetch_service_error_logs_tool, inspect_service_golden_signals_tool],
        output_key="triage_findings",
    )

    # 2. Deep RCA & Remediation Planner (Pro): high-reasoning causal analysis & runbook lookup
    rca_planner = LlmAgent(
        name="rca_planner",
        model=cfg.reasoning_model,
        description="Performs root-cause analysis, searches runbooks, and files incident tickets.",
        instruction=RCA_PLANNER_PROMPT,
        tools=[search_remediation_runbooks_tool, create_critical_incident_ticket_tool],
        output_key="remediation_plan",
    )

    # 3. HITL-Gated Remediation Executor (Flash): executes confirmed rollback actions
    remediation_executor = LlmAgent(
        name="remediation_executor",
        model=cfg.fast_model,
        description="Executes human-approved remediation actions such as deployment rollbacks.",
        instruction=REMEDIATION_EXECUTOR_PROMPT,
        tools=[rollback_production_deployment_tool],
        output_key="remediation_outcome",
    )

    # Sequential multi-agent pipeline: Triage (Flash) -> RCA Planner (Pro) -> Executor (Flash + HITL)
    incident_pipeline = SequentialAgent(
        name="incident_response_pipeline",
        description=(
            "End-to-end incident triage, root-cause planning, ticket creation, and "
            "HITL-gated remediation pipeline."
        ),
        sub_agents=[triage_specialist, rca_planner, remediation_executor],
    )

    # Coordinator Root Agent (Flash): routes incoming SRE requests and enforces constitution
    coordinator = LlmAgent(
        name="incident_coordinator",
        model=cfg.fast_model,
        description="Top-level SRE Incident Coordinator that delegates to specialist sub-agents.",
        instruction=COORDINATOR_CONSTITUTION,
        sub_agents=[incident_pipeline],
    )
    return coordinator


def create_app(settings: Settings | None = None) -> App:
    """Assemble the full ADK App with compaction, resumability (HITL), and global plugins."""
    cfg = settings or get_settings()
    coordinator = create_agent_hierarchy(cfg)
    return App(
        name=cfg.app_name,
        root_agent=coordinator,
        plugins=[
            SecurityAndSelfEvalPlugin(),
            ObservabilityAndAuditPlugin(),
            AsyncMemoryConsolidationPlugin(),
        ],
        events_compaction_config=build_compaction_config(cfg),
        resumability_config=ResumabilityConfig(is_resumable=True),
    )


root_agent = create_agent_hierarchy()
app = create_app()
