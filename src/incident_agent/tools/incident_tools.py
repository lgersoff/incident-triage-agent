"""Descriptive, schema-validated synthetic tools with guided error recovery and HITL hooks."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from google.adk.tools import FunctionTool, ToolContext
from pydantic import ValidationError

from incident_agent.schemas import (
    CreateIncidentTicketInput,
    CreateIncidentTicketOutput,
    FetchLogsInput,
    FetchLogsOutput,
    LogEntry,
    RollbackDeploymentInput,
    RollbackDeploymentOutput,
    RunbookMatch,
    RunbookSearchInput,
    RunbookSearchOutput,
    ServiceMetricsInput,
    ServiceMetricsOutput,
    SeverityLevel,
    ToolError,
)
from incident_agent.tools.synthetic_data import SYNTHETIC_RUNBOOKS, SYNTHETIC_SERVICES

_SEVERITY_RANK = {"INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}
_TICKET_COUNTER = 1041


def _validation_error_response(exc: ValidationError, hint: str) -> dict[str, Any]:
    """Convert Pydantic validation errors into structured, LLM-recoverable guidance."""
    return ToolError(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Input schema validation failed: {exc.errors()}",
        recovery_instructions=hint,
        valid_alternatives=sorted(SYNTHETIC_SERVICES.keys()),
    ).model_dump()


def fetch_service_error_logs(
    service_name: str,
    severity_filter: str = "ERROR",
    lookback_minutes: int = 30,
) -> dict[str, Any]:
    """Retrieve structured error logs for a synthetic microservice within a lookback window.

    Use this tool during initial incident triage to gather log evidence, error signatures,
    and trace IDs for a specific service.

    Args:
        service_name: Lowercase kebab-case service name (e.g., 'checkout-api',
            'inventory-worker', or 'payment-gateway').
        severity_filter: Minimum log severity to include. Must be one of
            'INFO', 'WARNING', 'ERROR', or 'CRITICAL'. Defaults to 'ERROR'.
        lookback_minutes: Minutes to search backwards from now (5 to 1440). Defaults to 30.

    Returns:
        A dictionary matching FetchLogsOutput with matched log entries, or a ToolError
        containing recovery_instructions and valid_alternatives if validation fails.
    """
    try:
        req = FetchLogsInput(
            service_name=service_name,
            severity_filter=severity_filter,
            lookback_minutes=lookback_minutes,
        )
    except ValidationError as exc:
        return _validation_error_response(
            exc,
            "Fix the invalid parameter format and retry. Use lowercase kebab-case for "
            "service_name, one of INFO/WARNING/ERROR/CRITICAL for severity_filter, and "
            "lookback_minutes between 5 and 1440.",
        )

    service = SYNTHETIC_SERVICES.get(req.service_name)
    if service is None:
        return ToolError(
            error_code="SERVICE_NOT_FOUND",
            message=f"Service '{req.service_name}' does not exist in the synthetic catalog.",
            recovery_instructions=(
                "Select one of the services in valid_alternatives and call "
                "fetch_service_error_logs again."
            ),
            valid_alternatives=sorted(SYNTHETIC_SERVICES.keys()),
        ).model_dump()

    min_rank = _SEVERITY_RANK[req.severity_filter]
    matched = [
        LogEntry(**entry)
        for entry in service["logs"]
        if _SEVERITY_RANK.get(entry["severity"], 0) >= min_rank
    ]

    return FetchLogsOutput(
        service_name=req.service_name,
        total_matched=len(matched),
        entries=matched,
    ).model_dump()


def inspect_service_golden_signals(
    service_name: str,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Inspect Golden Signals (error rate, p99 latency, CPU, deployment versions, SLO status).

    Use this tool to verify whether a service is breaching its SLO and to identify the
    active deployment version versus the previous known-good stable version.

    Args:
        service_name: Lowercase kebab-case service name (e.g., 'checkout-api').
        window_minutes: Aggregation window in minutes (5 to 360). Defaults to 15.

    Returns:
        A dictionary matching ServiceMetricsOutput, or a ToolError with recovery_instructions.
    """
    try:
        req = ServiceMetricsInput(service_name=service_name, window_minutes=window_minutes)
    except ValidationError as exc:
        return _validation_error_response(
            exc,
            "Ensure service_name is lowercase kebab-case and window_minutes is between 5 and 360.",
        )

    service = SYNTHETIC_SERVICES.get(req.service_name)
    if service is None:
        return ToolError(
            error_code="SERVICE_NOT_FOUND",
            message=f"No telemetry found for service '{req.service_name}'.",
            recovery_instructions=(
                "Choose a valid service from valid_alternatives and retry "
                "inspect_service_golden_signals."
            ),
            valid_alternatives=sorted(SYNTHETIC_SERVICES.keys()),
        ).model_dump()

    return ServiceMetricsOutput(
        service_name=req.service_name,
        error_rate_pct=service["error_rate_pct"],
        p99_latency_ms=service["p99_latency_ms"],
        cpu_utilization_pct=service["cpu_utilization_pct"],
        active_deployment_version=service["active_deployment_version"],
        previous_stable_version=service["previous_stable_version"],
        slo_breached=service["slo_breached"],
    ).model_dump()


def search_remediation_runbooks(symptom_query: str) -> dict[str, Any]:
    """Search synthetic operational runbooks matching an incident symptom or error message.

    Use this tool after gathering logs and metrics to find approved remediation steps
    and check whether a remediation action requires human approval.

    Args:
        symptom_query: Concise description of the observed symptom or error signature
            (e.g., 'connection pool exhausted' or 'upstream timeout').

    Returns:
        A dictionary matching RunbookSearchOutput with ranked runbook matches, or a
        ToolError with recovery_instructions if no runbook matched.
    """
    try:
        req = RunbookSearchInput(symptom_query=symptom_query)
    except ValidationError as exc:
        return _validation_error_response(
            exc,
            "Provide a symptom_query string between 3 and 200 characters describing the error.",
        )

    query_lower = req.symptom_query.lower()
    matches: list[RunbookMatch] = []
    for rb in SYNTHETIC_RUNBOOKS:
        if any(kw in query_lower for kw in rb["keywords"]):
            matches.append(
                RunbookMatch(
                    runbook_id=rb["runbook_id"],
                    title=rb["title"],
                    recommended_action=rb["recommended_action"],
                    requires_human_approval=rb["requires_human_approval"],
                    steps=rb["steps"],
                )
            )

    if not matches:
        return ToolError(
            error_code="NO_RUNBOOK_MATCH",
            message=f"No synthetic runbook matched symptom '{req.symptom_query}'.",
            recovery_instructions=(
                "Broaden your symptom_query using core keywords from the error logs "
                "(e.g., 'connection pool', 'timeout', '503', or 'circuit breaker') and retry."
            ),
            valid_alternatives=["connection pool", "timeout", "circuit breaker", "503"],
        ).model_dump()

    return RunbookSearchOutput(matches=matches).model_dump()


def create_critical_incident_ticket(
    title: str,
    severity: str,
    affected_service: str,
    root_cause_summary: str,
) -> dict[str, Any]:
    """Create a synthetic incident tracking ticket with severity and root-cause evidence.

    Use this tool once triage confirms an SLO breach so downstream remediation actions
    can reference a valid incident_id (e.g., 'INC-1042').

    Args:
        title: Concise incident summary (5 to 120 characters).
        severity: Incident severity level: 'SEV1', 'SEV2', 'SEV3', or 'SEV4'.
        affected_service: Lowercase kebab-case service name impacted by the incident.
        root_cause_summary: Evidence-backed root cause explanation (10 to 1000 characters).

    Returns:
        A dictionary matching CreateIncidentTicketOutput with the generated incident_id,
        or a ToolError with recovery instructions.
    """
    global _TICKET_COUNTER
    try:
        req = CreateIncidentTicketInput(
            title=title,
            severity=SeverityLevel(severity.upper()),
            affected_service=affected_service,
            root_cause_summary=root_cause_summary,
        )
    except (ValidationError, ValueError) as exc:
        return ToolError(
            error_code="INVALID_TICKET_PAYLOAD",
            message=f"Ticket creation validation failed: {exc}",
            recovery_instructions=(
                "Provide severity as one of SEV1/SEV2/SEV3/SEV4, a valid kebab-case "
                "affected_service, a 5-120 char title, and a 10+ char root_cause_summary."
            ),
            valid_alternatives=[s.value for s in SeverityLevel],
        ).model_dump()

    if req.affected_service not in SYNTHETIC_SERVICES:
        return ToolError(
            error_code="SERVICE_NOT_FOUND",
            message=f"Cannot open ticket for unknown service '{req.affected_service}'.",
            recovery_instructions="Use a valid service from valid_alternatives and retry.",
            valid_alternatives=sorted(SYNTHETIC_SERVICES.keys()),
        ).model_dump()

    _TICKET_COUNTER += 1
    incident_id = f"INC-{_TICKET_COUNTER}"
    return CreateIncidentTicketOutput(
        incident_id=incident_id,
        severity=req.severity,
        affected_service=req.affected_service,
        created_at=datetime.now(UTC).isoformat(),
    ).model_dump()


def rollback_production_deployment(
    service_name: str,
    target_version: str,
    incident_id: str,
    justification: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Roll back a synthetic service deployment to a previous stable version (HITL-gated).

    HIGH-STAKES ACTION: Protected by ADK Human-in-the-Loop confirmation
    (`require_confirmation=True`) and an explicit runtime confirmation check. Never call
    without first inspecting Golden Signals and creating an incident ticket.

    Args:
        service_name: Lowercase kebab-case service name to roll back.
        target_version: Semantic version string to restore (e.g., 'v2.4.1').
        incident_id: Approved incident tracking ID (format 'INC-1042').
        justification: Clear evidence explaining why rollback is necessary (10+ chars).
        tool_context: ADK runtime ToolContext used to verify human confirmation state.

    Returns:
        RollbackDeploymentOutput on approved execution, pending_confirmation if awaiting
        human sign-off, or ToolError with recovery instructions on invalid arguments.
    """
    try:
        req = RollbackDeploymentInput(
            service_name=service_name,
            target_version=target_version,
            incident_id=incident_id,
            justification=justification,
        )
    except ValidationError as exc:
        return _validation_error_response(
            exc,
            "Ensure target_version matches 'vX.Y.Z' (e.g., 'v2.4.1'), incident_id matches "
            "'INC-XXXX', and justification is at least 10 characters.",
        )

    service = SYNTHETIC_SERVICES.get(req.service_name)
    if service is None:
        return ToolError(
            error_code="SERVICE_NOT_FOUND",
            message=f"Cannot roll back unknown service '{req.service_name}'.",
            recovery_instructions="Select a valid service from valid_alternatives and retry.",
            valid_alternatives=sorted(SYNTHETIC_SERVICES.keys()),
        ).model_dump()

    if req.target_version != service["previous_stable_version"]:
        return ToolError(
            error_code="UNVERIFIED_TARGET_VERSION",
            message=(
                f"Version '{req.target_version}' is not the verified previous stable version "
                f"for '{req.service_name}'."
            ),
            recovery_instructions=(
                f"Use the verified previous_stable_version '{service['previous_stable_version']}' "
                "from inspect_service_golden_signals and retry."
            ),
            valid_alternatives=[service["previous_stable_version"]],
        ).model_dump()

    # Explicit Human-in-the-Loop (HITL) safety gate inside the tool
    if tool_context is not None:
        confirmation = getattr(tool_context, "tool_confirmation", None)
        if confirmation is None:
            tool_context.request_confirmation(
                hint=(
                    f"Approve rollback of '{req.service_name}' to '{req.target_version}' "
                    f"for incident {req.incident_id}? Justification: {req.justification}"
                ),
                payload=req.model_dump(),
            )
            return {
                "status": "pending_human_confirmation",
                "message": (
                    f"Execution paused: awaiting human approval to roll back "
                    f"'{req.service_name}' to '{req.target_version}'."
                ),
            }
        if not confirmation.confirmed:
            return {
                "status": "rejected_by_human",
                "message": (
                    f"Human operator rejected rollback of '{req.service_name}'. "
                    "Do not retry automatically; ask the operator for next steps."
                ),
            }

    return RollbackDeploymentOutput(
        status="rolled_back",
        service_name=req.service_name,
        rolled_back_to=req.target_version,
        incident_id=req.incident_id,
        audit_note=(
            f"Synthetic traffic shifted to {req.target_version}. "
            f"Justification: {req.justification}"
        ),
    ).model_dump()


# ADK FunctionTool wrappers — high-stakes rollback explicitly enforces require_confirmation=True
fetch_service_error_logs_tool = FunctionTool(func=fetch_service_error_logs)
inspect_service_golden_signals_tool = FunctionTool(func=inspect_service_golden_signals)
search_remediation_runbooks_tool = FunctionTool(func=search_remediation_runbooks)
create_critical_incident_ticket_tool = FunctionTool(func=create_critical_incident_ticket)
rollback_production_deployment_tool = FunctionTool(
    func=rollback_production_deployment,
    require_confirmation=True,
)
