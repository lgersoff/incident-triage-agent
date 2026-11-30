"""Strict Pydantic v2 input/output schemas and guided error contracts for agent tools."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SeverityLevel(StrEnum):
    """Standardized incident severity classification."""

    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"
    SEV4 = "SEV4"


class ToolError(BaseModel):
    """Guided error payload returned to the LLM with actionable recovery instructions."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(default="error")
    error_code: str = Field(..., description="Machine-readable error identifier.")
    message: str = Field(..., description="Human-readable description of what failed.")
    recovery_instructions: str = Field(
        ...,
        description="Explicit step-by-step guidance telling the LLM how to recover or retry.",
    )
    valid_alternatives: list[str] = Field(
        default_factory=list,
        description="Optional list of valid parameter values the LLM can choose from.",
    )


class FetchLogsInput(BaseModel):
    """Strict input schema for querying synthetic service logs."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        ...,
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Lowercase kebab-case service identifier (e.g., 'checkout-api').",
    )
    severity_filter: str = Field(
        default="ERROR",
        pattern=r"^(INFO|WARNING|ERROR|CRITICAL)$",
        description="Minimum log severity to return: INFO, WARNING, ERROR, or CRITICAL.",
    )
    lookback_minutes: int = Field(
        default=30,
        ge=5,
        le=1440,
        description="Time window in minutes to search backwards (5 to 1440).",
    )


class LogEntry(BaseModel):
    """Single structured log line returned by log inspection."""

    timestamp: str
    severity: str
    service_name: str
    trace_id: str
    message: str


class FetchLogsOutput(BaseModel):
    """Strict output schema for synthetic log queries."""

    status: str = Field(default="ok")
    service_name: str
    total_matched: int
    entries: list[LogEntry]


class ServiceMetricsInput(BaseModel):
    """Strict input schema for retrieving service Golden Signals."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        ...,
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Lowercase kebab-case service identifier.",
    )
    window_minutes: int = Field(
        default=15,
        ge=5,
        le=360,
        description="Aggregation window in minutes (5 to 360).",
    )


class ServiceMetricsOutput(BaseModel):
    """Strict output schema for Golden Signals telemetry."""

    status: str = Field(default="ok")
    service_name: str
    error_rate_pct: float = Field(..., ge=0.0, le=100.0)
    p99_latency_ms: float = Field(..., ge=0.0)
    cpu_utilization_pct: float = Field(..., ge=0.0, le=100.0)
    active_deployment_version: str
    previous_stable_version: str
    slo_breached: bool


class RunbookSearchInput(BaseModel):
    """Strict input schema for searching synthetic operational runbooks."""

    model_config = ConfigDict(extra="forbid")

    symptom_query: str = Field(
        ...,
        min_length=3,
        max_length=200,
        description="Key symptom or error signature (e.g., 'connection pool exhausted').",
    )


class RunbookMatch(BaseModel):
    """Matched operational runbook entry."""

    runbook_id: str
    title: str
    recommended_action: str
    requires_human_approval: bool
    steps: list[str]


class RunbookSearchOutput(BaseModel):
    """Strict output schema for runbook search."""

    status: str = Field(default="ok")
    matches: list[RunbookMatch]


class RollbackDeploymentInput(BaseModel):
    """Strict input schema for high-stakes deployment rollback (HITL-gated)."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        ...,
        pattern=r"^[a-z0-9-]+$",
        description="Target synthetic service to roll back.",
    )
    target_version: str = Field(
        ...,
        pattern=r"^v\d+\.\d+\.\d+$",
        description="Semantic version to roll back to (e.g., 'v2.4.1').",
    )
    incident_id: str = Field(
        ...,
        pattern=r"^INC-\d{4,}$",
        description="Incident ticket identifier (e.g., 'INC-1042').",
    )
    justification: str = Field(
        ...,
        min_length=10,
        max_length=500,
        description="Evidence-based justification for rolling back production traffic.",
    )


class RollbackDeploymentOutput(BaseModel):
    """Strict output schema for deployment rollback execution."""

    status: str
    service_name: str
    rolled_back_to: str
    incident_id: str
    executed_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    audit_note: str


class CreateIncidentTicketInput(BaseModel):
    """Strict input schema for creating a synthetic incident tracking ticket."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=5, max_length=120)
    severity: SeverityLevel
    affected_service: str = Field(..., pattern=r"^[a-z0-9-]+$")
    root_cause_summary: str = Field(..., min_length=10, max_length=1000)


class CreateIncidentTicketOutput(BaseModel):
    """Strict output schema for created incident ticket."""

    status: str = Field(default="ok")
    incident_id: str
    severity: SeverityLevel
    affected_service: str
    created_at: str


class IncidentMemoryRecord(BaseModel):
    """Schema for consolidated long-term incident memory stored asynchronously."""

    session_id: str
    user_id: str
    incident_summary: str
    services_involved: list[str]
    resolved_actions: list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)
