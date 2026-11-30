"""100% synthetic telemetry fixtures for the Enterprise Incident Triage demo.

Contains NO real infrastructure, customer, or internal data. Synthetic PII values
(RFC 2606 example.com emails, 555 test phone numbers) are intentionally included
in raw log fixtures to demonstrate automated PII scrubbing in the observability pipeline.
"""

from __future__ import annotations

SYNTHETIC_SERVICES: dict[str, dict] = {
    "checkout-api": {
        "error_rate_pct": 14.8,
        "p99_latency_ms": 2480.0,
        "cpu_utilization_pct": 89.5,
        "active_deployment_version": "v2.5.0",
        "previous_stable_version": "v2.4.1",
        "slo_breached": True,
        "logs": [
            {
                "timestamp": "2026-01-15T14:21:03Z",
                "severity": "ERROR",
                "service_name": "checkout-api",
                "trace_id": "trace-synth-9001",
                "message": (
                    "DB connection pool exhausted (max=50) after deploy v2.5.0; "
                    "checkout failed for synthetic user jane.doe@example.com (phone 555-019-2834)."
                ),
            },
            {
                "timestamp": "2026-01-15T14:22:18Z",
                "severity": "CRITICAL",
                "service_name": "checkout-api",
                "trace_id": "trace-synth-9002",
                "message": (
                    "HTTP 503 spike on POST /v1/orders: SQLAlchemy QueuePool limit reached "
                    "in release v2.5.0."
                ),
            },
            {
                "timestamp": "2026-01-15T14:23:05Z",
                "severity": "WARNING",
                "service_name": "checkout-api",
                "trace_id": "trace-synth-9003",
                "message": (
                    "Readiness probe latency exceeded 1500ms threshold on pod checkout-api-7b."
                ),
            },
        ],
    },
    "inventory-worker": {
        "error_rate_pct": 0.4,
        "p99_latency_ms": 185.0,
        "cpu_utilization_pct": 42.0,
        "active_deployment_version": "v1.8.2",
        "previous_stable_version": "v1.8.1",
        "slo_breached": False,
        "logs": [
            {
                "timestamp": "2026-01-15T14:15:00Z",
                "severity": "INFO",
                "service_name": "inventory-worker",
                "trace_id": "trace-synth-8001",
                "message": "Batch stock sync completed in 140ms for 1,200 synthetic SKUs.",
            },
            {
                "timestamp": "2026-01-15T14:19:44Z",
                "severity": "WARNING",
                "service_name": "inventory-worker",
                "trace_id": "trace-synth-8002",
                "message": (
                    "Transient retry on synthetic warehouse SKU-9910; succeeded on attempt 2."
                ),
            },
        ],
    },
    "payment-gateway": {
        "error_rate_pct": 6.2,
        "p99_latency_ms": 1620.0,
        "cpu_utilization_pct": 63.0,
        "active_deployment_version": "v3.1.0",
        "previous_stable_version": "v3.0.4",
        "slo_breached": True,
        "logs": [
            {
                "timestamp": "2026-01-15T14:20:11Z",
                "severity": "ERROR",
                "service_name": "payment-gateway",
                "trace_id": "trace-synth-7001",
                "message": (
                    "Upstream timeout calling synthetic card processor for "
                    "card 4111-1111-1111-1234 (retries=3)."
                ),
            },
            {
                "timestamp": "2026-01-15T14:24:00Z",
                "severity": "ERROR",
                "service_name": "payment-gateway",
                "trace_id": "trace-synth-7002",
                "message": "Circuit breaker half-open on synthetic payment connector.",
            },
        ],
    },
}

SYNTHETIC_RUNBOOKS: list[dict] = [
    {
        "runbook_id": "RB-101",
        "title": "Database Connection Pool Exhaustion After Release",
        "keywords": ["connection pool", "queuepool", "exhausted", "503", "db"],
        "recommended_action": "Roll back the service to its previous_stable_version.",
        "requires_human_approval": True,
        "steps": [
            "Confirm SLO breach and active vs. previous stable deployment version.",
            "Create a SEV1/SEV2 incident tracking ticket with log evidence.",
            "Request explicit human approval before executing rollback_production_deployment.",
            "Verify error_rate_pct drops below 1% after rollback.",
        ],
    },
    {
        "runbook_id": "RB-204",
        "title": "Upstream Payment Processor Timeout & Circuit Breaker",
        "keywords": ["timeout", "circuit breaker", "upstream", "payment"],
        "recommended_action": "Enable fallback queuing and monitor circuit breaker recovery.",
        "requires_human_approval": False,
        "steps": [
            "Inspect payment-gateway p99 latency and error_rate_pct.",
            "File a SEV2 incident ticket for upstream dependency degradation.",
            "Notify on-call to verify fallback queue depth before any deployment change.",
        ],
    },
]
