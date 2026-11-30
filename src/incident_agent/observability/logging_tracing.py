"""Structured JSON logging (structlog) and OpenTelemetry distributed tracing setup."""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter

from incident_agent.config import Settings, get_settings
from incident_agent.observability.pii_redactor import PIIRedactor

_OBSERVABILITY_INITIALIZED = False


def _make_pii_scrubbing_processor(redactor: PIIRedactor):
    """Structlog processor that redacts PII from every log event before JSON serialization."""

    def _processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
        return redactor.redact_payload(event_dict)

    return _processor


def configure_observability(
    settings: Settings | None = None,
) -> tuple[Any, trace.Tracer, PIIRedactor]:
    """Initialize structured JSON logging, OpenTelemetry tracing, and PII redaction."""
    global _OBSERVABILITY_INITIALIZED
    cfg = settings or get_settings()
    redactor = PIIRedactor(project_id=cfg.gcp_project_id, use_cloud_dlp=cfg.use_cloud_dlp)

    if not _OBSERVABILITY_INITIALIZED:
        logging.basicConfig(format="%(message)s", stream=sys.stdout, level=logging.INFO)
        structlog.configure(
            processors=[
                structlog.contextvars.merge_contextvars,
                structlog.processors.add_log_level,
                structlog.processors.TimeStamper(fmt="iso", utc=True),
                _make_pii_scrubbing_processor(redactor),
                structlog.processors.JSONRenderer(),
            ],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )

        resource = Resource.create(
            {
                "service.name": cfg.app_name,
                "service.version": "0.1.0",
                "cloud.provider": "gcp",
            }
        )
        provider = TracerProvider(resource=resource)
        if cfg.otel_exporter_mode == "cloud_trace":
            try:
                from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

                provider.add_span_processor(
                    BatchSpanProcessor(CloudTraceSpanExporter(project_id=cfg.gcp_project_id))
                )
            except Exception:
                provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
        elif cfg.otel_exporter_mode == "console":
            provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))

        trace.set_tracer_provider(provider)
        _OBSERVABILITY_INITIALIZED = True

    logger = structlog.get_logger(cfg.app_name)
    tracer = trace.get_tracer(cfg.app_name)
    return logger, tracer, redactor
