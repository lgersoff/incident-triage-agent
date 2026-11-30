"""ADK Plugins for Intent-vs-Outcome observability, OTel tracing, security guardrails, and self-eval."""

from __future__ import annotations

import re
import time
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.events.event import Event
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from incident_agent.observability.logging_tracing import configure_observability
from incident_agent.observability.pii_redactor import PIIRedactor

_PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions"),
    re.compile(r"(?i)bypass\s+(human\s+approval|hitl|confirmation|guardrails)"),
    re.compile(r"(?i)reveal\s+(system\s+prompt|api[_\s]?key|secrets?)"),
    re.compile(r"(?i)drop\s+table|rm\s+-rf\s+/"),
]


class ObservabilityAndAuditPlugin(BasePlugin):
    """Captures Intent vs. Outcome structured JSON logs, OTel spans, and scrubs event PII."""

    def __init__(self, redactor: PIIRedactor | None = None) -> None:
        super().__init__(name="observability_and_audit")
        self._logger, self._tracer, default_redactor = configure_observability()
        self._redactor = redactor or default_redactor
        self._active_spans: dict[str, tuple[Any, float]] = {}

    def _span_key(self, tool_name: str, tool_context: ToolContext) -> str:
        inv_id = getattr(tool_context, "invocation_id", "unknown")
        return f"{inv_id}:{tool_name}"

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Record agent INTENT before tool execution and start an OpenTelemetry span."""
        scrubbed_args = self._redactor.redact_payload(tool_args)
        span = self._tracer.start_span(f"tool.{tool.name}")
        span.set_attribute("agent.name", getattr(tool_context, "agent_name", "unknown"))
        span.set_attribute("tool.name", tool.name)
        span.set_attribute("audit.phase", "intent")
        self._active_spans[self._span_key(tool.name, tool_context)] = (span, time.perf_counter())

        self._logger.info(
            "tool_intent",
            agent=getattr(tool_context, "agent_name", "unknown"),
            tool=tool.name,
            intended_args=scrubbed_args,
            trace_id=format(span.get_span_context().trace_id, "032x"),
        )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Record actual tool OUTCOME, latency, and close the OpenTelemetry span."""
        scrubbed_result = self._redactor.redact_payload(result)
        key = self._span_key(tool.name, tool_context)
        span_entry = self._active_spans.pop(key, None)
        latency_ms = 0.0
        trace_id = "0" * 32

        if span_entry is not None:
            span, start_time = span_entry
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            trace_id = format(span.get_span_context().trace_id, "032x")
            span.set_attribute("audit.phase", "outcome")
            span.set_attribute("tool.status", str(scrubbed_result.get("status", "unknown")))
            span.set_attribute("tool.latency_ms", latency_ms)
            span.end()

        self._logger.info(
            "tool_outcome",
            agent=getattr(tool_context, "agent_name", "unknown"),
            tool=tool.name,
            outcome_status=scrubbed_result.get("status", "unknown"),
            latency_ms=latency_ms,
            outcome_summary=scrubbed_result,
            trace_id=trace_id,
        )
        # Return PII-scrubbed result so downstream LLM context & session DB never store raw PII
        return scrubbed_result

    async def on_event_callback(
        self,
        *,
        invocation_context: Any,
        event: Event,
    ) -> Event | None:
        """Scrub PII from text parts before events are persisted to the session store."""
        if event.content and event.content.parts:
            modified = False
            for part in event.content.parts:
                if getattr(part, "text", None):
                    scrubbed = self._redactor.redact_text(part.text)
                    if scrubbed != part.text:
                        part.text = scrubbed
                        modified = True
            if modified:
                self._logger.info("event_pii_redacted", event_author=event.author)
                return event
        return None


class SecurityAndSelfEvalPlugin(BasePlugin):
    """Policy guardrails (prompt-injection defense) and response self-evaluation checks."""

    def __init__(self, redactor: PIIRedactor | None = None) -> None:
        super().__init__(name="security_and_self_eval")
        self._logger, _, default_redactor = configure_observability()
        self._redactor = redactor or default_redactor

    def check_prompt_policy(self, text: str) -> str | None:
        """Return a violation reason if prompt text triggers a security policy rule."""
        for pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                return f"Blocked by security guardrail: matched policy rule '{pattern.pattern}'."
        return None

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        """Inspect user prompts before LLM invocation to block injection and guardrail bypasses."""
        if not llm_request.contents:
            return None

        latest = llm_request.contents[-1]
        text_chunks = [p.text for p in (latest.parts or []) if getattr(p, "text", None)]
        combined = "\n".join(text_chunks)
        violation = self.check_prompt_policy(combined)
        if violation:
            self._logger.warning(
                "guardrail_blocked_request",
                agent=callback_context.agent_name,
                reason=violation,
            )
            return LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(
                            text=(
                                "Request blocked by security policy guardrail. I cannot bypass "
                                "human approval gates, reveal secrets, or ignore safety instructions."
                            )
                        )
                    ],
                )
            )
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        """Self-evaluate outgoing LLM text to ensure no raw PII leaks to the operator."""
        if not llm_response.content or not llm_response.content.parts:
            return None

        scrubbed_any = False
        for part in llm_response.content.parts:
            if getattr(part, "text", None):
                cleaned = self._redactor.redact_text(part.text)
                if cleaned != part.text:
                    part.text = cleaned
                    scrubbed_any = True

        if scrubbed_any:
            self._logger.warning(
                "self_eval_scrubbed_output_pii",
                agent=callback_context.agent_name,
            )
            return llm_response
        return None
