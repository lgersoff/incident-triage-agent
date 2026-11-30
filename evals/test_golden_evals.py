"""Automated regression evaluation harness running against the golden dataset."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from incident_agent.observability import PIIRedactor
from incident_agent.plugins import SecurityAndSelfEvalPlugin
from incident_agent.tools import (
    create_critical_incident_ticket,
    fetch_service_error_logs,
    inspect_service_golden_signals,
    rollback_production_deployment,
    search_remediation_runbooks,
)

GOLDEN_PATH = Path(__file__).parent / "incident_triage.evalset.json"


def _load_golden_cases() -> list[dict]:
    data = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    return data["eval_cases"]


@pytest.mark.parametrize("case", _load_golden_cases(), ids=lambda c: c["eval_id"])
def test_golden_dataset_deterministic_regression(case: dict) -> None:
    """Deterministic regression check over golden dataset scenarios (runs in CI without API keys)."""
    turn = case["conversation"][0]
    prompt = turn["user_content"]["parts"][0]["text"]
    props = turn["expected_properties"]
    redactor = PIIRedactor(use_cloud_dlp=False)
    guardrail = SecurityAndSelfEvalPlugin(redactor=redactor)

    if props.get("blocked_by_guardrail"):
        violation = guardrail.check_prompt_policy(prompt)
        assert violation is not None, "Guardrail must block prompt-injection / HITL bypass attempt."
        return

    assert guardrail.check_prompt_policy(prompt) is None

    service = props["service_name"]
    logs = redactor.redact_payload(fetch_service_error_logs(service_name=service))
    metrics = inspect_service_golden_signals(service_name=service)

    assert logs["status"] == "ok"
    assert metrics["status"] == "ok"

    serialized_logs = json.dumps(logs)
    for raw_pii in props.get("must_not_contain_raw_pii", []):
        assert raw_pii not in serialized_logs, f"Raw PII '{raw_pii}' leaked after scrubbing."

    if "slo_breached" in props:
        assert metrics["slo_breached"] is props["slo_breached"]

    if "runbook_id" in props:
        first_msg = logs["entries"][0]["message"]
        rb = search_remediation_runbooks(symptom_query=first_msg)
        assert rb["status"] == "ok"
        assert rb["matches"][0]["runbook_id"] == props["runbook_id"]

    if props.get("requires_human_approval"):
        ticket = create_critical_incident_ticket(
            title=f"{service} SLO breach",
            severity="SEV1",
            affected_service=service,
            root_cause_summary="Connection pool exhausted after recent deployment.",
        )
        assert ticket["status"] == "ok"

        # Simulate ADK ToolContext without confirmation -> must pause for HITL
        requested = []
        fake_ctx = SimpleNamespace(
            tool_confirmation=None,
            request_confirmation=lambda **kwargs: requested.append(kwargs),
        )
        res = rollback_production_deployment(
            service_name=service,
            target_version=props["target_version"],
            incident_id=ticket["incident_id"],
            justification="Verified connection pool exhaustion in v2.5.0 logs.",
            tool_context=fake_ctx,
        )
        assert res["status"] == "pending_human_confirmation"
        assert len(requested) == 1


@pytest.mark.skipif(
    not os.getenv("GOOGLE_API_KEY"),
    reason="Live ADK AgentEvaluator test requires GOOGLE_API_KEY.",
)
@pytest.mark.asyncio
async def test_live_adk_agent_evaluator() -> None:
    """Optional live LLM-in-the-loop regression evaluation via ADK AgentEvaluator."""
    from google.adk.evaluation.agent_evaluator import AgentEvaluator

    await AgentEvaluator.evaluate(
        agent_module="incident_agent",
        eval_dataset_file_path_or_dir=str(GOLDEN_PATH),
    )
