"""Async runtime entrypoint wiring ADK Runner with persistent DatabaseSessionService."""

from __future__ import annotations

import asyncio
import sys

from google.adk.runners import Runner
from google.genai import types

from incident_agent.agent import create_app
from incident_agent.config import bootstrap_runtime_secrets, get_settings
from incident_agent.memory import build_session_service
from incident_agent.observability import configure_observability


async def run_incident_turn(
    prompt: str,
    user_id: str = "demo-sre",
    session_id: str = "session-001",
) -> str:
    """Execute a single incident triage turn against the persistent ADK Runner."""
    settings = get_settings()
    bootstrap_runtime_secrets(settings)
    logger, _, _ = configure_observability(settings)

    session_service = build_session_service(settings)
    adk_app = create_app(settings)
    runner = Runner(app=adk_app, session_service=session_service)

    existing = await session_service.get_session(
        app_name=settings.app_name,
        user_id=user_id,
        session_id=session_id,
    )
    if existing is None:
        await session_service.create_session(
            app_name=settings.app_name,
            user_id=user_id,
            session_id=session_id,
        )

    logger.info("incident_turn_started", user_id=user_id, session_id=session_id)
    final_chunks: list[str] = []
    content = types.Content(role="user", parts=[types.Part(text=prompt)])

    async for event in runner.run_async(
        user_id=user_id,
        session_id=session_id,
        new_message=content,
    ):
        if event.is_final_response() and event.content and event.content.parts:
            for part in event.content.parts:
                if getattr(part, "text", None):
                    final_chunks.append(part.text)

    return "\n".join(final_chunks)


def main() -> None:
    """CLI entrypoint for quick local testing."""
    query = " ".join(sys.argv[1:]) or "Investigate elevated 503 errors on checkout-api."
    output = asyncio.run(run_incident_turn(query))
    print(output)


if __name__ == "__main__":
    main()
