"""Persistent session state, ADK event history compaction, and async memory consolidation."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from google.adk.apps import EventsCompactionConfig
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.sessions import DatabaseSessionService

from incident_agent.config import Settings, get_settings
from incident_agent.observability.logging_tracing import configure_observability
from incident_agent.observability.pii_redactor import PIIRedactor
from incident_agent.schemas import IncidentMemoryRecord


def build_session_service(settings: Settings | None = None) -> DatabaseSessionService:
    """Create a persistent ADK DatabaseSessionService (SQLite locally, Cloud SQL in prod)."""
    cfg = settings or get_settings()
    return DatabaseSessionService(db_url=cfg.session_db_url)


def build_compaction_config(settings: Settings | None = None) -> EventsCompactionConfig:
    """Configure ADK history compaction using both sliding-window and token-threshold triggers."""
    cfg = settings or get_settings()
    return EventsCompactionConfig(
        compaction_interval=cfg.compaction_interval,
        overlap_size=cfg.compaction_overlap,
        token_threshold=cfg.compaction_token_threshold,
        event_retention_size=cfg.compaction_event_retention,
    )


class AsyncIncidentMemoryStore:
    """Persistent long-term memory store with non-blocking async background consolidation."""

    def __init__(
        self,
        db_path: str | Path = "./incident_memory.db",
        redactor: PIIRedactor | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._logger, _, default_redactor = configure_observability()
        self._redactor = redactor or default_redactor
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._init_schema()

    def _init_schema(self) -> None:
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    incident_summary TEXT NOT NULL,
                    services_json TEXT NOT NULL,
                    actions_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _write_record_sync(self, record: IncidentMemoryRecord) -> None:
        scrubbed_summary = self._redactor.redact_text(record.incident_summary)
        scrubbed_metadata = self._redactor.redact_payload(record.metadata)
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO incident_memories (
                    session_id, user_id, incident_summary,
                    services_json, actions_json, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.session_id,
                    record.user_id,
                    scrubbed_summary,
                    json.dumps(record.services_involved),
                    json.dumps(record.resolved_actions),
                    json.dumps(scrubbed_metadata),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            conn.commit()

    async def consolidate_memory(self, record: IncidentMemoryRecord) -> None:
        """Persist PII-scrubbed incident memory off the event loop via asyncio.to_thread."""
        await asyncio.to_thread(self._write_record_sync, record)
        self._logger.info(
            "async_memory_consolidated",
            session_id=record.session_id,
            services=record.services_involved,
        )

    def schedule_consolidation(self, record: IncidentMemoryRecord) -> asyncio.Task[Any]:
        """Fire-and-forget background memory consolidation so UI/agent responses never block."""
        task = asyncio.create_task(self.consolidate_memory(record))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        return task

    def recall_recent_memories(self, user_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """Retrieve recent consolidated incident memories for a user."""
        with sqlite3.connect(self._db_path) as conn:
            rows = conn.execute(
                """
                SELECT session_id, incident_summary, services_json, actions_json, created_at
                FROM incident_memories
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        return [
            {
                "session_id": r[0],
                "incident_summary": r[1],
                "services_involved": json.loads(r[2]),
                "resolved_actions": json.loads(r[3]),
                "created_at": r[4],
            }
            for r in rows
        ]


class AsyncMemoryConsolidationPlugin(BasePlugin):
    """ADK Plugin that dispatches non-blocking memory consolidation after each run."""

    def __init__(self, memory_store: AsyncIncidentMemoryStore | None = None) -> None:
        super().__init__(name="async_memory_consolidation")
        self._store = memory_store or AsyncIncidentMemoryStore()

    async def after_run_callback(self, *, invocation_context: Any) -> None:
        """Schedule background memory consolidation without delaying the final user response."""
        session = getattr(invocation_context, "session", None)
        if session is None:
            return

        events = getattr(session, "events", []) or []
        text_snippets: list[str] = []
        for evt in events[-6:]:
            if evt.content and evt.content.parts:
                for part in evt.content.parts:
                    if getattr(part, "text", None):
                        text_snippets.append(part.text[:250])

        if not text_snippets:
            return

        record = IncidentMemoryRecord(
            session_id=str(getattr(session, "id", "unknown")),
            user_id=str(getattr(session, "user_id", "unknown")),
            incident_summary=" | ".join(text_snippets),
            services_involved=list(getattr(session, "state", {}).get("services_involved", [])),
            resolved_actions=list(getattr(session, "state", {}).get("resolved_actions", [])),
        )
        self._store.schedule_consolidation(record)
