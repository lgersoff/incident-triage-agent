"""Configuration and secure secret management via GCP Secret Manager."""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with strategic model routing and secure secret configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="incident_triage_agent")
    gcp_project_id: str = Field(default="synthetic-demo-project")
    gcp_region: str = Field(default="us-central1")

    # Strategic Model Routing: Flash for fast triage/extraction, Pro for deep RCA & planning
    fast_model: str = Field(
        default="gemini-2.5-flash",
        description="Low-latency model for log triage, routing, and self-evaluation.",
    )
    reasoning_model: str = Field(
        default="gemini-2.5-pro",
        description="High-reasoning model for root-cause analysis and remediation planning.",
    )

    # Persistent Session & Memory Configuration
    session_db_url: str = Field(
        default="sqlite+aiosqlite:///./incident_sessions.db",
        description="SQLAlchemy DB URL for persistent sessions (Cloud SQL Postgres in prod).",
    )
    compaction_interval: int = Field(
        default=5,
        description="Number of invocations before sliding-window event compaction triggers.",
    )
    compaction_overlap: int = Field(
        default=1,
        description="Number of overlapping invocations retained across compacted summaries.",
    )
    compaction_token_threshold: int = Field(
        default=12000,
        description="Token threshold that triggers post-invocation history compaction.",
    )
    compaction_event_retention: int = Field(
        default=4,
        description="Number of most-recent raw events preserved uncompacted.",
    )

    # Secret Manager Configuration
    use_secret_manager: bool = Field(
        default=False,
        description="When True, fetch API keys and DB credentials from GCP Secret Manager.",
    )
    gemini_api_key_secret_name: str = Field(default="gemini-api-key")
    db_url_secret_name: str = Field(default="incident-session-db-url")

    # Security & Observability
    use_cloud_dlp: bool = Field(
        default=False,
        description="When True, use Google Cloud DLP API in addition to local regex PII scrubbing.",
    )
    otel_exporter_mode: str = Field(
        default="console",
        description="OpenTelemetry exporter: 'console', 'cloud_trace', or 'none'.",
    )


class SecretManagerClient:
    """Secure secret loader backed by Google Cloud Secret Manager with env fallback."""

    def __init__(self, project_id: str, use_secret_manager: bool = False) -> None:
        self._project_id = project_id
        self._use_secret_manager = use_secret_manager
        self._client = None

    def _get_gcp_client(self):
        if self._client is None:
            from google.cloud import secretmanager  # Lazy import for local-only dev

            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        secret_id: str,
        version: str = "latest",
        env_fallback: str | None = None,
    ) -> str:
        """Retrieve a secret from GCP Secret Manager, falling back to an environment variable.

        Never hardcodes credentials; raises RuntimeError if unavailable.
        """
        if self._use_secret_manager:
            name = f"projects/{self._project_id}/secrets/{secret_id}/versions/{version}"
            client = self._get_gcp_client()
            response = client.access_secret_version(request={"name": name})
            return response.payload.data.decode("utf-8").strip()

        if env_fallback and (val := os.getenv(env_fallback)):
            return val.strip()

        raise RuntimeError(
            f"Secret '{secret_id}' not found. Enable USE_SECRET_MANAGER=true "
            f"or set environment variable '{env_fallback}'."
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


def bootstrap_runtime_secrets(settings: Settings | None = None) -> None:
    """Inject runtime secrets from GCP Secret Manager into process environment if enabled."""
    cfg = settings or get_settings()
    if not cfg.use_secret_manager:
        return

    sm = SecretManagerClient(project_id=cfg.gcp_project_id, use_secret_manager=True)
    if not os.getenv("GOOGLE_API_KEY"):
        os.environ["GOOGLE_API_KEY"] = sm.get_secret(
            cfg.gemini_api_key_secret_name, env_fallback="GOOGLE_API_KEY"
        )
