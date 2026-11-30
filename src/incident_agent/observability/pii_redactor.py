"""PII redaction middleware backed by Google Cloud DLP with local regex fallback."""

from __future__ import annotations

import re
from typing import Any

# Deterministic regex patterns for local/offline scrubbing and defense-in-depth
_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("REDACTED_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("REDACTED_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("REDACTED_CREDIT_CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
    ("REDACTED_PHONE", re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b")),
    ("REDACTED_SECRET", re.compile(r"(?i)(?:api[_-]?key|bearer|token|password)\s*[:=]\s*\S+")),
]


class PIIRedactor:
    """Scrubs PII from text and nested JSON payloads before logging or memory persistence."""

    def __init__(self, project_id: str | None = None, use_cloud_dlp: bool = False) -> None:
        self._project_id = project_id
        self._use_cloud_dlp = use_cloud_dlp
        self._dlp_client = None

    def _get_dlp_client(self):
        if self._dlp_client is None:
            from google.cloud import dlp_v2

            self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def redact_text(self, text: str) -> str:
        """Redact sensitive patterns from a single string using Cloud DLP (if enabled) + regex."""
        if not text:
            return text

        scrubbed = text
        if self._use_cloud_dlp and self._project_id:
            try:
                client = self._get_dlp_client()
                parent = f"projects/{self._project_id}/locations/global"
                inspect_config = {
                    "info_types": [
                        {"name": "EMAIL_ADDRESS"},
                        {"name": "PHONE_NUMBER"},
                        {"name": "CREDIT_CARD_NUMBER"},
                        {"name": "US_SOCIAL_SECURITY_NUMBER"},
                    ]
                }
                deidentify_config = {
                    "info_type_transformations": {
                        "transformations": [
                            {"primitive_transformation": {"replace_with_info_type_config": {}}}
                        ]
                    }
                }
                response = client.deidentify_content(
                    request={
                        "parent": parent,
                        "inspect_config": inspect_config,
                        "deidentify_config": deidentify_config,
                        "item": {"value": scrubbed},
                    }
                )
                scrubbed = response.item.value
            except Exception:
                # Fail-safe: fall back to deterministic regex redaction so PII never leaks
                pass

        for label, pattern in _PII_PATTERNS:
            scrubbed = pattern.sub(f"[{label}]", scrubbed)
        return scrubbed

    def redact_payload(self, payload: Any) -> Any:
        """Recursively scrub PII from dicts, lists, and strings."""
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, dict):
            return {k: self.redact_payload(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.redact_payload(item) for item in payload]
        if isinstance(payload, tuple):
            return tuple(self.redact_payload(item) for item in payload)
        return payload
