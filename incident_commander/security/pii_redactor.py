"""PII and secret scrubbing service backed by Google Cloud DLP (Sensitive Data Protection).

Scrubs sensitive data (emails, phone numbers, SSNs, credit cards, IP addresses,
bearer tokens, and API keys) BEFORE data is written to structured logs, returned
from raw error log tools, or persisted into long-term agent memory.

In GCP mode (``ENABLE_CLOUD_DLP=true``), calls ``google.cloud.dlp_v2.DlpServiceClient``
``deidentify_content`` and then applies deterministic local regex defense-in-depth.
In local/CI mode, runs the deterministic regex scrubber with zero network dependency.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from incident_commander.config.settings import Settings


@dataclass(frozen=True)
class PiiRedactionResult:
    """Outcome of redacting a text string."""

    redacted_text: str
    redaction_count: int
    matched_categories: tuple[str, ...]
    backend: str


_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    # Auth headers, JWTs, GCP/OpenAI/GitHub style API keys
    (
        "SECRET_TOKEN",
        re.compile(
            r"(?i)(?:authorization:\s*bearer\s+[a-z0-9._\-+/=]{8,}"
            r"|bearer\s+[a-z0-9._\-+/=]{10,}"
            r"|AIza[0-9A-Za-z\-_]{20,}"
            r"|sk-[A-Za-z0-9]{16,}"
            r"|ghp_[A-Za-z0-9]{20,}"
            r"|(?:api[_-]?key|secret|password|token)\s*[=:]\s*['\"]?[A-Za-z0-9._\-+/=]{8,}['\"]?)"
        ),
        "[REDACTED_SECRET]",
    ),
    # Email addresses
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    # US Social Security Numbers
    (
        "US_SOCIAL_SECURITY_NUMBER",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    # Credit card numbers (grouped or continuous 16-digit PANs)
    (
        "CREDIT_CARD_NUMBER",
        re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        "[REDACTED_CARD]",
    ),
    # Phone numbers (US/international common formats)
    (
        "PHONE_NUMBER",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
    # IPv4 addresses (preserving loopback 127.0.0.1 for local diagnostics)
    (
        "IP_ADDRESS",
        re.compile(
            r"\b(?!127\.0\.0\.1\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
        "[REDACTED_IP]",
    ),
)

_CLOUD_DLP_INFO_TYPES: tuple[str, ...] = (
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SOCIAL_SECURITY_NUMBER",
    "CREDIT_CARD_NUMBER",
    "IP_ADDRESS",
    "AUTH_TOKEN",
    "GCP_API_KEY",
)


class PiiRedactionService:
    """Scrubs PII and credentials from text and nested telemetry/memory structures."""

    def __init__(
        self,
        settings: Settings | None = None,
        dlp_client: Any | None = None,
    ) -> None:
        self._settings = settings
        self._dlp_client = dlp_client

    def _use_cloud_dlp(self) -> bool:
        return bool(
            self._settings
            and self._settings.enable_cloud_dlp
            and self._settings.gcp_project_id
        )

    def _get_dlp_client(self) -> Any:
        if self._dlp_client is not None:
            return self._dlp_client
        from google.cloud import dlp_v2

        self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def _redact_with_cloud_dlp(self, text: str) -> tuple[str, int, list[str]]:
        """Invoke Google Cloud DLP ``deidentify_content`` for managed enterprise scrubbing."""
        assert self._settings is not None and self._settings.gcp_project_id
        client = self._get_dlp_client()
        parent = f"projects/{self._settings.gcp_project_id}/locations/global"
        inspect_config = {
            "info_types": [{"name": info_type} for info_type in _CLOUD_DLP_INFO_TYPES]
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {}
                        }
                    }
                ]
            }
        }
        response = client.deidentify_content(
            request={
                "parent": parent,
                "deidentify_config": deidentify_config,
                "inspect_config": inspect_config,
                "item": {"value": text},
            }
        )
        redacted = response.item.value
        summaries = getattr(getattr(response, "overview", None), "transformation_summaries", [])
        count = sum(
            getattr(result, "count", 0)
            for summary in summaries
            for result in getattr(summary, "results", [])
        )
        categories = [
            getattr(getattr(summary, "info_type", None), "name", "CLOUD_DLP")
            for summary in summaries
        ]
        return redacted, count, categories

    def redact_text(self, text: str) -> PiiRedactionResult:
        """Scrub PII and credentials from an arbitrary text string."""
        if not text:
            return PiiRedactionResult(
                redacted_text=text,
                redaction_count=0,
                matched_categories=(),
                backend="noop",
            )

        working = text
        total_count = 0
        categories: list[str] = []
        backend = "local_regex"

        if self._use_cloud_dlp():
            try:
                working, dlp_count, dlp_cats = self._redact_with_cloud_dlp(working)
                total_count += dlp_count
                categories.extend(dlp_cats)
                backend = "google_cloud_dlp+local_regex"
            except Exception:
                # Fail-safe: fall back to deterministic local scrubber so PII is never stored raw.
                backend = "local_regex_fallback"

        for category, pattern, replacement in _PATTERNS:
            working, hits = pattern.subn(replacement, working)
            if hits:
                total_count += hits
                if category not in categories:
                    categories.append(category)

        return PiiRedactionResult(
            redacted_text=working,
            redaction_count=total_count,
            matched_categories=tuple(categories),
            backend=backend,
        )

    def redact_payload(self, value: Any) -> tuple[Any, int]:
        """Recursively redact all strings within dicts, lists, and tuples."""
        if isinstance(value, str):
            res = self.redact_text(value)
            return res.redacted_text, res.redaction_count
        if isinstance(value, dict):
            total = 0
            out: dict[Any, Any] = {}
            for k, v in value.items():
                scrubbed_v, count = self.redact_payload(v)
                out[k] = scrubbed_v
                total += count
            return out, total
        if isinstance(value, list):
            total = 0
            out_list = []
            for item in value:
                scrubbed_item, count = self.redact_payload(item)
                out_list.append(scrubbed_item)
                total += count
            return out_list, total
        if isinstance(value, tuple):
            total = 0
            out_items = []
            for item in value:
                scrubbed_item, count = self.redact_payload(item)
                out_items.append(scrubbed_item)
                total += count
            return tuple(out_items), total
        return value, 0
