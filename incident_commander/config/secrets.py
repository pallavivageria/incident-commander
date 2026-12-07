"""Secure secret resolution backed by Google Cloud Secret Manager.

Never hardcode API keys, database credentials, or webhook tokens in source code.
In production (``USE_SECRET_MANAGER=true``), all credentials are fetched on demand
from Google Cloud Secret Manager via Application Default Credentials (ADC).
In local development, secrets fall back strictly to process environment variables.
"""

from __future__ import annotations

import os
from typing import Protocol

from incident_commander.config.settings import Settings


class SecretResolutionError(RuntimeError):
    """Raised when a required secret cannot be resolved securely."""


class _SecretManagerClientProtocol(Protocol):
    """Minimal protocol matching ``google.cloud.secretmanager.SecretManagerServiceClient``."""

    def access_secret_version(self, *, request: dict[str, str]) -> object: ...


class SecretManagerProvider:
    """Fetches sensitive configuration securely from GCP Secret Manager or env vars."""

    def __init__(
        self,
        settings: Settings,
        client: _SecretManagerClientProtocol | None = None,
    ) -> None:
        self._settings = settings
        self._client = client
        self._cache: dict[str, str] = {}

    def _get_gcp_client(self) -> _SecretManagerClientProtocol:
        if self._client is not None:
            return self._client
        try:
            from google.cloud import secretmanager
        except ImportError as exc:
            raise SecretResolutionError(
                "google-cloud-secret-manager is required when USE_SECRET_MANAGER=true. "
                "Install with `uv sync --extra gcp`."
            ) from exc
        self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        *,
        secret_id: str,
        env_var_fallback: str,
        version: str = "latest",
        required: bool = False,
    ) -> str | None:
        """Resolve a secret from Google Cloud Secret Manager or local environment.

        Args:
            secret_id: The Google Cloud Secret Manager secret identifier.
            env_var_fallback: Environment variable consulted only when Secret Manager
                is disabled (local development / CI).
            version: Secret Manager version label (default ``"latest"``).
            required: If True, raise ``SecretResolutionError`` when missing.

        Returns:
            The resolved secret string, or ``None`` if optional and unavailable.
        """
        cache_key = f"{secret_id}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        value: str | None = None
        if self._settings.use_secret_manager:
            if not self._settings.gcp_project_id:
                raise SecretResolutionError(
                    "GCP_PROJECT_ID must be configured when USE_SECRET_MANAGER=true."
                )
            resource_name = (
                f"projects/{self._settings.gcp_project_id}"
                f"/secrets/{secret_id}/versions/{version}"
            )
            client = self._get_gcp_client()
            response = client.access_secret_version(request={"name": resource_name})
            payload = getattr(response, "payload", None)
            data = getattr(payload, "data", b"")
            value = data.decode("utf-8").strip() if isinstance(data, bytes) else str(data).strip()
        else:
            raw = os.environ.get(env_var_fallback)
            value = raw.strip() if raw else None

        if not value:
            if required:
                raise SecretResolutionError(
                    f"Required secret '{secret_id}' (env fallback '{env_var_fallback}') "
                    "is not configured. Store it in Google Cloud Secret Manager or set the "
                    "local environment variable without committing it to version control."
                )
            return None

        self._cache[cache_key] = value
        return value

    def bootstrap_runtime_credentials(self) -> dict[str, bool]:
        """Inject resolved credentials into process env expected by Google GenAI SDK.

        Returns:
            A non-sensitive dictionary indicating which credential slots are present
            (booleans only—secret values are never returned or logged).
        """
        gemini_key = self.get_secret(
            secret_id=self._settings.gemini_api_key_secret_id,
            env_var_fallback="GEMINI_API_KEY",
            required=False,
        )
        if gemini_key and not os.environ.get("GOOGLE_API_KEY"):
            os.environ["GOOGLE_API_KEY"] = gemini_key

        db_url = self.get_secret(
            secret_id=self._settings.database_url_secret_id,
            env_var_fallback="SESSION_DB_URL",
            required=False,
        )
        return {
            "gemini_api_key_configured": bool(
                gemini_key
                or os.environ.get("GOOGLE_API_KEY")
                or os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").upper() == "TRUE"
            ),
            "database_url_resolved_from_secret": bool(
                self._settings.use_secret_manager and db_url
            ),
        }
