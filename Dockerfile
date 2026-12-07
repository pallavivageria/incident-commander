# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install uv for reproducible dependency installation
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY pyproject.toml README.md agent.yaml ./
COPY incident_commander ./incident_commander

RUN uv pip install --system --no-cache ".[gcp]"

# Run as non-root user
RUN useradd --create-home --uid 10001 agentuser && chown -R agentuser:agentuser /app
USER agentuser

EXPOSE 8080

CMD ["adk", "api_server", "--host", "0.0.0.0", "--port", "8080", "."]
