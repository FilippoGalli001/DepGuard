"""Sentry Python SDK 3.x initialization for DepGuard."""

from __future__ import annotations

import os
from typing import Any

import sentry_sdk
from dotenv import load_dotenv
from sentry_sdk.integrations.mcp import MCPIntegration
from sentry_sdk.integrations.pydantic_ai import PydanticAIIntegration

_INITIALIZED = False


def _resolve_sample_rate(environment: str) -> float:
    raw = os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "").strip()
    if raw:
        return float(raw)
    # 100% in local development/benchmarking; lower default in production.
    return 0.2 if environment.lower() in {"prod", "production"} else 1.0


def init_telemetry(*, force: bool = False) -> bool:
    """Initialize Sentry SDK 3.x with errors, tracing, logs, and AI/MCP instrumentation.

    Returns True if Sentry was initialized with a non-empty DSN, False otherwise.
    """
    global _INITIALIZED
    if _INITIALIZED and not force:
        return bool(os.environ.get("SENTRY_DSN", "").strip())

    load_dotenv()
    dsn = os.environ.get("SENTRY_DSN", "").strip()
    if not dsn:
        return False

    environment = os.environ.get("SENTRY_ENVIRONMENT", "development").strip() or "development"
    release = os.environ.get("SENTRY_RELEASE", "depguard@0.0.1-dev").strip() or "depguard@0.0.1-dev"
    traces_sample_rate = _resolve_sample_rate(environment)

    init_kwargs: dict[str, Any] = {
        "dsn": dsn,
        "environment": environment,
        "release": release,
        "server_name": "depguard",
        "traces_sample_rate": traces_sample_rate,
        "data_collection": {
            "gen_ai": {"inputs": True, "outputs": True},
            "mcp": {"inputs": True, "outputs": True},
            "user_info": True,
        },
        "integrations": [
            MCPIntegration(),
            PydanticAIIntegration(handled_tool_call_exceptions=True),
        ],
    }

    sentry_sdk.init(**init_kwargs)
    _INITIALIZED = True
    return True
