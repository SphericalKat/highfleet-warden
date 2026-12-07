"""Structured JSON logging, OpenTelemetry setup, and Prometheus metrics."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, ClassVar

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from pydantic_ai import Agent

logger = logging.getLogger("highfleet-warden")


def configure_telemetry() -> None:
    """Configure stdout JSON logging, silence token-leaking HTTP logs, and enable OTel."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stdout,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    trace.set_tracer_provider(TracerProvider())
    Agent.instrument_all()


def log_json(event: str, **fields: Any) -> None:
    payload = {
        "ts": datetime.now(UTC).isoformat(),
        "event": event,
        **fields,
    }
    logger.info(json.dumps(payload, default=str))


class MetricsRegistry:
    """Lightweight in-memory Prometheus counter registry."""

    _DESCRIPTIONS: ClassVar[dict[str, str]] = {
        "webhooks_received_total": "Alertmanager webhooks received.",
        "alerts_triaged_total": "Firing alerts triaged.",
        "agent_tool_calls_total": "PydanticAI Monty sandbox tool calls executed.",
        "decision_calls_total": "Decisions API calls made.",
        "decision_errors_total": "Decisions API errors.",
        "auto_actions_executed_total": "Allowlisted auto-remediation actions executed.",
        "auto_actions_blocked_total": "Auto-remediation actions blocked by safety gates.",
        "triage_errors_total": "Investigation agent errors.",
        "telegram_sent_total": "Telegram messages delivered.",
        "telegram_errors_total": "Telegram delivery errors.",
        "telegram_commands_total": "Interactive Telegram commands handled.",
        "telegram_approvals_granted_total": "Interactive approval prompts granted via Telegram.",
        "telegram_approvals_denied_total": "Interactive approval prompts denied or timed out via Telegram.",
    }

    def __init__(self) -> None:
        self._counters: dict[str, int] = {name: 0 for name in self._DESCRIPTIONS}

    def inc(self, name: str, amount: int = 1) -> None:
        self._counters[name] = self._counters.get(name, 0) + amount

    def get(self, name: str) -> int:
        return self._counters.get(name, 0)

    def render_prometheus(self) -> str:
        lines: list[str] = []
        for name, help_text in self._DESCRIPTIONS.items():
            metric_name = f"warden_{name}"
            lines.append(f"# HELP {metric_name} {help_text}")
            lines.append(f"# TYPE {metric_name} counter")
            lines.append(f"{metric_name} {self._counters.get(name, 0)}")
        return "\n".join(lines) + "\n"
