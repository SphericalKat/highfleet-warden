"""Thin FastAPI HTTP entrypoint for highfleet-warden."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from highfleet_warden import __version__
from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.operator import Operator
from highfleet_warden.telegram_bot import TelegramRuntime
from highfleet_warden.telemetry import MetricsRegistry, configure_telemetry
from highfleet_warden.triage import AlertTriager, WebhookPayload, WebhookResponse


class HealthResponse(BaseModel):
    """Service status returned by GET /health."""

    status: str
    version: str
    agent_framework: str
    agent_model: str
    decision_api: str
    decision_model: str
    decision_configured: bool
    telegram_chat_enabled: bool
    telegram_bash_approval: bool
    cooldown_seconds: int
    allowed_actions: list[str]


def create_app(settings: Settings | None = None) -> FastAPI:
    configure_telemetry()
    cfg = settings or Settings.from_env()
    metrics = MetricsRegistry()
    ssh = SSHClient(cfg)
    inspector = ProxmoxInspector(cfg, ssh)

    operator = Operator(settings=cfg, ssh=ssh, inspector=inspector, metrics=metrics)
    telegram = TelegramRuntime(settings=cfg, metrics=metrics, run_operator=operator.run)
    triager = AlertTriager(
        settings=cfg,
        metrics=metrics,
        ssh=ssh,
        inspector=inspector,
        send_alert=telegram.send_message,
    )

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        async with telegram.running():
            yield

    fastapi_app = FastAPI(title="highfleet-warden", version=__version__, lifespan=_lifespan)

    @fastapi_app.get("/health")
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version=__version__,
            agent_framework="pydantic-ai+monty",
            agent_model=cfg.warden_model,
            decision_api=f"{cfg.decision_api_url}/decisions",
            decision_model=cfg.decision_model,
            decision_configured=bool(cfg.ai_gateway_api_key),
            telegram_chat_enabled=cfg.telegram_chat_enabled,
            telegram_bash_approval=True,
            cooldown_seconds=cfg.cooldown_seconds,
            allowed_actions=list(ALLOWED_ACTIONS),
        )

    @fastapi_app.get("/metrics", response_class=PlainTextResponse)
    async def metrics_endpoint() -> str:
        return metrics.render_prometheus()

    @fastapi_app.post("/webhook")
    async def webhook(payload: WebhookPayload) -> WebhookResponse:
        return triager.handle_webhook(payload)

    return fastapi_app


app = create_app()
