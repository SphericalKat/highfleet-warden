"""Thin FastAPI HTTP entrypoint for highfleet-warden."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator

import httpx
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

from highfleet_warden import __version__
from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.operator import Operator
from highfleet_warden.schemas import HealthResponse, WebhookPayload, WebhookResponse
from highfleet_warden.telegram_bot import TelegramRuntime
from highfleet_warden.telemetry import MetricsRegistry, configure_telemetry
from highfleet_warden.triage import AlertTriager

configure_telemetry()
settings = Settings.from_env()
metrics = MetricsRegistry()
http_client = httpx.AsyncClient()
ssh = SSHClient(settings)
inspector = ProxmoxInspector(settings, ssh)

operator = Operator(
    settings=settings,
    ssh=ssh,
    inspector=inspector,
    metrics=metrics,
    http_client=http_client,
)
telegram = TelegramRuntime(settings=settings, metrics=metrics, run_operator=operator.run)
triager = AlertTriager(
    settings=settings,
    metrics=metrics,
    ssh=ssh,
    inspector=inspector,
    notify_alert=telegram.send_alert,
    http_client=http_client,
)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Run Telegram polling and cleanly drain triage tasks and shared HTTP connections on shutdown."""
    async with telegram.running():
        try:
            yield
        finally:
            await triager.shutdown()
            await http_client.aclose()


app = FastAPI(title="highfleet-warden", version=__version__, lifespan=lifespan)


@app.get("/health")
async def health() -> HealthResponse:
    return HealthResponse.from_settings(settings, __version__)


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics_endpoint() -> str:
    return metrics.render_prometheus()


@app.post("/webhook")
async def webhook(payload: WebhookPayload) -> WebhookResponse:
    return triager.handle_webhook(payload)
