"""Thin FastAPI HTTP entrypoint for highfleet-warden."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

from highfleet_warden import __version__
from highfleet_warden.config import Settings
from highfleet_warden.infra.llm import build_chat_model
from highfleet_warden.infra.proxmox import ProxmoxCluster
from highfleet_warden.infra.ssh import SSHShell
from highfleet_warden.operator import Operator
from highfleet_warden.schemas import HealthResponse, WebhookPayload, WebhookResponse
from highfleet_warden.telegram_bot import TelegramRuntime
from highfleet_warden.telemetry import MetricsRegistry, configure_telemetry
from highfleet_warden.triage import AlertTriager

configure_telemetry()
settings = Settings.from_env()
metrics = MetricsRegistry()
cluster = ProxmoxCluster(settings, SSHShell(settings))
model = build_chat_model(settings)


@contextlib.asynccontextmanager
async def lifespan(app_: FastAPI) -> AsyncGenerator[None, None]:
    """Own the shared HTTP client, run Telegram polling, and drain triage on shutdown."""
    async with httpx.AsyncClient(timeout=15.0) as http_client:
        operator = Operator(
            settings=settings,
            metrics=metrics,
            cluster=cluster,
            model=model,
            http_client=http_client,
        )
        telegram = TelegramRuntime(settings=settings, metrics=metrics, run_operator=operator.run)
        triager = AlertTriager(
            settings=settings,
            metrics=metrics,
            cluster=cluster,
            model=model,
            http_client=http_client,
            notify=telegram.send_alert,
        )
        app_.state.triager = triager
        async with telegram.running():
            try:
                yield
            finally:
                await triager.shutdown()


app = FastAPI(title="highfleet-warden", version=__version__, lifespan=lifespan)


@app.get("/health")
async def health() -> HealthResponse:
    return HealthResponse.from_settings(settings, __version__)


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics_endpoint() -> str:
    return metrics.render_prometheus()


@app.post("/webhook")
async def webhook(payload: WebhookPayload, request: Request) -> WebhookResponse:
    triager: AlertTriager = request.app.state.triager
    return triager.handle_webhook(payload)
