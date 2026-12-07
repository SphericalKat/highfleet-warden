"""FastAPI application factory and Alertmanager webhook pipeline for highfleet-warden."""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from pydantic_ai.usage import UsageLimits

from highfleet_warden import __version__
from highfleet_warden.agents import build_investigation_agent, build_operator_agent
from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.decisions import DecisionClient
from highfleet_warden.formatting import format_alert_message, format_operator_reply
from highfleet_warden.models import InvestigationDeps, InvestigationReport, OperatorDeps
from highfleet_warden.observability import ObservabilityClient
from highfleet_warden.remediation import RemediationExecutor
from highfleet_warden.ssh import SSHClient, resolve_node, resolve_unit, resolve_vmid
from highfleet_warden.telegram import TelegramClient
from highfleet_warden.telemetry import MetricsRegistry, configure_telemetry, log_json
from highfleet_warden.web import WebClient


class WardenService:
    """Wires together all clients, agents, and remediation workflows."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.metrics = MetricsRegistry()
        self.ssh = SSHClient(settings)
        self.obs = ObservabilityClient(settings, self.ssh)
        self.web = WebClient(settings)
        self.decisions = DecisionClient(settings, self.metrics)
        self.remediation = RemediationExecutor(settings, self.ssh, self.metrics)
        self.telegram = TelegramClient(settings, self.metrics)
        self.investigator = build_investigation_agent(settings, self.obs, self.metrics)
        self.operator = build_operator_agent(
            settings, self.ssh, self.obs, self.web, self.telegram, self.metrics
        )
        self._last_alert_ts: dict[tuple[str, str, str, str, str], float] = {}
        self._webhook_tasks: set[asyncio.Task[Any]] = set()

    def _alert_fingerprint(self, alert: dict[str, Any]) -> tuple[str, str, str, str, str]:
        labels = alert.get("labels", {}) or {}
        return (
            str(labels.get("alertname", "UnknownAlert")),
            resolve_node(labels, self.settings),
            str(labels.get("instance", "")),
            resolve_vmid(labels),
            resolve_unit(labels),
        )

    def should_skip_duplicate(self, alert: dict[str, Any]) -> bool:
        fp = self._alert_fingerprint(alert)
        now = time.monotonic()
        last = self._last_alert_ts.get(fp)
        if last is not None and (now - last) < self.settings.alert_dedup_seconds:
            return True
        self._last_alert_ts[fp] = now
        return False

    def enqueue_firing_alert(self, alert: dict[str, Any]) -> bool:
        if self.should_skip_duplicate(alert):
            log_json("alert_deduplicated", fingerprint=self._alert_fingerprint(alert))
            return False
        task = asyncio.create_task(self.handle_firing_alert(alert))
        self._webhook_tasks.add(task)
        task.add_done_callback(self._webhook_tasks.discard)
        return True

    async def run_operator(self, prompt: str, deps: OperatorDeps) -> tuple[str, str]:
        res = await self.operator.run(
            prompt,
            deps=deps,
            usage_limits=UsageLimits(request_limit=self.settings.request_limit),
        )
        reply = res.output
        return reply.headline, format_operator_reply(reply)

    async def handle_firing_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        self.metrics.inc("alerts_triaged_total")
        labels = alert.get("labels", {}) or {}
        annotations = alert.get("annotations", {}) or {}

        alert_info = {
            "alertname": str(labels.get("alertname", "UnknownAlert")),
            "severity": str(labels.get("severity", "warning")),
            "instance": str(labels.get("instance", "")),
            "node": resolve_node(labels, self.settings),
            "vmid": resolve_vmid(labels),
            "unit": resolve_unit(labels),
            "container": str(labels.get("container", "")).strip(),
            "summary": str(annotations.get("summary", "")),
            "description": str(annotations.get("description", "")),
        }

        deps = InvestigationDeps(alert_info=alert_info, collected_evidence=[])
        report: InvestigationReport | None = None
        agent_error: str | None = None

        prompt = (
            f"Investigate this firing Proxmox alert:\n"
            f"{json.dumps(alert_info, indent=2)}\n\n"
            f"Call `run_code` once to gather live diagnostics (inspect_proxmox_node, query_victorialogs, query_victoriametrics), "
            f"then return InvestigationReport."
        )

        try:
            run_res = await self.investigator.run(
                prompt,
                deps=deps,
                usage_limits=UsageLimits(request_limit=self.settings.request_limit),
            )
            report = run_res.output
        except Exception as exc:
            self.metrics.inc("triage_errors_total")
            agent_error = str(exc)

        decision, decision_error = await self.decisions.evaluate(
            alert_info, report, deps.collected_evidence
        )
        action_result = await self.remediation.execute(alert_info, report, decision)

        msg_html = format_alert_message(
            alert_info, report, agent_error, decision, decision_error, action_result
        )
        tg_ok, tg_err = await self.telegram.send_message(msg_html)

        record = {
            "alert": alert_info,
            "investigation": report.model_dump() if report else None,
            "agent_error": agent_error,
            "decision": decision,
            "decision_error": decision_error,
            "action": action_result,
            "telegram_sent": tg_ok,
            "telegram_error": tg_err,
        }
        log_json("alert_triaged", **record)
        return record


def create_app(settings: Settings | None = None) -> FastAPI:
    configure_telemetry()
    cfg = settings or Settings.from_env()
    service = WardenService(cfg)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        poll_task: asyncio.Task[None] | None = None
        if cfg.telegram_bot_token:
            poll_task = asyncio.create_task(service.telegram.polling_loop(service.run_operator))
        try:
            yield
        finally:
            if poll_task is not None:
                poll_task.cancel()
                try:
                    await poll_task
                except asyncio.CancelledError:
                    pass

    fastapi_app = FastAPI(title="highfleet-warden", version=__version__, lifespan=_lifespan)
    fastapi_app.state.service = service

    @fastapi_app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "agent_framework": "pydantic-ai+monty",
            "agent_model": cfg.warden_model,
            "decision_api": f"{cfg.decision_api_url}/decisions",
            "decision_model": cfg.decision_model,
            "decision_configured": bool(cfg.ai_gateway_api_key),
            "telegram_chat_enabled": cfg.telegram_chat_enabled,
            "telegram_bash_approval": True,
            "cooldown_seconds": cfg.cooldown_seconds,
            "allowed_actions": list(ALLOWED_ACTIONS),
        }

    @fastapi_app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> str:
        return service.metrics.render_prometheus()

    @fastapi_app.post("/webhook")
    async def webhook(request: Request) -> dict[str, Any]:
        service.metrics.inc("webhooks_received_total")
        payload = await request.json()
        alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
        accepted = 0
        deduplicated = 0
        for alert in alerts:
            if isinstance(alert, dict) and alert.get("status", "firing") == "firing":
                if service.enqueue_firing_alert(alert):
                    accepted += 1
                else:
                    deduplicated += 1
        return {"accepted": accepted, "deduplicated": deduplicated}

    return fastapi_app


app = create_app()
